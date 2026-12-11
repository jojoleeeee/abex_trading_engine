#include <gtest/gtest.h>

#include "common/crypto/ed25519.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using abex::crypto::Ed25519Key;
using abex::crypto::base64_encode;
using abex::crypto::base64url_encode_nopad;
using abex::crypto::percent_encode;
using abex::crypto::sign_binance_rest_query;
using abex::crypto::sign_binance_ws_params;
using abex::crypto::sign_deribit_auth;

std::vector<std::uint8_t> hex_to_bytes(std::string_view hex) {
  EXPECT_EQ(hex.size() % 2, 0u);
  std::vector<std::uint8_t> out;
  out.reserve(hex.size() / 2);
  auto nibble = [](char c) -> std::uint8_t {
    if (c >= '0' && c <= '9') return static_cast<std::uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<std::uint8_t>(10 + (c - 'a'));
    if (c >= 'A' && c <= 'F') return static_cast<std::uint8_t>(10 + (c - 'A'));
    ADD_FAILURE() << "Invalid hex char: " << c;
    return 0;
  };
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    out.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
  }
  return out;
}

std::string bytes_to_hex(std::span<const std::uint8_t> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (std::uint8_t b : bytes) {
    out.push_back(kHex[(b >> 4) & 0x0F]);
    out.push_back(kHex[b & 0x0F]);
  }
  return out;
}

std::vector<std::uint8_t> base64url_decode_test_helper(std::string_view in) {
  std::string padded(in);
  for (char& c : padded) {
    if (c == '-') c = '+';
    else if (c == '_') c = '/';
  }
  while (padded.size() % 4 != 0) {
    padded.push_back('=');
  }
  std::vector<std::uint8_t> out((padded.size() / 4) * 3);
  int decoded_len = EVP_DecodeBlock(
      out.data(),
      reinterpret_cast<const unsigned char*>(padded.data()),
      static_cast<int>(padded.size()));
  EXPECT_GE(decoded_len, 0);
  std::size_t pad_count = 0;
  if (!padded.empty() && padded.back() == '=') ++pad_count;
  if (padded.size() >= 2 && padded[padded.size() - 2] == '=') ++pad_count;
  out.resize(static_cast<std::size_t>(decoded_len) - pad_count);
  return out;
}

std::vector<std::uint8_t> base64_decode_test_helper(std::string_view in) {
  EXPECT_EQ(in.size() % 4, 0u);
  std::vector<std::uint8_t> out((in.size() / 4) * 3);
  int decoded_len = EVP_DecodeBlock(
      out.data(),
      reinterpret_cast<const unsigned char*>(in.data()),
      static_cast<int>(in.size()));
  EXPECT_GE(decoded_len, 0);
  std::size_t pad_count = 0;
  if (!in.empty() && in.back() == '=') ++pad_count;
  if (in.size() >= 2 && in[in.size() - 2] == '=') ++pad_count;
  out.resize(static_cast<std::size_t>(decoded_len) - pad_count);
  return out;
}

std::span<const std::uint8_t> as_bytes(std::string_view sv) {
  return {reinterpret_cast<const std::uint8_t*>(sv.data()), sv.size()};
}

TEST(CryptoAuthTest, Rfc8032TestVector1EmptyMessage) {
  const auto seed = hex_to_bytes(
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
  const auto expected_pub = hex_to_bytes(
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
  const std::string expected_sig_hex =
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

  std::string err;
  auto key = Ed25519Key::from_raw_seed_32(seed, &err);
  ASSERT_TRUE(key.has_value()) << err;
  EXPECT_TRUE(key->is_valid());
  EXPECT_TRUE(key->has_private_key());

  const auto derived_pub = key->raw_public_32();
  ASSERT_TRUE(derived_pub.has_value());
  EXPECT_EQ(bytes_to_hex(*derived_pub), bytes_to_hex(expected_pub));

  const std::array<std::uint8_t, 64> sig = key->sign({});
  EXPECT_EQ(bytes_to_hex(sig), expected_sig_hex);
  EXPECT_TRUE(key->verify({}, sig));

  auto pub_only = Ed25519Key::from_raw_public_32(expected_pub, &err);
  ASSERT_TRUE(pub_only.has_value()) << err;
  EXPECT_FALSE(pub_only->has_private_key());
  EXPECT_TRUE(pub_only->verify({}, sig));

  auto tampered_sig = sig;
  tampered_sig[0] ^= 0x01;
  EXPECT_FALSE(pub_only->verify({}, tampered_sig));
  const std::array<std::uint8_t, 1> non_empty{0x00};
  EXPECT_FALSE(pub_only->verify(non_empty, sig));
}

TEST(CryptoAuthTest, Rfc8032TestVector2SingleByteMessage) {
  const auto seed = hex_to_bytes(
      "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
  const auto expected_pub = hex_to_bytes(
      "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
  const std::array<std::uint8_t, 1> msg{0x72};
  const std::string expected_sig_hex =
      "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
      "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

  std::string err;
  auto key = Ed25519Key::from_raw_seed_32(seed, &err);
  ASSERT_TRUE(key.has_value()) << err;

  const auto derived_pub = key->raw_public_32();
  ASSERT_TRUE(derived_pub.has_value());
  EXPECT_EQ(bytes_to_hex(*derived_pub), bytes_to_hex(expected_pub));

  const auto sig = key->sign(msg);
  EXPECT_EQ(bytes_to_hex(sig), expected_sig_hex);

  auto pub_only = Ed25519Key::from_raw_public_32(expected_pub, &err);
  ASSERT_TRUE(pub_only.has_value()) << err;
  EXPECT_TRUE(pub_only->verify(msg, sig));
}

TEST(CryptoAuthTest, KeyValidationAndMoveSemantics) {
  std::string err;
  const std::vector<std::uint8_t> short_seed(31, 0x11);
  EXPECT_FALSE(Ed25519Key::from_raw_seed_32(short_seed, &err).has_value());
  EXPECT_FALSE(err.empty());

  err.clear();
  const std::vector<std::uint8_t> long_pub(33, 0x22);
  EXPECT_FALSE(Ed25519Key::from_raw_public_32(long_pub, &err).has_value());
  EXPECT_FALSE(err.empty());

  const auto seed = hex_to_bytes(
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
  auto k1 = Ed25519Key::from_raw_seed_32(seed);
  ASSERT_TRUE(k1.has_value());

  Ed25519Key k2 = std::move(*k1);
  EXPECT_FALSE(k1->is_valid());
  EXPECT_FALSE(static_cast<bool>(*k1));
  EXPECT_TRUE(k2.is_valid());
  EXPECT_TRUE(k2.has_private_key());

  const auto sig = k2.sign(as_bytes("hello"));
  EXPECT_TRUE(k2.verify(as_bytes("hello"), sig));

  // Invalid signature lengths must safely return false.
  EXPECT_FALSE(k2.verify(as_bytes("hello"), std::span<const std::uint8_t>(sig).first(63)));

  // Public-only key cannot sign.
  auto pub_bytes = k2.raw_public_32();
  ASSERT_TRUE(pub_bytes.has_value());
  auto pub_only = Ed25519Key::from_raw_public_32(*pub_bytes);
  ASSERT_TRUE(pub_only.has_value());
  EXPECT_THROW(static_cast<void>(pub_only->sign(as_bytes("hello"))), std::runtime_error);
}

TEST(CryptoAuthTest, PemLoadRoundTripAndInvalidPemFailures) {
  // Generate an Ed25519 key via OpenSSL and serialize both PKCS#8 private PEM
  // and SPKI public PEM in memory.
  struct EvpCtxDel {
    void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); }
  };
  struct EvpDel {
    void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
  };
  struct BioDel {
    void operator()(BIO* b) const { BIO_free(b); }
  };

  std::unique_ptr<EVP_PKEY_CTX, EvpCtxDel> kctx(
      EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
  ASSERT_NE(kctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(kctx.get()), 1);
  EVP_PKEY* raw = nullptr;
  ASSERT_EQ(EVP_PKEY_keygen(kctx.get(), &raw), 1);
  std::unique_ptr<EVP_PKEY, EvpDel> pkey(raw);

  auto bio_to_string = [](BIO* bio) {
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio, &mem);
    return std::string(mem->data, mem->length);
  };

  std::unique_ptr<BIO, BioDel> priv_bio(BIO_new(BIO_s_mem()));
  ASSERT_EQ(PEM_write_bio_PrivateKey(priv_bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr), 1);
  const std::string priv_pem = bio_to_string(priv_bio.get());

  std::unique_ptr<BIO, BioDel> pub_bio(BIO_new(BIO_s_mem()));
  ASSERT_EQ(PEM_write_bio_PUBKEY(pub_bio.get(), pkey.get()), 1);
  const std::string pub_pem = bio_to_string(pub_bio.get());

  std::string err;
  auto loaded_priv = Ed25519Key::from_pem_string(priv_pem, &err);
  ASSERT_TRUE(loaded_priv.has_value()) << err;
  EXPECT_TRUE(loaded_priv->has_private_key());

  auto loaded_pub = Ed25519Key::from_pem_string(pub_pem, &err);
  ASSERT_TRUE(loaded_pub.has_value()) << err;
  EXPECT_FALSE(loaded_pub->has_private_key());

  const auto payload = as_bytes("abex-pem-roundtrip");
  const auto sig = loaded_priv->sign(payload);
  EXPECT_TRUE(loaded_pub->verify(payload, sig));

  // File load round-trip.
  const auto tmp_path =
      std::filesystem::temp_directory_path() / "abex_test_ed25519_key.pem";
  {
    std::ofstream ofs(tmp_path, std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(ofs.is_open());
    ofs << priv_pem;
  }
  auto from_file = Ed25519Key::from_pem_file(tmp_path.string(), &err);
  std::error_code ec;
  std::filesystem::remove(tmp_path, ec);
  ASSERT_TRUE(from_file.has_value()) << err;
  EXPECT_TRUE(from_file->verify(payload, sig));

  // Failure modes: empty, garbage, missing file, non-Ed25519 key.
  err.clear();
  EXPECT_FALSE(Ed25519Key::from_pem_string("", &err).has_value());
  EXPECT_FALSE(err.empty());

  err.clear();
  EXPECT_FALSE(Ed25519Key::from_pem_string("-----BEGIN PRIVATE KEY-----\nnotbase64\n-----END PRIVATE KEY-----\n", &err).has_value());
  EXPECT_FALSE(err.empty());

  err.clear();
  EXPECT_FALSE(Ed25519Key::from_pem_file("/nonexistent/abex_missing_key.pem", &err).has_value());
  EXPECT_FALSE(err.empty());

  // Generate an X25519 key (wrong algorithm for Ed25519Key).
  std::unique_ptr<EVP_PKEY_CTX, EvpCtxDel> xctx(
      EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr));
  ASSERT_NE(xctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(xctx.get()), 1);
  EVP_PKEY* xraw = nullptr;
  ASSERT_EQ(EVP_PKEY_keygen(xctx.get(), &xraw), 1);
  std::unique_ptr<EVP_PKEY, EvpDel> xkey(xraw);
  std::unique_ptr<BIO, BioDel> xbio(BIO_new(BIO_s_mem()));
  ASSERT_EQ(PEM_write_bio_PrivateKey(xbio.get(), xkey.get(), nullptr, nullptr, 0, nullptr, nullptr), 1);
  err.clear();
  EXPECT_FALSE(Ed25519Key::from_pem_string(bio_to_string(xbio.get()), &err).has_value());
  EXPECT_FALSE(err.empty());
}

TEST(CryptoAuthTest, EncodingHelpers) {
  EXPECT_EQ(base64_encode({}), "");
  EXPECT_EQ(base64_encode(as_bytes("f")), "Zg==");
  EXPECT_EQ(base64_encode(as_bytes("fo")), "Zm8=");
  EXPECT_EQ(base64_encode(as_bytes("foo")), "Zm9v");
  EXPECT_EQ(base64_encode(as_bytes("foobar")), "Zm9vYmFy");

  const std::array<std::uint8_t, 3> url_bytes{0xFB, 0xEF, 0xFF};
  EXPECT_EQ(base64_encode(url_bytes), "++//");
  EXPECT_EQ(base64url_encode_nopad(url_bytes), "--__");
  EXPECT_EQ(base64url_encode_nopad(as_bytes("f")), "Zg");

  EXPECT_EQ(percent_encode("AZaz09-_.~"), "AZaz09-_.~");
  EXPECT_EQ(percent_encode("ab+cd/ef=="), "ab%2Bcd%2Fef%3D%3D");
  EXPECT_EQ(percent_encode("a b&c"), "a%20b%26c");
}

TEST(CryptoAuthTest, SignDeribitAuthNoPaddingAndVerifies) {
  const auto seed = hex_to_bytes(
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
  auto key = Ed25519Key::from_raw_seed_32(seed);
  ASSERT_TRUE(key.has_value());

  const std::int64_t ts = 1700000000123LL;
  const std::string nonce = "nonce-abc-123";
  const std::string data = "scope=connection";

  const std::string sig_b64url = sign_deribit_auth(*key, ts, nonce, data);
  EXPECT_FALSE(sig_b64url.empty());
  EXPECT_EQ(sig_b64url.find('='), std::string::npos);
  EXPECT_EQ(sig_b64url.find('+'), std::string::npos);
  EXPECT_EQ(sig_b64url.find('/'), std::string::npos);

  const auto sig_bytes = base64url_decode_test_helper(sig_b64url);
  ASSERT_EQ(sig_bytes.size(), 64u);
  const std::string canonical = "1700000000123\nnonce-abc-123\nscope=connection";
  EXPECT_TRUE(key->verify(as_bytes(canonical), sig_bytes));

  // Verify empty data case as well.
  const std::string sig_empty_data = sign_deribit_auth(*key, ts, "n1", "");
  const auto sig_empty_bytes = base64url_decode_test_helper(sig_empty_data);
  EXPECT_TRUE(key->verify(as_bytes("1700000000123\nn1\n"), sig_empty_bytes));
}

TEST(CryptoAuthTest, SignBinanceWsParamsAlphabeticalSort) {
  const auto seed = hex_to_bytes(
      "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
  auto key = Ed25519Key::from_raw_seed_32(seed);
  ASSERT_TRUE(key.has_value());

  const std::vector<std::pair<std::string, std::string>> order_a{
      {"timestamp", "1700000000000"},
      {"apiKey", "my-api-key"},
      {"recvWindow", "5000"},
  };
  const std::vector<std::pair<std::string, std::string>> order_b{
      {"recvWindow", "5000"},
      {"timestamp", "1700000000000"},
      {"apiKey", "my-api-key"},
  };

  const std::string sig_a = sign_binance_ws_params(*key, order_a);
  const std::string sig_b = sign_binance_ws_params(*key, order_b);
  EXPECT_EQ(sig_a, sig_b);
  EXPECT_EQ(sig_a.size(), 88u);  // 64 bytes -> 88 base64 chars with '=' padding.

  const auto sig_bytes = base64_decode_test_helper(sig_a);
  ASSERT_EQ(sig_bytes.size(), 64u);
  const std::string expected_payload =
      "apiKey=my-api-key&recvWindow=5000&timestamp=1700000000000";
  EXPECT_TRUE(key->verify(as_bytes(expected_payload), sig_bytes));
}

TEST(CryptoAuthTest, SignBinanceRestQueryPercentEncodesBase64) {
  const auto seed = hex_to_bytes(
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
  auto key = Ed25519Key::from_raw_seed_32(seed);
  ASSERT_TRUE(key.has_value());

  // Find a query whose Ed25519 base64 signature contains both '+' and '/' as well
  // as trailing '=' padding so all three special characters are exercised.
  std::string chosen_query;
  std::string chosen_raw_b64;
  for (int i = 0; i < 200; ++i) {
    const std::string q = "symbol=BTCUSDT&side=BUY&nonce=" + std::to_string(i);
    const auto sig = key->sign(as_bytes(q));
    const std::string b64 = base64_encode(sig);
    if (b64.find('+') != std::string::npos &&
        b64.find('/') != std::string::npos &&
        b64.find('=') != std::string::npos) {
      chosen_query = q;
      chosen_raw_b64 = b64;
      break;
    }
  }
  ASSERT_FALSE(chosen_query.empty());

  const std::string encoded_sig = sign_binance_rest_query(*key, chosen_query);
  EXPECT_EQ(encoded_sig, percent_encode(chosen_raw_b64));
  EXPECT_EQ(encoded_sig.find('+'), std::string::npos);
  EXPECT_EQ(encoded_sig.find('/'), std::string::npos);
  EXPECT_EQ(encoded_sig.find('='), std::string::npos);
  EXPECT_NE(encoded_sig.find("%2B"), std::string::npos);
  EXPECT_NE(encoded_sig.find("%2F"), std::string::npos);
  EXPECT_NE(encoded_sig.find("%3D"), std::string::npos);
}

TEST(CryptoAuthTest, ConcurrentSignAndVerifyOnImmutableKey) {
  const auto seed = hex_to_bytes(
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
  auto key = Ed25519Key::from_raw_seed_32(seed);
  ASSERT_TRUE(key.has_value());

  constexpr int kThreads = 4;
  constexpr int kIterations = 250;
  std::vector<std::thread> workers;
  workers.reserve(kThreads);

  for (int t = 0; t < kThreads; ++t) {
    workers.emplace_back([&, t]() {
      for (int i = 0; i < kIterations; ++i) {
        const std::string msg = "thread-" + std::to_string(t) + "-iter-" + std::to_string(i);
        const auto sig = key->sign(as_bytes(msg));
        EXPECT_TRUE(key->verify(as_bytes(msg), sig));
      }
    });
  }
  for (auto& w : workers) {
    w.join();
  }
}

}  // namespace
