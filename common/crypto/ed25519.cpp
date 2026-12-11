#include "common/crypto/ed25519.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <algorithm>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <type_traits>

namespace abex::crypto {

static_assert(std::is_same_v<EVP_PKEY, evp_pkey_st>,
              "OpenSSL EVP_PKEY must alias evp_pkey_st");

namespace {

struct BioDeleter {
  void operator()(BIO* b) const noexcept { BIO_free(b); }
};

struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* ctx) const noexcept { EVP_MD_CTX_free(ctx); }
};

using BioPtr = std::unique_ptr<BIO, BioDeleter>;
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, detail::EvpPkeyDeleter>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

void set_err(std::string* err, std::string_view msg) {
  if (err != nullptr) {
    err->assign(msg);
  }
}

std::string drain_openssl_errors(std::string_view fallback) {
  std::string out;
  unsigned long code = ERR_get_error();
  while (code != 0) {
    char buf[256];
    ERR_error_string_n(code, buf, sizeof(buf));
    if (!out.empty()) {
      out.append("; ");
    }
    out.append(buf);
    code = ERR_get_error();
  }
  if (out.empty()) {
    out.assign(fallback);
  }
  return out;
}

int no_password_cb(char* /*buf*/, int /*size*/, int /*rwflag*/, void* /*u*/) {
  return 0;
}

std::string encode_base64_impl(std::span<const std::uint8_t> data,
                               const char* alphabet,
                               bool with_padding) {
  if (data.empty()) {
    return {};
  }
  std::string out;
  out.reserve(((data.size() + 2) / 3) * 4);

  std::size_t i = 0;
  while (i + 3 <= data.size()) {
    const std::uint32_t triple =
        (static_cast<std::uint32_t>(data[i]) << 16) |
        (static_cast<std::uint32_t>(data[i + 1]) << 8) |
        static_cast<std::uint32_t>(data[i + 2]);
    out.push_back(alphabet[(triple >> 18) & 0x3F]);
    out.push_back(alphabet[(triple >> 12) & 0x3F]);
    out.push_back(alphabet[(triple >> 6) & 0x3F]);
    out.push_back(alphabet[triple & 0x3F]);
    i += 3;
  }

  const std::size_t rem = data.size() - i;
  if (rem == 1) {
    const std::uint32_t triple = static_cast<std::uint32_t>(data[i]) << 16;
    out.push_back(alphabet[(triple >> 18) & 0x3F]);
    out.push_back(alphabet[(triple >> 12) & 0x3F]);
    if (with_padding) {
      out.push_back('=');
      out.push_back('=');
    }
  } else if (rem == 2) {
    const std::uint32_t triple =
        (static_cast<std::uint32_t>(data[i]) << 16) |
        (static_cast<std::uint32_t>(data[i + 1]) << 8);
    out.push_back(alphabet[(triple >> 18) & 0x3F]);
    out.push_back(alphabet[(triple >> 12) & 0x3F]);
    out.push_back(alphabet[(triple >> 6) & 0x3F]);
    if (with_padding) {
      out.push_back('=');
    }
  }
  return out;
}

bool is_rfc3986_unreserved(unsigned char c) noexcept {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
         c == '~';
}

std::span<const std::uint8_t> str_bytes(std::string_view sv) noexcept {
  return {reinterpret_cast<const std::uint8_t*>(sv.data()), sv.size()};
}

}  // namespace

namespace detail {
void EvpPkeyDeleter::operator()(evp_pkey_st* p) const noexcept {
  EVP_PKEY_free(p);
}
}  // namespace detail

Ed25519Key::Ed25519Key(evp_pkey_st* pkey, bool has_private) noexcept
    : key_(pkey), has_private_(has_private) {}

Ed25519Key::~Ed25519Key() = default;

Ed25519Key::Ed25519Key(Ed25519Key&& other) noexcept
    : key_(std::move(other.key_)), has_private_(other.has_private_) {
  other.has_private_ = false;
}

Ed25519Key& Ed25519Key::operator=(Ed25519Key&& other) noexcept {
  if (this != &other) {
    key_ = std::move(other.key_);
    has_private_ = other.has_private_;
    other.has_private_ = false;
  }
  return *this;
}

std::optional<Ed25519Key> Ed25519Key::from_pem_string(std::string_view pem,
                                                      std::string* err) {
  if (pem.empty()) {
    set_err(err, "PEM input is empty");
    return std::nullopt;
  }
  if (pem.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    set_err(err, "PEM input exceeds BIO size limit");
    return std::nullopt;
  }

  BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio) {
    set_err(err, "failed to allocate OpenSSL BIO");
    return std::nullopt;
  }

  ERR_clear_error();
  EvpPkeyPtr priv(PEM_read_bio_PrivateKey(bio.get(), nullptr, no_password_cb, nullptr));
  if (priv) {
    if (EVP_PKEY_is_a(priv.get(), "ED25519") != 1) {
      set_err(err, "PEM private key is not Ed25519");
      return std::nullopt;
    }
    return Ed25519Key(priv.release(), true);
  }

  if (BIO_reset(bio.get()) != 1) {
    set_err(err, "failed to rewind OpenSSL BIO");
    return std::nullopt;
  }

  ERR_clear_error();
  EvpPkeyPtr pub(PEM_read_bio_PUBKEY(bio.get(), nullptr, no_password_cb, nullptr));
  if (pub) {
    if (EVP_PKEY_is_a(pub.get(), "ED25519") != 1) {
      set_err(err, "PEM public key is not Ed25519");
      return std::nullopt;
    }
    return Ed25519Key(pub.release(), false);
  }

  set_err(err, drain_openssl_errors("failed to parse Ed25519 PEM"));
  return std::nullopt;
}

std::optional<Ed25519Key> Ed25519Key::from_pem_file(const std::string& path,
                                                    std::string* err) {
  std::ifstream ifs(path, std::ios::binary | std::ios::ate);
  if (!ifs.is_open()) {
    set_err(err, "failed to open PEM file: " + path);
    return std::nullopt;
  }
  const std::ifstream::pos_type file_size = ifs.tellg();
  if (file_size < 0) {
    set_err(err, "failed to determine PEM file size: " + path);
    return std::nullopt;
  }
  constexpr std::size_t kMaxPemBytes = 1024u * 1024u;
  const auto byte_count = static_cast<std::size_t>(file_size);
  if (byte_count > kMaxPemBytes) {
    set_err(err, "PEM file exceeds 1 MiB limit: " + path);
    return std::nullopt;
  }
  ifs.seekg(0, std::ios::beg);
  std::string contents(byte_count, '\0');
  if (byte_count > 0 &&
      !ifs.read(contents.data(), static_cast<std::streamsize>(byte_count))) {
    set_err(err, "failed to read PEM file: " + path);
    return std::nullopt;
  }
  return from_pem_string(contents, err);
}

std::optional<Ed25519Key> Ed25519Key::from_raw_seed_32(
    std::span<const std::uint8_t> seed32, std::string* err) {
  if (seed32.size() != 32) {
    set_err(err, "Ed25519 raw seed must be exactly 32 bytes");
    return std::nullopt;
  }
  ERR_clear_error();
  EvpPkeyPtr pkey(EVP_PKEY_new_raw_private_key(
      EVP_PKEY_ED25519, nullptr, seed32.data(), seed32.size()));
  if (!pkey) {
    set_err(err, drain_openssl_errors("EVP_PKEY_new_raw_private_key failed"));
    return std::nullopt;
  }
  return Ed25519Key(pkey.release(), true);
}

std::optional<Ed25519Key> Ed25519Key::from_raw_public_32(
    std::span<const std::uint8_t> pub32, std::string* err) {
  if (pub32.size() != 32) {
    set_err(err, "Ed25519 raw public key must be exactly 32 bytes");
    return std::nullopt;
  }
  ERR_clear_error();
  EvpPkeyPtr pkey(EVP_PKEY_new_raw_public_key(
      EVP_PKEY_ED25519, nullptr, pub32.data(), pub32.size()));
  if (!pkey) {
    set_err(err, drain_openssl_errors("EVP_PKEY_new_raw_public_key failed"));
    return std::nullopt;
  }
  return Ed25519Key(pkey.release(), false);
}

std::optional<std::array<std::uint8_t, 32>> Ed25519Key::raw_public_32() const {
  if (!key_) {
    return std::nullopt;
  }
  std::array<std::uint8_t, 32> out{};
  std::size_t len = out.size();
  if (EVP_PKEY_get_raw_public_key(key_.get(), out.data(), &len) != 1 ||
      len != out.size()) {
    ERR_clear_error();
    return std::nullopt;
  }
  return out;
}

std::array<std::uint8_t, 64> Ed25519Key::sign(
    std::span<const std::uint8_t> msg) const {
  if (!has_private_key()) {
    throw std::runtime_error("Ed25519Key::sign requires a valid private key");
  }
  ERR_clear_error();
  EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx) {
    throw std::runtime_error("EVP_MD_CTX_new failed");
  }
  if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key_.get()) != 1) {
    throw std::runtime_error(drain_openssl_errors("EVP_DigestSignInit failed"));
  }

  static constexpr std::uint8_t kEmptyByte = 0;
  const std::uint8_t* msg_ptr = msg.empty() ? &kEmptyByte : msg.data();

  std::array<std::uint8_t, 64> sig{};
  std::size_t sig_len = sig.size();
  if (EVP_DigestSign(ctx.get(), sig.data(), &sig_len, msg_ptr, msg.size()) != 1 ||
      sig_len != sig.size()) {
    throw std::runtime_error(drain_openssl_errors("EVP_DigestSign failed"));
  }
  return sig;
}

bool Ed25519Key::verify(std::span<const std::uint8_t> msg,
                        std::span<const std::uint8_t> sig) const {
  if (!is_valid() || sig.size() != 64) {
    return false;
  }
  ERR_clear_error();
  EvpMdCtxPtr ctx(EVP_MD_CTX_new());
  if (!ctx) {
    return false;
  }
  if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key_.get()) != 1) {
    ERR_clear_error();
    return false;
  }

  static constexpr std::uint8_t kEmptyByte = 0;
  const std::uint8_t* msg_ptr = msg.empty() ? &kEmptyByte : msg.data();

  const int rc = EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), msg_ptr, msg.size());
  if (rc != 1) {
    ERR_clear_error();
    return false;
  }
  return true;
}

std::string base64_encode(std::span<const std::uint8_t> data) {
  static constexpr char kStdAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  return encode_base64_impl(data, kStdAlphabet, true);
}

std::string base64url_encode_nopad(std::span<const std::uint8_t> data) {
  static constexpr char kUrlAlphabet[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  return encode_base64_impl(data, kUrlAlphabet, false);
}

std::string percent_encode(std::string_view input) {
  static constexpr char kHexUpper[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(input.size());
  for (const unsigned char c : input) {
    if (is_rfc3986_unreserved(c)) {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(kHexUpper[(c >> 4) & 0x0F]);
      out.push_back(kHexUpper[c & 0x0F]);
    }
  }
  return out;
}

std::string sign_deribit_auth(const Ed25519Key& key,
                              std::int64_t timestamp_ms,
                              std::string_view nonce,
                              std::string_view data) {
  const std::string ts_str = std::to_string(timestamp_ms);
  std::string canonical;
  canonical.reserve(ts_str.size() + 1 + nonce.size() + 1 + data.size());
  canonical.append(ts_str);
  canonical.push_back('\n');
  canonical.append(nonce);
  canonical.push_back('\n');
  canonical.append(data);

  const auto sig = key.sign(str_bytes(canonical));
  return base64url_encode_nopad(sig);
}

std::string sign_binance_ws_params(
    const Ed25519Key& key,
    const std::vector<std::pair<std::string, std::string>>& params) {
  auto sorted = params;
  std::stable_sort(sorted.begin(), sorted.end(),
                   [](const auto& a, const auto& b) { return a.first < b.first; });

  std::string query;
  for (std::size_t i = 0; i < sorted.size(); ++i) {
    if (i > 0) {
      query.push_back('&');
    }
    query.append(sorted[i].first);
    query.push_back('=');
    query.append(sorted[i].second);
  }

  const auto sig = key.sign(str_bytes(query));
  return base64_encode(sig);
}

std::string sign_binance_rest_query(const Ed25519Key& key,
                                    std::string_view exact_query_string) {
  const auto sig = key.sign(str_bytes(exact_query_string));
  return percent_encode(base64_encode(sig));
}

}  // namespace abex::crypto
