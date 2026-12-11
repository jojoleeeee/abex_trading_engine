#include <gtest/gtest.h>

#include <llhttp.h>
#include <openssl/evp.h>
#include <wslay/wslay.h>

#include <glaze/glaze.hpp>

#include <array>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

namespace abex::test_smoke {

struct SmokeOrderMsg {
  std::string clientOrderId;
  std::string symbol;
  int version = 0;
};

}  // namespace abex::test_smoke

namespace {

using abex::test_smoke::SmokeOrderMsg;

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
struct EvpPkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); }
};
struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); }
};

TEST(SmokeTest, GlazeJsonRoundTrip) {
  const SmokeOrderMsg original{
      .clientOrderId = "ord-001",
      .symbol = "BTCUSDT",
      .version = 3,
  };

  std::string json;
  const auto write_err = glz::write_json(original, json);
  ASSERT_FALSE(write_err);
  EXPECT_NE(json.find("ord-001"), std::string::npos);

  SmokeOrderMsg parsed{};
  const auto read_err = glz::read_json(parsed, json);
  ASSERT_FALSE(read_err);
  EXPECT_EQ(parsed.clientOrderId, original.clientOrderId);
  EXPECT_EQ(parsed.symbol, original.symbol);
  EXPECT_EQ(parsed.version, original.version);
}

TEST(SmokeTest, OpenSslEd25519SignVerify) {
  std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter> keygen_ctx(
      EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
  ASSERT_NE(keygen_ctx, nullptr);
  ASSERT_EQ(EVP_PKEY_keygen_init(keygen_ctx.get()), 1);

  EVP_PKEY* raw_pkey = nullptr;
  ASSERT_EQ(EVP_PKEY_keygen(keygen_ctx.get(), &raw_pkey), 1);
  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(raw_pkey);

  const std::string payload = "apiKey=test&timestamp=1700000000000";
  std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> sign_ctx(EVP_MD_CTX_new());
  ASSERT_NE(sign_ctx, nullptr);
  ASSERT_EQ(EVP_DigestSignInit(sign_ctx.get(), nullptr, nullptr, nullptr, pkey.get()), 1);

  std::size_t sig_len = 0;
  ASSERT_EQ(EVP_DigestSign(sign_ctx.get(), nullptr, &sig_len,
                           reinterpret_cast<const unsigned char*>(payload.data()),
                           payload.size()),
            1);
  ASSERT_EQ(sig_len, 64u);

  std::vector<unsigned char> sig(sig_len);
  ASSERT_EQ(EVP_DigestSign(sign_ctx.get(), sig.data(), &sig_len,
                           reinterpret_cast<const unsigned char*>(payload.data()),
                           payload.size()),
            1);

  std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> verify_ctx(EVP_MD_CTX_new());
  ASSERT_NE(verify_ctx, nullptr);
  ASSERT_EQ(EVP_DigestVerifyInit(verify_ctx.get(), nullptr, nullptr, nullptr, pkey.get()), 1);
  EXPECT_EQ(EVP_DigestVerify(verify_ctx.get(), sig.data(), sig_len,
                             reinterpret_cast<const unsigned char*>(payload.data()),
                             payload.size()),
            1);
}

TEST(SmokeTest, LlhttpAndWslayLink) {
  llhttp_t parser{};
  llhttp_settings_t settings{};
  llhttp_settings_init(&settings);
  llhttp_init(&parser, HTTP_RESPONSE, &settings);

  const char* raw_resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
  const llhttp_errno_t err = llhttp_execute(&parser, raw_resp, std::strlen(raw_resp));
  EXPECT_EQ(err, HPE_OK);
  EXPECT_EQ(parser.status_code, 200);

  wslay_event_callbacks cb{};
  wslay_event_context_ptr ws_ctx = nullptr;
  ASSERT_EQ(wslay_event_context_client_init(&ws_ctx, &cb, nullptr), 0);
  ASSERT_NE(ws_ctx, nullptr);
  wslay_event_context_free(ws_ctx);
}

}  // namespace
