#include <gtest/gtest.h>

#include "common/crypto/ed25519.h"
#include "common/decimal/fixed_decimal.h"
#include "common/errors/error_codes.h"
#include "common/models/commands.h"
#include "common/models/events.h"
#include "common/models/order.h"
#include "common/protocol/codec_registry.h"
#include "common/protocol/soupbintcp.h"
#include "gateway/oms/state_machine.h"
#include "gateway/router/oe_router.h"
#include "net/net_runtime.h"
#include "net/tcp_client.h"
#include "net/ws_server.h"
#include "order_entry/binance/binance_app.h"
#include "order_entry/binance/binance_oe.h"
#include "order_entry/common/oe_server.h"

#include <glaze/glaze.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace abex::oe::binance::test {

// External-linkage helper structs for glaze parsing/inspection in tests.
struct MockWsReq {
  glz::raw_json id{"null"};
  std::string method;
  std::optional<glz::json_t> params;
};

}  // namespace abex::oe::binance::test

namespace {

using namespace std::chrono_literals;
using abex::CancelOrderCmd;
using abex::Decimal;
using abex::ErrorCode;
using abex::EventSource;
using abex::ModifyOrderCmd;
using abex::ModifyOutcome;
using abex::NormalizedEvent;
using abex::OrderStatus;
using abex::OrderType;
using abex::QueryOpenOrdersCmd;
using abex::QueryOrderStatusCmd;
using abex::SendOrderCmd;
using abex::Side;
using abex::TimeInForce;
using abex::TradeEvent;
using abex::Venue;
using abex::VenueHealthSnapshot;
using abex::crypto::Ed25519Key;
using abex::net::NetRuntime;
using abex::net::TcpClient;
using abex::net::TcpClientConfig;
using abex::net::WsServer;
using abex::net::WsServerConfig;
using abex::net::WsServerSession;
using abex::oe::OeErrorAck;
using abex::oe::OeServer;
using abex::oe::OeServerConfig;
using abex::oe::RateLimitOp;
using abex::oe::binance::BinanceAppOptions;
using abex::oe::binance::BinanceOe;
using abex::oe::binance::BinanceOeConfig;
using abex::oe::binance::BinanceWsMsgKind;
using abex::oe::binance::OpenOrdersPayload;
using abex::oe::binance::build_binance_session_logon_json;
using abex::oe::binance::build_binance_time_request_json;
using abex::oe::binance::build_binance_user_data_subscribe_json;
using abex::oe::binance::compute_binance_exec_key_str;
using abex::oe::binance::encode_amend_order_ws;
using abex::oe::binance::encode_cancel_order_ws;
using abex::oe::binance::encode_query_open_orders_ws;
using abex::oe::binance::encode_query_order_status_ws;
using abex::oe::binance::encode_send_order_ws;
using abex::oe::binance::hash_exec_key_64;
using abex::oe::binance::is_valid_binance_client_order_id;
using abex::oe::binance::kDefaultBinanceDemoWsUrl;
using abex::oe::binance::load_binance_signing_key;
using abex::oe::binance::make_binance_client_order_id;
using abex::oe::binance::map_binance_error;
using abex::oe::binance::map_binance_order_status;
using abex::oe::binance::normalize_binance_amend_result_json;
using abex::oe::binance::normalize_binance_execution_report_json;
using abex::oe::binance::normalize_binance_order_json;
using abex::oe::binance::parse_binance_args;
using abex::oe::binance::parse_binance_decimal_token;
using abex::oe::binance::parse_binance_ws_message;
using abex::oe::binance::test::MockWsReq;
using abex::protocol::DecodedFrame;
using abex::protocol::DecodeStatus;
using abex::protocol::FrameDecoder;
using abex::protocol::JsonCodecV1;
using abex::protocol::LoginRequest;
using abex::protocol::PacketType;
using abex::protocol::WireEnvelope;

constexpr std::string_view kTestSeedHex =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

std::vector<std::uint8_t> base64_decode(std::string_view in) {
  std::string norm(in);
  while (norm.size() % 4 != 0) {
    norm.push_back('=');
  }
  std::vector<std::uint8_t> out;
  out.reserve((norm.size() / 4) * 3);
  auto val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
  };
  for (std::size_t i = 0; i < norm.size(); i += 4) {
    const int a = val(norm[i]);
    const int b = val(norm[i + 1]);
    const int c = norm[i + 2] == '=' ? 0 : val(norm[i + 2]);
    const int d = norm[i + 3] == '=' ? 0 : val(norm[i + 3]);
    const std::uint32_t triple = (static_cast<std::uint32_t>(a) << 18) |
                                 (static_cast<std::uint32_t>(b) << 12) |
                                 (static_cast<std::uint32_t>(c) << 6) |
                                 static_cast<std::uint32_t>(d);
    out.push_back(static_cast<std::uint8_t>((triple >> 16) & 0xFF));
    if (norm[i + 2] != '=') {
      out.push_back(static_cast<std::uint8_t>((triple >> 8) & 0xFF));
    }
    if (norm[i + 3] != '=') {
      out.push_back(static_cast<std::uint8_t>(triple & 0xFF));
    }
  }
  return out;
}

std::string strip_json_quotes(std::string_view raw) {
  if (raw.size() >= 2 && raw.front() == '"' && raw.back() == '"') {
    return std::string(raw.substr(1, raw.size() - 2));
  }
  return std::string(raw);
}

template <typename Pred>
bool wait_until(Pred&& pred, std::chrono::milliseconds timeout = 4000ms) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (pred()) {
      return true;
    }
    std::this_thread::sleep_for(5ms);
  }
  return pred();
}

// =============================================================================
// Socket-Free Unit Tests (BinanceMapperTest)
// =============================================================================

TEST(BinanceMapperTest, DefaultEndpointTargetsDemoNeverTestnet) {
  BinanceOeConfig cfg;
  EXPECT_EQ(cfg.ws_url, kDefaultBinanceDemoWsUrl);
  EXPECT_EQ(cfg.ws_url, "wss://demo-ws-api.binance.com/ws-api/v3");
  EXPECT_EQ(cfg.ws_url.find("testnet.binance.vision"), std::string::npos);
  EXPECT_EQ(cfg.rest_url.find("testnet.binance.vision"), std::string::npos);
}

TEST(BinanceMapperTest, SigningKeyLoadingAndSessionLogonSignature) {
  std::string err;
  auto key_hex = load_binance_signing_key(kTestSeedHex, &err);
  ASSERT_TRUE(key_hex.has_value()) << err;
  EXPECT_TRUE(key_hex->has_private_key());

  // Same 32-byte seed in standard Base64 and Base64url without padding.
  const std::string b64_seed = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=";
  auto key_b64 = load_binance_signing_key(b64_seed, &err);
  ASSERT_TRUE(key_b64.has_value()) << err;
  EXPECT_EQ(key_b64->raw_public_32(), key_hex->raw_public_32());

  const std::string b64url_seed = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
  auto key_b64url = load_binance_signing_key(b64url_seed, &err);
  ASSERT_TRUE(key_b64url.has_value()) << err;
  EXPECT_EQ(key_b64url->raw_public_32(), key_hex->raw_public_32());

  // PKCS#8 DER base64 and PEM for RFC 8032 test vector #1 seed.
  const std::string pkcs8_b64 =
      "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g";
  auto key_pkcs8 = load_binance_signing_key(pkcs8_b64, &err);
  ASSERT_TRUE(key_pkcs8.has_value()) << err;
  EXPECT_EQ(key_pkcs8->raw_public_32(), key_hex->raw_public_32());

  const std::string pem_str =
      "-----BEGIN PRIVATE KEY-----\n" + pkcs8_b64 +
      "\n-----END PRIVATE KEY-----\n";
  auto key_pem = load_binance_signing_key(pem_str, &err);
  ASSERT_TRUE(key_pem.has_value()) << err;
  EXPECT_EQ(key_pem->raw_public_32(), key_hex->raw_public_32());

  EXPECT_FALSE(load_binance_signing_key("", &err).has_value());
  EXPECT_FALSE(load_binance_signing_key("invalid-key-material", &err).has_value());

  const std::int64_t ts_ms = 1733800001234LL;
  const std::string logon_json =
      build_binance_session_logon_json("2", "bn-api-key-1", *key_hex, ts_ms);

  MockWsReq req{};
  ASSERT_FALSE(bool(glz::read_json(req, logon_json)));
  EXPECT_EQ(strip_json_quotes(req.id.str), "2");
  EXPECT_EQ(req.method, "session.logon");
  ASSERT_TRUE(req.params.has_value());
  EXPECT_EQ((*req.params)["apiKey"].get<std::string>(), "bn-api-key-1");
  EXPECT_EQ(static_cast<std::int64_t>((*req.params)["timestamp"].get<double>()),
            ts_ms);

  const std::string sig_b64 = (*req.params)["signature"].get<std::string>();
  const auto sig_bytes = base64_decode(sig_b64);
  ASSERT_EQ(sig_bytes.size(), 64u);

  const std::string canonical =
      "apiKey=bn-api-key-1&timestamp=" + std::to_string(ts_ms);
  EXPECT_TRUE(key_hex->verify(
      std::span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t*>(canonical.data()),
          canonical.size()),
      sig_bytes));

  // Verify time and userDataStream.subscribe request builders.
  const std::string time_json = build_binance_time_request_json("1");
  MockWsReq treq{};
  ASSERT_FALSE(bool(glz::read_json(treq, time_json)));
  EXPECT_EQ(treq.method, "time");

  const std::string sub_json = build_binance_user_data_subscribe_json("3");
  MockWsReq sreq{};
  ASSERT_FALSE(bool(glz::read_json(sreq, sub_json)));
  EXPECT_EQ(sreq.method, "userDataStream.subscribe");
}

TEST(BinanceMapperTest, ClientOrderIdSanitization) {
  EXPECT_TRUE(is_valid_binance_client_order_id("order-123_ABC"));
  EXPECT_TRUE(is_valid_binance_client_order_id(std::string(36, 'a')));
  EXPECT_FALSE(is_valid_binance_client_order_id(""));
  EXPECT_FALSE(is_valid_binance_client_order_id(std::string(37, 'a')));
  EXPECT_FALSE(is_valid_binance_client_order_id("order.123"));
  EXPECT_FALSE(is_valid_binance_client_order_id("order:123"));

  EXPECT_EQ(make_binance_client_order_id("order-123_ABC"), "order-123_ABC");

  const std::string long_id =
      "client-order-identifier-that-is-way-longer-than-36-characters";
  const std::string sanitized_1 = make_binance_client_order_id(long_id);
  const std::string sanitized_2 = make_binance_client_order_id(long_id);
  EXPECT_EQ(sanitized_1, sanitized_2);
  EXPECT_TRUE(is_valid_binance_client_order_id(sanitized_1));

  const std::string bad_chars = make_binance_client_order_id("ord:1.2/3");
  EXPECT_TRUE(is_valid_binance_client_order_id(bad_chars));

  const std::string empty_gen = make_binance_client_order_id("");
  EXPECT_TRUE(is_valid_binance_client_order_id(empty_gen));

  const std::string rev1 = make_binance_client_order_id("order-1", 1);
  const std::string rev2 = make_binance_client_order_id("order-1", 2);
  EXPECT_TRUE(is_valid_binance_client_order_id(rev1));
  EXPECT_TRUE(is_valid_binance_client_order_id(rev2));
  EXPECT_NE(rev1, rev2);
}

TEST(BinanceMapperTest, EncodeSendOrderWsLimitMarketAndSigned) {
  SendOrderCmd limit_buy;
  limit_buy.client_order_id = "cid-limit-1";
  limit_buy.active_venue_cid = "cid-limit-1";
  limit_buy.venue = Venue::BINANCE;
  limit_buy.symbol = "BTCUSDT";
  limit_buy.side = Side::BUY;
  limit_buy.type = OrderType::LIMIT;
  limit_buy.price = Decimal::parse("60000.50");
  limit_buy.quantity = *Decimal::parse("0.00100000");
  limit_buy.tif = TimeInForce::GTC;

  std::string json_out;
  std::string eff_cid;
  std::string err;
  ASSERT_TRUE(encode_send_order_ws("10", limit_buy, 1733800000000LL, 5000,
                                   json_out, eff_cid, &err))
      << err;
  EXPECT_EQ(eff_cid, "cid-limit-1");

  MockWsReq req{};
  ASSERT_FALSE(bool(glz::read_json(req, json_out)));
  EXPECT_EQ(strip_json_quotes(req.id.str), "10");
  EXPECT_EQ(req.method, "order.place");
  ASSERT_TRUE(req.params.has_value());
  EXPECT_EQ((*req.params)["symbol"].get<std::string>(), "BTCUSDT");
  EXPECT_EQ((*req.params)["side"].get<std::string>(), "BUY");
  EXPECT_EQ((*req.params)["type"].get<std::string>(), "LIMIT");
  EXPECT_EQ((*req.params)["price"].get<std::string>(), "60000.5");
  EXPECT_EQ((*req.params)["quantity"].get<std::string>(), "0.001");
  EXPECT_EQ((*req.params)["timeInForce"].get<std::string>(), "GTC");
  EXPECT_EQ((*req.params)["newClientOrderId"].get<std::string>(), "cid-limit-1");
  EXPECT_EQ((*req.params)["newOrderRespType"].get<std::string>(), "FULL");
  EXPECT_FALSE(req.params->contains("apiKey"));
  EXPECT_FALSE(req.params->contains("signature"));

  // Market sell omits price and timeInForce.
  SendOrderCmd market_sell;
  market_sell.client_order_id = "cid.with.dots.exceeding.thirty.six.chars";
  market_sell.venue = Venue::BINANCE;
  market_sell.symbol = "BTCUSDT";
  market_sell.side = Side::SELL;
  market_sell.type = OrderType::MARKET;
  market_sell.quantity = *Decimal::parse("0.002");

  auto key = load_binance_signing_key(kTestSeedHex, &err);
  ASSERT_TRUE(key.has_value()) << err;
  ASSERT_TRUE(encode_send_order_ws("11", market_sell, 1733800000100LL, 5000,
                                   json_out, eff_cid, &err, &(*key), "api-k"))
      << err;
  EXPECT_TRUE(is_valid_binance_client_order_id(eff_cid));

  MockWsReq mreq{};
  ASSERT_FALSE(bool(glz::read_json(mreq, json_out)));
  EXPECT_EQ(mreq.method, "order.place");
  ASSERT_TRUE(mreq.params.has_value());
  EXPECT_EQ((*mreq.params)["type"].get<std::string>(), "MARKET");
  EXPECT_FALSE(mreq.params->contains("price"));
  EXPECT_FALSE(mreq.params->contains("timeInForce"));
  EXPECT_EQ((*mreq.params)["newClientOrderId"].get<std::string>(), eff_cid);
  EXPECT_EQ((*mreq.params)["apiKey"].get<std::string>(), "api-k");
  EXPECT_TRUE(mreq.params->contains("signature"));

  // Validation failures.
  SendOrderCmd bad = limit_buy;
  bad.symbol.clear();
  EXPECT_FALSE(encode_send_order_ws("12", bad, 1000, 5000, json_out, eff_cid, &err));

  bad = limit_buy;
  bad.quantity = Decimal::zero();
  EXPECT_FALSE(encode_send_order_ws("13", bad, 1000, 5000, json_out, eff_cid, &err));

  bad = limit_buy;
  bad.price.reset();
  EXPECT_FALSE(encode_send_order_ws("14", bad, 1000, 5000, json_out, eff_cid, &err));
}

TEST(BinanceMapperTest, EncodeAmendOrderKeepPriorityValidationAndWire) {
  // Valid quantity reduction with current_price == new_price (as OrderManager emits).
  ModifyOrderCmd valid_mod;
  valid_mod.client_order_id = "cid-1";
  valid_mod.venue = Venue::BINANCE;
  valid_mod.symbol = "BTCUSDT";
  valid_mod.exchange_order_id = "987654321";
  valid_mod.current_price = Decimal::parse("60000");
  valid_mod.new_price = Decimal::parse("60000");
  valid_mod.current_quantity = Decimal::parse("0.010");
  valid_mod.new_quantity = Decimal::parse("0.006");
  valid_mod.active_venue_cid = "cid-1";
  valid_mod.new_venue_cid = "cid-1_r1";

  std::string json_out;
  std::string eff_new_cid;
  std::string err;
  ASSERT_TRUE(encode_amend_order_ws("20", valid_mod, 1733800000200LL, 5000,
                                    json_out, eff_new_cid, &err))
      << err;
  EXPECT_EQ(eff_new_cid, "cid-1_r1");

  MockWsReq req{};
  ASSERT_FALSE(bool(glz::read_json(req, json_out)));
  EXPECT_EQ(req.method, "order.amend.keepPriority");
  EXPECT_EQ(json_out.find("cancelReplace"), std::string::npos);
  ASSERT_TRUE(req.params.has_value());
  EXPECT_EQ((*req.params)["symbol"].get<std::string>(), "BTCUSDT");
  EXPECT_EQ(static_cast<std::uint64_t>((*req.params)["orderId"].get<double>()),
            987654321ULL);
  EXPECT_EQ((*req.params)["newQty"].get<std::string>(), "0.006");
  EXPECT_EQ((*req.params)["newClientOrderId"].get<std::string>(), "cid-1_r1");
  EXPECT_FALSE(req.params->contains("origClientOrderId"));

  // Quantity-only modify without new_price set also succeeds.
  ModifyOrderCmd qty_only = valid_mod;
  qty_only.new_price.reset();
  qty_only.exchange_order_id.clear();  // Fallback to origClientOrderId
  ASSERT_TRUE(encode_amend_order_ws("21", qty_only, 1733800000210LL, 5000,
                                    json_out, eff_new_cid, &err))
      << err;
  MockWsReq req_orig{};
  ASSERT_FALSE(bool(glz::read_json(req_orig, json_out)));
  EXPECT_EQ((*req_orig.params)["origClientOrderId"].get<std::string>(), "cid-1");
  EXPECT_FALSE(req_orig.params->contains("orderId"));

  // Reject actual price edit.
  ModifyOrderCmd price_edit = valid_mod;
  price_edit.new_price = Decimal::parse("60100");
  EXPECT_FALSE(encode_amend_order_ws("22", price_edit, 1000, 5000, json_out,
                                     eff_new_cid, &err));
  EXPECT_NE(err.find("price"), std::string::npos);

  // Reject new_price when current_price is unknown.
  ModifyOrderCmd unknown_cur_price = valid_mod;
  unknown_cur_price.current_price.reset();
  EXPECT_FALSE(encode_amend_order_ws("23", unknown_cur_price, 1000, 5000,
                                     json_out, eff_new_cid, &err));

  // Reject equal or increased quantity.
  ModifyOrderCmd same_qty = valid_mod;
  same_qty.new_quantity = Decimal::parse("0.010");
  EXPECT_FALSE(encode_amend_order_ws("24", same_qty, 1000, 5000, json_out,
                                     eff_new_cid, &err));

  ModifyOrderCmd inc_qty = valid_mod;
  inc_qty.new_quantity = Decimal::parse("0.020");
  EXPECT_FALSE(encode_amend_order_ws("25", inc_qty, 1000, 5000, json_out,
                                     eff_new_cid, &err));

  // Reject missing new_quantity.
  ModifyOrderCmd no_qty = valid_mod;
  no_qty.new_quantity.reset();
  EXPECT_FALSE(encode_amend_order_ws("26", no_qty, 1000, 5000, json_out,
                                     eff_new_cid, &err));
}

TEST(BinanceMapperTest, EncodeCancelAndQueryWs) {
  CancelOrderCmd cancel_id;
  cancel_id.client_order_id = "cid-2";
  cancel_id.venue = Venue::BINANCE;
  cancel_id.symbol = "BTCUSDT";
  cancel_id.exchange_order_id = "1234567";

  std::string json_out;
  std::string err;
  ASSERT_TRUE(encode_cancel_order_ws("30", cancel_id, 1733800000300LL, 5000,
                                     json_out, &err))
      << err;
  MockWsReq creq{};
  ASSERT_FALSE(bool(glz::read_json(creq, json_out)));
  EXPECT_EQ(creq.method, "order.cancel");
  EXPECT_EQ(static_cast<std::uint64_t>((*creq.params)["orderId"].get<double>()),
            1234567ULL);
  EXPECT_FALSE(creq.params->contains("origClientOrderId"));

  // NEW fallback when exchange_order_id is empty -> origClientOrderId.
  CancelOrderCmd cancel_new;
  cancel_new.client_order_id = "cid-new";
  cancel_new.active_venue_cid = "cid-new-v";
  cancel_new.venue = Venue::BINANCE;
  cancel_new.symbol = "BTCUSDT";
  ASSERT_TRUE(encode_cancel_order_ws("31", cancel_new, 1733800000310LL, 5000,
                                     json_out, &err))
      << err;
  MockWsReq creq_fb{};
  ASSERT_FALSE(bool(glz::read_json(creq_fb, json_out)));
  EXPECT_EQ(creq_fb.method, "order.cancel");
  EXPECT_EQ((*creq_fb.params)["origClientOrderId"].get<std::string>(),
            "cid-new-v");
  EXPECT_FALSE(creq_fb.params->contains("orderId"));

  // Query open orders with and without symbol.
  QueryOpenOrdersCmd q_all;
  const std::string q_all_json =
      encode_query_open_orders_ws("32", q_all, 1733800000320LL, 5000);
  MockWsReq qreq1{};
  ASSERT_FALSE(bool(glz::read_json(qreq1, q_all_json)));
  EXPECT_EQ(qreq1.method, "openOrders.status");
  EXPECT_FALSE(qreq1.params->contains("symbol"));

  QueryOpenOrdersCmd q_sym;
  q_sym.symbol = "BTCUSDT";
  const std::string q_sym_json =
      encode_query_open_orders_ws("33", q_sym, 1733800000330LL, 5000);
  MockWsReq qreq2{};
  ASSERT_FALSE(bool(glz::read_json(qreq2, q_sym_json)));
  EXPECT_EQ(qreq2.method, "openOrders.status");
  EXPECT_EQ((*qreq2.params)["symbol"].get<std::string>(), "BTCUSDT");

  // Query order status by orderId and origClientOrderId.
  QueryOrderStatusCmd qs;
  qs.client_order_id = "cid-q";
  qs.active_venue_cid = "cid-q";
  qs.symbol = "BTCUSDT";
  ASSERT_TRUE(encode_query_order_status_ws("34", qs, 1733800000340LL, 5000,
                                           json_out, &err))
      << err;
  MockWsReq qsreq{};
  ASSERT_FALSE(bool(glz::read_json(qsreq, json_out)));
  EXPECT_EQ(qsreq.method, "order.status");
  EXPECT_EQ((*qsreq.params)["origClientOrderId"].get<std::string>(), "cid-q");
}

TEST(BinanceMapperTest, OrderStatusAndNativeErrorMapping) {
  EXPECT_EQ(map_binance_order_status("NEW", Decimal::zero()), OrderStatus::LIVE);
  EXPECT_EQ(map_binance_order_status("PARTIALLY_FILLED", *Decimal::parse("0.1")),
            OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(map_binance_order_status("FILLED", *Decimal::parse("1.0")),
            OrderStatus::FILLED);
  EXPECT_EQ(map_binance_order_status("CANCELED", Decimal::zero()),
            OrderStatus::CANCELED);
  EXPECT_EQ(map_binance_order_status("CANCELLED", Decimal::zero()),
            OrderStatus::CANCELED);
  EXPECT_EQ(map_binance_order_status("PENDING_CANCEL", Decimal::zero()),
            OrderStatus::LIVE);
  EXPECT_EQ(map_binance_order_status("PENDING_CANCEL", *Decimal::parse("0.2")),
            OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(map_binance_order_status("REJECTED", Decimal::zero()),
            OrderStatus::REJECTED);
  EXPECT_EQ(map_binance_order_status("EXPIRED", Decimal::zero()),
            OrderStatus::CANCELED);
  EXPECT_EQ(map_binance_order_status("EXPIRED_IN_MATCH", *Decimal::parse("0.5")),
            OrderStatus::CANCELED);
  EXPECT_FALSE(map_binance_order_status("BOGUS", Decimal::zero()).has_value());

  EXPECT_EQ(map_binance_error(400, -2010), ErrorCode::EXCHANGE_REJECTED);
  EXPECT_EQ(map_binance_error(400, -1013), ErrorCode::EXCHANGE_REJECTED);
  EXPECT_EQ(map_binance_error(400, -1121), ErrorCode::EXCHANGE_REJECTED);
  EXPECT_EQ(map_binance_error(400, -1021), ErrorCode::EXCHANGE_REJECTED);
  EXPECT_EQ(map_binance_error(400, -2011), ErrorCode::ORDER_NOT_FOUND);
  EXPECT_EQ(map_binance_error(400, -2013), ErrorCode::ORDER_NOT_FOUND);
  EXPECT_EQ(map_binance_error(429, -1015), ErrorCode::RATE_LIMIT_EXCEEDED);
  EXPECT_EQ(map_binance_error(429, 0), ErrorCode::RATE_LIMIT_EXCEEDED);
  EXPECT_EQ(map_binance_error(418, -1003), ErrorCode::RATE_LIMIT_EXCEEDED);
  EXPECT_EQ(map_binance_error(401, -2015), ErrorCode::VENUE_NOT_READY);
  EXPECT_EQ(map_binance_error(401, -2014), ErrorCode::VENUE_NOT_READY);
  EXPECT_EQ(map_binance_error(401, -1002), ErrorCode::VENUE_NOT_READY);
  EXPECT_EQ(map_binance_error(400, -1102), ErrorCode::VALIDATION_ERROR);

  EXPECT_EQ(parse_binance_decimal_token("\"0.00100000\""), Decimal::parse("0.001"));
  EXPECT_EQ(parse_binance_decimal_token("\"1E-7\""), Decimal::parse("0.0000001"));
  EXPECT_FALSE(parse_binance_decimal_token("null").has_value());
}

TEST(BinanceMapperTest, ExecutionReportNormalizationAndCvsCRule) {
  // 1. Wrapped userDataStream executionReport for CANCELED where c != C.
  const std::string cancel_ws = R"({
    "subscriptionId": 42,
    "event": {
      "e": "executionReport",
      "E": 1733800001500,
      "s": "BTCUSDT",
      "c": "web_cancel_req_999",
      "S": "BUY",
      "o": "LIMIT",
      "f": "GTC",
      "q": "0.01000000",
      "p": "60000.00000000",
      "C": "orig-cid-100",
      "x": "CANCELED",
      "X": "CANCELED",
      "i": 555666777,
      "l": "0.00000000",
      "z": "0.00200000",
      "L": "0.00000000",
      "n": "0",
      "N": null,
      "T": 1733800001499,
      "t": -1,
      "Z": "120.00000000"
    }
  })";

  const auto parsed_cancel = parse_binance_ws_message(cancel_ws, 999);
  EXPECT_EQ(parsed_cancel.kind, BinanceWsMsgKind::EXECUTION_REPORT);
  EXPECT_EQ(parsed_cancel.subscription_id, std::optional<std::int64_t>(42));
  ASSERT_TRUE(parsed_cancel.order_event.has_value());
  EXPECT_FALSE(parsed_cancel.trade_event.has_value());

  const auto& cev = *parsed_cancel.order_event;
  EXPECT_EQ(cev.source, EventSource::EXCHANGE_WS);
  EXPECT_EQ(cev.venue, Venue::BINANCE);
  EXPECT_EQ(cev.symbol, "BTCUSDT");
  EXPECT_EQ(cev.exchange_order_id, "555666777");
  // C vs c rule: must preserve original order ID ("orig-cid-100"), not cancel req ID ("web_cancel_req_999")!
  EXPECT_EQ(cev.venue_cid, "orig-cid-100");
  EXPECT_EQ(cev.client_order_id, "orig-cid-100");
  EXPECT_EQ(cev.status, OrderStatus::CANCELED);
  EXPECT_EQ(cev.leg_cum_filled_qty, *Decimal::parse("0.002"));
  EXPECT_EQ(cev.leg_cum_filled_quote, *Decimal::parse("120"));

  // 2. Raw unwrapped executionReport for REPLACED (order.amend.keepPriority).
  const std::string replace_raw = R"({
    "e": "executionReport",
    "E": 1733800002000,
    "s": "BTCUSDT",
    "c": "cid-100_r1",
    "C": "orig-cid-100",
    "S": "BUY",
    "o": "LIMIT",
    "f": "GTC",
    "q": "0.00500000",
    "p": "60000.00000000",
    "x": "REPLACED",
    "X": "NEW",
    "i": 555666777,
    "l": "0.00000000",
    "z": "0.00000000",
    "L": "0.00000000",
    "T": 1733800001999,
    "t": -1,
    "Z": "0.00000000"
  })";
  NormalizedEvent rep_ev{};
  std::optional<TradeEvent> rep_trd;
  std::string err;
  ASSERT_TRUE(normalize_binance_execution_report_json(
      replace_raw, 1001, rep_ev, rep_trd, &err))
      << err;
  EXPECT_FALSE(rep_trd.has_value());
  EXPECT_EQ(rep_ev.modify_outcome, ModifyOutcome::FULL_SUCCESS);
  EXPECT_TRUE(rep_ev.replaced_exchange_order_id.empty());
  EXPECT_EQ(rep_ev.venue_cid, "orig-cid-100");
  EXPECT_EQ(rep_ev.status, OrderStatus::LIVE);
  EXPECT_EQ(rep_ev.quantity, *Decimal::parse("0.005"));

  // 3. TRADE executionReport emits both NormalizedEvent and TradeEvent.
  const std::string trade_ws = R"({
    "subscriptionId": 42,
    "event": {
      "e": "executionReport",
      "E": 1733800003000,
      "s": "BTCUSDT",
      "c": "orig-cid-100",
      "C": "",
      "S": "SELL",
      "o": "LIMIT",
      "f": "GTC",
      "q": "0.01000000",
      "p": "61000.00000000",
      "x": "TRADE",
      "X": "PARTIALLY_FILLED",
      "i": 555666888,
      "l": "0.00400000",
      "z": "0.00400000",
      "L": "61005.50000000",
      "n": "0.00000400",
      "N": "BTC",
      "T": 1733800002995,
      "t": 900123,
      "Z": "244.02200000"
    }
  })";
  const auto parsed_trade = parse_binance_ws_message(trade_ws, 1002);
  EXPECT_EQ(parsed_trade.kind, BinanceWsMsgKind::EXECUTION_REPORT);
  ASSERT_TRUE(parsed_trade.order_event.has_value());
  ASSERT_TRUE(parsed_trade.trade_event.has_value());
  EXPECT_EQ(parsed_trade.order_event->status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(parsed_trade.order_event->last_fill_qty,
            std::optional<Decimal>(*Decimal::parse("0.004")));
  EXPECT_EQ(parsed_trade.order_event->last_fill_price,
            std::optional<Decimal>(*Decimal::parse("61005.5")));
  EXPECT_EQ(parsed_trade.order_event->trade_id,
            std::optional<std::string>("900123"));

  EXPECT_EQ(parsed_trade.trade_event->trade_id, "900123");
  EXPECT_EQ(parsed_trade.trade_event->side, Side::SELL);
  EXPECT_EQ(parsed_trade.trade_event->price, *Decimal::parse("61005.5"));
  EXPECT_EQ(parsed_trade.trade_event->quantity, *Decimal::parse("0.004"));
  EXPECT_EQ(parsed_trade.trade_event->fee, *Decimal::parse("0.000004"));
  EXPECT_EQ(parsed_trade.trade_event->fee_currency, "BTC");

  // 4. Other user stream events (e.g. outboundAccountPosition) do not fail.
  const std::string acct_ws = R"({
    "subscriptionId": 42,
    "event": {"e": "outboundAccountPosition", "E": 1733800004000}
  })";
  const auto parsed_acct = parse_binance_ws_message(acct_ws, 1003);
  EXPECT_EQ(parsed_acct.kind, BinanceWsMsgKind::OTHER_USER_EVENT);
  EXPECT_EQ(parsed_acct.event_type, "outboundAccountPosition");
}

TEST(BinanceMapperTest, ExecKeyDeterminismAndOmsDeduplication) {
  const std::string place_result = R"({
    "symbol": "BTCUSDT",
    "orderId": 777888999,
    "orderListId": -1,
    "clientOrderId": "cid-det-1",
    "transactTime": 1733800010000,
    "price": "60000.00000000",
    "origQty": "0.01000000",
    "executedQty": "0.00000000",
    "cummulativeQuoteQty": "0.00000000",
    "status": "NEW",
    "timeInForce": "GTC",
    "type": "LIMIT",
    "side": "BUY",
    "fills": []
  })";

  const std::string exec_rep = R"({
    "e": "executionReport",
    "E": 1733800010005,
    "s": "BTCUSDT",
    "c": "cid-det-1",
    "C": "",
    "S": "BUY",
    "o": "LIMIT",
    "f": "GTC",
    "q": "0.01000000",
    "p": "60000.00000000",
    "x": "NEW",
    "X": "NEW",
    "i": 777888999,
    "l": "0.00000000",
    "z": "0.00000000",
    "L": "0.00000000",
    "T": 1733800010000,
    "t": -1,
    "Z": "0.00000000"
  })";

  NormalizedEvent ev_ack{};
  NormalizedEvent ev_ws{};
  std::optional<TradeEvent> trd;
  std::string err;

  ASSERT_TRUE(normalize_binance_order_json(
      place_result, EventSource::EXCHANGE_ACK, 1111, ev_ack, nullptr,
      "cid-det-1", "cid-det-1", &err))
      << err;
  ASSERT_TRUE(normalize_binance_execution_report_json(
      exec_rep, 9999, ev_ws, trd, &err))
      << err;

  EXPECT_NE(ev_ack.exec_key, 0u);
  EXPECT_EQ(ev_ack.exec_key_str, ev_ws.exec_key_str);
  EXPECT_EQ(ev_ack.exec_key, ev_ws.exec_key);

  // Distinct trade IDs must produce distinct exec_keys.
  const std::string k1 = compute_binance_exec_key_str(
      777888999, "TRADE", "PARTIALLY_FILLED", 101, "0.004", "0.01", 1733800011000LL);
  const std::string k2 = compute_binance_exec_key_str(
      777888999, "TRADE", "PARTIALLY_FILLED", 102, "0.008", "0.01", 1733800011050LL);
  EXPECT_NE(k1, k2);
  EXPECT_NE(hash_exec_key_64(k1), hash_exec_key_64(k2));

  // Feeding both EXCHANGE_ACK and EXCHANGE_WS into OMS state machine deduplicates.
  abex::oms::ManagedOrder managed;
  managed.record.client_order_id = "cid-det-1";
  managed.record.venue = Venue::BINANCE;
  managed.record.symbol = "BTCUSDT";
  managed.record.quantity = *Decimal::parse("0.01");
  managed.record.price = *Decimal::parse("60000");

  const auto r1 = abex::oms::apply_event(managed, ev_ack);
  EXPECT_TRUE(r1.applied);
  EXPECT_EQ(managed.record.status, OrderStatus::LIVE);
  EXPECT_EQ(managed.record.exchange_order_id, "777888999");

  const auto r2 = abex::oms::apply_event(managed, ev_ws);
  EXPECT_FALSE(r2.applied);
  EXPECT_TRUE(r2.ignored_duplicate);
}

TEST(BinanceMapperTest, AmendResponseBothShapesNormalization) {
  const std::string shape_nested = R"({
    "transactTime": 1733800020000,
    "executionId": 9001,
    "amendedOrder": {
      "symbol": "BTCUSDT",
      "orderId": 444555666,
      "origClientOrderId": "cid-a",
      "clientOrderId": "cid-a_r1",
      "price": "60000.00000000",
      "qty": "0.00500000",
      "executedQty": "0.00100000",
      "cumulativeQuoteQty": "60.00000000",
      "status": "PARTIALLY_FILLED",
      "timeInForce": "GTC",
      "type": "LIMIT",
      "side": "BUY"
    }
  })";

  NormalizedEvent ev1{};
  std::string err;
  ASSERT_TRUE(normalize_binance_amend_result_json(
      shape_nested, 500, ev1, "cid-a", "cid-a_r1",
      Decimal::parse("60000"), Decimal::parse("0.005"), &err))
      << err;
  EXPECT_EQ(ev1.modify_outcome, ModifyOutcome::FULL_SUCCESS);
  EXPECT_EQ(ev1.exchange_order_id, "444555666");
  EXPECT_TRUE(ev1.replaced_exchange_order_id.empty());
  EXPECT_EQ(ev1.client_order_id, "cid-a");
  EXPECT_EQ(ev1.venue_cid, "cid-a_r1");
  EXPECT_EQ(ev1.status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(ev1.quantity, *Decimal::parse("0.005"));
  EXPECT_EQ(ev1.leg_cum_filled_qty, *Decimal::parse("0.001"));
  EXPECT_EQ(ev1.leg_cum_filled_quote, *Decimal::parse("60"));

  const std::string shape_direct = R"({
    "symbol": "BTCUSDT",
    "orderId": 444555666,
    "clientOrderId": "cid-a_r2",
    "transactTime": 1733800021000,
    "price": "60000.00000000",
    "qty": "0.00300000",
    "executedQty": "0.00000000",
    "status": "NEW"
  })";
  NormalizedEvent ev2{};
  ASSERT_TRUE(normalize_binance_amend_result_json(
      shape_direct, 501, ev2, "cid-a", "cid-a_r2",
      Decimal::parse("60000"), Decimal::parse("0.003"), &err))
      << err;
  EXPECT_EQ(ev2.modify_outcome, ModifyOutcome::FULL_SUCCESS);
  EXPECT_EQ(ev2.exchange_order_id, "444555666");
  EXPECT_TRUE(ev2.replaced_exchange_order_id.empty());
  EXPECT_EQ(ev2.status, OrderStatus::LIVE);
  EXPECT_EQ(ev2.quantity, *Decimal::parse("0.003"));
}

TEST(BinanceMapperTest, WsResponseEnvelopeAndRateLimitsParsing) {
  const std::string ok_resp = R"({
    "id": "77",
    "status": 200,
    "result": {"serverTime": 1733800005000},
    "rateLimits": [
      {"rateLimitType": "REQUEST_WEIGHT", "interval": "MINUTE", "intervalNum": 1, "limit": 6000, "count": 42},
      {"rateLimitType": "ORDERS", "interval": "SECOND", "intervalNum": 10, "limit": 50, "count": 3}
    ]
  })";
  const auto p1 = parse_binance_ws_message(ok_resp, 100);
  EXPECT_EQ(p1.kind, BinanceWsMsgKind::RPC_RESPONSE);
  EXPECT_EQ(p1.rpc_id, "77");
  EXPECT_EQ(p1.status, 200);
  EXPECT_FALSE(p1.rpc_error.has_value());
  ASSERT_EQ(p1.rate_limits.size(), 2u);
  EXPECT_EQ(p1.rate_limits[0].rateLimitType, "REQUEST_WEIGHT");
  EXPECT_EQ(p1.rate_limits[0].count, 42u);
  EXPECT_EQ(p1.rate_limits[1].rateLimitType, "ORDERS");
  EXPECT_EQ(p1.rate_limits[1].count, 3u);

  const std::string err_resp = R"({
    "id": 88,
    "status": 429,
    "error": {
      "code": -1015,
      "msg": "Too many new orders",
      "data": {"retryAfter": 1500}
    },
    "rateLimits": [
      {"rateLimitType": "ORDERS", "interval": "SECOND", "intervalNum": 10, "limit": 50, "count": 50}
    ]
  })";
  const auto p2 = parse_binance_ws_message(err_resp, 101);
  EXPECT_EQ(p2.kind, BinanceWsMsgKind::RPC_RESPONSE);
  EXPECT_EQ(p2.rpc_id, "88");
  EXPECT_EQ(p2.status, 429);
  ASSERT_TRUE(p2.rpc_error.has_value());
  EXPECT_EQ(p2.rpc_error->code, -1015);
  EXPECT_EQ(p2.rpc_error->msg, "Too many new orders");
  EXPECT_EQ(p2.retry_after_ms, std::optional<std::int64_t>(1500));
  ASSERT_EQ(p2.rate_limits.size(), 1u);
}

TEST(BinanceMapperTest, CliArgumentParser) {
  BinanceAppOptions opts{};
  bool help = false;
  std::string err;

  const char* argv_ok[] = {
      "abex_oe_binance",
      "--config", "config/gateway.json",
      "--credentials", "config/credentials.example.json",
      "--listen-host", "127.0.0.1",
      "--listen-port", "9201",
      "--instance-id", "oe-bn-2",
      "--shm-log", "/abex_log_bn_test",
  };
  ASSERT_TRUE(parse_binance_args(
      static_cast<int>(std::size(argv_ok)),
      const_cast<char**>(argv_ok),
      opts, help, &err))
      << err;
  EXPECT_FALSE(help);
  EXPECT_EQ(opts.config_path, "config/gateway.json");
  EXPECT_EQ(opts.credentials_path, "config/credentials.example.json");
  EXPECT_EQ(opts.listen_host, "127.0.0.1");
  EXPECT_EQ(opts.listen_port, 9201);
  EXPECT_EQ(opts.instance_id, "oe-bn-2");
  EXPECT_EQ(opts.shm_log_target, "/abex_log_bn_test");

  const char* argv_help[] = {"abex_oe_binance", "--help"};
  ASSERT_TRUE(parse_binance_args(2, const_cast<char**>(argv_help), opts, help, &err));
  EXPECT_TRUE(help);

  const char* argv_bad[] = {"abex_oe_binance", "--listen-port", "0"};
  EXPECT_FALSE(parse_binance_args(3, const_cast<char**>(argv_bad), opts, help, &err));

  const char* argv_unknown[] = {"abex_oe_binance", "--bogus"};
  EXPECT_FALSE(parse_binance_args(2, const_cast<char**>(argv_unknown), opts, help, &err));
}

// =============================================================================
// Loopback Integration Tests (BinanceOeLoopbackTest)
// =============================================================================

class MockBinanceWsExchange {
 public:
  explicit MockBinanceWsExchange(abex::net::Reactor& reactor)
      : ws_server_(reactor, WsServerConfig{.bind_host = "127.0.0.1", .port = 0}) {
    ws_server_.set_on_connect(
        [this](const std::shared_ptr<WsServerSession>& sess,
               const abex::net::WsUpgradeRequest&) {
          std::lock_guard<std::mutex> lock(mu_);
          ws_session_ = sess;
        });

    ws_server_.set_on_message(
        [this](std::shared_ptr<WsServerSession> sess,
               std::uint8_t,
               std::string_view payload) {
          MockWsReq rpc{};
          if (glz::read_json(rpc, payload)) {
            return;
          }
          const std::string id_json = rpc.id.str;
          {
            std::lock_guard<std::mutex> lock(mu_);
            methods_.push_back(rpc.method);
            raw_requests_.emplace_back(payload);
          }

          std::function<std::string(const std::string&, const MockWsReq&)> custom;
          {
            std::lock_guard<std::mutex> lock(mu_);
            if (auto it = custom_handlers_.find(rpc.method);
                it != custom_handlers_.end()) {
              custom = it->second;
            }
          }
          if (custom) {
            const std::string reply = custom(id_json, rpc);
            if (!reply.empty()) {
              sess->send_text(reply);
            }
            return;
          }

          if (rpc.method == "time") {
            sess->send_text(
                R"({"id":)" + id_json +
                R"(,"status":200,"result":{"serverTime":)" +
                std::to_string(server_time_ms.load()) +
                R"(},"rateLimits":[{"rateLimitType":"REQUEST_WEIGHT","interval":"MINUTE","intervalNum":1,"limit":6000,"count":1}]})");
          } else if (rpc.method == "session.logon") {
            sess->send_text(
                R"({"id":)" + id_json +
                R"(,"status":200,"result":{"apiKey":"bn-key-test","authorizedSince":1733800005000,"connectedSince":1733800004900,"returnRateLimits":true,"serverTime":)" +
                std::to_string(server_time_ms.load()) +
                R"(,"userDataStream":false},"rateLimits":[{"rateLimitType":"REQUEST_WEIGHT","interval":"MINUTE","intervalNum":1,"limit":6000,"count":3}]})");
          } else if (rpc.method == "userDataStream.subscribe") {
            sess->send_text(
                R"({"id":)" + id_json +
                R"(,"status":200,"result":{"subscriptionId":0},"rateLimits":[{"rateLimitType":"REQUEST_WEIGHT","interval":"MINUTE","intervalNum":1,"limit":6000,"count":5}]})");
          }
        });
  }

  bool start(std::string* err = nullptr) { return ws_server_.start(err); }
  void stop() { ws_server_.stop(); }
  std::uint16_t port() const { return ws_server_.port(); }

  void set_handler(
      std::string method,
      std::function<std::string(const std::string&, const MockWsReq&)> fn) {
    std::lock_guard<std::mutex> lock(mu_);
    custom_handlers_[std::move(method)] = std::move(fn);
  }

  void push_ws_json(std::string json) {
    std::shared_ptr<WsServerSession> sess;
    {
      std::lock_guard<std::mutex> lock(mu_);
      sess = ws_session_;
    }
    if (sess) {
      sess->send_text(std::move(json));
    }
  }

  std::vector<std::string> methods() const {
    std::lock_guard<std::mutex> lock(mu_);
    return methods_;
  }

  std::vector<std::string> raw_requests() const {
    std::lock_guard<std::mutex> lock(mu_);
    return raw_requests_;
  }

  std::size_t count_method(std::string_view m) const {
    std::lock_guard<std::mutex> lock(mu_);
    return static_cast<std::size_t>(
        std::count(methods_.begin(), methods_.end(), m));
  }

  std::atomic<std::int64_t> server_time_ms{1733800005000LL};

 private:
  mutable std::mutex mu_;
  WsServer ws_server_;
  std::shared_ptr<WsServerSession> ws_session_;
  std::vector<std::string> methods_;
  std::vector<std::string> raw_requests_;
  std::unordered_map<
      std::string,
      std::function<std::string(const std::string&, const MockWsReq&)>>
      custom_handlers_;
};

class SoupTestClient {
 public:
  SoupTestClient(abex::net::Reactor& reactor, std::uint16_t port)
      : client_(reactor,
                TcpClientConfig{
                    .host = "127.0.0.1",
                    .port = port,
                    .tcp_nodelay = true,
                    .auto_reconnect = false,
                }) {
    client_.set_on_connected([this]() {
      LoginRequest req{
          .proto_ver = 1,
          .venue = "BINANCE",
          .instance_id = "gw-test",
          .next_expected_seq = 1,
      };
      std::string payload;
      const auto ec = glz::write_json(req, payload);
      (void)ec;
      send_raw(PacketType::LoginReq, payload);
    });
    client_.set_on_data([this](abex::ByteBuffer& buf) {
      const auto sp = buf.readable_span();
      decoder_.feed(std::span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t*>(sp.data()), sp.size()));
      buf.consume(sp.size());

      DecodedFrame f;
      while (decoder_.next_frame(f) == DecodeStatus::Ok) {
        if (f.type == PacketType::LoginAccept) {
          logged_in_.store(true, std::memory_order_release);
        } else if (f.type == PacketType::SequencedData) {
          WireEnvelope env;
          if (codec_.decode_envelope(f.payload, env)) {
            std::lock_guard<std::mutex> lock(mu_);
            envelopes_.push_back(std::move(env));
          }
        }
      }
    });
  }

  void connect() { client_.connect(); }
  void close() { client_.disconnect(); }
  bool is_logged_in() const {
    return logged_in_.load(std::memory_order_acquire);
  }

  void send_cmd(std::string_view msg_kind,
                std::string_view req_id,
                const auto& cmd) {
    std::string payload;
    ASSERT_FALSE(bool(glz::write_json(cmd, payload)));
    WireEnvelope env{
        .msg_kind = std::string(msg_kind),
        .req_id = std::string(req_id),
        .payload_json = std::move(payload),
    };
    std::string env_bytes;
    ASSERT_TRUE(codec_.encode_envelope(env, env_bytes));
    send_raw(PacketType::UnsequencedData, env_bytes);
  }

  std::vector<WireEnvelope> envelopes() const {
    std::lock_guard<std::mutex> lock(mu_);
    return envelopes_;
  }

 private:
  void send_raw(PacketType type, std::string_view payload) {
    std::vector<std::uint8_t> raw;
    abex::protocol::encode_frame(type, payload, raw);
    client_.send(std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(raw.data()), raw.size()));
  }

  TcpClient client_;
  FrameDecoder decoder_;
  JsonCodecV1 codec_;
  std::atomic<bool> logged_in_{false};
  mutable std::mutex mu_;
  std::vector<WireEnvelope> envelopes_;
};

TEST(BinanceOeLoopbackTest,
     FullStartupOrderLifecycleAmendCancelQueriesWsPushAndRateLimits) {
  NetRuntime runtime;
  runtime.start();

  std::unique_ptr<MockBinanceWsExchange> mock;
  std::unique_ptr<OeServer> oe_server;
  std::unique_ptr<BinanceOe> binance_oe;
  std::atomic<std::int64_t> fake_steady_ms{100000};

  runtime.reactor().post([&]() {
    mock = std::make_unique<MockBinanceWsExchange>(runtime.reactor());
    ASSERT_TRUE(mock->start());

    oe_server = std::make_unique<OeServer>(
        runtime.reactor(),
        OeServerConfig{
            .bind_host = "127.0.0.1",
            .port = 0,
            .expected_venue = Venue::BINANCE,
            .server_instance_id = "oe-binance-test",
            .heartbeat_interval_ms = 200,
            .heartbeat_timeout_ms = 2000,
        });
    ASSERT_TRUE(oe_server->start());

    BinanceOeConfig cfg;
    cfg.ws_url = "ws://127.0.0.1:" + std::to_string(mock->port()) + "/ws-api/v3";
    cfg.api_key = "bn-key-test";
    cfg.private_key = std::string(kTestSeedHex);
    cfg.clock = [&]() { return fake_steady_ms.load(); };
    cfg.wall_clock_ms = []() { return 1733800000000LL; };
    cfg.rate_limiter_config.order_limit_10s = 50;
    cfg.rate_limiter_config.request_weight_limit_1m = 6000;
    cfg.rate_limiter_config.pacing_threshold_pct = 85;
    cfg.rate_limiter_config.cancel_headroom_pct = 98;
    cfg.rate_limiter_config.default_rate_limit_cooldown_ms = 500;

    binance_oe = std::make_unique<BinanceOe>(runtime.reactor(), std::move(cfg),
                                             oe_server.get());
    ASSERT_TRUE(binance_oe->start());
  });

  ASSERT_TRUE(wait_until([&]() { return binance_oe && binance_oe->is_ready(); }));
  EXPECT_TRUE(binance_oe->is_authenticated());
  EXPECT_TRUE(binance_oe->is_ws_connected());
  EXPECT_EQ(binance_oe->clock_offset_ms(), 5000LL);

  // Verify 3-step single-socket WS handshake sequence:
  // time -> session.logon -> userDataStream.subscribe
  const auto startup_methods = mock->methods();
  ASSERT_GE(startup_methods.size(), 3u);
  EXPECT_EQ(startup_methods[0], "time");
  EXPECT_EQ(startup_methods[1], "session.logon");
  EXPECT_EQ(startup_methods[2], "userDataStream.subscribe");

  // Verify session.logon signature is valid Ed25519 over sorted apiKey+timestamp.
  {
    const auto reqs = mock->raw_requests();
    MockWsReq logon_req{};
    ASSERT_FALSE(bool(glz::read_json(logon_req, reqs[1])));
    ASSERT_TRUE(logon_req.params.has_value());
    const auto ts_val =
        static_cast<std::int64_t>((*logon_req.params)["timestamp"].get<double>());
    EXPECT_EQ(ts_val, 1733800005000LL);
    const std::string sig_b64 =
        (*logon_req.params)["signature"].get<std::string>();
    auto key = load_binance_signing_key(kTestSeedHex);
    ASSERT_TRUE(key.has_value());
    const std::string msg =
        "apiKey=bn-key-test&timestamp=" + std::to_string(ts_val);
    const auto sig_bytes = base64_decode(sig_b64);
    EXPECT_TRUE(key->verify(
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(msg.data()), msg.size()),
        sig_bytes));
  }

  // Connect SoupBinTCP gateway test client.
  std::unique_ptr<SoupTestClient> gw_client;
  runtime.reactor().post([&]() {
    gw_client =
        std::make_unique<SoupTestClient>(runtime.reactor(), oe_server->port());
    gw_client->connect();
  });
  ASSERT_TRUE(wait_until([&]() { return gw_client && gw_client->is_logged_in(); }));

  // Configure mock Binance WS API v3 handlers.
  mock->set_handler(
      "order.place", [](const std::string& id_json, const MockWsReq&) {
        return R"({"id":)" + id_json +
               R"(,"status":200,"result":{"symbol":"BTCUSDT","orderId":1001001,"clientOrderId":"cid-bn-1","transactTime":1733800010000,"price":"60000.00000000","origQty":"0.01000000","executedQty":"0.00200000","cummulativeQuoteQty":"119.98000000","status":"PARTIALLY_FILLED","timeInForce":"GTC","type":"LIMIT","side":"BUY","fills":[{"price":"59990.00000000","qty":"0.00200000","commission":"0.00000200","commissionAsset":"BTC","tradeId":88001}]},"rateLimits":[{"rateLimitType":"ORDERS","interval":"SECOND","intervalNum":10,"limit":50,"count":10},{"rateLimitType":"REQUEST_WEIGHT","interval":"MINUTE","intervalNum":1,"limit":6000,"count":100}]})";
      });

  mock->set_handler(
      "order.amend.keepPriority",
      [](const std::string& id_json, const MockWsReq&) {
        return R"({"id":)" + id_json +
               R"(,"status":200,"result":{"transactTime":1733800011000,"amendedOrder":{"symbol":"BTCUSDT","orderId":1001001,"origClientOrderId":"cid-bn-1","clientOrderId":"cid-bn-1_r1","price":"60000.00000000","qty":"0.00600000","executedQty":"0.00200000","cumulativeQuoteQty":"119.98000000","status":"PARTIALLY_FILLED","timeInForce":"GTC","type":"LIMIT","side":"BUY"}},"rateLimits":[{"rateLimitType":"ORDERS","interval":"SECOND","intervalNum":10,"limit":50,"count":11},{"rateLimitType":"REQUEST_WEIGHT","interval":"MINUTE","intervalNum":1,"limit":6000,"count":104}]})";
      });

  mock->set_handler(
      "order.cancel", [](const std::string& id_json, const MockWsReq&) {
        return R"({"id":)" + id_json +
               R"(,"status":200,"result":{"symbol":"BTCUSDT","orderId":1001002,"origClientOrderId":"cid-bn-new","clientOrderId":"cancel-req-1","transactTime":1733800012000,"price":"60000.00000000","origQty":"0.00500000","executedQty":"0.00000000","cummulativeQuoteQty":"0.00000000","status":"CANCELED","timeInForce":"GTC","type":"LIMIT","side":"BUY"},"rateLimits":[{"rateLimitType":"ORDERS","interval":"SECOND","intervalNum":10,"limit":50,"count":11},{"rateLimitType":"REQUEST_WEIGHT","interval":"MINUTE","intervalNum":1,"limit":6000,"count":105}]})";
      });

  mock->set_handler(
      "openOrders.status", [](const std::string& id_json, const MockWsReq&) {
        return R"({"id":)" + id_json +
               R"(,"status":200,"result":[{"symbol":"BTCUSDT","orderId":1001001,"clientOrderId":"cid-bn-1_r1","price":"60000.00000000","origQty":"0.00600000","executedQty":"0.00200000","cummulativeQuoteQty":"119.98000000","status":"PARTIALLY_FILLED","timeInForce":"GTC","type":"LIMIT","side":"BUY","updateTime":1733800011000}],"rateLimits":[{"rateLimitType":"REQUEST_WEIGHT","interval":"MINUTE","intervalNum":1,"limit":6000,"count":111}]})";
      });

  mock->set_handler(
      "order.status", [](const std::string& id_json, const MockWsReq&) {
        return R"({"id":)" + id_json +
               R"(,"status":400,"error":{"code":-2013,"msg":"Order does not exist."},"rateLimits":[{"rateLimitType":"REQUEST_WEIGHT","interval":"MINUTE","intervalNum":1,"limit":6000,"count":115}]})";
      });

  // 1. Send order -> NormalizedEvent + TradeEvent + rateLimits sync.
  runtime.reactor().post([&]() {
    SendOrderCmd cmd{
        .client_order_id = "cid-bn-1",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .side = Side::BUY,
        .type = OrderType::LIMIT,
        .price = Decimal::parse("60000"),
        .quantity = *Decimal::parse("0.01"),
        .tif = TimeInForce::GTC,
        .active_venue_cid = "cid-bn-1",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kSendOrder, "req-1", cmd);
  });

  ASSERT_TRUE(wait_until([&]() {
    bool saw_ev = false;
    bool saw_trd = false;
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-1" &&
          e.msg_kind == abex::oe::msg_kind::kNormalizedEvent) {
        NormalizedEvent ev{};
        if (!glz::read_json(ev, e.payload_json) &&
            ev.exchange_order_id == "1001001" &&
            ev.status == OrderStatus::PARTIALLY_FILLED) {
          saw_ev = true;
        }
      }
      if (e.req_id == "req-1" &&
          e.msg_kind == abex::oe::msg_kind::kTradeEvent) {
        TradeEvent trd{};
        if (!glz::read_json(trd, e.payload_json) && trd.trade_id == "88001") {
          saw_trd = true;
        }
      }
    }
    return saw_ev && saw_trd;
  }));
  EXPECT_EQ(binance_oe->rate_limiter().order_count_10s(), 10u);
  EXPECT_EQ(binance_oe->rate_limiter().weight_count_1m(), 100u);

  // 2. Modify with price edit -> rejected locally with VALIDATION_ERROR, 0 amend frames sent!
  runtime.reactor().post([&]() {
    ModifyOrderCmd bad_price{
        .client_order_id = "cid-bn-1",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .exchange_order_id = "1001001",
        .new_price = Decimal::parse("60500"),
        .new_quantity = Decimal::parse("0.006"),
        .current_price = Decimal::parse("60000"),
        .current_quantity = Decimal::parse("0.01"),
        .active_venue_cid = "cid-bn-1",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kModifyOrder, "req-mod-bad-price",
                        bad_price);
  });

  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-mod-bad-price" &&
          e.msg_kind == abex::oe::msg_kind::kErrorAck) {
        OeErrorAck ack{};
        EXPECT_FALSE(bool(glz::read_json(ack, e.payload_json)));
        EXPECT_EQ(ack.code, ErrorCode::VALIDATION_ERROR);
        return true;
      }
    }
    return false;
  }));
  EXPECT_EQ(mock->count_method("order.amend.keepPriority"), 0u);

  // 3. Modify with non-decreasing qty -> rejected locally, 0 amend frames sent!
  runtime.reactor().post([&]() {
    ModifyOrderCmd bad_qty{
        .client_order_id = "cid-bn-1",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .exchange_order_id = "1001001",
        .new_price = Decimal::parse("60000"),
        .new_quantity = Decimal::parse("0.012"),
        .current_price = Decimal::parse("60000"),
        .current_quantity = Decimal::parse("0.01"),
        .active_venue_cid = "cid-bn-1",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kModifyOrder, "req-mod-bad-qty",
                        bad_qty);
  });
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-mod-bad-qty" &&
          e.msg_kind == abex::oe::msg_kind::kErrorAck) {
        OeErrorAck ack{};
        EXPECT_FALSE(bool(glz::read_json(ack, e.payload_json)));
        EXPECT_EQ(ack.code, ErrorCode::VALIDATION_ERROR);
        return true;
      }
    }
    return false;
  }));
  EXPECT_EQ(mock->count_method("order.amend.keepPriority"), 0u);

  // 4. Valid atomic quantity reduction -> order.amend.keepPriority -> FULL_SUCCESS.
  runtime.reactor().post([&]() {
    ModifyOrderCmd ok_mod{
        .client_order_id = "cid-bn-1",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .exchange_order_id = "1001001",
        .new_price = Decimal::parse("60000"),
        .new_quantity = Decimal::parse("0.006"),
        .current_price = Decimal::parse("60000"),
        .current_quantity = Decimal::parse("0.01"),
        .active_venue_cid = "cid-bn-1",
        .new_venue_cid = "cid-bn-1_r1",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kModifyOrder, "req-mod-ok", ok_mod);
  });
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-mod-ok" &&
          e.msg_kind == abex::oe::msg_kind::kNormalizedEvent) {
        NormalizedEvent ev{};
        EXPECT_FALSE(bool(glz::read_json(ev, e.payload_json)));
        EXPECT_EQ(ev.modify_outcome, ModifyOutcome::FULL_SUCCESS);
        EXPECT_EQ(ev.exchange_order_id, "1001001");
        EXPECT_TRUE(ev.replaced_exchange_order_id.empty());
        EXPECT_EQ(ev.quantity, *Decimal::parse("0.006"));
        return true;
      }
    }
    return false;
  }));
  EXPECT_EQ(mock->count_method("order.amend.keepPriority"), 1u);

  // 5. Cancel NEW order fallback (empty exchange_order_id -> origClientOrderId).
  runtime.reactor().post([&]() {
    CancelOrderCmd cancel_new{
        .client_order_id = "cid-bn-new",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .exchange_order_id = "",
        .active_venue_cid = "cid-bn-new",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kCancelOrder, "req-cancel-new",
                        cancel_new);
  });
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-cancel-new" &&
          e.msg_kind == abex::oe::msg_kind::kNormalizedEvent) {
        NormalizedEvent ev{};
        EXPECT_FALSE(bool(glz::read_json(ev, e.payload_json)));
        EXPECT_EQ(ev.status, OrderStatus::CANCELED);
        EXPECT_EQ(ev.venue_cid, "cid-bn-new");
        return true;
      }
    }
    return false;
  }));

  // 6. Query open orders -> ONE kQueryOpenOrders frame (OpenOrdersPayload), no stray kNormalizedEvent for req-open!
  runtime.reactor().post([&]() {
    QueryOpenOrdersCmd q{
        .venue = Venue::BINANCE,
        .symbol = std::string("BTCUSDT"),
    };
    gw_client->send_cmd(abex::oe::msg_kind::kQueryOpenOrders, "req-open", q);
  });
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-open" &&
          e.msg_kind == abex::oe::msg_kind::kQueryOpenOrders) {
        OpenOrdersPayload payload{};
        EXPECT_FALSE(bool(glz::read_json(payload, e.payload_json)));
        EXPECT_EQ(payload.orders.size(), 1u);
        if (!payload.orders.empty()) {
          EXPECT_EQ(payload.orders[0].source, EventSource::RECONCILE);
          EXPECT_EQ(payload.orders[0].exchange_order_id, "1001001");
        }
        return true;
      }
    }
    return false;
  }));
  for (const auto& e : gw_client->envelopes()) {
    if (e.req_id == "req-open") {
      EXPECT_EQ(e.msg_kind, abex::oe::msg_kind::kQueryOpenOrders);
    }
  }

  // 7. Query order status -2013 -> ORDER_NOT_FOUND OeErrorAck.
  runtime.reactor().post([&]() {
    QueryOrderStatusCmd qs{
        .client_order_id = "cid-missing",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .active_venue_cid = "cid-missing",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kQueryOrderStatus, "req-qs", qs);
  });
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-qs" &&
          e.msg_kind == abex::oe::msg_kind::kErrorAck) {
        OeErrorAck ack{};
        EXPECT_FALSE(bool(glz::read_json(ack, e.payload_json)));
        EXPECT_EQ(ack.code, ErrorCode::ORDER_NOT_FOUND);
        EXPECT_EQ(ack.venue_error_code, std::optional<std::string>("-2013"));
        return true;
      }
    }
    return false;
  }));

  // 8. Unsolicited userDataStream executionReport push (TRADE + CANCELED with C vs c).
  runtime.reactor().post([&]() {
    mock->push_ws_json(
        R"({"subscriptionId":0,"event":{"e":"executionReport","E":1733800015000,"s":"BTCUSDT","c":"cid-bn-1_r1","C":"","S":"BUY","o":"LIMIT","f":"GTC","q":"0.00600000","p":"60000.00000000","x":"TRADE","X":"FILLED","i":1001001,"l":"0.00400000","z":"0.00600000","L":"60000.00000000","n":"0.00000400","N":"BTC","T":1733800014999,"t":88002,"Z":"359.98000000"}})");
    mock->push_ws_json(
        R"({"subscriptionId":0,"event":{"e":"executionReport","E":1733800016000,"s":"BTCUSDT","c":"cancel-req-xyz","C":"cid-bn-other","S":"BUY","o":"LIMIT","f":"GTC","q":"0.01000000","p":"59000.00000000","x":"CANCELED","X":"CANCELED","i":1001099,"l":"0.00000000","z":"0.00000000","L":"0.00000000","T":1733800015999,"t":-1,"Z":"0.00000000"}})");
  });

  ASSERT_TRUE(wait_until([&]() {
    bool saw_fill = false;
    bool saw_trade = false;
    bool saw_cancel = false;
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id.empty() &&
          e.msg_kind == abex::oe::msg_kind::kNormalizedEvent) {
        NormalizedEvent ev{};
        if (!glz::read_json(ev, e.payload_json)) {
          if (ev.exchange_order_id == "1001001" &&
              ev.status == OrderStatus::FILLED) {
            saw_fill = true;
          }
          if (ev.exchange_order_id == "1001099" &&
              ev.status == OrderStatus::CANCELED &&
              ev.venue_cid == "cid-bn-other") {
            saw_cancel = true;
          }
        }
      }
      if (e.req_id.empty() && e.msg_kind == abex::oe::msg_kind::kTradeEvent) {
        TradeEvent trd{};
        if (!glz::read_json(trd, e.payload_json) && trd.trade_id == "88002") {
          saw_trade = true;
        }
      }
    }
    return saw_fill && saw_trade && saw_cancel;
  }));

  // 9. -1021 triggers immediate time clock resync!
  const std::size_t time_calls_before = mock->count_method("time");
  mock->server_time_ms.store(1733800009000LL);
  mock->set_handler(
      "order.place", [](const std::string& id_json, const MockWsReq&) {
        return R"({"id":)" + id_json +
               R"(,"status":400,"error":{"code":-1021,"msg":"Timestamp for this request is outside of the recvWindow."}})";
      });
  runtime.reactor().post([&]() {
    SendOrderCmd cmd{
        .client_order_id = "cid-ts-err",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .side = Side::BUY,
        .type = OrderType::LIMIT,
        .price = Decimal::parse("60000"),
        .quantity = *Decimal::parse("0.001"),
        .tif = TimeInForce::GTC,
        .active_venue_cid = "cid-ts-err",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kSendOrder, "req-ts-err", cmd);
  });
  ASSERT_TRUE(wait_until([&]() {
    return mock->count_method("time") > time_calls_before &&
           binance_oe->clock_offset_ms() == 9000LL;
  }));

  // 10. Emergency cancel headroom when ORDERS >= 85% + 429/-1015 cooldown.
  // Push ORDERS count to 45/50 (90%) via rateLimits -> NEW_ORDER paced, CANCEL_ORDER still allowed!
  mock->set_handler(
      "order.place", [](const std::string& id_json, const MockWsReq&) {
        return R"({"id":)" + id_json +
               R"(,"status":429,"error":{"code":-1015,"msg":"Too many orders","data":{"retryAfter":500}},"rateLimits":[{"rateLimitType":"ORDERS","interval":"SECOND","intervalNum":10,"limit":50,"count":45}]})";
      });
  // First send an order hitting 429 / -1015: triggers cooldown + syncs count=45.
  runtime.reactor().post([&]() {
    SendOrderCmd cmd{
        .client_order_id = "cid-rl-1",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .side = Side::BUY,
        .type = OrderType::LIMIT,
        .price = Decimal::parse("60000"),
        .quantity = *Decimal::parse("0.001"),
        .tif = TimeInForce::GTC,
        .active_venue_cid = "cid-rl-1",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kSendOrder, "req-rl-1", cmd);
  });
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-rl-1" &&
          e.msg_kind == abex::oe::msg_kind::kErrorAck) {
        OeErrorAck ack{};
        EXPECT_FALSE(bool(glz::read_json(ack, e.payload_json)));
        EXPECT_EQ(ack.code, ErrorCode::RATE_LIMIT_EXCEEDED);
        return true;
      }
    }
    return false;
  }));

  // Advance steady clock past 500ms cooldown; count=45/50 (90% >= 85% pacing, <= 98% cancel headroom).
  fake_steady_ms.fetch_add(600);

  // NEW_ORDER is blocked locally without hitting exchange, while CANCEL_ORDER is permitted!
  const std::size_t place_before = mock->count_method("order.place");
  const std::size_t cancel_before = mock->count_method("order.cancel");
  runtime.reactor().post([&]() {
    SendOrderCmd blocked_cmd{
        .client_order_id = "cid-paced",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .side = Side::BUY,
        .type = OrderType::LIMIT,
        .price = Decimal::parse("60000"),
        .quantity = *Decimal::parse("0.001"),
        .tif = TimeInForce::GTC,
        .active_venue_cid = "cid-paced",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kSendOrder, "req-paced",
                        blocked_cmd);

    CancelOrderCmd emergency_cancel{
        .client_order_id = "cid-emerg",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .exchange_order_id = "1001001",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kCancelOrder, "req-emerg-cancel",
                        emergency_cancel);
  });

  ASSERT_TRUE(wait_until([&]() {
    bool saw_paced = false;
    bool saw_cancel = false;
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-paced" &&
          e.msg_kind == abex::oe::msg_kind::kErrorAck) {
        OeErrorAck ack{};
        if (!glz::read_json(ack, e.payload_json) &&
            ack.code == ErrorCode::RATE_LIMIT_EXCEEDED) {
          saw_paced = true;
        }
      }
      if (e.req_id == "req-emerg-cancel" &&
          e.msg_kind == abex::oe::msg_kind::kNormalizedEvent) {
        saw_cancel = true;
      }
    }
    return saw_paced && saw_cancel;
  }));
  EXPECT_EQ(mock->count_method("order.place"), place_before);
  EXPECT_EQ(mock->count_method("order.cancel"), cancel_before + 1);

  std::atomic<bool> torn_down{false};
  runtime.reactor().post([&]() {
    gw_client->close();
    gw_client.reset();
    binance_oe->stop();
    binance_oe.reset();
    oe_server->stop();
    oe_server.reset();
    mock->stop();
    mock.reset();
    torn_down.store(true, std::memory_order_release);
  });
  ASSERT_TRUE(wait_until([&]() { return torn_down.load(); }));
  runtime.stop();
}

TEST(BinanceOeLoopbackTest, OeRouterEndToEndCompatibility) {
  NetRuntime exchange_rt;
  NetRuntime gw_rt;
  exchange_rt.start();
  gw_rt.start();

  std::unique_ptr<MockBinanceWsExchange> mock;
  std::unique_ptr<OeServer> oe_server;
  std::unique_ptr<BinanceOe> binance_oe;
  std::uint16_t oe_port = 0;

  std::atomic<bool> oe_init{false};
  exchange_rt.reactor().post([&]() {
    mock = std::make_unique<MockBinanceWsExchange>(exchange_rt.reactor());
    ASSERT_TRUE(mock->start());

    mock->set_handler(
        "order.place", [](const std::string& id_json, const MockWsReq&) {
          return R"({"id":)" + id_json +
                 R"(,"status":200,"result":{"symbol":"BTCUSDT","orderId":500500,"clientOrderId":"router-ord-1","transactTime":1733800030000,"price":"60000.00000000","origQty":"0.01000000","executedQty":"0.00000000","cummulativeQuoteQty":"0.00000000","status":"NEW","timeInForce":"GTC","type":"LIMIT","side":"BUY","fills":[]}})";
        });
    mock->set_handler(
        "openOrders.status",
        [](const std::string& id_json, const MockWsReq&) {
          return R"({"id":)" + id_json +
                 R"(,"status":200,"result":[{"symbol":"BTCUSDT","orderId":500500,"clientOrderId":"router-ord-1","price":"60000.00000000","origQty":"0.01000000","executedQty":"0.00000000","cummulativeQuoteQty":"0.00000000","status":"NEW","timeInForce":"GTC","type":"LIMIT","side":"BUY","updateTime":1733800030000}]})";
        });
    mock->set_handler(
        "order.status", [](const std::string& id_json, const MockWsReq&) {
          return R"({"id":)" + id_json +
                 R"(,"status":200,"result":{"symbol":"BTCUSDT","orderId":500500,"clientOrderId":"router-ord-1","price":"60000.00000000","origQty":"0.01000000","executedQty":"0.00000000","cummulativeQuoteQty":"0.00000000","status":"NEW","timeInForce":"GTC","type":"LIMIT","side":"BUY","updateTime":1733800030000}})";
        });

    oe_server = std::make_unique<OeServer>(
        exchange_rt.reactor(),
        OeServerConfig{
            .bind_host = "127.0.0.1",
            .port = 0,
            .expected_venue = Venue::BINANCE,
            .server_instance_id = "oe-bn-router-test",
            .heartbeat_interval_ms = 200,
            .heartbeat_timeout_ms = 2000,
        });
    ASSERT_TRUE(oe_server->start());
    oe_port = oe_server->port();

    BinanceOeConfig cfg;
    cfg.ws_url = "ws://127.0.0.1:" + std::to_string(mock->port()) + "/ws-api/v3";
    cfg.api_key = "bn-key-test";
    cfg.private_key = std::string(kTestSeedHex);
    cfg.wall_clock_ms = []() { return 1733800000000LL; };
    binance_oe = std::make_unique<BinanceOe>(exchange_rt.reactor(),
                                             std::move(cfg), oe_server.get());
    ASSERT_TRUE(binance_oe->start());
    oe_init.store(true, std::memory_order_release);
  });

  ASSERT_TRUE(wait_until(
      [&]() { return oe_init.load() && binance_oe && binance_oe->is_ready(); }));

  std::unique_ptr<abex::router::OeRouter> router;
  gw_rt.reactor().post([&]() {
    abex::router::OeRouterConfig rcfg;
    rcfg.gateway_id = "gw-router-e2e";
    rcfg.binance_oes.push_back(abex::config::OeEndpointConfig{
        .instance_id = "oe-bn-router-test",
        .host = "127.0.0.1",
        .port = oe_port,
        .role = "PRIMARY",
    });
    router = std::make_unique<abex::router::OeRouter>(gw_rt.reactor(),
                                                      std::move(rcfg));
    router->start();
  });

  ASSERT_TRUE(wait_until(
      [&]() { return router && router->is_venue_ready(Venue::BINANCE); }));

  // 1. SendOrder via OeRouter
  std::atomic<bool> acked{false};
  NormalizedEvent ack_ev{};
  gw_rt.reactor().post([&]() {
    SendOrderCmd cmd{
        .client_order_id = "router-ord-1",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .side = Side::BUY,
        .type = OrderType::LIMIT,
        .price = Decimal::parse("60000"),
        .quantity = *Decimal::parse("0.01"),
        .tif = TimeInForce::GTC,
        .active_venue_cid = "router-ord-1",
    };
    const auto res = router->send_order(cmd, [&](const NormalizedEvent& ev) {
      ack_ev = ev;
      acked.store(true, std::memory_order_release);
    });
    EXPECT_TRUE(res.dispatched);
  });
  ASSERT_TRUE(wait_until([&]() { return acked.load(); }));
  EXPECT_EQ(ack_ev.exchange_order_id, "500500");
  EXPECT_EQ(ack_ev.status, OrderStatus::LIVE);

  // 2. query_open_orders via OeRouter (tests OpenOrdersPayload compatibility!)
  std::vector<NormalizedEvent> open_orders;
  std::string qerr;
  ASSERT_TRUE(router->query_open_orders(
      Venue::BINANCE, std::string("BTCUSDT"), open_orders, &qerr))
      << qerr;
  ASSERT_EQ(open_orders.size(), 1u);
  EXPECT_EQ(open_orders[0].exchange_order_id, "500500");

  // 3. query_order_status via OeRouter
  NormalizedEvent status_ev{};
  const auto qres = router->query_order_status(
      QueryOrderStatusCmd{
          .client_order_id = "router-ord-1",
          .venue = Venue::BINANCE,
          .symbol = "BTCUSDT",
          .exchange_order_id = "500500",
          .active_venue_cid = "router-ord-1",
      },
      status_ev, &qerr);
  EXPECT_EQ(qres, abex::oms::OrderStatusQueryResult::FOUND) << qerr;
  EXPECT_EQ(status_ev.exchange_order_id, "500500");

  std::atomic<bool> gw_stopped{false};
  gw_rt.reactor().post([&]() {
    router->stop();
    router.reset();
    gw_stopped.store(true, std::memory_order_release);
  });
  ASSERT_TRUE(wait_until([&]() { return gw_stopped.load(); }));
  gw_rt.stop();

  std::atomic<bool> ex_stopped{false};
  exchange_rt.reactor().post([&]() {
    binance_oe->stop();
    binance_oe.reset();
    oe_server->stop();
    oe_server.reset();
    mock->stop();
    mock.reset();
    ex_stopped.store(true, std::memory_order_release);
  });
  ASSERT_TRUE(wait_until([&]() { return ex_stopped.load(); }));
  exchange_rt.stop();
}

}  // namespace
