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
#include "net/http_server.h"
#include "net/net_runtime.h"
#include "net/tcp_client.h"
#include "net/ws_server.h"
#include "order_entry/common/oe_server.h"
#include "order_entry/deribit/deribit_app.h"
#include "order_entry/deribit/deribit_oe.h"

#include <glaze/glaze.hpp>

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

namespace abex::oe::deribit::test {

// External-linkage helper structs for glaze parsing/inspection in tests.
struct MockRpcReq {
  std::string jsonrpc;
  std::int64_t id{0};
  std::string method;
  glz::json_t params;
};

}  // namespace abex::oe::deribit::test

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
using abex::net::HttpRequest;
using abex::net::HttpRespondFn;
using abex::net::HttpResponse;
using abex::net::HttpServer;
using abex::net::HttpServerConfig;
using abex::net::NetRuntime;
using abex::net::TcpClient;
using abex::net::TcpClientConfig;
using abex::net::WsServer;
using abex::net::WsServerConfig;
using abex::net::WsServerSession;
using abex::oe::OeErrorAck;
using abex::oe::OeServer;
using abex::oe::OeServerConfig;
using abex::oe::deribit::DeribitAppOptions;
using abex::oe::deribit::DeribitOe;
using abex::oe::deribit::DeribitOeConfig;
using abex::oe::deribit::DeribitWsMsgKind;
using abex::oe::deribit::OpenOrdersSnapshot;
using abex::oe::deribit::build_deribit_auth_request_json;
using abex::oe::deribit::compute_deribit_order_exec_key_str;
using abex::oe::deribit::encode_cancel_order_rpc;
using abex::oe::deribit::encode_modify_order_rpc;
using abex::oe::deribit::encode_query_open_orders_rpc;
using abex::oe::deribit::encode_query_order_status_rpc;
using abex::oe::deribit::encode_send_order_rpc;
using abex::oe::deribit::generate_deribit_nonce;
using abex::oe::deribit::hash_exec_key_64;
using abex::oe::deribit::load_deribit_signing_key;
using abex::oe::deribit::map_deribit_error;
using abex::oe::deribit::map_deribit_order_status;
using abex::oe::deribit::map_deribit_tif;
using abex::oe::deribit::normalize_deribit_order_json;
using abex::oe::deribit::normalize_deribit_trade_json;
using abex::oe::deribit::parse_deribit_args;
using abex::oe::deribit::parse_deribit_decimal_token;
using abex::oe::deribit::parse_deribit_rest_response;
using abex::oe::deribit::parse_deribit_ws_message;
using abex::oe::deribit::test::MockRpcReq;
using abex::protocol::DecodedFrame;
using abex::protocol::DecodeStatus;
using abex::protocol::FrameDecoder;
using abex::protocol::JsonCodecV1;
using abex::protocol::LoginAccept;
using abex::protocol::LoginRequest;
using abex::protocol::PacketType;
using abex::protocol::WireEnvelope;

constexpr std::string_view kTestSeedHex =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

std::vector<std::uint8_t> base64url_decode(std::string_view in) {
  std::string padded(in);
  for (char& c : padded) {
    if (c == '-') c = '+';
    else if (c == '_') c = '/';
  }
  while (padded.size() % 4 != 0) {
    padded.push_back('=');
  }
  std::vector<std::uint8_t> out;
  out.reserve((padded.size() / 4) * 3);
  auto val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  for (std::size_t i = 0; i < padded.size(); i += 4) {
    const int a = val(padded[i]);
    const int b = val(padded[i + 1]);
    const int c = padded[i + 2] == '=' ? 0 : val(padded[i + 2]);
    const int d = padded[i + 3] == '=' ? 0 : val(padded[i + 3]);
    const std::uint32_t triple = (static_cast<std::uint32_t>(a) << 18) |
                                 (static_cast<std::uint32_t>(b) << 12) |
                                 (static_cast<std::uint32_t>(c) << 6) |
                                 static_cast<std::uint32_t>(d);
    out.push_back(static_cast<std::uint8_t>((triple >> 16) & 0xFF));
    if (padded[i + 2] != '=') {
      out.push_back(static_cast<std::uint8_t>((triple >> 8) & 0xFF));
    }
    if (padded[i + 3] != '=') {
      out.push_back(static_cast<std::uint8_t>(triple & 0xFF));
    }
  }
  return out;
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
// Socket-Free Unit Tests (DeribitMapperTest)
// =============================================================================

TEST(DeribitMapperTest, SigningKeyLoadingAndAuthRequestVerification) {
  std::string err;
  auto key_hex = load_deribit_signing_key(kTestSeedHex, &err);
  ASSERT_TRUE(key_hex.has_value()) << err;
  EXPECT_TRUE(key_hex->has_private_key());

  // Same 32-byte seed encoded in standard Base64 ("nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=")
  const std::string b64_seed = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=";
  auto key_b64 = load_deribit_signing_key(b64_seed, &err);
  ASSERT_TRUE(key_b64.has_value()) << err;
  EXPECT_EQ(key_b64->raw_public_32(), key_hex->raw_public_32());

  // Invalid key specs fail cleanly
  EXPECT_FALSE(load_deribit_signing_key("", &err).has_value());
  EXPECT_FALSE(load_deribit_signing_key("not-a-valid-key", &err).has_value());

  const std::string nonce = generate_deribit_nonce();
  EXPECT_EQ(nonce.size(), 32u);
  EXPECT_NE(nonce, generate_deribit_nonce());

  const std::int64_t ts_ms = 1733800000123LL;
  const std::string auth_json = build_deribit_auth_request_json(
      7, "client-abc", *key_hex, ts_ms, nonce, "");

  MockRpcReq req{};
  ASSERT_FALSE(bool(glz::read_json(req, auth_json)));
  EXPECT_EQ(req.jsonrpc, "2.0");
  EXPECT_EQ(req.id, 7);
  EXPECT_EQ(req.method, "public/auth");
  EXPECT_EQ(req.params["grant_type"].get<std::string>(), "client_signature");
  EXPECT_EQ(req.params["client_id"].get<std::string>(), "client-abc");
  EXPECT_EQ(static_cast<std::int64_t>(req.params["timestamp"].get<double>()), ts_ms);
  EXPECT_EQ(req.params["nonce"].get<std::string>(), nonce);
  EXPECT_EQ(req.params["data"].get<std::string>(), "");

  const std::string sig_b64url = req.params["signature"].get<std::string>();
  EXPECT_EQ(sig_b64url.find('='), std::string::npos);
  const auto sig_bytes = base64url_decode(sig_b64url);
  ASSERT_EQ(sig_bytes.size(), 64u);

  const std::string canonical = std::to_string(ts_ms) + "\n" + nonce + "\n";
  EXPECT_TRUE(key_hex->verify(
      std::span<const std::uint8_t>(
          reinterpret_cast<const std::uint8_t*>(canonical.data()),
          canonical.size()),
      sig_bytes));
}

TEST(DeribitMapperTest, DecimalTokenParsingHandlesNumbersStringsAndScientific) {
  EXPECT_EQ(parse_deribit_decimal_token("100"), Decimal::parse("100"));
  EXPECT_EQ(parse_deribit_decimal_token("60000.5"), Decimal::parse("60000.5"));
  EXPECT_EQ(parse_deribit_decimal_token("\"0.00012345\""),
            Decimal::parse("0.00012345"));
  EXPECT_EQ(parse_deribit_decimal_token("1e-5"), Decimal::parse("0.00001"));
  EXPECT_EQ(parse_deribit_decimal_token("-2.5E-4"), Decimal::parse("-0.00025"));
  EXPECT_EQ(parse_deribit_decimal_token("1.25e2"), Decimal::parse("125"));
  EXPECT_EQ(parse_deribit_decimal_token("0e-8"), Decimal::zero());
  EXPECT_FALSE(parse_deribit_decimal_token("\"market_price\"").has_value());
  EXPECT_FALSE(parse_deribit_decimal_token("null").has_value());
  EXPECT_FALSE(parse_deribit_decimal_token("").has_value());
}

TEST(DeribitMapperTest, EncodeSendOrderRpcLimitAndMarket) {
  SendOrderCmd limit_buy;
  limit_buy.client_order_id = "cid-limit-1";
  limit_buy.venue = Venue::DERIBIT;
  limit_buy.symbol = "BTC-PERPETUAL";
  limit_buy.side = Side::BUY;
  limit_buy.type = OrderType::LIMIT;
  limit_buy.price = Decimal::parse("60000.5");
  limit_buy.quantity = *Decimal::parse("100");
  limit_buy.tif = TimeInForce::GTC;

  std::string method;
  std::string path;
  std::string body;
  std::string err;
  ASSERT_TRUE(encode_send_order_rpc(11, limit_buy, method, path, body, &err))
      << err;
  EXPECT_EQ(method, "private/buy");
  EXPECT_EQ(path, "/api/v2/private/buy");

  MockRpcReq req{};
  ASSERT_FALSE(bool(glz::read_json(req, body)));
  EXPECT_EQ(req.id, 11);
  EXPECT_EQ(req.method, "private/buy");
  EXPECT_EQ(req.params["instrument_name"].get<std::string>(), "BTC-PERPETUAL");
  EXPECT_DOUBLE_EQ(req.params["amount"].get<double>(), 100.0);
  EXPECT_EQ(req.params["type"].get<std::string>(), "limit");
  EXPECT_DOUBLE_EQ(req.params["price"].get<double>(), 60000.5);
  EXPECT_EQ(req.params["label"].get<std::string>(), "cid-limit-1");
  EXPECT_EQ(req.params["time_in_force"].get<std::string>(),
            "good_til_cancelled");

  // Market sell with default GTC maps cleanly to immediate_or_cancel and omits price.
  SendOrderCmd market_sell;
  market_sell.client_order_id = "cid-mkt-2";
  market_sell.venue = Venue::DERIBIT;
  market_sell.symbol = "BTC-PERPETUAL";
  market_sell.side = Side::SELL;
  market_sell.type = OrderType::MARKET;
  market_sell.quantity = *Decimal::parse("50");
  market_sell.tif = TimeInForce::GTC;

  ASSERT_TRUE(encode_send_order_rpc(12, market_sell, method, path, body, &err))
      << err;
  EXPECT_EQ(method, "private/sell");
  EXPECT_EQ(path, "/api/v2/private/sell");
  MockRpcReq mreq{};
  ASSERT_FALSE(bool(glz::read_json(mreq, body)));
  EXPECT_EQ(mreq.params["type"].get<std::string>(), "market");
  EXPECT_FALSE(mreq.params.contains("price"));
  EXPECT_EQ(mreq.params["time_in_force"].get<std::string>(),
            "immediate_or_cancel");
  EXPECT_EQ(map_deribit_tif(TimeInForce::FOK, OrderType::LIMIT), "fill_or_kill");
  EXPECT_EQ(map_deribit_tif(TimeInForce::IOC, OrderType::LIMIT),
            "immediate_or_cancel");

  // Validation failures: >64 char label, missing limit price, non-positive qty
  SendOrderCmd bad = limit_buy;
  bad.client_order_id = std::string(65, 'x');
  EXPECT_FALSE(encode_send_order_rpc(13, bad, method, path, body, &err));

  bad = limit_buy;
  bad.price.reset();
  EXPECT_FALSE(encode_send_order_rpc(14, bad, method, path, body, &err));

  bad = limit_buy;
  bad.quantity = Decimal::zero();
  EXPECT_FALSE(encode_send_order_rpc(15, bad, method, path, body, &err));
}

TEST(DeribitMapperTest, EncodeModifyCancelAndQueryRpcs) {
  ModifyOrderCmd mod;
  mod.client_order_id = "cid-1";
  mod.venue = Venue::DERIBIT;
  mod.symbol = "BTC-PERPETUAL";
  mod.exchange_order_id = "ETH-12345";
  mod.new_price = Decimal::parse("61000");
  mod.remaining_quantity = *Decimal::parse("20");

  std::string path;
  std::string body;
  std::string err;
  ASSERT_TRUE(encode_modify_order_rpc(21, mod, path, body, &err)) << err;
  EXPECT_EQ(path, "/api/v2/private/edit");
  MockRpcReq mod_req{};
  ASSERT_FALSE(bool(glz::read_json(mod_req, body)));
  EXPECT_EQ(mod_req.method, "private/edit");
  EXPECT_EQ(mod_req.params["order_id"].get<std::string>(), "ETH-12345");
  EXPECT_DOUBLE_EQ(mod_req.params["amount"].get<double>(), 20.0);
  EXPECT_DOUBLE_EQ(mod_req.params["price"].get<double>(), 61000.0);

  // Missing exchange_order_id rejected
  ModifyOrderCmd bad_mod = mod;
  bad_mod.exchange_order_id.clear();
  EXPECT_FALSE(encode_modify_order_rpc(22, bad_mod, path, body, &err));

  // Cancel by exchange_order_id -> private/cancel
  CancelOrderCmd cancel_id;
  cancel_id.client_order_id = "cid-2";
  cancel_id.venue = Venue::DERIBIT;
  cancel_id.symbol = "BTC-PERPETUAL";
  cancel_id.exchange_order_id = "2948123";
  std::string method;
  bool is_by_label = true;
  ASSERT_TRUE(encode_cancel_order_rpc(
      23, cancel_id, method, path, body, is_by_label, &err))
      << err;
  EXPECT_FALSE(is_by_label);
  EXPECT_EQ(method, "private/cancel");
  EXPECT_EQ(path, "/api/v2/private/cancel");

  // Cancel NEW fallback (empty exchange_order_id) -> private/cancel_by_label
  CancelOrderCmd cancel_lbl;
  cancel_lbl.client_order_id = "cid-new-only";
  cancel_lbl.venue = Venue::DERIBIT;
  cancel_lbl.symbol = "BTC-PERPETUAL";
  ASSERT_TRUE(encode_cancel_order_rpc(
      24, cancel_lbl, method, path, body, is_by_label, &err))
      << err;
  EXPECT_TRUE(is_by_label);
  EXPECT_EQ(method, "private/cancel_by_label");
  EXPECT_EQ(path, "/api/v2/private/cancel_by_label");
  MockRpcReq creq{};
  ASSERT_FALSE(bool(glz::read_json(creq, body)));
  EXPECT_EQ(creq.params["label"].get<std::string>(), "cid-new-only");

  // Query open orders with and without symbol
  QueryOpenOrdersCmd q_all;
  encode_query_open_orders_rpc(25, q_all, path, body);
  EXPECT_EQ(path, "/api/v2/private/get_open_orders");

  QueryOpenOrdersCmd q_sym;
  q_sym.symbol = "BTC-PERPETUAL";
  encode_query_open_orders_rpc(26, q_sym, path, body);
  EXPECT_EQ(path, "/api/v2/private/get_open_orders_by_instrument");

  // Query order status by order_id vs label
  QueryOrderStatusCmd qs;
  qs.client_order_id = "cid-q";
  qs.symbol = "BTC-PERPETUAL";
  ASSERT_TRUE(
      encode_query_order_status_rpc(27, qs, path, body, is_by_label, &err))
      << err;
  EXPECT_TRUE(is_by_label);
  EXPECT_EQ(path, "/api/v2/private/get_order_state_by_label");
  MockRpcReq qreq{};
  ASSERT_FALSE(bool(glz::read_json(qreq, body)));
  EXPECT_EQ(qreq.params["label"].get<std::string>(), "cid-q");
  EXPECT_EQ(qreq.params["currency"].get<std::string>(), "BTC");

  qs.exchange_order_id = "DB-999";
  ASSERT_TRUE(
      encode_query_order_status_rpc(28, qs, path, body, is_by_label, &err))
      << err;
  EXPECT_FALSE(is_by_label);
  EXPECT_EQ(path, "/api/v2/private/get_order_state");
}

TEST(DeribitMapperTest, OrderStatusMappingAndExecKeyDeterminism) {
  EXPECT_EQ(map_deribit_order_status("open", *Decimal::parse("100"), Decimal::zero()),
            OrderStatus::LIVE);
  EXPECT_EQ(map_deribit_order_status("open", *Decimal::parse("100"), *Decimal::parse("40")),
            OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(map_deribit_order_status("filled", *Decimal::parse("100"), *Decimal::parse("100")),
            OrderStatus::FILLED);
  EXPECT_EQ(map_deribit_order_status("cancelled", *Decimal::parse("100"), Decimal::zero()),
            OrderStatus::CANCELED);
  EXPECT_EQ(map_deribit_order_status("rejected", *Decimal::parse("100"), Decimal::zero()),
            OrderStatus::REJECTED);
  EXPECT_EQ(map_deribit_order_status("untriggered", *Decimal::parse("100"), Decimal::zero()),
            OrderStatus::LIVE);

  const std::string order_json = R"({
    "order_id": "2948123001",
    "label": "cid-det-1",
    "instrument_name": "BTC-PERPETUAL",
    "direction": "buy",
    "order_type": "limit",
    "order_state": "open",
    "price": 60500.0,
    "amount": 100.0,
    "filled_amount": 40.0,
    "average_price": 60450.0,
    "creation_timestamp": 1733800000100,
    "last_update_timestamp": 1733800000250
  })";

  NormalizedEvent ev_ack{};
  NormalizedEvent ev_ws{};
  std::string err;
  // Different recv_ts_ms and EventSource must produce the EXACT same exec_key!
  ASSERT_TRUE(normalize_deribit_order_json(
      order_json, EventSource::EXCHANGE_ACK, 111111, ev_ack, "", {}, &err))
      << err;
  ASSERT_TRUE(normalize_deribit_order_json(
      order_json, EventSource::EXCHANGE_WS, 999999, ev_ws, "", {}, &err))
      << err;

  EXPECT_EQ(ev_ack.status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(ev_ack.exchange_order_id, "2948123001");
  EXPECT_EQ(ev_ack.client_order_id, "cid-det-1");
  EXPECT_EQ(ev_ack.symbol, "BTC-PERPETUAL");
  EXPECT_EQ(ev_ack.price, *Decimal::parse("60500"));
  EXPECT_EQ(ev_ack.quantity, *Decimal::parse("100"));
  EXPECT_EQ(ev_ack.leg_cum_filled_qty, *Decimal::parse("40"));
  EXPECT_EQ(ev_ack.leg_cum_filled_quote,
            *Decimal::parse("40") * *Decimal::parse("60450"));
  EXPECT_EQ(ev_ack.exchange_ts_ms, 1733800000250LL);
  EXPECT_NE(ev_ack.exec_key, 0u);
  EXPECT_EQ(ev_ack.exec_key, ev_ws.exec_key);
  EXPECT_EQ(ev_ack.exec_key_str, ev_ws.exec_key_str);

  // Distinct price edit with filled_amount=0 must produce a distinct exec_key.
  const std::string k1 = compute_deribit_order_exec_key_str(
      "2948123001", "open", "0", 1733800000300LL, "60500", "100");
  const std::string k2 = compute_deribit_order_exec_key_str(
      "2948123001", "open", "0", 1733800000400LL, "60600", "100");
  EXPECT_NE(k1, k2);
  EXPECT_NE(hash_exec_key_64(k1), hash_exec_key_64(k2));

  // Feeding both REST ACK and WS push into OMS state_machine deduplicates cleanly!
  abex::oms::ManagedOrder managed;
  managed.record.client_order_id = "cid-det-1";
  managed.record.venue = Venue::DERIBIT;
  managed.record.symbol = "BTC-PERPETUAL";
  managed.record.quantity = *Decimal::parse("100");
  managed.record.price = *Decimal::parse("60500");

  const auto r1 = abex::oms::apply_event(managed, ev_ack);
  EXPECT_TRUE(r1.applied);
  EXPECT_EQ(managed.record.status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(managed.record.filled_quantity(), *Decimal::parse("40"));

  const auto r2 = abex::oms::apply_event(managed, ev_ws);
  EXPECT_FALSE(r2.applied);
  EXPECT_TRUE(r2.ignored_duplicate);
  EXPECT_EQ(managed.record.filled_quantity(), *Decimal::parse("40"));
}

TEST(DeribitMapperTest, WsNotificationNormalizationOrdersTradesAndHeartbeat) {
  const std::string orders_ws = R"({
    "jsonrpc": "2.0",
    "method": "subscription",
    "params": {
      "channel": "user.orders.any.any.raw",
      "data": {
        "order_id": "DB-ORD-77",
        "label": "cid-ws-77",
        "instrument_name": "BTC-PERPETUAL",
        "direction": "sell",
        "order_type": "market",
        "order_state": "filled",
        "price": "market_price",
        "amount": 30,
        "filled_amount": 30,
        "average_price": 61200.5,
        "last_update_timestamp": 1733800001000
      }
    }
  })";

  const auto parsed_ord = parse_deribit_ws_message(orders_ws, 555);
  EXPECT_EQ(parsed_ord.kind, DeribitWsMsgKind::SUBSCRIPTION_ORDERS);
  ASSERT_EQ(parsed_ord.orders.size(), 1u);
  EXPECT_EQ(parsed_ord.orders[0].status, OrderStatus::FILLED);
  EXPECT_EQ(parsed_ord.orders[0].client_order_id, "cid-ws-77");
  EXPECT_EQ(parsed_ord.orders[0].exchange_order_id, "DB-ORD-77");
  EXPECT_EQ(parsed_ord.orders[0].leg_cum_filled_qty, *Decimal::parse("30"));
  EXPECT_EQ(parsed_ord.orders[0].leg_cum_filled_quote,
            *Decimal::parse("30") * *Decimal::parse("61200.5"));

  const std::string trades_ws = R"({
    "jsonrpc": "2.0",
    "method": "subscription",
    "params": {
      "channel": "user.trades.any.any.raw",
      "data": [
        {
          "trade_id": "TRD-9001",
          "order_id": "DB-ORD-77",
          "label": "cid-ws-77",
          "instrument_name": "BTC-PERPETUAL",
          "direction": "sell",
          "price": 61200.5,
          "amount": 30,
          "fee": 0.00001234,
          "fee_currency": "BTC",
          "timestamp": 1733800001000
        }
      ]
    }
  })";

  const auto parsed_trd = parse_deribit_ws_message(trades_ws, 556);
  EXPECT_EQ(parsed_trd.kind, DeribitWsMsgKind::SUBSCRIPTION_TRADES);
  ASSERT_EQ(parsed_trd.trades.size(), 1u);
  EXPECT_EQ(parsed_trd.trades[0].trade_id, "TRD-9001");
  EXPECT_EQ(parsed_trd.trades[0].exchange_order_id, "DB-ORD-77");
  EXPECT_EQ(parsed_trd.trades[0].client_order_id, "cid-ws-77");
  EXPECT_EQ(parsed_trd.trades[0].side, Side::SELL);
  EXPECT_EQ(parsed_trd.trades[0].price, *Decimal::parse("61200.5"));
  EXPECT_EQ(parsed_trd.trades[0].quantity, *Decimal::parse("30"));
  EXPECT_EQ(parsed_trd.trades[0].fee, *Decimal::parse("0.00001234"));
  EXPECT_EQ(parsed_trd.trades[0].fee_currency, "BTC");

  const std::string hb_req = R"({
    "jsonrpc": "2.0",
    "method": "heartbeat",
    "params": {"type": "test_request"}
  })";
  const auto parsed_hb = parse_deribit_ws_message(hb_req, 557);
  EXPECT_EQ(parsed_hb.kind, DeribitWsMsgKind::HEARTBEAT_TEST_REQUEST);
}

TEST(DeribitMapperTest, NativeErrorMappingCoversAllCatalogCodes) {
  EXPECT_EQ(map_deribit_error(10002, "authorization_required"),
            ErrorCode::VENUE_NOT_READY);
  EXPECT_EQ(map_deribit_error(13004, "invalid_credentials"),
            ErrorCode::VENUE_NOT_READY);
  EXPECT_EQ(map_deribit_error(13009, "unauthorized"),
            ErrorCode::VENUE_NOT_READY);
  EXPECT_EQ(map_deribit_error(10004, "order_not_found"),
            ErrorCode::ORDER_NOT_FOUND);
  EXPECT_EQ(map_deribit_error(11044, "not_open_order"),
            ErrorCode::ORDER_NOT_FOUND);
  EXPECT_EQ(map_deribit_error(10009, "not_enough_funds"),
            ErrorCode::EXCHANGE_REJECTED);
  EXPECT_EQ(map_deribit_error(10028, "too_many_requests"),
            ErrorCode::RATE_LIMIT_EXCEEDED);
  EXPECT_EQ(map_deribit_error(10040, "retry_invalid"),
            ErrorCode::INVALID_ORDER_STATE);
  EXPECT_EQ(map_deribit_error(11050, "bad_request"),
            ErrorCode::VALIDATION_ERROR);
  EXPECT_EQ(map_deribit_error(11050, "price_too_high"),
            ErrorCode::EXCHANGE_REJECTED);
  EXPECT_EQ(map_deribit_error(99999, "unknown_error"),
            ErrorCode::EXCHANGE_REJECTED);
}

TEST(DeribitMapperTest, CliArgumentParser) {
  DeribitAppOptions opts{};
  bool help = false;
  std::string err;

  const char* argv_ok[] = {
      "abex_oe_deribit",
      "--config", "config/gateway.json",
      "--credentials", "config/credentials.example.json",
      "--listen-port", "9202",
      "--instance-id", "oe-db-2",
      "--shm-log", "/abex_log_test",
  };
  ASSERT_TRUE(parse_deribit_args(
      static_cast<int>(std::size(argv_ok)),
      const_cast<char**>(argv_ok),
      opts, help, &err))
      << err;
  EXPECT_FALSE(help);
  EXPECT_EQ(opts.config_path, "config/gateway.json");
  EXPECT_EQ(opts.credentials_path, "config/credentials.example.json");
  EXPECT_EQ(opts.listen_port, 9202);
  EXPECT_EQ(opts.instance_id, "oe-db-2");
  EXPECT_EQ(opts.shm_log_target, "/abex_log_test");

  const char* argv_help[] = {"abex_oe_deribit", "--help"};
  ASSERT_TRUE(parse_deribit_args(2, const_cast<char**>(argv_help), opts, help, &err));
  EXPECT_TRUE(help);

  const char* argv_bad[] = {"abex_oe_deribit", "--listen-port", "0"};
  EXPECT_FALSE(parse_deribit_args(3, const_cast<char**>(argv_bad), opts, help, &err));

  const char* argv_unknown[] = {"abex_oe_deribit", "--bogus"};
  EXPECT_FALSE(parse_deribit_args(2, const_cast<char**>(argv_unknown), opts, help, &err));
}

// =============================================================================
// Loopback Integration Tests (DeribitOeLoopbackTest)
// =============================================================================

class MockDeribitExchange {
 public:
  explicit MockDeribitExchange(abex::net::Reactor& reactor)
      : http_server_(reactor, HttpServerConfig{.bind_host = "127.0.0.1", .port = 0}),
        ws_server_(reactor, WsServerConfig{.bind_host = "127.0.0.1", .port = 0}) {
    setup_routes();
  }

  bool start(std::string* err = nullptr) {
    if (!http_server_.start(err)) return false;
    if (!ws_server_.start(err)) return false;
    return true;
  }

  void stop() {
    ws_server_.stop();
    http_server_.stop();
  }

  std::uint16_t http_port() const { return http_server_.port(); }
  std::uint16_t ws_port() const { return ws_server_.port(); }

  void set_http_handler(std::string path,
                        std::function<HttpResponse(const HttpRequest&, const MockRpcReq&)> fn) {
    std::lock_guard<std::mutex> lock(mu_);
    custom_handlers_[std::move(path)] = std::move(fn);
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

  std::vector<std::string> ws_methods() const {
    std::lock_guard<std::mutex> lock(mu_);
    return ws_methods_;
  }

  std::vector<std::string> http_paths() const {
    std::lock_guard<std::mutex> lock(mu_);
    return http_paths_;
  }

  std::vector<std::string> auth_headers() const {
    std::lock_guard<std::mutex> lock(mu_);
    return auth_headers_;
  }

  std::int64_t server_time_ms{1733800005000LL};

 private:
  void setup_routes() {
    http_server_.get("/api/v2/public/get_time",
                     [this](const HttpRequest&, HttpRespondFn respond) {
                       respond(HttpResponse::json(
                           200,
                           R"({"jsonrpc":"2.0","result":)" +
                               std::to_string(server_time_ms) + "}"));
                     });

    http_server_.set_fallback_handler(
        [this](const HttpRequest& req, HttpRespondFn respond) {
          {
            std::lock_guard<std::mutex> lock(mu_);
            http_paths_.push_back(req.path);
            if (const auto auth = req.header("Authorization"); auth.has_value()) {
              auth_headers_.emplace_back(*auth);
            }
          }

          MockRpcReq rpc{};
          const auto ec = glz::read_json(rpc, req.body);
          if (ec) {
            respond(HttpResponse::json(400, R"({"error":{"code":11050,"message":"bad_request"}})"));
            return;
          }

          std::function<HttpResponse(const HttpRequest&, const MockRpcReq&)> custom;
          {
            std::lock_guard<std::mutex> lock(mu_);
            auto it = custom_handlers_.find(req.path);
            if (it != custom_handlers_.end()) {
              custom = it->second;
            }
          }
          if (custom) {
            respond(custom(req, rpc));
            return;
          }

          if (req.path == "/api/v2/public/auth") {
            const int tok_n = ++auth_counter_;
            respond(HttpResponse::json(
                200,
                R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                    R"(,"result":{"access_token":"tok-)" + std::to_string(tok_n) +
                    R"(","expires_in":900,"refresh_token":"ref-1","token_type":"bearer"}})"));
            return;
          }

          respond(HttpResponse::json(
              200,
              R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                  R"(,"error":{"code":11050,"message":"unhandled_mock_path"}})"));
        });

    ws_server_.set_on_connect(
        [this](const std::shared_ptr<WsServerSession>& sess,
               const abex::net::WsUpgradeRequest&) {
          std::lock_guard<std::mutex> lock(mu_);
          ws_session_ = sess;
        });

    ws_server_.set_on_message(
        [this](std::shared_ptr<WsServerSession> sess, std::uint8_t, std::string_view payload) {
          MockRpcReq rpc{};
          if (glz::read_json(rpc, payload)) {
            return;
          }
          {
            std::lock_guard<std::mutex> lock(mu_);
            ws_methods_.push_back(rpc.method);
          }

          if (rpc.method == "public/auth") {
            sess->send_text(
                R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                R"(,"result":{"access_token":"ws-tok-1","expires_in":900,"refresh_token":"ws-ref-1","token_type":"bearer"}})");
          } else if (rpc.method == "public/set_heartbeat") {
            sess->send_text(R"({"jsonrpc":"2.0","id":)" +
                            std::to_string(rpc.id) + R"(,"result":"ok"})");
          } else if (rpc.method == "private/subscribe") {
            sess->send_text(
                R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                R"(,"result":["user.orders.any.any.raw","user.trades.any.any.raw"]})");
          } else if (rpc.method == "public/test") {
            sess->send_text(R"({"jsonrpc":"2.0","id":)" +
                            std::to_string(rpc.id) +
                            R"(,"result":{"version":"1.2.26"}})");
          }
        });
  }

  mutable std::mutex mu_;
  HttpServer http_server_;
  WsServer ws_server_;
  std::shared_ptr<WsServerSession> ws_session_;
  std::atomic<int> auth_counter_{0};
  std::vector<std::string> ws_methods_;
  std::vector<std::string> http_paths_;
  std::vector<std::string> auth_headers_;
  std::unordered_map<std::string,
                     std::function<HttpResponse(const HttpRequest&, const MockRpcReq&)>>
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
          .venue = "DERIBIT",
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
  bool is_logged_in() const { return logged_in_.load(std::memory_order_acquire); }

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

TEST(DeribitOeLoopbackTest, FullStartupOrderLifecycleWsPushesAndRateLimits) {
  NetRuntime runtime;
  runtime.start();

  std::unique_ptr<MockDeribitExchange> mock;
  std::unique_ptr<OeServer> oe_server;
  std::unique_ptr<DeribitOe> deribit_oe;

  runtime.reactor().post([&]() {
    mock = std::make_unique<MockDeribitExchange>(runtime.reactor());
    ASSERT_TRUE(mock->start());

    oe_server = std::make_unique<OeServer>(
        runtime.reactor(),
        OeServerConfig{
            .bind_host = "127.0.0.1",
            .port = 0,
            .expected_venue = Venue::DERIBIT,
            .server_instance_id = "oe-deribit-test",
            .heartbeat_interval_ms = 200,
            .heartbeat_timeout_ms = 2000,
        });
    ASSERT_TRUE(oe_server->start());

    DeribitOeConfig cfg;
    cfg.rest_url = "http://127.0.0.1:" + std::to_string(mock->http_port());
    cfg.ws_url = "ws://127.0.0.1:" + std::to_string(mock->ws_port()) + "/ws/api/v2";
    cfg.client_id = "client-loopback";
    cfg.private_key = std::string(kTestSeedHex);
    cfg.wall_clock_ms = []() { return 1733800000000LL; };
    cfg.rate_limiter_config.matching_capacity = 10.0;
    cfg.rate_limiter_config.matching_cancel_reserve = 2.0;
    cfg.rate_limiter_config.initial_backoff_ms = 200;

    deribit_oe = std::make_unique<DeribitOe>(runtime.reactor(), std::move(cfg), oe_server.get());
    ASSERT_TRUE(deribit_oe->start());
  });

  ASSERT_TRUE(wait_until([&]() { return deribit_oe && deribit_oe->is_ready(); }));
  EXPECT_TRUE(deribit_oe->is_authenticated());
  EXPECT_TRUE(deribit_oe->is_ws_connected());
  EXPECT_EQ(deribit_oe->clock_offset_ms(), 5000LL);

  // Verify WS startup handshake order: public/auth -> public/set_heartbeat -> private/subscribe
  const auto methods = mock->ws_methods();
  ASSERT_GE(methods.size(), 3u);
  EXPECT_EQ(methods[0], "public/auth");
  EXPECT_EQ(methods[1], "public/set_heartbeat");
  EXPECT_EQ(methods[2], "private/subscribe");

  // Trigger WS server heartbeat test_request and verify automatic public/test reply
  runtime.reactor().post([&]() {
    mock->push_ws_json(
        R"({"jsonrpc":"2.0","method":"heartbeat","params":{"type":"test_request"}})");
  });
  ASSERT_TRUE(wait_until([&]() {
    const auto m = mock->ws_methods();
    return std::find(m.begin(), m.end(), "public/test") != m.end();
  }));

  // Connect SoupBinTCP gateway test client
  std::unique_ptr<SoupTestClient> gw_client;
  runtime.reactor().post([&]() {
    gw_client = std::make_unique<SoupTestClient>(runtime.reactor(), oe_server->port());
    gw_client->connect();
  });
  ASSERT_TRUE(wait_until([&]() { return gw_client && gw_client->is_logged_in(); }));

  // Configure mock REST handlers for buy, edit, cancel, cancel_by_label, queries
  mock->set_http_handler("/api/v2/private/buy",
                         [](const HttpRequest&, const MockRpcReq& rpc) {
                           return HttpResponse::json(
                               200,
                               R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                                   R"(,"result":{"order":{"order_id":"DB-100","label":"cid-100","instrument_name":"BTC-PERPETUAL","direction":"buy","order_type":"limit","order_state":"open","price":60000,"amount":100,"filled_amount":20,"average_price":59990,"last_update_timestamp":1733800010000},"trades":[{"trade_id":"T-100","order_id":"DB-100","label":"cid-100","instrument_name":"BTC-PERPETUAL","direction":"buy","price":59990,"amount":20,"fee":0.00001,"fee_currency":"BTC","timestamp":1733800010000}]}})");
                         });

  mock->set_http_handler("/api/v2/private/edit",
                         [](const HttpRequest&, const MockRpcReq& rpc) {
                           return HttpResponse::json(
                               200,
                               R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                                   R"(,"result":{"order":{"order_id":"DB-100","label":"cid-100","instrument_name":"BTC-PERPETUAL","direction":"buy","order_type":"limit","order_state":"open","price":60100,"amount":100,"filled_amount":20,"average_price":59990,"last_update_timestamp":1733800010500},"trades":[]}})");
                         });

  mock->set_http_handler("/api/v2/private/cancel_by_label",
                         [](const HttpRequest&, const MockRpcReq& rpc) {
                           return HttpResponse::json(
                               200,
                               R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                                   R"(,"result":1})");
                         });

  mock->set_http_handler("/api/v2/private/get_open_orders_by_instrument",
                         [](const HttpRequest&, const MockRpcReq& rpc) {
                           return HttpResponse::json(
                               200,
                               R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                                   R"(,"result":[{"order_id":"DB-100","label":"cid-100","instrument_name":"BTC-PERPETUAL","direction":"buy","order_type":"limit","order_state":"open","price":60100,"amount":100,"filled_amount":20,"average_price":59990,"last_update_timestamp":1733800010500}]})");
                         });

  mock->set_http_handler("/api/v2/private/get_order_state_by_label",
                         [](const HttpRequest&, const MockRpcReq& rpc) {
                           return HttpResponse::json(
                               200,
                               R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                                   R"(,"result":[]})");
                         });

  // 1. Send Order -> expect NormalizedEvent + TradeEvent
  runtime.reactor().post([&]() {
    SendOrderCmd cmd{
        .client_order_id = "cid-100",
        .venue = Venue::DERIBIT,
        .symbol = "BTC-PERPETUAL",
        .side = Side::BUY,
        .type = OrderType::LIMIT,
        .price = Decimal::parse("60000"),
        .quantity = *Decimal::parse("100"),
        .tif = TimeInForce::GTC,
    };
    gw_client->send_cmd(abex::oe::msg_kind::kSendOrder, "req-1", cmd);
  });

  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-1" && e.msg_kind == abex::oe::msg_kind::kTradeEvent) {
        return true;
      }
    }
    return false;
  }));

  // Verify Bearer token was attached to /api/v2/private/buy
  const auto auths = mock->auth_headers();
  ASSERT_FALSE(auths.empty());
  EXPECT_EQ(auths.back(), "Bearer tok-1");

  // 2. Modify Order -> FULL_SUCCESS
  runtime.reactor().post([&]() {
    ModifyOrderCmd cmd{
        .client_order_id = "cid-100",
        .venue = Venue::DERIBIT,
        .symbol = "BTC-PERPETUAL",
        .exchange_order_id = "DB-100",
        .new_price = Decimal::parse("60100"),
        .new_quantity = Decimal::parse("100"),
        .remaining_quantity = *Decimal::parse("80"),
    };
    gw_client->send_cmd(abex::oe::msg_kind::kModifyOrder, "req-2", cmd);
  });

  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-2" && e.msg_kind == abex::oe::msg_kind::kNormalizedEvent) {
        NormalizedEvent ev{};
        EXPECT_FALSE(bool(glz::read_json(ev, e.payload_json)));
        EXPECT_EQ(ev.modify_outcome, ModifyOutcome::FULL_SUCCESS);
        EXPECT_EQ(ev.exchange_order_id, "DB-100");
        EXPECT_EQ(ev.price, *Decimal::parse("60100"));
        return true;
      }
    }
    return false;
  }));

  // 3. Cancel NEW order fallback (empty exchange_order_id -> cancel_by_label)
  runtime.reactor().post([&]() {
    CancelOrderCmd cmd{
        .client_order_id = "cid-new-fallback",
        .venue = Venue::DERIBIT,
        .symbol = "BTC-PERPETUAL",
        .exchange_order_id = "",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kCancelOrder, "req-3", cmd);
  });

  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-3" && e.msg_kind == abex::oe::msg_kind::kNormalizedEvent) {
        NormalizedEvent ev{};
        EXPECT_FALSE(bool(glz::read_json(ev, e.payload_json)));
        EXPECT_EQ(ev.status, OrderStatus::CANCELED);
        EXPECT_EQ(ev.client_order_id, "cid-new-fallback");
        return true;
      }
    }
    return false;
  }));

  // 4. Query open orders -> NormalizedEvent (RECONCILE) + open_orders_snapshot
  runtime.reactor().post([&]() {
    QueryOpenOrdersCmd cmd{
        .venue = Venue::DERIBIT,
        .symbol = std::string("BTC-PERPETUAL"),
    };
    gw_client->send_cmd(abex::oe::msg_kind::kQueryOpenOrders, "req-4", cmd);
  });

  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-4" &&
          e.msg_kind == abex::oe::deribit::kMsgKindOpenOrdersSnapshot) {
        OpenOrdersSnapshot snap{};
        EXPECT_FALSE(bool(glz::read_json(snap, e.payload_json)));
        EXPECT_EQ(snap.count, 1u);
        return true;
      }
    }
    return false;
  }));

  // 5. Query order status by label returning [] -> ORDER_NOT_FOUND error_ack
  runtime.reactor().post([&]() {
    QueryOrderStatusCmd cmd{
        .client_order_id = "cid-missing",
        .venue = Venue::DERIBIT,
        .symbol = "BTC-PERPETUAL",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kQueryOrderStatus, "req-5", cmd);
  });

  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-5" && e.msg_kind == abex::oe::msg_kind::kErrorAck) {
        OeErrorAck ack{};
        EXPECT_FALSE(bool(glz::read_json(ack, e.payload_json)));
        EXPECT_EQ(ack.code, ErrorCode::ORDER_NOT_FOUND);
        return true;
      }
    }
    return false;
  }));

  // 6. Unsolicited WS user.orders + user.trades push broadcasts to GW session
  runtime.reactor().post([&]() {
    mock->push_ws_json(
        R"({"jsonrpc":"2.0","method":"subscription","params":{"channel":"user.orders.any.any.raw","data":{"order_id":"DB-100","label":"cid-100","instrument_name":"BTC-PERPETUAL","direction":"buy","order_type":"limit","order_state":"filled","price":60100,"amount":100,"filled_amount":100,"average_price":60080,"last_update_timestamp":1733800012000}}})");
    mock->push_ws_json(
        R"({"jsonrpc":"2.0","method":"subscription","params":{"channel":"user.trades.any.any.raw","data":[{"trade_id":"T-101","order_id":"DB-100","label":"cid-100","instrument_name":"BTC-PERPETUAL","direction":"buy","price":60102.5,"amount":80,"fee":0.00002,"fee_currency":"BTC","timestamp":1733800012000}]}})");
  });

  ASSERT_TRUE(wait_until([&]() {
    bool saw_filled = false;
    bool saw_trade = false;
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id.empty() && e.msg_kind == abex::oe::msg_kind::kNormalizedEvent) {
        NormalizedEvent ev{};
        if (!glz::read_json(ev, e.payload_json) && ev.status == OrderStatus::FILLED) {
          saw_filled = true;
        }
      }
      if (e.req_id.empty() && e.msg_kind == abex::oe::msg_kind::kTradeEvent) {
        TradeEvent trd{};
        if (!glz::read_json(trd, e.payload_json) && trd.trade_id == "T-101") {
          saw_trade = true;
        }
      }
    }
    return saw_filled && saw_trade;
  }));

  // 7. Cancel by exchange_order_id -> private/cancel
  mock->set_http_handler("/api/v2/private/cancel",
                         [](const HttpRequest&, const MockRpcReq& rpc) {
                           return HttpResponse::json(
                               200,
                               R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                                   R"(,"result":{"order_id":"DB-200","label":"cid-200","instrument_name":"BTC-PERPETUAL","direction":"buy","order_type":"limit","order_state":"cancelled","price":60000,"amount":50,"filled_amount":0,"average_price":0,"last_update_timestamp":1733800013000}})");
                         });
  runtime.reactor().post([&]() {
    CancelOrderCmd cmd{
        .client_order_id = "cid-200",
        .venue = Venue::DERIBIT,
        .symbol = "BTC-PERPETUAL",
        .exchange_order_id = "DB-200",
    };
    gw_client->send_cmd(abex::oe::msg_kind::kCancelOrder, "req-cancel-id", cmd);
  });
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-cancel-id" &&
          e.msg_kind == abex::oe::msg_kind::kNormalizedEvent) {
        NormalizedEvent ev{};
        EXPECT_FALSE(bool(glz::read_json(ev, e.payload_json)));
        EXPECT_EQ(ev.status, OrderStatus::CANCELED);
        EXPECT_EQ(ev.exchange_order_id, "DB-200");
        return true;
      }
    }
    return false;
  }));

  // 8. Modify rejection -> ModifyOutcome::REJECTED
  mock->set_http_handler("/api/v2/private/edit",
                         [](const HttpRequest&, const MockRpcReq& rpc) {
                           return HttpResponse::json(
                               200,
                               R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                                   R"(,"error":{"code":10040,"message":"order_already_closed"}})");
                         });
  runtime.reactor().post([&]() {
    ModifyOrderCmd cmd{
        .client_order_id = "cid-200",
        .venue = Venue::DERIBIT,
        .symbol = "BTC-PERPETUAL",
        .exchange_order_id = "DB-200",
        .new_price = Decimal::parse("60200"),
        .new_quantity = Decimal::parse("50"),
    };
    gw_client->send_cmd(abex::oe::msg_kind::kModifyOrder, "req-mod-rej", cmd);
  });
  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-mod-rej" &&
          e.msg_kind == abex::oe::msg_kind::kNormalizedEvent) {
        NormalizedEvent ev{};
        EXPECT_FALSE(bool(glz::read_json(ev, e.payload_json)));
        EXPECT_EQ(ev.modify_outcome, ModifyOutcome::REJECTED);
        EXPECT_EQ(ev.error_code, std::optional<ErrorCode>(ErrorCode::INVALID_ORDER_STATE));
        EXPECT_EQ(ev.venue_error_code, std::optional<std::string>("10040"));
        return true;
      }
    }
    return false;
  }));

  // 9. Re-auth on 10002 + single retry, then 10028 rate-limit cooldown
  std::atomic<int> sell_calls{0};
  mock->set_http_handler("/api/v2/private/sell",
                         [&](const HttpRequest&, const MockRpcReq& rpc) {
                           const int n = ++sell_calls;
                           if (n == 1) {
                             return HttpResponse::json(
                                 200,
                                 R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                                     R"(,"error":{"code":10002,"message":"authorization_required"}})");
                           }
                           return HttpResponse::json(
                               200,
                               R"({"jsonrpc":"2.0","id":)" + std::to_string(rpc.id) +
                                   R"(,"error":{"code":10028,"message":"too_many_requests"}})");
                         });

  runtime.reactor().post([&]() {
    SendOrderCmd cmd{
        .client_order_id = "cid-reauth-rl",
        .venue = Venue::DERIBIT,
        .symbol = "BTC-PERPETUAL",
        .side = Side::SELL,
        .type = OrderType::LIMIT,
        .price = Decimal::parse("62000"),
        .quantity = *Decimal::parse("10"),
        .tif = TimeInForce::GTC,
    };
    gw_client->send_cmd(abex::oe::msg_kind::kSendOrder, "req-6", cmd);
  });

  ASSERT_TRUE(wait_until([&]() {
    for (const auto& e : gw_client->envelopes()) {
      if (e.req_id == "req-6" && e.msg_kind == abex::oe::msg_kind::kErrorAck) {
        OeErrorAck ack{};
        EXPECT_FALSE(bool(glz::read_json(ack, e.payload_json)));
        EXPECT_EQ(ack.code, ErrorCode::RATE_LIMIT_EXCEEDED);
        EXPECT_EQ(ack.venue_error_code, std::optional<std::string>("10028"));
        return true;
      }
    }
    return false;
  }));
  EXPECT_GE(sell_calls.load(), 2);
  EXPECT_GE(deribit_oe->rate_limiter().consecutive_rate_limits(), 1u);

  // Clean teardown on reactor thread
  std::atomic<bool> torn_down{false};
  runtime.reactor().post([&]() {
    gw_client->close();
    gw_client.reset();
    deribit_oe->stop();
    deribit_oe.reset();
    oe_server->stop();
    oe_server.reset();
    mock->stop();
    mock.reset();
    torn_down.store(true, std::memory_order_release);
  });
  ASSERT_TRUE(wait_until([&]() { return torn_down.load(std::memory_order_acquire); }));
  runtime.stop();
}

}  // namespace
