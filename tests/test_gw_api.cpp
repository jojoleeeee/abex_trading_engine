#include <gtest/gtest.h>

#include "common/config/config_loader.h"
#include "common/decimal/fixed_decimal.h"
#include "common/errors/error_codes.h"
#include "common/models/commands.h"
#include "common/models/events.h"
#include "common/models/order.h"
#include "gateway/api/rest_api.h"
#include "gateway/api/ws_api.h"
#include "gateway/gateway_app.h"
#include "gateway/oms/order_manager.h"
#include "gateway/persistence/wal.h"
#include "gateway/router/oe_router.h"
#include "net/http_client.h"
#include "net/net_runtime.h"
#include "net/ws_client.h"
#include "order_entry/common/oe_server.h"

#include <glaze/glaze.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <future>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

using namespace std::chrono_literals;

using abex::CancelOrderCmd;
using abex::Decimal;
using abex::ErrorCode;
using abex::EventSource;
using abex::GatewayError;
using abex::ModifyOrderCmd;
using abex::ModifyOutcome;
using abex::NormalizedEvent;
using abex::OrderStatus;
using abex::OrderType;
using abex::OrderView;
using abex::SendOrderCmd;
using abex::Side;
using abex::TimeInForce;
using abex::TradeEvent;
using abex::Venue;
using abex::VenueHealthSnapshot;
using abex::api::ErrorResponse;
using abex::api::HealthResponse;
using abex::api::LiveOrdersResponse;
using abex::api::OrderCommandResponse;
using abex::api::ReloadRiskErrorResponse;
using abex::api::ReloadRiskResponse;
using abex::api::VenueHealthView;
using abex::api::WsCmdAckMessage;
using abex::api::WsOpKind;
using abex::api::WsOrderUpdateMessage;
using abex::api::WsPongMessage;
using abex::api::WsSnapshotMessage;
using abex::config::GatewayConfig;
using abex::config::OeEndpointConfig;
using abex::gateway::GatewayApp;
using abex::gateway::GatewayCliOptions;
using abex::gateway::parse_gateway_args;
using abex::net::HttpClient;
using abex::net::HttpClientConfig;
using abex::net::HttpClientRequest;
using abex::net::HttpClientResponse;
using abex::net::NetRuntime;
using abex::net::WsClient;
using abex::net::WsClientConfig;
using abex::oe::OeErrorAck;
using abex::oe::OeServer;
using abex::oe::OeServerConfig;
using abex::oms::CommandResult;
using abex::oms::OrderStatusQueryResult;
using abex::router::OeRouter;
using abex::router::OeRouterConfig;

Decimal D(const char* s) { return Decimal::parse(s).value(); }

class TempDirGuard {
 public:
  explicit TempDirGuard(std::string prefix) {
    dir_ = std::filesystem::temp_directory_path() /
           (prefix + "_" + std::to_string(::getpid()) + "_" +
            std::to_string(counter_.fetch_add(1, std::memory_order_relaxed)));
    std::error_code ec;
    std::filesystem::remove_all(dir_, ec);
    std::filesystem::create_directories(dir_, ec);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(dir_, ec);
  }
  [[nodiscard]] const std::filesystem::path& path() const noexcept {
    return dir_;
  }

 private:
  static inline std::atomic<std::uint64_t> counter_{1};
  std::filesystem::path dir_;
};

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

void write_text_file(const std::filesystem::path& p, const std::string& body) {
  std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
  ASSERT_TRUE(ofs.is_open());
  ofs.write(body.data(), static_cast<std::streamsize>(body.size()));
  ofs.flush();
  ASSERT_TRUE(ofs.good());
}

HttpClientResponse sync_http_request(HttpClient& client,
                                     HttpClientRequest req) {
  std::promise<HttpClientResponse> p;
  auto f = p.get_future();
  client.request(std::move(req), [&p](HttpClientResponse resp) {
    p.set_value(std::move(resp));
  });
  EXPECT_EQ(f.wait_for(4000ms), std::future_status::ready);
  return f.get();
}

OrderView make_sample_order_view() {
  OrderView ov;
  ov.clientOrderId = "cid-100";
  ov.exchangeOrderId = "EX-100";
  ov.venue = Venue::BINANCE;
  ov.symbol = "BTCUSDT";
  ov.side = Side::BUY;
  ov.type = OrderType::LIMIT;
  ov.price = "60000";
  ov.quantity = "0.01";
  ov.timeInForce = TimeInForce::GTC;
  ov.status = OrderStatus::LIVE;
  ov.filledQuantity = "0";
  ov.remainingQuantity = "0.01";
  ov.version = 2;
  ov.createdAt = "2026-12-11T00:00:00.000Z";
  ov.updatedAt = "2026-12-11T00:00:00.010Z";
  return ov;
}

}  // namespace

// =============================================================================
// 1. Pure Schema, Serialization, Validation & CLI Tests (Sandbox-Safe)
// =============================================================================

TEST(GwApiSchemaTest, ParseSendOrderValidLimitAndDefaultGtc) {
  const auto parsed = abex::api::parse_send_order_json(R"({
    "clientOrderId": "ord-1",
    "venue": "BINANCE",
    "symbol": "BTCUSDT",
    "side": "BUY",
    "type": "LIMIT",
    "price": "60000.50",
    "quantity": "0.002"
  })");
  ASSERT_TRUE(parsed.ok) << parsed.error_message;
  EXPECT_EQ(parsed.value.client_order_id, "ord-1");
  EXPECT_EQ(parsed.value.venue, Venue::BINANCE);
  EXPECT_EQ(parsed.value.symbol, "BTCUSDT");
  EXPECT_EQ(parsed.value.side, Side::BUY);
  EXPECT_EQ(parsed.value.type, OrderType::LIMIT);
  ASSERT_TRUE(parsed.value.price.has_value());
  EXPECT_EQ(*parsed.value.price, D("60000.50"));
  EXPECT_EQ(parsed.value.quantity, D("0.002"));
  EXPECT_EQ(parsed.value.tif, TimeInForce::GTC);
}

TEST(GwApiSchemaTest, ParseSendOrderMarketWithoutPrice) {
  const auto parsed = abex::api::parse_send_order_json(R"({
    "clientOrderId": "ord-2",
    "venue": "DERIBIT",
    "symbol": "BTC-PERPETUAL",
    "side": "SELL",
    "type": "MARKET",
    "price": null,
    "quantity": "100",
    "timeInForce": "IOC"
  })");
  ASSERT_TRUE(parsed.ok) << parsed.error_message;
  EXPECT_EQ(parsed.value.venue, Venue::DERIBIT);
  EXPECT_EQ(parsed.value.side, Side::SELL);
  EXPECT_EQ(parsed.value.type, OrderType::MARKET);
  EXPECT_FALSE(parsed.value.price.has_value());
  EXPECT_EQ(parsed.value.quantity, D("100"));
  EXPECT_EQ(parsed.value.tif, TimeInForce::IOC);
}

TEST(GwApiSchemaTest, ParseSendOrderRejectsInvalidFields) {
  EXPECT_FALSE(abex::api::parse_send_order_json("not-json").ok);

  const auto bad_venue = abex::api::parse_send_order_json(R"({
    "clientOrderId":"o1","venue":"KRAKEN","symbol":"BTCUSDT",
    "side":"BUY","type":"LIMIT","price":"100","quantity":"1"
  })");
  EXPECT_FALSE(bad_venue.ok);
  EXPECT_EQ(bad_venue.code, ErrorCode::VALIDATION_ERROR);

  const auto bad_side = abex::api::parse_send_order_json(R"({
    "clientOrderId":"o1","venue":"BINANCE","symbol":"BTCUSDT",
    "side":"LONG","type":"LIMIT","price":"100","quantity":"1"
  })");
  EXPECT_FALSE(bad_side.ok);

  const auto bad_type = abex::api::parse_send_order_json(R"({
    "clientOrderId":"o1","venue":"BINANCE","symbol":"BTCUSDT",
    "side":"BUY","type":"STOP","price":"100","quantity":"1"
  })");
  EXPECT_FALSE(bad_type.ok);

  const auto bad_tif = abex::api::parse_send_order_json(R"({
    "clientOrderId":"o1","venue":"BINANCE","symbol":"BTCUSDT",
    "side":"BUY","type":"LIMIT","price":"100","quantity":"1","timeInForce":"GTX"
  })");
  EXPECT_FALSE(bad_tif.ok);

  const auto bad_qty = abex::api::parse_send_order_json(R"({
    "clientOrderId":"o1","venue":"BINANCE","symbol":"BTCUSDT",
    "side":"BUY","type":"LIMIT","price":"100","quantity":"abc"
  })");
  EXPECT_FALSE(bad_qty.ok);

  const auto bad_price = abex::api::parse_send_order_json(R"({
    "clientOrderId":"o1","venue":"BINANCE","symbol":"BTCUSDT",
    "side":"BUY","type":"LIMIT","price":"not_num","quantity":"1"
  })");
  EXPECT_FALSE(bad_price.ok);
}

TEST(GwApiSchemaTest, ParseModifyAndCancelOrderValidAndInvalid) {
  const auto m_price = abex::api::parse_modify_order_json(
      R"({"clientOrderId":"c1","price":"61000"})");
  ASSERT_TRUE(m_price.ok);
  EXPECT_EQ(m_price.value.client_order_id, "c1");
  ASSERT_TRUE(m_price.value.new_price.has_value());
  EXPECT_EQ(*m_price.value.new_price, D("61000"));
  EXPECT_FALSE(m_price.value.new_quantity.has_value());

  const auto m_both = abex::api::parse_modify_order_json(
      R"({"clientOrderId":"c1","price":"61000","quantity":"0.5"})");
  ASSERT_TRUE(m_both.ok);
  ASSERT_TRUE(m_both.value.new_quantity.has_value());
  EXPECT_EQ(*m_both.value.new_quantity, D("0.5"));

  EXPECT_FALSE(abex::api::parse_modify_order_json(
                   R"({"clientOrderId":"c1","price":"bad"})")
                   .ok);
  EXPECT_FALSE(abex::api::parse_modify_order_json("{").ok);

  const auto c_ok =
      abex::api::parse_cancel_order_json(R"({"clientOrderId":"c1"})");
  ASSERT_TRUE(c_ok.ok);
  EXPECT_EQ(c_ok.value.client_order_id, "c1");
  EXPECT_FALSE(abex::api::parse_cancel_order_json("invalid").ok);
}

TEST(GwApiSchemaTest, CommandResultToHttpResponseMappings) {
  {
    CommandResult res;
    res.ok = true;
    res.code = ErrorCode::OK;
    res.idempotent_replay = true;
    res.order = make_sample_order_view();
    const auto http =
        abex::api::command_result_to_http_response(res, Venue::BINANCE);
    EXPECT_EQ(http.status_code, 200);
    OrderCommandResponse decoded;
    ASSERT_FALSE(bool(glz::read_json(decoded, http.body)));
    EXPECT_TRUE(decoded.idempotentReplay);
    EXPECT_EQ(decoded.order.clientOrderId, "cid-100");
  }

  {
    CommandResult res;
    res.ok = false;
    res.code = ErrorCode::EXCHANGE_ACK_TIMEOUT;
    res.message = "ACK timed out";
    res.order = make_sample_order_view();
    res.order->status = OrderStatus::NEW;
    const auto http =
        abex::api::command_result_to_http_response(res, Venue::BINANCE);
    EXPECT_EQ(http.status_code, 202);
    ErrorResponse decoded;
    ASSERT_FALSE(bool(glz::read_json(decoded, http.body)));
    EXPECT_EQ(decoded.error.code, ErrorCode::EXCHANGE_ACK_TIMEOUT);
    EXPECT_TRUE(decoded.error.retryable);
    ASSERT_TRUE(decoded.order.has_value());
    EXPECT_EQ(decoded.order->status, OrderStatus::NEW);
  }

  {
    CommandResult res;
    res.ok = false;
    res.code = ErrorCode::RISK_MAX_NOTIONAL;
    res.message = "Notional limit breached";
    res.order = make_sample_order_view();
    res.order->status = OrderStatus::REJECTED;
    const auto http =
        abex::api::command_result_to_http_response(res, Venue::BINANCE);
    EXPECT_EQ(http.status_code, 422);
    ErrorResponse decoded;
    ASSERT_FALSE(bool(glz::read_json(decoded, http.body)));
    EXPECT_EQ(decoded.error.code, ErrorCode::RISK_MAX_NOTIONAL);
    EXPECT_FALSE(decoded.error.retryable);
    EXPECT_EQ(decoded.error.venue.value_or(""), "BINANCE");
  }

  {
    CommandResult res;
    res.ok = false;
    res.code = ErrorCode::RATE_LIMIT_EXCEEDED;
    res.message = "Too many requests";
    res.venue_error_code = "10028";
    res.retry_after_ms = 1500;
    const auto http =
        abex::api::command_result_to_http_response(res, Venue::DERIBIT);
    EXPECT_EQ(http.status_code, 429);
    ErrorResponse decoded;
    ASSERT_FALSE(bool(glz::read_json(decoded, http.body)));
    EXPECT_TRUE(decoded.error.retryable);
    EXPECT_EQ(decoded.error.venueErrorCode.value_or(""), "10028");
    EXPECT_EQ(decoded.error.retryAfterMs.value_or(0), 1500);
  }

  {
    CommandResult res;
    res.ok = false;
    res.code = ErrorCode::CLIENT_ORDER_ID_CONFLICT;
    res.message = "conflict";
    EXPECT_EQ(abex::api::command_result_to_http_response(res).status_code, 409);

    res.code = ErrorCode::ORDER_NOT_FOUND;
    EXPECT_EQ(abex::api::command_result_to_http_response(res).status_code, 404);

    res.code = ErrorCode::VENUE_DISCONNECTED;
    EXPECT_EQ(abex::api::command_result_to_http_response(res).status_code, 503);
  }
}

TEST(GwApiSchemaTest, RestDtosGlazeRoundTrip) {
  HealthResponse hr;
  hr.ready = true;
  hr.status = "READY";
  hr.riskConfigVersion = 3;
  hr.venues.push_back(abex::api::to_venue_health_view(VenueHealthSnapshot{
      .venue = Venue::BINANCE,
      .oe_connected = true,
      .exchange_ws_connected = true,
      .authenticated = true,
      .ready = true,
      .clock_offset_ms = -12,
      .last_heartbeat_ms = 1765432100000LL,
      .active_oe_instance_id = 1,
      .rate_limit_used_pct = 25,
      .rate_limit_cooldown_until_ms = 0,
      .detail = "oe-binance-primary:PRIMARY",
  }));

  std::string json;
  ASSERT_FALSE(bool(glz::write_json(hr, json)));
  HealthResponse hr_out;
  ASSERT_FALSE(bool(glz::read_json(hr_out, json)));
  EXPECT_TRUE(hr_out.ready);
  EXPECT_EQ(hr_out.status, "READY");
  EXPECT_EQ(hr_out.riskConfigVersion, 3u);
  ASSERT_EQ(hr_out.venues.size(), 1u);
  EXPECT_EQ(hr_out.venues[0].clockOffsetMs, -12);

  ReloadRiskResponse rr{.status = "RELOADED", .riskConfigVersion = 4};
  json.clear();
  ASSERT_FALSE(bool(glz::write_json(rr, json)));
  ReloadRiskResponse rr_out;
  ASSERT_FALSE(bool(glz::read_json(rr_out, json)));
  EXPECT_EQ(rr_out.status, "RELOADED");
  EXPECT_EQ(rr_out.riskConfigVersion, 4u);
}

TEST(GwApiSchemaTest, ParseWsCommandSupportsOpParamsAndFlatSchemas) {
  // 1. ping via flat `type`
  {
    const auto p =
        abex::api::parse_ws_command_json(R"({"type":"ping","reqId":"p-1"})");
    ASSERT_TRUE(p.ok) << p.error_message;
    EXPECT_EQ(p.op, WsOpKind::Ping);
    EXPECT_EQ(p.req_id.value_or(""), "p-1");
  }

  // 2. send_order via DESIGN_API.md op + params
  {
    const auto p = abex::api::parse_ws_command_json(R"({
      "reqId": "r-101",
      "op": "send_order",
      "params": {
        "clientOrderId": "ws-ord-1",
        "venue": "BINANCE",
        "symbol": "BTCUSDT",
        "side": "BUY",
        "type": "LIMIT",
        "price": "60000",
        "quantity": "0.001",
        "timeInForce": "GTC"
      }
    })");
    ASSERT_TRUE(p.ok) << p.error_message;
    EXPECT_EQ(p.op, WsOpKind::SendOrder);
    EXPECT_EQ(p.req_id.value_or(""), "r-101");
    EXPECT_EQ(p.send_cmd.client_order_id, "ws-ord-1");
    EXPECT_EQ(p.send_cmd.venue, Venue::BINANCE);
    EXPECT_EQ(p.send_cmd.quantity, D("0.001"));
  }

  // 3. send_order flat with `type: "send_order"` + `orderType: "MARKET"`
  {
    const auto p = abex::api::parse_ws_command_json(R"({
      "reqId": "r-102",
      "type": "send_order",
      "clientOrderId": "ws-ord-2",
      "venue": "DERIBIT",
      "symbol": "BTC-PERPETUAL",
      "side": "SELL",
      "orderType": "MARKET",
      "quantity": "50"
    })");
    ASSERT_TRUE(p.ok) << p.error_message;
    EXPECT_EQ(p.op, WsOpKind::SendOrder);
    EXPECT_EQ(p.send_cmd.type, OrderType::MARKET);
    EXPECT_EQ(p.send_cmd.venue, Venue::DERIBIT);
  }

  // 4. modify_order, cancel_order, get_order, get_live_orders
  {
    const auto pm = abex::api::parse_ws_command_json(
        R"({"type":"modify_order","reqId":"m1","clientOrderId":"c1","price":"59000"})");
    ASSERT_TRUE(pm.ok);
    EXPECT_EQ(pm.op, WsOpKind::ModifyOrder);
    EXPECT_EQ(pm.modify_cmd.client_order_id, "c1");

    const auto pc = abex::api::parse_ws_command_json(
        R"({"op":"cancel_order","reqId":"c1","params":{"clientOrderId":"ord-9"}})");
    ASSERT_TRUE(pc.ok);
    EXPECT_EQ(pc.op, WsOpKind::CancelOrder);
    EXPECT_EQ(pc.cancel_cmd.client_order_id, "ord-9");

    const auto pg = abex::api::parse_ws_command_json(
        R"({"type":"get_order","reqId":"g1","clientOrderId":"ord-9"})");
    ASSERT_TRUE(pg.ok);
    EXPECT_EQ(pg.op, WsOpKind::GetOrder);
    EXPECT_EQ(pg.get_order_cid, "ord-9");

    const auto pl = abex::api::parse_ws_command_json(
        R"({"type":"get_live_orders","reqId":"l1","venue":"BINANCE","symbol":"BTCUSDT"})");
    ASSERT_TRUE(pl.ok);
    EXPECT_EQ(pl.op, WsOpKind::GetLiveOrders);
    EXPECT_EQ(pl.filter_venue, Venue::BINANCE);
    EXPECT_EQ(pl.filter_symbol.value_or(""), "BTCUSDT");
  }

  // 5. Invalid / unknown op
  {
    const auto bad =
        abex::api::parse_ws_command_json(R"({"type":"batch_send","reqId":"x"})");
    EXPECT_FALSE(bad.ok);
    EXPECT_EQ(bad.req_id.value_or(""), "x");
  }
}

TEST(GwApiSchemaTest, WsOutboundDtosGlazeSerialization) {
  WsPongMessage pong{.type = "PONG", .reqId = "p-1"};
  std::string json;
  ASSERT_FALSE(bool(glz::write_json(pong, json)));
  EXPECT_NE(json.find("\"PONG\""), std::string::npos);

  CommandResult res;
  res.ok = true;
  res.code = ErrorCode::OK;
  res.order = make_sample_order_view();
  const WsCmdAckMessage ack =
      abex::api::command_result_to_ws_ack(res, "r-1", Venue::BINANCE);
  json.clear();
  ASSERT_FALSE(bool(glz::write_json(ack, json)));
  WsCmdAckMessage ack_out;
  ASSERT_FALSE(bool(glz::read_json(ack_out, json)));
  EXPECT_EQ(ack_out.type, "CMD_ACK");
  EXPECT_TRUE(ack_out.ok);
  ASSERT_TRUE(ack_out.order.has_value());
  EXPECT_EQ(ack_out.order->clientOrderId, "cid-100");

  WsSnapshotMessage snap;
  snap.seq = 1;
  snap.ts = "2026-12-11T00:00:00.000Z";
  snap.orders.push_back(make_sample_order_view());
  json.clear();
  ASSERT_FALSE(bool(glz::write_json(snap, json)));
  EXPECT_NE(json.find("\"SNAPSHOT\""), std::string::npos);

  WsOrderUpdateMessage upd;
  upd.seq = 2;
  upd.ts = "2026-12-11T00:00:01.000Z";
  upd.order = make_sample_order_view();
  json.clear();
  ASSERT_FALSE(bool(glz::write_json(upd, json)));
  EXPECT_NE(json.find("\"ORDER_UPDATE\""), std::string::npos);
}

TEST(GwApiSchemaTest, CliArgParsingValidAndErrors) {
  char arg0[] = "abex_gw";
  char arg1[] = "--config";
  char arg2[] = "/tmp/gw.json";
  char arg3[] = "--risk-config";
  char arg4[] = "/tmp/risk.json";
  char arg5[] = "--http-port";
  char arg6[] = "18080";
  char arg7[] = "--ws-port";
  char arg8[] = "18081";
  char arg9[] = "--wal-path";
  char arg10[] = "/tmp/wal.jsonl";
  char arg11[] = "--wal-mode";
  char arg12[] = "SYNC_FSYNC";
  char arg13[] = "--shm-log";
  char arg14[] = "/abex_test_shm";
  char arg15[] = "--no-reconcile";
  char arg16[] = "--orphan-policy";
  char arg17[] = "LOG_AND_IGNORE";
  char* argv[] = {arg0,  arg1,  arg2,  arg3,  arg4,  arg5,
                  arg6,  arg7,  arg8,  arg9,  arg10, arg11,
                  arg12, arg13, arg14, arg15, arg16, arg17};

  GatewayCliOptions opts;
  bool help = false;
  std::string err;
  ASSERT_TRUE(parse_gateway_args(18, argv, opts, help, &err)) << err;
  EXPECT_FALSE(help);
  EXPECT_EQ(opts.config_path, "/tmp/gw.json");
  EXPECT_EQ(opts.risk_config_path.value(), "/tmp/risk.json");
  EXPECT_EQ(opts.http_port.value(), 18080);
  EXPECT_EQ(opts.ws_port.value(), 18081);
  EXPECT_EQ(opts.wal_path.value(), "/tmp/wal.jsonl");
  EXPECT_EQ(opts.wal_mode.value(), "SYNC_FSYNC");
  EXPECT_EQ(opts.shm_log.value(), "/abex_test_shm");
  EXPECT_TRUE(opts.no_reconcile);
  EXPECT_EQ(opts.orphan_policy, abex::reconciler::OrphanPolicy::LOG_AND_IGNORE);

  char bad_flag[] = "--unknown-flag";
  char* bad_argv[] = {arg0, bad_flag};
  EXPECT_FALSE(parse_gateway_args(2, bad_argv, opts, help, &err));

  char help_flag[] = "--help";
  char* help_argv[] = {arg0, help_flag};
  ASSERT_TRUE(parse_gateway_args(2, help_argv, opts, help, &err));
  EXPECT_TRUE(help);
}

// =============================================================================
// 2. Full Loopback Integration Tests (OeRouter, RestApi, WsApi, GatewayApp)
// =============================================================================

TEST(GwApiLoopbackTest, OeRouterLoginHealthAndHeartbeatFailover) {
  NetRuntime oe_rt;
  oe_rt.start();
  NetRuntime gw_rt;
  gw_rt.start();

  // Start Primary and Standby Binance OE servers
  std::unique_ptr<OeServer> primary;
  std::unique_ptr<OeServer> standby;

  std::mutex rx_mu;
  std::vector<std::string> primary_cmds;
  std::vector<std::string> standby_cmds;

  std::promise<void> oe_started;
  oe_rt.reactor().post([&]() {
    OeServerConfig p_cfg;
    p_cfg.port = 0;
    p_cfg.expected_venue = Venue::BINANCE;
    p_cfg.server_instance_id = "oe-bn-primary";
    p_cfg.heartbeat_interval_ms = 100;
    p_cfg.heartbeat_timeout_ms = 5000;
    primary = std::make_unique<OeServer>(oe_rt.reactor(), p_cfg);
    primary->set_command_handler(
        [&](std::uint64_t sid, const abex::protocol::WireEnvelope& env) {
          {
            std::lock_guard<std::mutex> lock(rx_mu);
            primary_cmds.push_back(env.req_id);
          }
          NormalizedEvent ev;
          ev.exec_key = 1001;
          ev.source = EventSource::EXCHANGE_ACK;
          ev.venue = Venue::BINANCE;
          ev.symbol = "BTCUSDT";
          ev.client_order_id = "c-1";
          ev.exchange_order_id = "EX-1";
          ev.status = OrderStatus::LIVE;
          ev.price = D("60000");
          ev.quantity = D("0.01");
          primary->send_event(sid, env.req_id, ev);
        });
    EXPECT_TRUE(primary->start());

    OeServerConfig s_cfg;
    s_cfg.port = 0;
    s_cfg.expected_venue = Venue::BINANCE;
    s_cfg.server_instance_id = "oe-bn-standby";
    s_cfg.heartbeat_interval_ms = 100;
    s_cfg.heartbeat_timeout_ms = 5000;
    standby = std::make_unique<OeServer>(oe_rt.reactor(), s_cfg);
    standby->set_command_handler(
        [&](std::uint64_t sid, const abex::protocol::WireEnvelope& env) {
          {
            std::lock_guard<std::mutex> lock(rx_mu);
            standby_cmds.push_back(env.req_id);
          }
          NormalizedEvent ev;
          ev.exec_key = 1002;
          ev.source = EventSource::EXCHANGE_ACK;
          ev.venue = Venue::BINANCE;
          ev.symbol = "BTCUSDT";
          ev.client_order_id = "c-2";
          ev.exchange_order_id = "EX-2";
          ev.status = OrderStatus::LIVE;
          ev.price = D("60000");
          ev.quantity = D("0.01");
          standby->send_event(sid, env.req_id, ev);
        });
    EXPECT_TRUE(standby->start());
    oe_started.set_value();
  });
  ASSERT_EQ(oe_started.get_future().wait_for(3000ms), std::future_status::ready);

  std::unique_ptr<OeRouter> router;
  std::promise<void> router_started;
  gw_rt.reactor().post([&]() {
    OeRouterConfig r_cfg;
    r_cfg.gateway_id = "gw-test";
    r_cfg.heartbeat_interval_ms = 80;
    r_cfg.heartbeat_timeout_ms = 300;
    r_cfg.ack_timeout_ms = 1000;
    r_cfg.binance_oes = {
        OeEndpointConfig{
            .instance_id = "oe-bn-primary",
            .host = "127.0.0.1",
            .port = primary->port(),
            .role = "PRIMARY",
        },
        OeEndpointConfig{
            .instance_id = "oe-bn-standby",
            .host = "127.0.0.1",
            .port = standby->port(),
            .role = "STANDBY",
        },
    };
    router = std::make_unique<OeRouter>(gw_rt.reactor(), r_cfg);
    router->start();
    router_started.set_value();
  });
  ASSERT_EQ(router_started.get_future().wait_for(3000ms),
            std::future_status::ready);

  ASSERT_TRUE(wait_until([&]() {
    return router->is_venue_connected(Venue::BINANCE) &&
           router->is_venue_ready(Venue::BINANCE) &&
           router->active_instance_id(Venue::BINANCE) == "oe-bn-primary";
  }));

  // Send order over Primary
  {
    std::promise<NormalizedEvent> ack_p;
    auto ack_f = ack_p.get_future();
    gw_rt.reactor().post([&]() {
      SendOrderCmd cmd{
          .client_order_id = "c-1",
          .venue = Venue::BINANCE,
          .symbol = "BTCUSDT",
          .side = Side::BUY,
          .type = OrderType::LIMIT,
          .price = D("60000"),
          .quantity = D("0.01"),
          .tif = TimeInForce::GTC,
      };
      const auto res = router->send_order(cmd, [&](const NormalizedEvent& ev) {
        ack_p.set_value(ev);
      });
      EXPECT_TRUE(res.dispatched);
    });
    ASSERT_EQ(ack_f.wait_for(3000ms), std::future_status::ready);
    EXPECT_EQ(ack_f.get().exchange_order_id, "EX-1");
  }

  // Stop Primary -> router must immediately fail over to Standby!
  oe_rt.reactor().post([&]() { primary->stop(); });
  ASSERT_TRUE(wait_until([&]() {
    return router->active_instance_id(Venue::BINANCE) == "oe-bn-standby" &&
           router->is_venue_connected(Venue::BINANCE) &&
           router->failover_count(Venue::BINANCE) >= 1;
  }));

  // Order routes cleanly over Standby
  {
    std::promise<NormalizedEvent> ack_p;
    auto ack_f = ack_p.get_future();
    gw_rt.reactor().post([&]() {
      SendOrderCmd cmd{
          .client_order_id = "c-2",
          .venue = Venue::BINANCE,
          .symbol = "BTCUSDT",
          .side = Side::BUY,
          .type = OrderType::LIMIT,
          .price = D("60000"),
          .quantity = D("0.01"),
          .tif = TimeInForce::GTC,
      };
      const auto res = router->send_order(cmd, [&](const NormalizedEvent& ev) {
        ack_p.set_value(ev);
      });
      EXPECT_TRUE(res.dispatched);
    });
    ASSERT_EQ(ack_f.wait_for(3000ms), std::future_status::ready);
    EXPECT_EQ(ack_f.get().exchange_order_id, "EX-2");
  }

  std::promise<void> cleaned;
  gw_rt.reactor().post([&]() {
    router->stop();
    router.reset();
    cleaned.set_value();
  });
  cleaned.get_future().wait();

  std::promise<void> oe_cleaned;
  oe_rt.reactor().post([&]() {
    standby->stop();
    primary.reset();
    standby.reset();
    oe_cleaned.set_value();
  });
  oe_cleaned.get_future().wait();
}

TEST(GwApiLoopbackTest, OeRouterCorrelationErrorAckTimeoutAndQueries) {
  NetRuntime oe_rt;
  oe_rt.start();
  NetRuntime gw_rt;
  gw_rt.start();

  std::unique_ptr<OeServer> oe;
  std::promise<void> oe_ready;
  oe_rt.reactor().post([&]() {
    OeServerConfig cfg;
    cfg.port = 0;
    cfg.expected_venue = Venue::DERIBIT;
    cfg.server_instance_id = "oe-db-1";
    oe = std::make_unique<OeServer>(oe_rt.reactor(), cfg);
    oe->set_command_handler(
        [&](std::uint64_t sid, const abex::protocol::WireEnvelope& env) {
          if (env.msg_kind == abex::oe::msg_kind::kSendOrder) {
            SendOrderCmd cmd;
            ASSERT_FALSE(bool(glz::read_json(cmd, env.payload_json)));
            if (cmd.client_order_id == "err-ord") {
              OeErrorAck ack{
                  .req_id = env.req_id,
                  .client_order_id = cmd.client_order_id,
                  .venue = Venue::DERIBIT,
                  .code = ErrorCode::EXCHANGE_REJECTED,
                  .message = "not_enough_funds",
                  .venue_error_code = "10009",
              };
              oe->send_error_ack(sid, env.req_id, ack);
            } else if (cmd.client_order_id == "timeout-ord") {
              // Deliberately never respond -> trigger ack_timeout_ms!
            }
          } else if (env.msg_kind == abex::oe::msg_kind::kModifyOrder) {
            ModifyOrderCmd cmd;
            ASSERT_FALSE(bool(glz::read_json(cmd, env.payload_json)));
            OeErrorAck ack{
                .req_id = env.req_id,
                .client_order_id = cmd.client_order_id,
                .venue = Venue::DERIBIT,
                .code = ErrorCode::EXCHANGE_REJECTED,
                .message = "invalid_price",
            };
            oe->send_error_ack(sid, env.req_id, ack);
          } else if (env.msg_kind == abex::oe::msg_kind::kQueryOpenOrders) {
            NormalizedEvent ev;
            ev.exec_key = 777;
            ev.source = EventSource::RECONCILE;
            ev.venue = Venue::DERIBIT;
            ev.symbol = "BTC-PERPETUAL";
            ev.client_order_id = "open-1";
            ev.exchange_order_id = "DB-1";
            ev.status = OrderStatus::LIVE;
            ev.price = D("60000");
            ev.quantity = D("100");
            std::vector<NormalizedEvent> list{ev};
            std::string json;
            ASSERT_FALSE(bool(glz::write_json(list, json)));
            oe->send_sequenced(sid, abex::oe::msg_kind::kQueryOpenOrders,
                               env.req_id, json);
          } else if (env.msg_kind == abex::oe::msg_kind::kQueryOrderStatus) {
            abex::QueryOrderStatusCmd q;
            ASSERT_FALSE(bool(glz::read_json(q, env.payload_json)));
            if (q.client_order_id == "missing-cid") {
              OeErrorAck ack{
                  .req_id = env.req_id,
                  .client_order_id = q.client_order_id,
                  .venue = Venue::DERIBIT,
                  .code = ErrorCode::ORDER_NOT_FOUND,
                  .message = "order_not_found",
                  .venue_error_code = "10004",
              };
              oe->send_error_ack(sid, env.req_id, ack);
            } else {
              NormalizedEvent ev;
              ev.exec_key = 778;
              ev.source = EventSource::RECONCILE;
              ev.venue = Venue::DERIBIT;
              ev.symbol = "BTC-PERPETUAL";
              ev.client_order_id = q.client_order_id;
              ev.exchange_order_id = "DB-99";
              ev.status = OrderStatus::FILLED;
              ev.price = D("60000");
              ev.quantity = D("100");
              ev.leg_cum_filled_qty = D("100");
              oe->send_event(sid, env.req_id, ev);
            }
          }
        });
    EXPECT_TRUE(oe->start());
    oe_ready.set_value();
  });
  oe_ready.get_future().wait();

  std::vector<NormalizedEvent> unsolicited_events;
  std::vector<TradeEvent> trades;
  std::vector<VenueHealthSnapshot> health_updates;
  std::mutex cb_mu;

  std::unique_ptr<OeRouter> router;
  std::promise<void> router_ready;
  gw_rt.reactor().post([&]() {
    OeRouterConfig cfg;
    cfg.gateway_id = "gw-test";
    cfg.ack_timeout_ms = 120;
    cfg.query_timeout_ms = 2000;
    cfg.deribit_oes = {OeEndpointConfig{
        .instance_id = "oe-db-1",
        .host = "127.0.0.1",
        .port = oe->port(),
        .role = "PRIMARY",
    }};
    router = std::make_unique<OeRouter>(gw_rt.reactor(), cfg);
    router->set_on_event([&](const NormalizedEvent& ev) {
      std::lock_guard<std::mutex> lock(cb_mu);
      unsolicited_events.push_back(ev);
    });
    router->set_on_trade([&](const TradeEvent& t) {
      std::lock_guard<std::mutex> lock(cb_mu);
      trades.push_back(t);
    });
    router->set_on_health([&](const VenueHealthSnapshot& h) {
      std::lock_guard<std::mutex> lock(cb_mu);
      health_updates.push_back(h);
    });
    router->start();
    router_ready.set_value();
  });
  router_ready.get_future().wait();

  ASSERT_TRUE(wait_until([&]() {
    return router->is_venue_connected(Venue::DERIBIT) &&
           router->is_venue_ready(Venue::DERIBIT);
  }));

  // 1. OeErrorAck on send_order -> OrderStatus::REJECTED
  {
    std::promise<NormalizedEvent> p;
    auto f = p.get_future();
    gw_rt.reactor().post([&]() {
      SendOrderCmd cmd{
          .client_order_id = "err-ord",
          .venue = Venue::DERIBIT,
          .symbol = "BTC-PERPETUAL",
          .side = Side::BUY,
          .type = OrderType::LIMIT,
          .price = D("60000"),
          .quantity = D("100"),
      };
      (void)router->send_order(
          cmd, [&](const NormalizedEvent& ev) { p.set_value(ev); });
    });
    ASSERT_EQ(f.wait_for(3000ms), std::future_status::ready);
    const auto ev = f.get();
    EXPECT_EQ(ev.status, OrderStatus::REJECTED);
    EXPECT_EQ(ev.error_code, ErrorCode::EXCHANGE_REJECTED);
    EXPECT_EQ(ev.venue_error_code.value_or(""), "10009");
  }

  // 2. OeErrorAck on modify_order -> ModifyOutcome::REJECTED
  {
    std::promise<NormalizedEvent> p;
    auto f = p.get_future();
    gw_rt.reactor().post([&]() {
      ModifyOrderCmd cmd{
          .client_order_id = "live-ord",
          .venue = Venue::DERIBIT,
          .symbol = "BTC-PERPETUAL",
          .exchange_order_id = "DB-10",
          .new_price = D("59000"),
      };
      (void)router->modify_order(
          cmd, [&](const NormalizedEvent& ev) { p.set_value(ev); });
    });
    ASSERT_EQ(f.wait_for(3000ms), std::future_status::ready);
    const auto ev = f.get();
    EXPECT_EQ(ev.modify_outcome, ModifyOutcome::REJECTED);
    EXPECT_EQ(ev.error_code, ErrorCode::EXCHANGE_REJECTED);
  }

  // 3. ack_timeout_ms timer expiry -> EXCHANGE_ACK_TIMEOUT
  {
    std::promise<NormalizedEvent> p;
    auto f = p.get_future();
    gw_rt.reactor().post([&]() {
      SendOrderCmd cmd{
          .client_order_id = "timeout-ord",
          .venue = Venue::DERIBIT,
          .symbol = "BTC-PERPETUAL",
          .side = Side::BUY,
          .type = OrderType::LIMIT,
          .price = D("60000"),
          .quantity = D("100"),
      };
      (void)router->send_order(
          cmd, [&](const NormalizedEvent& ev) { p.set_value(ev); });
    });
    ASSERT_EQ(f.wait_for(3000ms), std::future_status::ready);
    const auto ev = f.get();
    EXPECT_EQ(ev.status, OrderStatus::NEW);
    EXPECT_EQ(ev.error_code, ErrorCode::EXCHANGE_ACK_TIMEOUT);
  }

  // 4. Unsolicited pushes (WS event, TradeEvent, VenueHealthSnapshot)
  oe_rt.reactor().post([&]() {
    NormalizedEvent ws;
    ws.exec_key = 9001;
    ws.source = EventSource::EXCHANGE_WS;
    ws.venue = Venue::DERIBIT;
    ws.symbol = "BTC-PERPETUAL";
    ws.client_order_id = "push-1";
    ws.status = OrderStatus::LIVE;
    oe->broadcast_event("", ws);

    TradeEvent t;
    t.venue = Venue::DERIBIT;
    t.symbol = "BTC-PERPETUAL";
    t.trade_id = "TRD-1";
    t.price = D("60000");
    t.quantity = D("100");
    oe->broadcast_trade("", t);

    VenueHealthSnapshot h;
    h.venue = Venue::DERIBIT;
    h.oe_connected = true;
    h.exchange_ws_connected = true;
    h.authenticated = true;
    h.ready = true;
    h.rate_limit_used_pct = 42;
    oe->broadcast_health("", h);
  });

  ASSERT_TRUE(wait_until([&]() {
    std::lock_guard<std::mutex> lock(cb_mu);
    return unsolicited_events.size() >= 1 && trades.size() >= 1 &&
           router->venue_health(Venue::DERIBIT).rate_limit_used_pct == 42;
  }));

  // 5. Synchronous-looking query_open_orders & query_order_status from OUTSIDE
  // reactor thread AND from INSIDE reactor thread (must never deadlock!)
  {
    std::vector<NormalizedEvent> open_orders;
    std::string err;
    ASSERT_TRUE(router->query_open_orders(Venue::DERIBIT, std::nullopt,
                                          open_orders, &err))
        << err;
    ASSERT_EQ(open_orders.size(), 1u);
    EXPECT_EQ(open_orders[0].client_order_id, "open-1");

    NormalizedEvent found_ev;
    EXPECT_EQ(router->query_order_status(
                  abex::QueryOrderStatusCmd{.client_order_id = "found-cid",
                                            .venue = Venue::DERIBIT,
                                            .symbol = "BTC-PERPETUAL"},
                  found_ev, &err),
              OrderStatusQueryResult::FOUND);
    EXPECT_EQ(found_ev.status, OrderStatus::FILLED);

    NormalizedEvent missing_ev;
    EXPECT_EQ(router->query_order_status(
                  abex::QueryOrderStatusCmd{.client_order_id = "missing-cid",
                                            .venue = Venue::DERIBIT,
                                            .symbol = "BTC-PERPETUAL"},
                  missing_ev, &err),
              OrderStatusQueryResult::NOT_FOUND);
  }

  // Also run query_open_orders directly ON gw_rt's Reactor thread!
  {
    std::promise<bool> p;
    auto f = p.get_future();
    gw_rt.reactor().post([&]() {
      std::vector<NormalizedEvent> open_orders;
      std::string err;
      p.set_value(router->query_open_orders(Venue::DERIBIT, std::nullopt,
                                            open_orders, &err) &&
                  open_orders.size() == 1u);
    });
    ASSERT_EQ(f.wait_for(3000ms), std::future_status::ready);
    EXPECT_TRUE(f.get());
  }

  std::promise<void> cleaned;
  gw_rt.reactor().post([&]() {
    router->stop();
    router.reset();
    cleaned.set_value();
  });
  cleaned.get_future().wait();

  std::promise<void> oe_cleaned;
  oe_rt.reactor().post([&]() {
    oe->stop();
    oe.reset();
    oe_cleaned.set_value();
  });
  oe_cleaned.get_future().wait();
}

TEST(GwApiLoopbackTest, RestAndWsEndToEndOrderLifecycleRiskReloadAnd1013) {
  TempDirGuard tmp("abex_gw_e2e");
  const auto wal_path = tmp.path() / "gateway_wal.jsonl";
  const auto risk_path = tmp.path() / "risk_limits.json";
  write_text_file(risk_path, R"({
    "seed_positions_from_exchange": false,
    "limits": [
      {
        "venue": "BINANCE",
        "symbol": "BTCUSDT",
        "max_order_size": "1.0",
        "min_order_size": "0",
        "max_notional": "10000",
        "min_notional": "0",
        "max_position": "2.0"
      }
    ]
  })");

  NetRuntime oe_rt;
  oe_rt.start();
  std::unique_ptr<OeServer> bn_oe;
  std::uint64_t next_exec = 5000;
  std::uint64_t next_exch = 9000;

  std::promise<void> oe_ready;
  oe_rt.reactor().post([&]() {
    OeServerConfig cfg;
    cfg.port = 0;
    cfg.expected_venue = Venue::BINANCE;
    cfg.server_instance_id = "oe-bn-1";
    bn_oe = std::make_unique<OeServer>(oe_rt.reactor(), cfg);
    bn_oe->set_command_handler(
        [&](std::uint64_t sid, const abex::protocol::WireEnvelope& env) {
          if (env.msg_kind == abex::oe::msg_kind::kSendOrder) {
            SendOrderCmd cmd;
            ASSERT_FALSE(bool(glz::read_json(cmd, env.payload_json)));
            NormalizedEvent ev;
            ev.exec_key = ++next_exec;
            ev.source = EventSource::EXCHANGE_ACK;
            ev.venue = cmd.venue;
            ev.symbol = cmd.symbol;
            ev.client_order_id = cmd.client_order_id;
            ev.venue_cid = cmd.active_venue_cid;
            ev.exchange_order_id = "BN-" + std::to_string(++next_exch);
            ev.status = OrderStatus::LIVE;
            ev.price = cmd.price.value_or(D("60000"));
            ev.quantity = cmd.quantity;
            ev.exchange_ts_ms = 1765432100000LL;
            ev.recv_ts_ms = 1765432100005LL;
            bn_oe->send_event(sid, env.req_id, ev);
          } else if (env.msg_kind == abex::oe::msg_kind::kModifyOrder) {
            ModifyOrderCmd cmd;
            ASSERT_FALSE(bool(glz::read_json(cmd, env.payload_json)));
            NormalizedEvent ev;
            ev.exec_key = ++next_exec;
            ev.source = EventSource::EXCHANGE_ACK;
            ev.venue = cmd.venue;
            ev.symbol = cmd.symbol;
            ev.client_order_id = cmd.client_order_id;
            ev.venue_cid = cmd.new_venue_cid;
            ev.exchange_order_id = "BN-" + std::to_string(++next_exch);
            ev.replaced_exchange_order_id = cmd.exchange_order_id;
            ev.status = OrderStatus::LIVE;
            ev.modify_outcome = ModifyOutcome::FULL_SUCCESS;
            ev.price = cmd.new_price.value_or(D("60000"));
            ev.quantity = cmd.new_quantity.value_or(D("0.01"));
            ev.exchange_ts_ms = 1765432100100LL;
            ev.recv_ts_ms = 1765432100105LL;
            bn_oe->send_event(sid, env.req_id, ev);
          } else if (env.msg_kind == abex::oe::msg_kind::kCancelOrder) {
            CancelOrderCmd cmd;
            ASSERT_FALSE(bool(glz::read_json(cmd, env.payload_json)));
            NormalizedEvent ev;
            ev.exec_key = ++next_exec;
            ev.source = EventSource::EXCHANGE_ACK;
            ev.venue = cmd.venue;
            ev.symbol = cmd.symbol;
            ev.client_order_id = cmd.client_order_id;
            ev.venue_cid = cmd.active_venue_cid;
            ev.exchange_order_id = cmd.exchange_order_id;
            ev.status = OrderStatus::CANCELED;
            ev.exchange_ts_ms = 1765432100200LL;
            ev.recv_ts_ms = 1765432100205LL;
            bn_oe->send_event(sid, env.req_id, ev);
          } else if (env.msg_kind == abex::oe::msg_kind::kQueryOpenOrders) {
            std::vector<NormalizedEvent> empty;
            std::string json;
            ASSERT_FALSE(bool(glz::write_json(empty, json)));
            bn_oe->send_sequenced(sid, abex::oe::msg_kind::kQueryOpenOrders,
                                  env.req_id, json);
          }
        });
    EXPECT_TRUE(bn_oe->start());
    oe_ready.set_value();
  });
  oe_ready.get_future().wait();

  GatewayConfig gw_cfg;
  gw_cfg.http_bind_addr = "127.0.0.1";
  gw_cfg.http_port = 0;  // ephemeral
  gw_cfg.ws_port = 0;    // ephemeral
  gw_cfg.wal_mode = "SYNC_FSYNC";
  gw_cfg.wal_path = wal_path.string();
  gw_cfg.ack_timeout_ms = 2000;
  gw_cfg.risk_config_path = risk_path.string();
  gw_cfg.binance_oes = {OeEndpointConfig{
      .instance_id = "oe-bn-1",
      .host = "127.0.0.1",
      .port = bn_oe->port(),
      .role = "PRIMARY",
  }};

  GatewayCliOptions cli_opts;
  cli_opts.risk_reload_interval_ms = 0;  // Manual reload tested via POST

  GatewayApp app;
  std::string err;
  ASSERT_TRUE(app.start_with_config(gw_cfg, cli_opts, &err)) << err;
  ASSERT_GT(app.http_port(), 0);
  ASSERT_GT(app.ws_port(), 0);

  NetRuntime client_rt;
  client_rt.start();

  HttpClient http(
      client_rt.reactor(),
      HttpClientConfig{
          .base_url = "http://127.0.0.1:" + std::to_string(app.http_port()),
      });

  // 1. GET /health
  {
    const auto r = sync_http_request(
        http, HttpClientRequest{.method = "GET", .path = "/health"});
    EXPECT_EQ(r.status_code, 200);
    HealthResponse hr;
    ASSERT_FALSE(bool(glz::read_json(hr, r.body)));
    EXPECT_TRUE(hr.ready);
    EXPECT_EQ(hr.status, "READY");
  }

  // 2. Connect WS /ws client & verify SNAPSHOT + PING/PONG
  std::mutex ws_mu;
  std::vector<std::string> ws_msgs;
  std::atomic<bool> ws_opened{false};
  WsClient ws(client_rt.reactor(),
              WsClientConfig{
                  .url = "ws://127.0.0.1:" + std::to_string(app.ws_port()) +
                         "/ws?snapshot=true",
                  .auto_reconnect = false,
              });
  ws.set_on_open([&]() { ws_opened.store(true); });
  ws.set_on_message([&](std::uint8_t, std::string_view payload) {
    std::lock_guard<std::mutex> lock(ws_mu);
    ws_msgs.emplace_back(payload);
  });
  ws.connect();

  ASSERT_TRUE(wait_until([&]() {
    std::lock_guard<std::mutex> lock(ws_mu);
    return ws_opened.load() && !ws_msgs.empty();
  }));
  {
    std::lock_guard<std::mutex> lock(ws_mu);
    EXPECT_NE(ws_msgs[0].find("\"SNAPSHOT\""), std::string::npos);
  }

  ws.send_text(R"({"type":"ping","reqId":"ping-1"})");
  ASSERT_TRUE(wait_until([&]() {
    std::lock_guard<std::mutex> lock(ws_mu);
    for (const auto& m : ws_msgs) {
      if (m.find("\"PONG\"") != std::string::npos &&
          m.find("\"ping-1\"") != std::string::npos) {
        return true;
      }
    }
    return false;
  }));

  // 3. POST /send_order + wait for ORDER_UPDATE LIVE via WS
  {
    const auto r = sync_http_request(
        http, HttpClientRequest{
                  .method = "POST",
                  .path = "/send_order",
                  .headers = {{"Content-Type", "application/json"}},
                  .body = R"({
                    "clientOrderId": "rest-ord-1",
                    "venue": "BINANCE",
                    "symbol": "BTCUSDT",
                    "side": "BUY",
                    "type": "LIMIT",
                    "price": "50000",
                    "quantity": "0.1"
                  })",
              });
    EXPECT_EQ(r.status_code, 200) << r.body;
    OrderCommandResponse resp;
    ASSERT_FALSE(bool(glz::read_json(resp, r.body)));
    EXPECT_FALSE(resp.idempotentReplay);
    EXPECT_EQ(resp.order.clientOrderId, "rest-ord-1");
  }

  ASSERT_TRUE(wait_until([&]() {
    std::lock_guard<std::mutex> lock(ws_mu);
    for (const auto& m : ws_msgs) {
      if (m.find("\"ORDER_UPDATE\"") != std::string::npos &&
          m.find("\"LIVE\"") != std::string::npos &&
          m.find("\"rest-ord-1\"") != std::string::npos) {
        return true;
      }
    }
    return false;
  }));

  // Idempotent replay + conflict + risk rejection
  {
    const auto replay = sync_http_request(
        http, HttpClientRequest{
                  .method = "POST",
                  .path = "/send_order",
                  .body = R"({
                    "clientOrderId": "rest-ord-1",
                    "venue": "BINANCE",
                    "symbol": "BTCUSDT",
                    "side": "BUY",
                    "type": "LIMIT",
                    "price": "50000.00",
                    "quantity": "0.1"
                  })",
              });
    EXPECT_EQ(replay.status_code, 200);
    OrderCommandResponse resp;
    ASSERT_FALSE(bool(glz::read_json(resp, replay.body)));
    EXPECT_TRUE(resp.idempotentReplay);

    const auto conflict = sync_http_request(
        http, HttpClientRequest{
                  .method = "POST",
                  .path = "/send_order",
                  .body = R"({
                    "clientOrderId": "rest-ord-1",
                    "venue": "BINANCE",
                    "symbol": "BTCUSDT",
                    "side": "BUY",
                    "type": "LIMIT",
                    "price": "51000",
                    "quantity": "0.1"
                  })",
              });
    EXPECT_EQ(conflict.status_code, 409);

    const auto risk_rej = sync_http_request(
        http, HttpClientRequest{
                  .method = "POST",
                  .path = "/send_order",
                  .body = R"({
                    "clientOrderId": "rest-ord-risk",
                    "venue": "BINANCE",
                    "symbol": "BTCUSDT",
                    "side": "BUY",
                    "type": "LIMIT",
                    "price": "60000",
                    "quantity": "0.5"
                  })",
              });
    EXPECT_EQ(risk_rej.status_code, 422);
    ErrorResponse er;
    ASSERT_FALSE(bool(glz::read_json(er, risk_rej.body)));
    EXPECT_EQ(er.error.code, ErrorCode::RISK_MAX_NOTIONAL);
  }

  // GET /order (query param & JSON body) + GET /live_orders
  {
    const auto g1 = sync_http_request(
        http, HttpClientRequest{.method = "GET",
                                .path = "/order?clientOrderId=rest-ord-1"});
    EXPECT_EQ(g1.status_code, 200);
    EXPECT_NE(g1.body.find("\"LIVE\""), std::string::npos);

    const auto g2 = sync_http_request(
        http, HttpClientRequest{.method = "GET",
                                .path = "/order",
                                .body = R"({"clientOrderId":"rest-ord-1"})"});
    EXPECT_EQ(g2.status_code, 200);

    const auto g404 = sync_http_request(
        http, HttpClientRequest{.method = "GET",
                                .path = "/order?clientOrderId=does-not-exist"});
    EXPECT_EQ(g404.status_code, 404);

    const auto live = sync_http_request(
        http, HttpClientRequest{.method = "GET",
                                .path = "/live_orders?venue=BINANCE"});
    EXPECT_EQ(live.status_code, 200);
    LiveOrdersResponse lr;
    ASSERT_FALSE(bool(glz::read_json(lr, live.body)));
    EXPECT_EQ(lr.orders.size(), 1u);
  }

  // POST /modify_order & POST /cancel_order
  {
    const auto mod = sync_http_request(
        http, HttpClientRequest{
                  .method = "POST",
                  .path = "/modify_order",
                  .body = R"({"clientOrderId":"rest-ord-1","price":"49000"})",
              });
    EXPECT_EQ(mod.status_code, 200);

    ASSERT_TRUE(wait_until([&]() {
      const auto g = sync_http_request(
          http, HttpClientRequest{.method = "GET",
                                  .path = "/order?clientOrderId=rest-ord-1"});
      return g.body.find("49000") != std::string::npos;
    }));

    const auto can = sync_http_request(
        http, HttpClientRequest{
                  .method = "POST",
                  .path = "/cancel_order",
                  .body = R"({"clientOrderId":"rest-ord-1"})",
              });
    EXPECT_EQ(can.status_code, 200);

    ASSERT_TRUE(wait_until([&]() {
      const auto g = sync_http_request(
          http, HttpClientRequest{.method = "GET",
                                  .path = "/order?clientOrderId=rest-ord-1"});
      return g.body.find("\"CANCELED\"") != std::string::npos;
    }));
  }

  // Bidirectional WS commands: send_order + get_order + cancel_order
  ws.send_text(R"({
    "reqId": "ws-cmd-1",
    "op": "send_order",
    "params": {
      "clientOrderId": "ws-ord-1",
      "venue": "BINANCE",
      "symbol": "BTCUSDT",
      "side": "SELL",
      "type": "LIMIT",
      "price": "55000",
      "quantity": "0.05"
    }
  })");
  ASSERT_TRUE(wait_until([&]() {
    std::lock_guard<std::mutex> lock(ws_mu);
    for (const auto& m : ws_msgs) {
      if (m.find("\"CMD_ACK\"") != std::string::npos &&
          m.find("\"ws-cmd-1\"") != std::string::npos) {
        return true;
      }
    }
    return false;
  }));

  // POST /admin/reload_risk: invalid rollback (400), then valid reload (200)
  {
    write_text_file(risk_path, "{ bad json ");
    const auto bad_reload = sync_http_request(
        http,
        HttpClientRequest{.method = "POST", .path = "/admin/reload_risk"});
    EXPECT_EQ(bad_reload.status_code, 400);

    write_text_file(risk_path, R"({
      "seed_positions_from_exchange": false,
      "limits": [
        {
          "venue": "BINANCE",
          "symbol": "BTCUSDT",
          "max_order_size": "2.0",
          "min_order_size": "0",
          "max_notional": "20000",
          "min_notional": "0",
          "max_position": "4.0"
        }
      ]
    })");
    const auto ok_reload = sync_http_request(
        http,
        HttpClientRequest{.method = "POST", .path = "/admin/reload_risk"});
    EXPECT_EQ(ok_reload.status_code, 200);
    ReloadRiskResponse rr;
    ASSERT_FALSE(bool(glz::read_json(rr, ok_reload.body)));
    EXPECT_EQ(rr.status, "RELOADED");
    EXPECT_GE(rr.riskConfigVersion, 2u);
  }

  ws.close();
  http.close();
  client_rt.stop();
  app.stop();

  std::promise<void> oe_cleaned;
  oe_rt.reactor().post([&]() {
    bn_oe->stop();
    bn_oe.reset();
    oe_cleaned.set_value();
  });
  oe_cleaned.get_future().wait();
}

TEST(GwApiLoopbackTest, WsApiBackpressureEvictsSlowConsumerWith1013) {
  NetRuntime control_rt;
  control_rt.start();

  abex::risk::RiskEngine risk;
  abex::oms::OrderManager oms(risk, nullptr);

  abex::api::WsApiConfig ws_cfg;
  ws_cfg.bind_host = "127.0.0.1";
  ws_cfg.port = 0;
  ws_cfg.max_outbound_queue = 4;
  ws_cfg.tcp_write_high_water_bytes = 1;  // Backpressure immediately into ring!

  abex::api::WsApiDeps deps;
  deps.oms = &oms;
  abex::api::WsApi ws_api(control_rt.reactor(), ws_cfg, deps);
  std::string err;
  ASSERT_TRUE(ws_api.start(&err)) << err;

  NetRuntime client_rt;
  client_rt.start();
  std::atomic<bool> opened{false};
  std::atomic<std::uint16_t> closed_code{0};
  WsClient client(client_rt.reactor(),
                  WsClientConfig{
                      .url = "ws://127.0.0.1:" + std::to_string(ws_api.port()) +
                             "/ws?snapshot=false",
                      .auto_reconnect = false,
                  });
  client.set_on_open([&]() { opened.store(true); });
  client.set_on_close([&](std::uint16_t code, std::string_view) {
    closed_code.store(code);
  });
  client.connect();
  ASSERT_TRUE(wait_until([&]() { return opened.load(); }));

  // Burst updates in a single reactor task so BoundedRing (capacity = 4) fills
  // deterministically and closes the slow consumer with WS code 1013.
  const OrderView sample = make_sample_order_view();
  control_rt.reactor().post([&]() {
    for (int i = 0; i < 64; ++i) {
      ws_api.broadcast_order_update(sample);
    }
  });

  ASSERT_TRUE(wait_until([&]() {
    return ws_api.total_overflow_count() > 0 && closed_code.load() == 1013;
  }));

  client.disconnect();
  client_rt.stop();
  ws_api.stop();
  control_rt.stop();
}

TEST(GwApiLoopbackTest, GatewayAppStartupWalReplayAndReconcile) {
  TempDirGuard tmp("abex_gw_reconcile");
  const auto wal_path = tmp.path() / "gateway_wal.jsonl";
  const auto risk_path = tmp.path() / "risk_limits.json";
  write_text_file(risk_path, R"({
    "seed_positions_from_exchange": false,
    "limits": [
      {
        "venue": "BINANCE",
        "symbol": "BTCUSDT",
        "max_order_size": "1.0",
        "min_order_size": "0",
        "max_notional": "100000",
        "min_notional": "0",
        "max_position": "2.0"
      }
    ]
  })");

  // Seed WAL with one pre-crash open order ("gw-local-1")
  {
    abex::persistence::WalWriter wal;
    ASSERT_TRUE(wal.open_sync(wal_path));
    SendOrderCmd cmd{
        .client_order_id = "gw-local-1",
        .venue = Venue::BINANCE,
        .symbol = "BTCUSDT",
        .side = Side::BUY,
        .type = OrderType::LIMIT,
        .price = D("60000"),
        .quantity = D("0.02"),
        .tif = TimeInForce::GTC,
        .active_venue_cid = "gw-local-1",
        .created_at_ms = 1765432100000LL,
    };
    ASSERT_TRUE(wal.append_order_created(
        cmd, abex::compute_send_fingerprint(cmd), cmd.created_at_ms));
    NormalizedEvent live_ev;
    live_ev.exec_key = 10;
    live_ev.source = EventSource::EXCHANGE_ACK;
    live_ev.venue = Venue::BINANCE;
    live_ev.symbol = "BTCUSDT";
    live_ev.client_order_id = "gw-local-1";
    live_ev.venue_cid = "gw-local-1";
    live_ev.exchange_order_id = "EX-WAL-1";
    live_ev.status = OrderStatus::LIVE;
    live_ev.price = D("60000");
    live_ev.quantity = D("0.02");
    live_ev.recv_ts_ms = 1765432100010LL;
    ASSERT_TRUE(wal.append_order_event(live_ev));
    wal.close();
  }

  NetRuntime oe_rt;
  oe_rt.start();
  std::unique_ptr<OeServer> bn_oe;
  std::promise<void> oe_ready;
  oe_rt.reactor().post([&]() {
    OeServerConfig cfg;
    cfg.port = 0;
    cfg.expected_venue = Venue::BINANCE;
    cfg.server_instance_id = "oe-bn-rec";
    bn_oe = std::make_unique<OeServer>(oe_rt.reactor(), cfg);
    bn_oe->set_command_handler(
        [&](std::uint64_t sid, const abex::protocol::WireEnvelope& env) {
          if (env.msg_kind == abex::oe::msg_kind::kQueryOpenOrders) {
            NormalizedEvent local_open;
            local_open.exec_key = 11;
            local_open.source = EventSource::RECONCILE;
            local_open.venue = Venue::BINANCE;
            local_open.symbol = "BTCUSDT";
            local_open.client_order_id = "gw-local-1";
            local_open.venue_cid = "gw-local-1";
            local_open.exchange_order_id = "EX-WAL-1";
            local_open.status = OrderStatus::LIVE;
            local_open.price = D("60000");
            local_open.quantity = D("0.02");

            NormalizedEvent orphan;
            orphan.exec_key = 12;
            orphan.source = EventSource::RECONCILE;
            orphan.venue = Venue::BINANCE;
            orphan.symbol = "BTCUSDT";
            orphan.client_order_id = "gw-orphan-2";
            orphan.venue_cid = "gw-orphan-2";
            orphan.exchange_order_id = "EX-ORPHAN-2";
            orphan.status = OrderStatus::LIVE;
            orphan.price = D("61000");
            orphan.quantity = D("0.01");

            std::vector<NormalizedEvent> open_list{local_open, orphan};
            std::string json;
            ASSERT_FALSE(bool(glz::write_json(open_list, json)));
            bn_oe->send_sequenced(sid, abex::oe::msg_kind::kQueryOpenOrders,
                                  env.req_id, json);
          }
        });
    EXPECT_TRUE(bn_oe->start());
    oe_ready.set_value();
  });
  oe_ready.get_future().wait();

  GatewayConfig gw_cfg;
  gw_cfg.http_port = 0;
  gw_cfg.ws_port = 0;
  gw_cfg.wal_mode = "SYNC_FSYNC";
  gw_cfg.wal_path = wal_path.string();
  gw_cfg.risk_config_path = risk_path.string();
  gw_cfg.binance_oes = {OeEndpointConfig{
      .instance_id = "oe-bn-rec",
      .host = "127.0.0.1",
      .port = bn_oe->port(),
      .role = "PRIMARY",
  }};

  GatewayCliOptions cli_opts;
  cli_opts.adopt_prefix = "gw-";
  cli_opts.orphan_policy = abex::reconciler::OrphanPolicy::ADOPT;
  cli_opts.risk_reload_interval_ms = 0;

  GatewayApp app;
  std::string err;
  ASSERT_TRUE(app.start_with_config(gw_cfg, cli_opts, &err)) << err;
  EXPECT_EQ(app.reconcile_stats().wal_entries_replayed, 2u);
  EXPECT_EQ(app.reconcile_stats().matched_local_orders, 1u);
  EXPECT_EQ(app.reconcile_stats().adopted_orders, 1u);

  NetRuntime client_rt;
  client_rt.start();
  HttpClient http(
      client_rt.reactor(),
      HttpClientConfig{
          .base_url = "http://127.0.0.1:" + std::to_string(app.http_port()),
      });
  const auto live = sync_http_request(
      http, HttpClientRequest{.method = "GET", .path = "/live_orders"});
  EXPECT_EQ(live.status_code, 200);
  LiveOrdersResponse lr;
  ASSERT_FALSE(bool(glz::read_json(lr, live.body)));
  EXPECT_EQ(lr.orders.size(), 2u);

  http.close();
  client_rt.stop();
  app.stop();

  std::promise<void> oe_cleaned;
  oe_rt.reactor().post([&]() {
    bn_oe->stop();
    bn_oe.reset();
    oe_cleaned.set_value();
  });
  oe_cleaned.get_future().wait();
}

TEST(GwApiLoopbackTest, OeRouterDecodesOpenOrdersSnapshotWithExtraMetadata) {
  abex::net::NetRuntime oe_rt;
  abex::net::NetRuntime gw_rt;
  oe_rt.start();
  gw_rt.start();

  std::unique_ptr<OeServer> db_oe;
  std::promise<void> oe_ready;
  oe_rt.reactor().post([&]() {
    OeServerConfig cfg;
    cfg.port = 0;
    cfg.expected_venue = Venue::DERIBIT;
    cfg.server_instance_id = "oe-db-snap";
    db_oe = std::make_unique<OeServer>(oe_rt.reactor(), cfg);
    db_oe->set_command_handler(
        [&](std::uint64_t sid, const abex::protocol::WireEnvelope& env) {
          if (env.msg_kind == abex::oe::msg_kind::kQueryOpenOrders) {
            NormalizedEvent ev;
            ev.exec_key = 42;
            ev.source = EventSource::RECONCILE;
            ev.venue = Venue::DERIBIT;
            ev.symbol = "BTC-PERPETUAL";
            ev.client_order_id = "db-snap-1";
            ev.venue_cid = "db-snap-1";
            ev.exchange_order_id = "DB-42";
            ev.status = OrderStatus::LIVE;
            ev.price = D("37000");
            ev.quantity = D("10");

            std::string ev_json;
            ASSERT_FALSE(bool(glz::write_json(ev, ev_json)));
            const std::string snap_json =
                std::string(R"({"req_id":")") + env.req_id +
                R"(","venue":"DERIBIT","symbol":null,"count":1,"orders":[)" +
                ev_json + "]}";
            db_oe->send_sequenced(sid, "open_orders_snapshot", env.req_id,
                                  snap_json);
          }
        });
    EXPECT_TRUE(db_oe->start());
    oe_ready.set_value();
  });
  oe_ready.get_future().wait();

  abex::router::OeRouterConfig rcfg;
  rcfg.gateway_id = "gw-snap-test";
  rcfg.deribit_oes = {OeEndpointConfig{
      .instance_id = "oe-db-snap",
      .host = "127.0.0.1",
      .port = db_oe->port(),
      .role = "PRIMARY",
  }};
  abex::router::OeRouter router(gw_rt.reactor(), rcfg);
  gw_rt.reactor().post([&]() { router.start(); });

  const auto deadline = std::chrono::steady_clock::now() + 3s;
  while (std::chrono::steady_clock::now() < deadline &&
         !router.is_venue_ready(Venue::DERIBIT)) {
    std::this_thread::sleep_for(10ms);
  }
  ASSERT_TRUE(router.is_venue_ready(Venue::DERIBIT));

  std::vector<NormalizedEvent> open_orders;
  std::string err;
  ASSERT_TRUE(
      router.query_open_orders(Venue::DERIBIT, std::nullopt, open_orders, &err))
      << err;
  ASSERT_EQ(open_orders.size(), 1u);
  EXPECT_EQ(open_orders[0].client_order_id, "db-snap-1");
  EXPECT_EQ(open_orders[0].exchange_order_id, "DB-42");

  std::promise<void> router_stopped;
  gw_rt.reactor().post([&]() {
    router.stop();
    router_stopped.set_value();
  });
  router_stopped.get_future().wait();

  std::promise<void> oe_stopped;
  oe_rt.reactor().post([&]() {
    db_oe->stop();
    db_oe.reset();
    oe_stopped.set_value();
  });
  oe_stopped.get_future().wait();
}
