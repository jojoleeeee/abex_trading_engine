#include "gateway/oms/order_manager.h"

#include "common/config/config_loader.h"
#include "gateway/persistence/wal.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>
#include <unistd.h>

namespace {

using abex::CancelOrderCmd;
using abex::Decimal;
using abex::ErrorCode;
using abex::EventSource;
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
using abex::config::InstrumentRiskLimit;
using abex::config::RiskLimitsConfig;
using abex::oms::AckCallback;
using abex::oms::ApplyResult;
using abex::oms::CommandResult;
using abex::oms::IOrderEntryRouter;
using abex::oms::OrderManager;
using abex::oms::OrderManagerConfig;
using abex::oms::OrderStatusQueryResult;
using abex::oms::RouterSendResult;
using abex::persistence::WalEntry;
using abex::persistence::WalReplayStats;
using abex::persistence::WalWriter;
using abex::persistence::replay_wal;
using abex::risk::RiskEngine;

Decimal D(const char* s) { return Decimal::parse(s).value(); }

class TempDirGuard {
 public:
  explicit TempDirGuard(std::string prefix) {
    dir_ = std::filesystem::temp_directory_path() /
           (prefix + "_" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(dir_, ec);
    std::filesystem::create_directories(dir_, ec);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(dir_, ec);
  }
  const std::filesystem::path& path() const noexcept { return dir_; }

 private:
  std::filesystem::path dir_;
};

/// In-process mock Order Entry implementing `IOrderEntryRouter` with scriptable
/// synchronous/delayed ACKs, WS-before-REST races, `cancelReplace` outcomes,
/// and transport disconnects / timeouts.
class MockOrderEntry final : public IOrderEntryRouter {
 public:
  enum class AckMode {
    SYNC_LIVE,
    SYNC_IMMEDIATE_FILL,
    SYNC_REJECT,
    ASYNC_DEFERRED,
    WS_BEFORE_REST_LIVE,
    WS_BEFORE_REST_FILLED,
    ACK_TIMEOUT,
    DISPATCH_FAIL_DISCONNECTED,
    DISPATCH_FAIL_RATE_LIMIT,
  };

  enum class ModifyMode {
    SYNC_FULL_SUCCESS,
    SYNC_PARTIAL_CANCEL_ONLY,
    SYNC_REJECTED,
    ASYNC_DEFERRED,
  };

  enum class CancelMode {
    SYNC_CANCELED,
    ASYNC_DEFERRED,
    SYNC_REJECTED,
  };

  OrderManager* oms{nullptr};
  bool binance_connected{true};
  bool binance_ready{true};
  bool deribit_connected{true};
  bool deribit_ready{true};

  AckMode ack_mode{AckMode::SYNC_LIVE};
  ModifyMode modify_mode{ModifyMode::SYNC_FULL_SUCCESS};
  CancelMode cancel_mode{CancelMode::SYNC_CANCELED};

  std::uint64_t next_exch_id{1000};
  std::uint64_t next_exec_key{5000};
  std::int64_t now_ms{1765432100000LL};

  std::vector<SendOrderCmd> sent_orders;
  std::vector<ModifyOrderCmd> sent_modifies;
  std::vector<CancelOrderCmd> sent_cancels;
  std::vector<std::pair<NormalizedEvent, AckCallback>> deferred_acks;

  [[nodiscard]] bool is_venue_connected(Venue venue) const override {
    return venue == Venue::BINANCE ? binance_connected : deribit_connected;
  }

  [[nodiscard]] bool is_venue_ready(Venue venue) const override {
    return venue == Venue::BINANCE ? binance_ready : deribit_ready;
  }

  [[nodiscard]] RouterSendResult send_order(const SendOrderCmd& cmd,
                                            AckCallback on_ack) override {
    if (ack_mode == AckMode::DISPATCH_FAIL_DISCONNECTED) {
      return RouterSendResult{
          .dispatched = false,
          .error_code = ErrorCode::VENUE_DISCONNECTED,
          .error_message = "Mock OE socket disconnected",
      };
    }
    if (ack_mode == AckMode::DISPATCH_FAIL_RATE_LIMIT) {
      return RouterSendResult{
          .dispatched = false,
          .error_code = ErrorCode::RATE_LIMIT_EXCEEDED,
          .error_message = "Mock OE local rate limit exceeded",
          .retry_after_ms = 1000,
      };
    }

    sent_orders.push_back(cmd);
    const std::string exch_id = "EX-" + std::to_string(++next_exch_id);

    if (ack_mode == AckMode::ACK_TIMEOUT) {
      return RouterSendResult{
          .dispatched = true,
          .error_code = ErrorCode::EXCHANGE_ACK_TIMEOUT,
          .error_message = "Timed out waiting for exchange ACK",
      };
    }

    if (ack_mode == AckMode::ASYNC_DEFERRED) {
      NormalizedEvent ev;
      ev.exec_key = ++next_exec_key;
      ev.source = EventSource::EXCHANGE_ACK;
      ev.venue = cmd.venue;
      ev.symbol = cmd.symbol;
      ev.client_order_id = cmd.client_order_id;
      ev.venue_cid = cmd.active_venue_cid;
      ev.exchange_order_id = exch_id;
      ev.status = OrderStatus::LIVE;
      ev.price = cmd.price.value_or(Decimal::zero());
      ev.quantity = cmd.quantity;
      ev.exchange_ts_ms = ++now_ms;
      ev.recv_ts_ms = ++now_ms;
      deferred_acks.emplace_back(std::move(ev), std::move(on_ack));
      return RouterSendResult{.dispatched = true};
    }

    if (ack_mode == AckMode::WS_BEFORE_REST_LIVE ||
        ack_mode == AckMode::WS_BEFORE_REST_FILLED) {
      // Simulate exchange WS delivering fill/live BEFORE the REST ACK arrives!
      NormalizedEvent ws_ev;
      ws_ev.exec_key = ++next_exec_key;
      ws_ev.exec_key_str =
          std::string(to_string(cmd.venue)) + ":" + exch_id + ":ws";
      ws_ev.source = EventSource::EXCHANGE_WS;
      ws_ev.venue = cmd.venue;
      ws_ev.symbol = cmd.symbol;
      ws_ev.client_order_id = cmd.client_order_id;
      ws_ev.venue_cid = cmd.active_venue_cid;
      ws_ev.exchange_order_id = exch_id;
      ws_ev.price = cmd.price.value_or(D("60000"));
      ws_ev.quantity = cmd.quantity;
      if (ack_mode == AckMode::WS_BEFORE_REST_FILLED) {
        ws_ev.status = OrderStatus::FILLED;
        ws_ev.leg_cum_filled_qty = cmd.quantity;
        ws_ev.leg_cum_filled_quote = cmd.quantity * ws_ev.price;
      } else {
        ws_ev.status = OrderStatus::LIVE;
      }
      ws_ev.exchange_ts_ms = ++now_ms;
      ws_ev.recv_ts_ms = ++now_ms;
      if (oms != nullptr) {
        (void)oms->on_normalized_event(ws_ev);
      }

      // Now REST ACK arrives synchronously reporting LIVE
      NormalizedEvent ack_ev;
      ack_ev.exec_key = ++next_exec_key;
      ack_ev.exec_key_str =
          std::string(to_string(cmd.venue)) + ":" + exch_id + ":ack_live";
      ack_ev.source = EventSource::EXCHANGE_ACK;
      ack_ev.venue = cmd.venue;
      ack_ev.symbol = cmd.symbol;
      ack_ev.client_order_id = cmd.client_order_id;
      ack_ev.venue_cid = cmd.active_venue_cid;
      ack_ev.exchange_order_id = exch_id;
      ack_ev.status = OrderStatus::LIVE;
      ack_ev.price = ws_ev.price;
      ack_ev.quantity = cmd.quantity;
      ack_ev.exchange_ts_ms = now_ms - 1;
      ack_ev.recv_ts_ms = ++now_ms;
      if (on_ack) {
        on_ack(ack_ev);
      }
      return RouterSendResult{.dispatched = true};
    }

    NormalizedEvent ev;
    ev.exec_key = ++next_exec_key;
    ev.source = EventSource::EXCHANGE_ACK;
    ev.venue = cmd.venue;
    ev.symbol = cmd.symbol;
    ev.client_order_id = cmd.client_order_id;
    ev.venue_cid = cmd.active_venue_cid;
    ev.exchange_order_id = exch_id;
    ev.price = cmd.price.value_or(D("60000"));
    ev.quantity = cmd.quantity;
    ev.exchange_ts_ms = ++now_ms;
    ev.recv_ts_ms = ++now_ms;

    if (ack_mode == AckMode::SYNC_REJECT) {
      ev.status = OrderStatus::REJECTED;
      ev.exchange_order_id.clear();
      ev.error_code = ErrorCode::EXCHANGE_REJECTED;
      ev.venue_error_code = "-2010";
      ev.error_message = "Account has insufficient balance";
    } else if (ack_mode == AckMode::SYNC_IMMEDIATE_FILL) {
      ev.status = OrderStatus::FILLED;
      ev.leg_cum_filled_qty = cmd.quantity;
      ev.leg_cum_filled_quote = cmd.quantity * ev.price;
    } else {
      ev.status = OrderStatus::LIVE;
    }

    if (on_ack) {
      on_ack(ev);
    }
    return RouterSendResult{.dispatched = true};
  }

  [[nodiscard]] RouterSendResult modify_order(const ModifyOrderCmd& cmd,
                                              AckCallback on_ack) override {
    sent_modifies.push_back(cmd);

    NormalizedEvent ev;
    ev.exec_key = ++next_exec_key;
    ev.source = EventSource::EXCHANGE_ACK;
    ev.venue = cmd.venue;
    ev.symbol = cmd.symbol;
    ev.client_order_id = cmd.client_order_id;
    ev.venue_cid = cmd.new_venue_cid;
    ev.exchange_ts_ms = ++now_ms;
    ev.recv_ts_ms = ++now_ms;

    if (modify_mode == ModifyMode::ASYNC_DEFERRED) {
      const std::string new_exch_id = "EX-" + std::to_string(++next_exch_id);
      ev.exchange_order_id = new_exch_id;
      ev.replaced_exchange_order_id = cmd.exchange_order_id;
      ev.modify_outcome = ModifyOutcome::FULL_SUCCESS;
      ev.status = OrderStatus::LIVE;
      if (cmd.new_price.has_value()) ev.price = *cmd.new_price;
      if (cmd.new_quantity.has_value()) ev.quantity = *cmd.new_quantity;
      deferred_acks.emplace_back(std::move(ev), std::move(on_ack));
      return RouterSendResult{.dispatched = true};
    }

    if (modify_mode == ModifyMode::SYNC_FULL_SUCCESS) {
      if (cmd.venue == Venue::BINANCE) {
        ev.exchange_order_id = "EX-" + std::to_string(++next_exch_id);
        ev.replaced_exchange_order_id = cmd.exchange_order_id;
      } else {
        ev.exchange_order_id = cmd.exchange_order_id;
      }
      ev.modify_outcome = ModifyOutcome::FULL_SUCCESS;
      ev.status = OrderStatus::LIVE;
      if (cmd.new_price.has_value()) ev.price = *cmd.new_price;
      if (cmd.new_quantity.has_value()) ev.quantity = *cmd.new_quantity;
    } else if (modify_mode == ModifyMode::SYNC_PARTIAL_CANCEL_ONLY) {
      ev.exchange_order_id = cmd.exchange_order_id;
      ev.modify_outcome = ModifyOutcome::PARTIAL_CANCEL_ONLY;
      ev.status = OrderStatus::CANCELED;
      ev.error_code = ErrorCode::EXCHANGE_REJECTED;
      ev.venue_error_code = "-2021";
      ev.error_message = "cancelReplace partial failure: newOrderResult=FAILURE";
    } else {
      ev.exchange_order_id = cmd.exchange_order_id;
      ev.modify_outcome = ModifyOutcome::REJECTED;
      ev.error_code = ErrorCode::EXCHANGE_REJECTED;
      ev.venue_error_code = "-2010";
      ev.error_message = "cancelReplace failed: both legs rejected";
    }

    if (on_ack) {
      on_ack(ev);
    }
    return RouterSendResult{.dispatched = true};
  }

  [[nodiscard]] RouterSendResult cancel_order(const CancelOrderCmd& cmd,
                                              AckCallback on_ack) override {
    sent_cancels.push_back(cmd);

    NormalizedEvent ev;
    ev.exec_key = ++next_exec_key;
    ev.source = EventSource::EXCHANGE_ACK;
    ev.venue = cmd.venue;
    ev.symbol = cmd.symbol;
    ev.client_order_id = cmd.client_order_id;
    ev.venue_cid = cmd.active_venue_cid;
    ev.exchange_order_id = cmd.exchange_order_id;
    ev.exchange_ts_ms = ++now_ms;
    ev.recv_ts_ms = ++now_ms;

    if (cancel_mode == CancelMode::ASYNC_DEFERRED) {
      ev.status = OrderStatus::CANCELED;
      deferred_acks.emplace_back(std::move(ev), std::move(on_ack));
      return RouterSendResult{.dispatched = true};
    }

    if (cancel_mode == CancelMode::SYNC_REJECTED) {
      ev.error_code = ErrorCode::INVALID_ORDER_STATE;
      ev.venue_error_code = "-2011";
      ev.error_message = "Unknown order sent";
      if (on_ack) {
        on_ack(ev);
      }
      return RouterSendResult{.dispatched = true};
    }

    ev.status = OrderStatus::CANCELED;
    if (on_ack) {
      on_ack(ev);
    }
    return RouterSendResult{.dispatched = true};
  }

  [[nodiscard]] bool query_open_orders(Venue,
                                       std::optional<std::string_view>,
                                       std::vector<NormalizedEvent>&,
                                       std::string*) override {
    return true;
  }

  [[nodiscard]] OrderStatusQueryResult query_order_status(
      const abex::QueryOrderStatusCmd&,
      NormalizedEvent&,
      std::string*) override {
    return OrderStatusQueryResult::NOT_FOUND;
  }

  void flush_deferred_acks() {
    auto pending = std::move(deferred_acks);
    deferred_acks.clear();
    for (auto& [ev, cb] : pending) {
      if (cb) {
        cb(ev);
      }
    }
  }
};

RiskLimitsConfig make_default_risk_config() {
  RiskLimitsConfig cfg;
  cfg.limits.push_back(InstrumentRiskLimit{
      .venue = "BINANCE",
      .symbol = "BTCUSDT",
      .max_order_size = "10",
      .min_order_size = "0.001",
      .max_notional = "500000",
      .min_notional = "10",
      .max_position = "5",
  });
  cfg.limits.push_back(InstrumentRiskLimit{
      .venue = "DERIBIT",
      .symbol = "BTC-PERPETUAL",
      .max_order_size = "100000",
      .min_order_size = "10",
      .max_notional = "100000",
      .min_notional = "10",
      .max_position = "200000",
  });
  return cfg;
}

class OmsIntegrationTest : public ::testing::Test {
 protected:
  void SetUp() override {
    std::string err;
    ASSERT_TRUE(risk.apply_config(make_default_risk_config(), &err)) << err;
    risk.set_reference_price_provider(
        [](Venue, std::string_view) -> std::optional<Decimal> {
          return D("60000");
        });
  }

  RiskEngine risk;
  MockOrderEntry oe;
};

TEST_F(OmsIntegrationTest, LimitOrderLifecycleNewLivePartialFilledWithWalAndWsBroadcast) {
  TempDirGuard tmp("abex_oms_lifecycle");
  WalWriter wal;
  std::string err;
  ASSERT_TRUE(wal.open_sync(tmp.path() / "gateway_wal.jsonl", &err)) << err;

  std::vector<OrderView> broadcasts;
  std::int64_t clock_val = 1765432100000LL;
  OrderManager oms(
      risk, &oe, &wal,
      [&](const OrderView& view) { broadcasts.push_back(view); },
      OrderManagerConfig{.clock_ms = [&] { return ++clock_val; }});
  oe.oms = &oms;

  SendOrderCmd cmd;
  cmd.client_order_id = "ord-limit-1";
  cmd.venue = Venue::BINANCE;
  cmd.symbol = "BTCUSDT";
  cmd.side = Side::BUY;
  cmd.type = OrderType::LIMIT;
  cmd.price = D("60000");
  cmd.quantity = D("1.0");
  cmd.tif = TimeInForce::GTC;

  CommandResult res = oms.handle_send_order(cmd);
  ASSERT_TRUE(res.ok);
  EXPECT_EQ(res.code, ErrorCode::OK);
  ASSERT_TRUE(res.order.has_value());
  EXPECT_EQ(res.order->status, OrderStatus::LIVE);
  EXPECT_EQ(res.order->exchangeOrderId, "EX-1001");
  EXPECT_EQ(res.order->version, 2U);
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("1.0"));
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").net_filled_qty, D("0"));

  // Partial fill 0.4 @ 60000
  NormalizedEvent pf;
  pf.exec_key_str = "BINANCE:EX-1001:trade:1";
  pf.source = EventSource::EXCHANGE_WS;
  pf.venue = Venue::BINANCE;
  pf.symbol = "BTCUSDT";
  pf.client_order_id = "ord-limit-1";
  pf.exchange_order_id = "EX-1001";
  pf.status = OrderStatus::PARTIALLY_FILLED;
  pf.price = D("60000");
  pf.quantity = D("1.0");
  pf.leg_cum_filled_qty = D("0.4");
  pf.leg_cum_filled_quote = D("24000");
  pf.exchange_ts_ms = 1765432100100LL;
  pf.recv_ts_ms = 1765432100101LL;

  ApplyResult r_pf = oms.on_normalized_event(pf);
  EXPECT_TRUE(r_pf.applied);
  EXPECT_EQ(r_pf.delta_filled_qty, D("0.4"));
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0.6"));
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").net_filled_qty, D("0.4"));

  // Full fill remaining 0.6 @ 60500 (total quote = 24000 + 36300 = 60300)
  NormalizedEvent fill;
  fill.exec_key_str = "BINANCE:EX-1001:trade:2";
  fill.source = EventSource::EXCHANGE_WS;
  fill.venue = Venue::BINANCE;
  fill.symbol = "BTCUSDT";
  fill.exchange_order_id = "EX-1001";  // Lookup via exchange_order_id index
  fill.status = OrderStatus::FILLED;
  fill.price = D("60000");
  fill.quantity = D("1.0");
  fill.leg_cum_filled_qty = D("1.0");
  fill.leg_cum_filled_quote = D("60300");
  fill.exchange_ts_ms = 1765432100200LL;
  fill.recv_ts_ms = 1765432100201LL;

  ApplyResult r_fill = oms.on_normalized_event(fill);
  EXPECT_TRUE(r_fill.applied);
  EXPECT_EQ(r_fill.delta_filled_qty, D("0.6"));

  const auto view = oms.get_order("ord-limit-1");
  ASSERT_TRUE(view.has_value());
  EXPECT_EQ(view->status, OrderStatus::FILLED);
  EXPECT_EQ(view->filledQuantity, "1");
  EXPECT_EQ(view->remainingQuantity, "0");
  ASSERT_TRUE(view->avgFillPrice.has_value());
  EXPECT_EQ(*view->avgFillPrice, "60300");
  EXPECT_TRUE(oms.get_live_orders().empty());
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0"));
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").net_filled_qty, D("1.0"));
  EXPECT_EQ(broadcasts.size(), 3U);  // LIVE, PARTIALLY_FILLED, FILLED

  // Verify WAL persisted ORDER_CREATED + 3 ORDER_EVENT entries
  wal.close();
  std::vector<WalEntry> entries;
  WalReplayStats wstats;
  ASSERT_TRUE(replay_wal(tmp.path() / "gateway_wal.jsonl",
                         [&](const WalEntry& e) { entries.push_back(e); },
                         &wstats, &err))
      << err;
  EXPECT_EQ(entries.size(), 4U);
  EXPECT_EQ(entries[0].record_type, "ORDER_CREATED");
  EXPECT_EQ(entries[1].record_type, "ORDER_EVENT");
  EXPECT_EQ(entries[2].record_type, "ORDER_EVENT");
  EXPECT_EQ(entries[3].record_type, "ORDER_EVENT");
}

TEST_F(OmsIntegrationTest, MarketOrderOmitsZeroPriceAndDeribitSellExposure) {
  OrderManager oms(risk, &oe);
  oe.oms = &oms;
  oe.ack_mode = MockOrderEntry::AckMode::SYNC_IMMEDIATE_FILL;

  SendOrderCmd bin_mkt;
  bin_mkt.client_order_id = "mkt-1";
  bin_mkt.venue = Venue::BINANCE;
  bin_mkt.symbol = "BTCUSDT";
  bin_mkt.side = Side::BUY;
  bin_mkt.type = OrderType::MARKET;
  bin_mkt.quantity = D("0.5");
  bin_mkt.tif = TimeInForce::IOC;

  CommandResult r1 = oms.handle_send_order(bin_mkt);
  ASSERT_TRUE(r1.ok);
  ASSERT_TRUE(r1.order.has_value());
  EXPECT_EQ(r1.order->status, OrderStatus::FILLED);
  EXPECT_FALSE(r1.order->price.has_value());
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").net_filled_qty, D("0.5"));

  oe.ack_mode = MockOrderEntry::AckMode::SYNC_LIVE;
  SendOrderCmd db_sell;
  db_sell.client_order_id = "db-sell-1";
  db_sell.venue = Venue::DERIBIT;
  db_sell.symbol = "BTC-PERPETUAL";
  db_sell.side = Side::SELL;
  db_sell.type = OrderType::LIMIT;
  db_sell.price = D("60000");
  db_sell.quantity = D("1000");
  db_sell.tif = TimeInForce::GTC;

  CommandResult r2 = oms.handle_send_order(db_sell);
  ASSERT_TRUE(r2.ok);
  EXPECT_EQ(risk.exposure(Venue::DERIBIT, "BTC-PERPETUAL").open_sell_qty,
            D("1000"));
  EXPECT_EQ(oms.get_live_orders(Venue::DERIBIT).size(), 1U);
  EXPECT_EQ(oms.get_live_orders(Venue::BINANCE).size(), 0U);
}

TEST_F(OmsIntegrationTest, WsBeforeRestRaceConvergesWithoutDoubleFillOrRegression) {
  OrderManager oms(risk, &oe);
  oe.oms = &oms;
  oe.ack_mode = MockOrderEntry::AckMode::WS_BEFORE_REST_FILLED;

  SendOrderCmd cmd;
  cmd.client_order_id = "race-1";
  cmd.venue = Venue::BINANCE;
  cmd.symbol = "BTCUSDT";
  cmd.side = Side::BUY;
  cmd.type = OrderType::LIMIT;
  cmd.price = D("60000");
  cmd.quantity = D("2.0");

  CommandResult res = oms.handle_send_order(cmd);
  ASSERT_TRUE(res.ok);
  ASSERT_TRUE(res.order.has_value());
  EXPECT_EQ(res.order->status, OrderStatus::FILLED);
  EXPECT_EQ(res.order->filledQuantity, "2");
  EXPECT_EQ(res.order->remainingQuantity, "0");
  // WS transitioned NEW -> FILLED (version 2); late REST LIVE ACK was ignored!
  EXPECT_EQ(res.order->version, 2U);
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0"));
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").net_filled_qty, D("2.0"));
}

TEST_F(OmsIntegrationTest, OutOfOrderDuplicateEventsAndTradeEventDeduplication) {
  OrderManager oms(risk, &oe);
  oe.oms = &oms;
  oe.ack_mode = MockOrderEntry::AckMode::ASYNC_DEFERRED;

  SendOrderCmd cmd;
  cmd.client_order_id = "dedup-1";
  cmd.venue = Venue::DERIBIT;
  cmd.symbol = "BTC-PERPETUAL";
  cmd.side = Side::BUY;
  cmd.type = OrderType::LIMIT;
  cmd.price = D("60000");
  cmd.quantity = D("100");

  CommandResult res = oms.handle_send_order(cmd);
  ASSERT_TRUE(res.ok);
  EXPECT_EQ(res.order->status, OrderStatus::NEW);

  // WS partial fill arrives before async ACK
  NormalizedEvent pf;
  pf.exec_key = 9001;
  pf.source = EventSource::EXCHANGE_WS;
  pf.venue = Venue::DERIBIT;
  pf.symbol = "BTC-PERPETUAL";
  pf.client_order_id = "dedup-1";
  pf.exchange_order_id = "EX-1001";
  pf.status = OrderStatus::PARTIALLY_FILLED;
  pf.price = D("60000");
  pf.quantity = D("100");
  pf.leg_cum_filled_qty = D("40");
  pf.leg_cum_filled_quote = D("2400000");
  EXPECT_TRUE(oms.on_normalized_event(pf).applied);

  // Exact duplicate WS event suppressed
  ApplyResult dup = oms.on_normalized_event(pf);
  EXPECT_FALSE(dup.applied);
  EXPECT_TRUE(dup.ignored_duplicate);

  // Stale lower fill qty ignored
  NormalizedEvent stale = pf;
  stale.exec_key = 9002;
  stale.leg_cum_filled_qty = D("20");
  ApplyResult stale_res = oms.on_normalized_event(stale);
  EXPECT_FALSE(stale_res.applied);
  EXPECT_TRUE(stale_res.ignored_stale);

  // Delayed REST ACK arrives claiming LIVE with 0 filled -> ignored cleanly
  oe.flush_deferred_acks();
  const auto view = oms.get_order("dedup-1");
  ASSERT_TRUE(view.has_value());
  EXPECT_EQ(view->status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(view->filledQuantity, "40");
  EXPECT_EQ(risk.exposure(Venue::DERIBIT, "BTC-PERPETUAL").open_buy_qty,
            D("60"));
  EXPECT_EQ(risk.exposure(Venue::DERIBIT, "BTC-PERPETUAL").net_filled_qty,
            D("40"));

  // TradeEvent deduplication never double-counts into filledQuantity
  TradeEvent tr;
  tr.venue = Venue::DERIBIT;
  tr.symbol = "BTC-PERPETUAL";
  tr.trade_id = "DB-T-777";
  tr.exchange_order_id = "EX-1001";
  tr.client_order_id = "dedup-1";
  tr.side = Side::BUY;
  tr.price = D("60000");
  tr.quantity = D("40");
  EXPECT_TRUE(oms.on_trade_event(tr));
  EXPECT_FALSE(oms.on_trade_event(tr));
  EXPECT_TRUE(oms.has_seen_trade(Venue::DERIBIT, "DB-T-777"));
  EXPECT_EQ(oms.seen_trade_count(), 1U);
  EXPECT_EQ(oms.get_order("dedup-1")->filledQuantity, "40");
}

TEST_F(OmsIntegrationTest, CancelWhileNewWithEmptyExchangeIdFallback) {
  OrderManager oms(risk, &oe);
  oe.oms = &oms;
  oe.ack_mode = MockOrderEntry::AckMode::ASYNC_DEFERRED;

  SendOrderCmd cmd;
  cmd.client_order_id = "cancel-new-1";
  cmd.venue = Venue::BINANCE;
  cmd.symbol = "BTCUSDT";
  cmd.side = Side::BUY;
  cmd.type = OrderType::LIMIT;
  cmd.price = D("59000");
  cmd.quantity = D("1.2");

  CommandResult send_res = oms.handle_send_order(cmd);
  ASSERT_TRUE(send_res.ok);
  EXPECT_EQ(send_res.order->status, OrderStatus::NEW);
  EXPECT_FALSE(send_res.order->exchangeOrderId.has_value());
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("1.2"));

  CancelOrderCmd cancel;
  cancel.client_order_id = "cancel-new-1";
  CommandResult cancel_res = oms.handle_cancel_order(cancel);
  ASSERT_TRUE(cancel_res.ok);
  ASSERT_TRUE(cancel_res.order.has_value());
  EXPECT_EQ(cancel_res.order->status, OrderStatus::CANCELED);
  ASSERT_EQ(oe.sent_cancels.size(), 1U);
  EXPECT_TRUE(oe.sent_cancels[0].exchange_order_id.empty());
  EXPECT_EQ(oe.sent_cancels[0].client_order_id, "cancel-new-1");
  EXPECT_EQ(oe.sent_cancels[0].active_venue_cid, "cancel-new-1");
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0"));

  // Idempotent second cancel returns 200 OK
  CommandResult cancel_again = oms.handle_cancel_order(cancel);
  EXPECT_TRUE(cancel_again.ok);
  EXPECT_TRUE(cancel_again.idempotent_replay);
  EXPECT_EQ(oe.sent_cancels.size(), 1U);
}

TEST_F(OmsIntegrationTest, BinanceCancelReplaceFullSuccessPreservesSupersededLegAndRisk) {
  OrderManager oms(risk, &oe);
  oe.oms = &oms;

  SendOrderCmd cmd;
  cmd.client_order_id = "cr-full-1";
  cmd.venue = Venue::BINANCE;
  cmd.symbol = "BTCUSDT";
  cmd.side = Side::BUY;
  cmd.type = OrderType::LIMIT;
  cmd.price = D("60000");
  cmd.quantity = D("1.0");
  ASSERT_TRUE(oms.handle_send_order(cmd).ok);  // EX-1001

  // Partial fill 0.3 on leg EX-1001
  NormalizedEvent pf1;
  pf1.exec_key_str = "BINANCE:EX-1001:fill:1";
  pf1.venue = Venue::BINANCE;
  pf1.symbol = "BTCUSDT";
  pf1.exchange_order_id = "EX-1001";
  pf1.status = OrderStatus::PARTIALLY_FILLED;
  pf1.price = D("60000");
  pf1.quantity = D("1.0");
  pf1.leg_cum_filled_qty = D("0.3");
  pf1.leg_cum_filled_quote = D("18000");
  ASSERT_TRUE(oms.on_normalized_event(pf1).applied);
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0.7"));
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").net_filled_qty, D("0.3"));

  // Modify: price -> 60500, quantity -> 1.5 (delta +0.5 -> remaining 1.2)
  oe.modify_mode = MockOrderEntry::ModifyMode::SYNC_FULL_SUCCESS;
  ModifyOrderCmd mod;
  mod.client_order_id = "cr-full-1";
  mod.new_price = D("60500");
  mod.new_quantity = D("1.5");
  CommandResult mres = oms.handle_modify_order(mod);
  ASSERT_TRUE(mres.ok);
  ASSERT_TRUE(mres.order.has_value());
  EXPECT_EQ(mres.order->exchangeOrderId, "EX-1002");
  EXPECT_EQ(mres.order->price, "60500");
  EXPECT_EQ(mres.order->quantity, "1.5");
  EXPECT_EQ(mres.order->filledQuantity, "0.3");
  EXPECT_EQ(mres.order->remainingQuantity, "1.2");
  ASSERT_EQ(oe.sent_modifies.size(), 1U);
  EXPECT_EQ(oe.sent_modifies[0].remaining_quantity, D("1.2"));
  EXPECT_EQ(oe.sent_modifies[0].new_venue_cid, "cr-full-1_r1");
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("1.2"));

  // Superseded leg EX-1001 remains indexed in reverse map
  EXPECT_EQ(oms.find_managed_order_by_exchange_id("EX-1001"),
            oms.find_managed_order("cr-full-1"));
  EXPECT_EQ(oms.find_managed_order_by_exchange_id("EX-1002"),
            oms.find_managed_order("cr-full-1"));

  // Late fill (0.3 -> 0.4) + CANCELED on superseded leg EX-1001 must NOT cancel logical order!
  NormalizedEvent late_sup_cancel;
  late_sup_cancel.exec_key_str = "BINANCE:EX-1001:cancel_after_fill";
  late_sup_cancel.venue = Venue::BINANCE;
  late_sup_cancel.symbol = "BTCUSDT";
  late_sup_cancel.exchange_order_id = "EX-1001";
  late_sup_cancel.status = OrderStatus::CANCELED;
  late_sup_cancel.price = D("60000");
  late_sup_cancel.leg_cum_filled_qty = D("0.4");
  late_sup_cancel.leg_cum_filled_quote = D("24000");
  ApplyResult sup_res = oms.on_normalized_event(late_sup_cancel);
  EXPECT_TRUE(sup_res.applied);
  EXPECT_TRUE(sup_res.ignored_superseded_leg);
  EXPECT_EQ(sup_res.delta_filled_qty, D("0.1"));
  EXPECT_EQ(oms.get_order("cr-full-1")->status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(oms.get_order("cr-full-1")->filledQuantity, "0.4");
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").net_filled_qty, D("0.4"));
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("1.1"));

  // Remaining 1.1 fills on new leg EX-1002 -> FILLED
  NormalizedEvent fill_new;
  fill_new.exec_key_str = "BINANCE:EX-1002:fill:1";
  fill_new.venue = Venue::BINANCE;
  fill_new.symbol = "BTCUSDT";
  fill_new.exchange_order_id = "EX-1002";
  fill_new.status = OrderStatus::FILLED;
  fill_new.price = D("60500");
  fill_new.quantity = D("1.5");
  fill_new.leg_cum_filled_qty = D("1.1");
  fill_new.leg_cum_filled_quote = D("66550");
  ASSERT_TRUE(oms.on_normalized_event(fill_new).applied);

  EXPECT_EQ(oms.get_order("cr-full-1")->status, OrderStatus::FILLED);
  EXPECT_EQ(oms.get_order("cr-full-1")->filledQuantity, "1.5");
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0"));
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").net_filled_qty, D("1.5"));
}

TEST_F(OmsIntegrationTest, BinanceCancelReplacePartialCancelOnlyAndRejectedConserveRiskAcrossOrders) {
  OrderManager oms(risk, &oe);
  oe.oms = &oms;

  // Keep a second sibling BUY order live on BTCUSDT to verify zero cross-order corruption
  SendOrderCmd sibling;
  sibling.client_order_id = "sibling-1";
  sibling.venue = Venue::BINANCE;
  sibling.symbol = "BTCUSDT";
  sibling.side = Side::BUY;
  sibling.type = OrderType::LIMIT;
  sibling.price = D("58000");
  sibling.quantity = D("1.0");
  ASSERT_TRUE(oms.handle_send_order(sibling).ok);

  // Target order A: qty = 1.0 (total open_buy_qty = 2.0)
  SendOrderCmd order_a;
  order_a.client_order_id = "order-a";
  order_a.venue = Venue::BINANCE;
  order_a.symbol = "BTCUSDT";
  order_a.side = Side::BUY;
  order_a.type = OrderType::LIMIT;
  order_a.price = D("59000");
  order_a.quantity = D("1.0");
  ASSERT_TRUE(oms.handle_send_order(order_a).ok);
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("2.0"));

  // 1) Modify increase (1.0 -> 1.5) REJECTED -> rolls back +0.5 leaving open_buy_qty = 2.0
  oe.modify_mode = MockOrderEntry::ModifyMode::SYNC_REJECTED;
  ModifyOrderCmd mod_inc_rej;
  mod_inc_rej.client_order_id = "order-a";
  mod_inc_rej.new_quantity = D("1.5");
  CommandResult r_inc_rej = oms.handle_modify_order(mod_inc_rej);
  EXPECT_FALSE(r_inc_rej.ok);
  EXPECT_EQ(r_inc_rej.code, ErrorCode::EXCHANGE_REJECTED);
  EXPECT_EQ(oms.get_order("order-a")->status, OrderStatus::LIVE);
  EXPECT_EQ(oms.get_order("order-a")->quantity, "1");
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("2.0"));

  // 2) Modify decrease (1.0 -> 0.6) REJECTED -> restores -0.4 leaving open_buy_qty = 2.0
  ModifyOrderCmd mod_dec_rej;
  mod_dec_rej.client_order_id = "order-a";
  mod_dec_rej.new_quantity = D("0.6");
  CommandResult r_dec_rej = oms.handle_modify_order(mod_dec_rej);
  EXPECT_FALSE(r_dec_rej.ok);
  EXPECT_EQ(oms.get_order("order-a")->status, OrderStatus::LIVE);
  EXPECT_EQ(oms.get_order("order-a")->quantity, "1");
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("2.0"));

  // 3) Modify increase (1.0 -> 1.4) PARTIAL_CANCEL_ONLY -> order-a becomes CANCELED,
  //    releasing ALL of order-a's exposure while preserving sibling-1's 1.0!
  oe.modify_mode = MockOrderEntry::ModifyMode::SYNC_PARTIAL_CANCEL_ONLY;
  ModifyOrderCmd mod_pco;
  mod_pco.client_order_id = "order-a";
  mod_pco.new_quantity = D("1.4");
  CommandResult r_pco = oms.handle_modify_order(mod_pco);
  EXPECT_FALSE(r_pco.ok);
  EXPECT_EQ(r_pco.code, ErrorCode::EXCHANGE_REJECTED);
  ASSERT_TRUE(r_pco.order.has_value());
  EXPECT_EQ(r_pco.order->status, OrderStatus::CANCELED);
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("1.0"));

  // 4) Modify decrease (1.0 -> 0.6) PARTIAL_CANCEL_ONLY on a third order ->
  //    releases exact remaining leaving sibling-1's 1.0 untouched!
  SendOrderCmd order_b = order_a;
  order_b.client_order_id = "order-b";
  ASSERT_TRUE(oms.handle_send_order(order_b).ok);
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("2.0"));

  ModifyOrderCmd mod_dec_pco;
  mod_dec_pco.client_order_id = "order-b";
  mod_dec_pco.new_quantity = D("0.6");
  CommandResult r_dec_pco = oms.handle_modify_order(mod_dec_pco);
  EXPECT_FALSE(r_dec_pco.ok);
  EXPECT_EQ(oms.get_order("order-b")->status, OrderStatus::CANCELED);
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("1.0"));
}

TEST_F(OmsIntegrationTest, ClientRetryIdempotencyEquivalentNumericsAndConflict) {
  OrderManager oms(risk, &oe);
  oe.oms = &oms;

  SendOrderCmd cmd1;
  cmd1.client_order_id = "idem-1";
  cmd1.venue = Venue::BINANCE;
  cmd1.symbol = "BTCUSDT";
  cmd1.side = Side::BUY;
  cmd1.type = OrderType::LIMIT;
  cmd1.price = D("60000.00");
  cmd1.quantity = D("0.100");

  CommandResult r1 = oms.handle_send_order(cmd1);
  ASSERT_TRUE(r1.ok);
  EXPECT_FALSE(r1.idempotent_replay);
  EXPECT_EQ(oe.sent_orders.size(), 1U);

  // Equivalent numeric formatting ("60000" vs "60000.00", "0.1" vs "0.100")
  // even while venue is disconnected must return existing order idempotently!
  oe.binance_connected = false;
  SendOrderCmd cmd2 = cmd1;
  cmd2.price = D("60000");
  cmd2.quantity = D("0.1");

  CommandResult r2 = oms.handle_send_order(cmd2);
  ASSERT_TRUE(r2.ok);
  EXPECT_TRUE(r2.idempotent_replay);
  ASSERT_TRUE(r2.order.has_value());
  EXPECT_EQ(r2.order->exchangeOrderId, r1.order->exchangeOrderId);
  EXPECT_EQ(oe.sent_orders.size(), 1U);
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0.1"));

  // Mismatched fingerprint returns 409 CLIENT_ORDER_ID_CONFLICT
  SendOrderCmd cmd3 = cmd1;
  cmd3.price = D("61000");
  CommandResult r3 = oms.handle_send_order(cmd3);
  EXPECT_FALSE(r3.ok);
  EXPECT_EQ(r3.code, ErrorCode::CLIENT_ORDER_ID_CONFLICT);
  EXPECT_EQ(abex::http_status(r3.code), 409);
  EXPECT_EQ(oe.sent_orders.size(), 1U);
}

TEST_F(OmsIntegrationTest, PreTradeRiskRejectAndVenueDisconnectAndAckTimeout) {
  TempDirGuard tmp("abex_oms_rejects");
  WalWriter wal;
  std::string err;
  ASSERT_TRUE(wal.open_sync(tmp.path() / "wal.jsonl", &err)) << err;

  OrderManager oms(risk, &oe, &wal);
  oe.oms = &oms;

  // 1) Venue disconnected returns 503 and does NOT lock clientOrderId
  oe.binance_connected = false;
  SendOrderCmd disconn;
  disconn.client_order_id = "retryable-cid";
  disconn.venue = Venue::BINANCE;
  disconn.symbol = "BTCUSDT";
  disconn.side = Side::BUY;
  disconn.type = OrderType::LIMIT;
  disconn.price = D("60000");
  disconn.quantity = D("0.5");
  CommandResult r_dis = oms.handle_send_order(disconn);
  EXPECT_FALSE(r_dis.ok);
  EXPECT_EQ(r_dis.code, ErrorCode::VENUE_DISCONNECTED);
  EXPECT_FALSE(oms.get_order("retryable-cid").has_value());

  // Reconnect -> same clientOrderId now succeeds!
  oe.binance_connected = true;
  CommandResult r_ok = oms.handle_send_order(disconn);
  ASSERT_TRUE(r_ok.ok);
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0.5"));

  // 2) Pre-trade risk reject records REJECTED order, leaves sibling exposure untouched
  SendOrderCmd too_big;
  too_big.client_order_id = "risk-rej-1";
  too_big.venue = Venue::BINANCE;
  too_big.symbol = "BTCUSDT";
  too_big.side = Side::BUY;
  too_big.type = OrderType::LIMIT;
  too_big.price = D("60000");
  too_big.quantity = D("50");  // > max_order_size (10)
  CommandResult r_risk = oms.handle_send_order(too_big);
  EXPECT_FALSE(r_risk.ok);
  EXPECT_EQ(r_risk.code, ErrorCode::RISK_MAX_ORDER_SIZE);
  EXPECT_EQ(abex::http_status(r_risk.code), 422);
  ASSERT_TRUE(r_risk.order.has_value());
  EXPECT_EQ(r_risk.order->status, OrderStatus::REJECTED);
  EXPECT_EQ(r_risk.order->rejectCode, "RISK_MAX_ORDER_SIZE");

  // Queryable via get_order, NOT in get_live_orders, exposure unchanged
  const auto q_rej = oms.get_order("risk-rej-1");
  ASSERT_TRUE(q_rej.has_value());
  EXPECT_EQ(q_rej->status, OrderStatus::REJECTED);
  EXPECT_EQ(oms.get_live_orders().size(), 1U);
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0.5"));

  // 3) EXCHANGE_ACK_TIMEOUT returns 202 and keeps order NEW, then WS converges
  oe.ack_mode = MockOrderEntry::AckMode::ACK_TIMEOUT;
  SendOrderCmd timeout_cmd;
  timeout_cmd.client_order_id = "timeout-1";
  timeout_cmd.venue = Venue::BINANCE;
  timeout_cmd.symbol = "BTCUSDT";
  timeout_cmd.side = Side::BUY;
  timeout_cmd.type = OrderType::LIMIT;
  timeout_cmd.price = D("59000");
  timeout_cmd.quantity = D("0.5");

  CommandResult r_to = oms.handle_send_order(timeout_cmd);
  EXPECT_FALSE(r_to.ok);
  EXPECT_EQ(r_to.code, ErrorCode::EXCHANGE_ACK_TIMEOUT);
  EXPECT_EQ(abex::http_status(r_to.code), 202);
  ASSERT_TRUE(r_to.order.has_value());
  EXPECT_EQ(r_to.order->status, OrderStatus::NEW);
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("1.0"));

  NormalizedEvent late_fill;
  late_fill.exec_key = 8888;
  late_fill.source = EventSource::EXCHANGE_WS;
  late_fill.venue = Venue::BINANCE;
  late_fill.symbol = "BTCUSDT";
  late_fill.client_order_id = "timeout-1";
  late_fill.exchange_order_id = "EX-9999";
  late_fill.status = OrderStatus::FILLED;
  late_fill.price = D("59000");
  late_fill.quantity = D("0.5");
  late_fill.leg_cum_filled_qty = D("0.5");
  late_fill.leg_cum_filled_quote = D("29500");
  ASSERT_TRUE(oms.on_normalized_event(late_fill).applied);
  EXPECT_EQ(oms.get_order("timeout-1")->status, OrderStatus::FILLED);
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0.5"));
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").net_filled_qty, D("0.5"));
}

TEST_F(OmsIntegrationTest, ModifyValidationErrorsPriceOnlyNotionalAndIdempotentModify) {
  OrderManager oms(risk, &oe);
  oe.oms = &oms;

  // Submit a MARKET order -> modify must return INVALID_ORDER_STATE (409)
  oe.ack_mode = MockOrderEntry::AckMode::SYNC_LIVE;
  SendOrderCmd mkt;
  mkt.client_order_id = "mkt-no-mod";
  mkt.venue = Venue::BINANCE;
  mkt.symbol = "BTCUSDT";
  mkt.side = Side::BUY;
  mkt.type = OrderType::MARKET;
  mkt.quantity = D("0.1");
  ASSERT_TRUE(oms.handle_send_order(mkt).ok);

  ModifyOrderCmd mod_mkt;
  mod_mkt.client_order_id = "mkt-no-mod";
  mod_mkt.new_price = D("60000");
  CommandResult r_mkt = oms.handle_modify_order(mod_mkt);
  EXPECT_FALSE(r_mkt.ok);
  EXPECT_EQ(r_mkt.code, ErrorCode::INVALID_ORDER_STATE);

  // Submit LIMIT order 2.0 @ 60000 (notional = 120,000 <= 500,000)
  SendOrderCmd lim;
  lim.client_order_id = "lim-mod-checks";
  lim.venue = Venue::BINANCE;
  lim.symbol = "BTCUSDT";
  lim.side = Side::BUY;
  lim.type = OrderType::LIMIT;
  lim.price = D("60000");
  lim.quantity = D("2.0");
  ASSERT_TRUE(oms.handle_send_order(lim).ok);

  // Partial fill 0.5
  NormalizedEvent pf;
  pf.exec_key = 7701;
  pf.venue = Venue::BINANCE;
  pf.symbol = "BTCUSDT";
  pf.client_order_id = "lim-mod-checks";
  pf.exchange_order_id = "EX-1002";
  pf.status = OrderStatus::PARTIALLY_FILLED;
  pf.price = D("60000");
  pf.quantity = D("2.0");
  pf.leg_cum_filled_qty = D("0.5");
  pf.leg_cum_filled_quote = D("30000");
  ASSERT_TRUE(oms.on_normalized_event(pf).applied);

  // Modify qty <= filledQuantity -> VALIDATION_ERROR (400)
  ModifyOrderCmd mod_bad_qty;
  mod_bad_qty.client_order_id = "lim-mod-checks";
  mod_bad_qty.new_quantity = D("0.5");
  CommandResult r_bad_qty = oms.handle_modify_order(mod_bad_qty);
  EXPECT_FALSE(r_bad_qty.ok);
  EXPECT_EQ(r_bad_qty.code, ErrorCode::VALIDATION_ERROR);

  // Price-only increase exceeding max_notional (300000 * 2.0 = 600,000 > 500,000) -> RISK_MAX_NOTIONAL (422)
  ModifyOrderCmd mod_notional;
  mod_notional.client_order_id = "lim-mod-checks";
  mod_notional.new_price = D("300000");
  CommandResult r_notional = oms.handle_modify_order(mod_notional);
  EXPECT_FALSE(r_notional.ok);
  EXPECT_EQ(r_notional.code, ErrorCode::RISK_MAX_NOTIONAL);

  // Idempotent modify (identical price & qty) returns 200 OK without routing
  ModifyOrderCmd mod_same;
  mod_same.client_order_id = "lim-mod-checks";
  mod_same.new_price = D("60000.00");
  mod_same.new_quantity = D("2.00");
  CommandResult r_same = oms.handle_modify_order(mod_same);
  EXPECT_TRUE(r_same.ok);
  EXPECT_TRUE(r_same.idempotent_replay);
  EXPECT_TRUE(oe.sent_modifies.empty());

  // Cancel on already-FILLED order returns INVALID_ORDER_STATE (409)
  NormalizedEvent fill_rest;
  fill_rest.exec_key = 7702;
  fill_rest.venue = Venue::BINANCE;
  fill_rest.symbol = "BTCUSDT";
  fill_rest.client_order_id = "lim-mod-checks";
  fill_rest.exchange_order_id = "EX-1002";
  fill_rest.status = OrderStatus::FILLED;
  fill_rest.price = D("60000");
  fill_rest.quantity = D("2.0");
  fill_rest.leg_cum_filled_qty = D("2.0");
  fill_rest.leg_cum_filled_quote = D("120000");
  ASSERT_TRUE(oms.on_normalized_event(fill_rest).applied);

  CancelOrderCmd canc_filled;
  canc_filled.client_order_id = "lim-mod-checks";
  CommandResult r_canc = oms.handle_cancel_order(canc_filled);
  EXPECT_FALSE(r_canc.ok);
  EXPECT_EQ(r_canc.code, ErrorCode::INVALID_ORDER_STATE);
}

TEST_F(OmsIntegrationTest, MultiOrderSlabPoolStressAndVenueCidLengthSafety) {
  // Raise max_position so 200 small orders can coexist in Slab pool
  RiskLimitsConfig stress_cfg = make_default_risk_config();
  stress_cfg.limits[0].max_position = "100";
  ASSERT_TRUE(risk.apply_config(stress_cfg));

  OrderManager oms(risk, &oe, nullptr, {},
                   OrderManagerConfig{.order_pool_slab_capacity = 32});
  oe.oms = &oms;

  // Long/special clientOrderId must map to <= 36 char Binance-safe venue_cid
  const std::string long_cid =
      "very/long:client:order:id:exceeding:36:characters:limit";
  const std::string vcid0 = OrderManager::make_venue_cid(long_cid, 0);
  const std::string vcid1 = OrderManager::make_venue_cid(long_cid, 1);
  EXPECT_LE(vcid0.size(), 36U);
  EXPECT_LE(vcid1.size(), 36U);
  EXPECT_NE(vcid0, vcid1);

  SendOrderCmd long_cmd;
  long_cmd.client_order_id = long_cid;
  long_cmd.venue = Venue::BINANCE;
  long_cmd.symbol = "BTCUSDT";
  long_cmd.side = Side::BUY;
  long_cmd.type = OrderType::LIMIT;
  long_cmd.price = D("60000");
  long_cmd.quantity = D("0.01");
  ASSERT_TRUE(oms.handle_send_order(long_cmd).ok);
  EXPECT_EQ(oms.find_managed_order_by_venue_cid(vcid0),
            oms.find_managed_order(long_cid));

  // Stress across 150 orders spanning multiple slabs (slab_capacity = 32)
  for (int i = 0; i < 150; ++i) {
    SendOrderCmd c;
    c.client_order_id = "stress-" + std::to_string(i);
    c.venue = Venue::BINANCE;
    c.symbol = "BTCUSDT";
    c.side = (i % 2 == 0) ? Side::BUY : Side::SELL;
    c.type = OrderType::LIMIT;
    c.price = D("60000");
    c.quantity = D("0.01");
    ASSERT_TRUE(oms.handle_send_order(c).ok);

    if (i % 3 == 0) {
      CancelOrderCmd canc;
      canc.client_order_id = c.client_order_id;
      ASSERT_TRUE(oms.handle_cancel_order(canc).ok);
    } else if (i % 3 == 1) {
      NormalizedEvent fill;
      fill.exec_key = static_cast<std::uint64_t>(20000 + i);
      fill.venue = Venue::BINANCE;
      fill.symbol = "BTCUSDT";
      fill.client_order_id = c.client_order_id;
      fill.status = OrderStatus::FILLED;
      fill.price = D("60000");
      fill.quantity = D("0.01");
      fill.leg_cum_filled_qty = D("0.01");
      fill.leg_cum_filled_quote = D("600");
      ASSERT_TRUE(oms.on_normalized_event(fill).applied);
    }
  }

  EXPECT_EQ(oms.order_count(), 151U);
  EXPECT_EQ(oms.live_order_count(), 51U);  // long_cmd + 50 live stress orders
}

}  // namespace
