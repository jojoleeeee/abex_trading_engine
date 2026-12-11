#include "gateway/reconciler/reconciler.h"

#include "common/config/config_loader.h"
#include "common/containers/hash_map.h"
#include "gateway/oms/order_manager.h"
#include "gateway/persistence/wal.h"
#include "gateway/risk/risk_engine.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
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
using abex::QueryOrderStatusCmd;
using abex::SendOrderCmd;
using abex::Side;
using abex::TimeInForce;
using abex::Venue;
using abex::config::InstrumentRiskLimit;
using abex::config::RiskLimitsConfig;
using abex::oms::AckCallback;
using abex::oms::CommandResult;
using abex::oms::IOrderEntryRouter;
using abex::oms::OrderManager;
using abex::oms::OrderStatusQueryResult;
using abex::oms::RouterSendResult;
using abex::persistence::WalEntry;
using abex::persistence::WalReplayStats;
using abex::persistence::WalWriter;
using abex::persistence::replay_wal;
using abex::reconciler::OrphanPolicy;
using abex::reconciler::Reconciler;
using abex::reconciler::ReconcilerConfig;
using abex::reconciler::ReconcileStats;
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

class ReconcileMockRouter final : public IOrderEntryRouter {
 public:
  bool binance_connected{true};
  bool binance_ready{true};
  bool deribit_connected{true};
  bool deribit_ready{true};

  bool fail_open_orders_query{false};
  std::vector<NormalizedEvent> binance_open_orders;
  std::vector<NormalizedEvent> deribit_open_orders;

  abex::StringHashMap<std::pair<OrderStatusQueryResult, NormalizedEvent>>
      status_responses;
  std::vector<QueryOrderStatusCmd> queried_status_cmds;
  std::function<void()> on_open_orders_hook;

  [[nodiscard]] bool is_venue_connected(Venue venue) const override {
    return venue == Venue::BINANCE ? binance_connected : deribit_connected;
  }

  [[nodiscard]] bool is_venue_ready(Venue venue) const override {
    return venue == Venue::BINANCE ? binance_ready : deribit_ready;
  }

  [[nodiscard]] RouterSendResult send_order(const SendOrderCmd&,
                                            AckCallback) override {
    return RouterSendResult{.dispatched = true};
  }

  [[nodiscard]] RouterSendResult modify_order(const ModifyOrderCmd&,
                                              AckCallback) override {
    return RouterSendResult{.dispatched = true};
  }

  [[nodiscard]] RouterSendResult cancel_order(const CancelOrderCmd&,
                                              AckCallback) override {
    return RouterSendResult{.dispatched = true};
  }

  [[nodiscard]] bool query_open_orders(Venue venue,
                                       std::optional<std::string_view> symbol,
                                       std::vector<NormalizedEvent>& out,
                                       std::string* err) override {
    if (on_open_orders_hook) {
      on_open_orders_hook();
    }
    if (fail_open_orders_query) {
      if (err != nullptr) *err = "Mock openOrders RPC timeout";
      return false;
    }
    const auto& src =
        (venue == Venue::BINANCE) ? binance_open_orders : deribit_open_orders;
    for (const auto& ev : src) {
      if (!symbol.has_value() || ev.symbol == *symbol) {
        out.push_back(ev);
      }
    }
    return true;
  }

  [[nodiscard]] OrderStatusQueryResult query_order_status(
      const QueryOrderStatusCmd& cmd,
      NormalizedEvent& out,
      std::string* err) override {
    queried_status_cmds.push_back(cmd);
    if (const auto it = status_responses.find(cmd.client_order_id);
        it != status_responses.end()) {
      out = it->second.second;
      if (it->second.first == OrderStatusQueryResult::ERROR && err != nullptr) {
        *err = "Mock order status error";
      }
      return it->second.first;
    }
    return OrderStatusQueryResult::NOT_FOUND;
  }
};

RiskLimitsConfig make_risk_config() {
  RiskLimitsConfig cfg;
  cfg.limits.push_back(InstrumentRiskLimit{
      .venue = "BINANCE",
      .symbol = "BTCUSDT",
      .max_order_size = "10",
      .min_order_size = "0.001",
      .max_notional = "1000000",
      .min_notional = "10",
      .max_position = "10",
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

TEST(ReconcilerTest, StartupWalReplayWithTornTrailingLineReconstructsOmsAndRisk) {
  TempDirGuard tmp("abex_reconcile_wal");
  const auto wal_path = tmp.path() / "gateway_wal.jsonl";

  // Pre-crash session writes WAL records for diverse order states
  {
    WalWriter wal;
    std::string err;
    ASSERT_TRUE(wal.open_sync(wal_path, &err)) << err;

    // 1. Filled BUY 0.5
    SendOrderCmd c1;
    c1.client_order_id = "abex-filled";
    c1.venue = Venue::BINANCE;
    c1.symbol = "BTCUSDT";
    c1.side = Side::BUY;
    c1.type = OrderType::LIMIT;
    c1.price = D("60000");
    c1.quantity = D("0.5");
    c1.active_venue_cid = "abex-filled";
    c1.created_at_ms = 1000;
    ASSERT_TRUE(wal.append_order_created(
        c1, abex::compute_send_fingerprint(c1), 1000, &err))
        << err;

    NormalizedEvent e1;
    e1.exec_key = 101;
    e1.source = EventSource::EXCHANGE_WS;
    e1.venue = Venue::BINANCE;
    e1.symbol = "BTCUSDT";
    e1.client_order_id = "abex-filled";
    e1.exchange_order_id = "EX-1";
    e1.status = OrderStatus::FILLED;
    e1.price = D("60000");
    e1.quantity = D("0.5");
    e1.leg_cum_filled_qty = D("0.5");
    e1.leg_cum_filled_quote = D("30000");
    ASSERT_TRUE(wal.append_order_event(e1, 1005, &err)) << err;

    // 2. Multi-leg cancelReplace order: 0.2 filled on EX-2, amended to EX-2B (qty 1.0)
    SendOrderCmd c2 = c1;
    c2.client_order_id = "abex-multileg";
    c2.quantity = D("0.8");
    c2.active_venue_cid = "abex-multileg";
    ASSERT_TRUE(wal.append_order_created(
        c2, abex::compute_send_fingerprint(c2), 1010, &err))
        << err;

    NormalizedEvent e2_pf;
    e2_pf.exec_key = 102;
    e2_pf.venue = Venue::BINANCE;
    e2_pf.symbol = "BTCUSDT";
    e2_pf.client_order_id = "abex-multileg";
    e2_pf.exchange_order_id = "EX-2";
    e2_pf.status = OrderStatus::PARTIALLY_FILLED;
    e2_pf.price = D("60000");
    e2_pf.quantity = D("0.8");
    e2_pf.leg_cum_filled_qty = D("0.2");
    e2_pf.leg_cum_filled_quote = D("12000");
    ASSERT_TRUE(wal.append_order_event(e2_pf, 1015, &err)) << err;

    NormalizedEvent e2_mod;
    e2_mod.exec_key = 103;
    e2_mod.venue = Venue::BINANCE;
    e2_mod.symbol = "BTCUSDT";
    e2_mod.client_order_id = "abex-multileg";
    e2_mod.exchange_order_id = "EX-2B";
    e2_mod.replaced_exchange_order_id = "EX-2";
    e2_mod.venue_cid = "abex-multileg_r1";
    e2_mod.modify_outcome = ModifyOutcome::FULL_SUCCESS;
    e2_mod.status = OrderStatus::LIVE;
    e2_mod.price = D("60500");
    e2_mod.quantity = D("1.0");
    ASSERT_TRUE(wal.append_order_event(e2_mod, 1020, &err)) << err;

    // 3. Risk-rejected order (must contribute 0 open exposure)
    SendOrderCmd c3 = c1;
    c3.client_order_id = "abex-rejected";
    c3.quantity = D("99");
    c3.active_venue_cid = "abex-rejected";
    ASSERT_TRUE(wal.append_order_created(
        c3, abex::compute_send_fingerprint(c3), 1025, &err))
        << err;

    NormalizedEvent e3;
    e3.exec_key = 104;
    e3.source = EventSource::RISK_REJECT;
    e3.venue = Venue::BINANCE;
    e3.symbol = "BTCUSDT";
    e3.client_order_id = "abex-rejected";
    e3.status = OrderStatus::REJECTED;
    e3.error_code = ErrorCode::RISK_MAX_ORDER_SIZE;
    e3.error_message = "Too big";
    ASSERT_TRUE(wal.append_order_event(e3, 1026, &err)) << err;

    wal.close();
  }

  // Append a truncated trailing JSON line simulating hard crash mid-write
  {
    std::ofstream ofs(wal_path, std::ios::app | std::ios::binary);
    ofs << "{\"wal_seq\":999,\"ts_ms\":2000,\"record_type\":\"ORDER_CREA";
  }

  RiskEngine risk;
  std::string err;
  ASSERT_TRUE(risk.apply_config(make_risk_config(), &err)) << err;
  ReconcileMockRouter router;
  OrderManager oms(risk, &router);
  Reconciler reconciler(oms, router, nullptr);

  WalReplayStats wstats;
  ASSERT_TRUE(reconciler.replay_startup_wal(wal_path, &wstats, &err)) << err;
  EXPECT_EQ(wstats.entries_replayed, 7U);
  EXPECT_TRUE(wstats.truncated_trailing_torn_line);

  // Verify OMS state + multi-leg + RiskEngine exposures
  const auto v_filled = oms.get_order("abex-filled");
  ASSERT_TRUE(v_filled.has_value());
  EXPECT_EQ(v_filled->status, OrderStatus::FILLED);

  const auto v_multi = oms.get_order("abex-multileg");
  ASSERT_TRUE(v_multi.has_value());
  EXPECT_EQ(v_multi->exchangeOrderId, "EX-2B");
  EXPECT_EQ(v_multi->filledQuantity, "0.2");
  EXPECT_EQ(v_multi->remainingQuantity, "0.8");
  EXPECT_EQ(oms.find_managed_order_by_exchange_id("EX-2"),
            oms.find_managed_order("abex-multileg"));

  // net_filled = 0.5 (abex-filled) + 0.2 (abex-multileg) = 0.7
  // open_buy = 0.8 (abex-multileg remaining)
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").net_filled_qty, D("0.7"));
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0.8"));
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_sell_qty, D("0"));

  // Idempotency survives crash/replay: same params -> replay, mismatch -> 409
  SendOrderCmd retry_ok;
  retry_ok.client_order_id = "abex-filled";
  retry_ok.venue = Venue::BINANCE;
  retry_ok.symbol = "BTCUSDT";
  retry_ok.side = Side::BUY;
  retry_ok.type = OrderType::LIMIT;
  retry_ok.price = D("60000.00");
  retry_ok.quantity = D("0.50");
  CommandResult r_idem = oms.handle_send_order(retry_ok);
  EXPECT_TRUE(r_idem.ok);
  EXPECT_TRUE(r_idem.idempotent_replay);

  retry_ok.price = D("61000");
  CommandResult r_conf = oms.handle_send_order(retry_ok);
  EXPECT_FALSE(r_conf.ok);
  EXPECT_EQ(r_conf.code, ErrorCode::CLIENT_ORDER_ID_CONFLICT);
}

TEST(ReconcilerTest, MissingWalIsCleanAndMidFileCorruptionFailsFast) {
  TempDirGuard tmp("abex_reconcile_corrupt");
  RiskEngine risk;
  ReconcileMockRouter router;
  OrderManager oms(risk, &router);
  Reconciler reconciler(oms, router);

  WalReplayStats stats;
  std::string err;
  ASSERT_TRUE(reconciler.replay_startup_wal(tmp.path() / "missing.jsonl",
                                            &stats, &err))
      << err;
  EXPECT_EQ(stats.entries_replayed, 0U);

  const auto bad_wal = tmp.path() / "corrupt.jsonl";
  {
    std::ofstream ofs(bad_wal);
    ofs << "{\"wal_seq\":1,\"ts_ms\":10,\"record_type\":\"RECONCILE_MARK\","
           "\"payload_json\":\"{}\"}\n";
    ofs << "{CORRUPT_MID_LINE\n";
    ofs << "{\"wal_seq\":3,\"ts_ms\":12,\"record_type\":\"RECONCILE_MARK\","
           "\"payload_json\":\"{}\"}\n";
  }
  EXPECT_FALSE(reconciler.replay_startup_wal(bad_wal, &stats, &err));
  EXPECT_FALSE(err.empty());
}

TEST(ReconcilerTest, BidirectionalReconcileMissingOrderStatusLostNewAndWsBuffering) {
  TempDirGuard tmp("abex_reconcile_bidir");
  const auto wal_path = tmp.path() / "gateway_wal.jsonl";

  {
    WalWriter wal;
    std::string err;
    ASSERT_TRUE(wal.open_sync(wal_path, &err)) << err;

    auto write_created = [&](std::string cid, const char* qty) {
      SendOrderCmd cmd;
      cmd.client_order_id = cid;
      cmd.venue = Venue::BINANCE;
      cmd.symbol = "BTCUSDT";
      cmd.side = Side::BUY;
      cmd.type = OrderType::LIMIT;
      cmd.price = D("60000");
      cmd.quantity = D(qty);
      cmd.active_venue_cid = cid;
      cmd.created_at_ms = 1000;
      ASSERT_TRUE(wal.append_order_created(
          cmd, abex::compute_send_fingerprint(cmd), 1000, &err))
          << err;
    };
    auto write_live = [&](std::string cid, std::string exch_id, const char* qty,
                          std::uint64_t key) {
      NormalizedEvent ev;
      ev.exec_key = key;
      ev.source = EventSource::EXCHANGE_ACK;
      ev.venue = Venue::BINANCE;
      ev.symbol = "BTCUSDT";
      ev.client_order_id = std::move(cid);
      ev.exchange_order_id = std::move(exch_id);
      ev.status = OrderStatus::LIVE;
      ev.price = D("60000");
      ev.quantity = D(qty);
      ASSERT_TRUE(wal.append_order_event(ev, 1005, &err)) << err;
    };

    write_created("abex-live", "1.0");
    write_live("abex-live", "EX-LIVE", "1.0", 201);

    write_created("abex-filled-off", "0.5");
    write_live("abex-filled-off", "EX-FILL", "0.5", 202);

    write_created("abex-canc-off", "0.4");
    write_live("abex-canc-off", "EX-CANC", "0.4", 203);

    write_created("abex-lost-new", "0.3");  // Never got ACK before crash
    wal.close();
  }

  RiskEngine risk;
  std::string err;
  ASSERT_TRUE(risk.apply_config(make_risk_config(), &err)) << err;

  WalWriter live_wal;
  ASSERT_TRUE(live_wal.open_sync(wal_path, &err)) << err;

  ReconcileMockRouter router;
  OrderManager oms(risk, &router, &live_wal);
  Reconciler reconciler(oms, router, &live_wal,
                        ReconcilerConfig{.adopt_prefix = "abex-"});

  ASSERT_TRUE(reconciler.replay_startup_wal(wal_path, nullptr, &err)) << err;
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("2.2"));

  // Step 2: Enter buffering mode -> new send_order rejected with VENUE_NOT_READY
  reconciler.begin_reconcile(Venue::BINANCE);
  EXPECT_TRUE(reconciler.is_reconciling(Venue::BINANCE));
  EXPECT_FALSE(oms.is_venue_ready(Venue::BINANCE));

  SendOrderCmd blocked_cmd;
  blocked_cmd.client_order_id = "blocked-while-reconciling";
  blocked_cmd.venue = Venue::BINANCE;
  blocked_cmd.symbol = "BTCUSDT";
  blocked_cmd.side = Side::BUY;
  blocked_cmd.type = OrderType::LIMIT;
  blocked_cmd.price = D("60000");
  blocked_cmd.quantity = D("0.1");
  CommandResult r_blocked = oms.handle_send_order(blocked_cmd);
  EXPECT_FALSE(r_blocked.ok);
  EXPECT_EQ(r_blocked.code, ErrorCode::VENUE_NOT_READY);

  // Configure exchange openOrders snapshot (contains abex-live with 0.2 filled)
  NormalizedEvent snap_live;
  snap_live.exec_key_str = "BINANCE:EX-LIVE:PF:0.2";
  snap_live.source = EventSource::RECONCILE;
  snap_live.venue = Venue::BINANCE;
  snap_live.symbol = "BTCUSDT";
  snap_live.client_order_id = "abex-live";
  snap_live.exchange_order_id = "EX-LIVE";
  snap_live.status = OrderStatus::PARTIALLY_FILLED;
  snap_live.price = D("60000");
  snap_live.quantity = D("1.0");
  snap_live.leg_cum_filled_qty = D("0.2");
  snap_live.leg_cum_filled_quote = D("12000");
  router.binance_open_orders.push_back(snap_live);

  // Configure individual query_order_status responses for orders absent from openOrders
  NormalizedEvent st_filled;
  st_filled.exec_key_str = "BINANCE:EX-FILL:FILLED:0.5";
  st_filled.source = EventSource::RECONCILE;
  st_filled.venue = Venue::BINANCE;
  st_filled.symbol = "BTCUSDT";
  st_filled.client_order_id = "abex-filled-off";
  st_filled.exchange_order_id = "EX-FILL";
  st_filled.status = OrderStatus::FILLED;
  st_filled.price = D("60000");
  st_filled.quantity = D("0.5");
  st_filled.leg_cum_filled_qty = D("0.5");
  st_filled.leg_cum_filled_quote = D("30000");
  router.status_responses["abex-filled-off"] = {OrderStatusQueryResult::FOUND,
                                                st_filled};

  NormalizedEvent st_canc;
  st_canc.exec_key_str = "BINANCE:EX-CANC:CANCELED:0";
  st_canc.source = EventSource::RECONCILE;
  st_canc.venue = Venue::BINANCE;
  st_canc.symbol = "BTCUSDT";
  st_canc.client_order_id = "abex-canc-off";
  st_canc.exchange_order_id = "EX-CANC";
  st_canc.status = OrderStatus::CANCELED;
  st_canc.price = D("60000");
  st_canc.quantity = D("0.4");
  router.status_responses["abex-canc-off"] = {OrderStatusQueryResult::FOUND,
                                              st_canc};
  // abex-lost-new absent -> default NOT_FOUND

  // Push WS events during snapshot query (one overlapping dedup key + one newer fill)
  router.on_open_orders_hook = [&]() {
    NormalizedEvent ws_dup = snap_live;
    ws_dup.source = EventSource::EXCHANGE_WS;
    reconciler.on_ws_event(ws_dup);

    NormalizedEvent ws_newer;
    ws_newer.exec_key_str = "BINANCE:EX-LIVE:PF:0.6";
    ws_newer.source = EventSource::EXCHANGE_WS;
    ws_newer.venue = Venue::BINANCE;
    ws_newer.symbol = "BTCUSDT";
    ws_newer.client_order_id = "abex-live";
    ws_newer.exchange_order_id = "EX-LIVE";
    ws_newer.status = OrderStatus::PARTIALLY_FILLED;
    ws_newer.price = D("60000");
    ws_newer.quantity = D("1.0");
    ws_newer.leg_cum_filled_qty = D("0.6");
    ws_newer.leg_cum_filled_quote = D("36000");
    reconciler.on_ws_event(ws_newer);
  };

  ReconcileStats rstats;
  ASSERT_TRUE(reconciler.reconcile_venue(Venue::BINANCE, &rstats, &err))
      << err;

  EXPECT_FALSE(reconciler.is_reconciling(Venue::BINANCE));
  EXPECT_TRUE(reconciler.is_venue_reconciled(Venue::BINANCE));
  EXPECT_TRUE(oms.is_venue_ready(Venue::BINANCE));

  EXPECT_EQ(rstats.snapshot_open_orders, 1U);
  EXPECT_EQ(rstats.matched_local_orders, 1U);
  EXPECT_EQ(rstats.missing_queried_orders, 3U);
  EXPECT_EQ(rstats.lost_before_submission_orders, 1U);
  EXPECT_EQ(rstats.drained_ws_events, 2U);

  // Verify final order states
  EXPECT_EQ(oms.get_order("abex-live")->status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(oms.get_order("abex-live")->filledQuantity, "0.6");
  EXPECT_EQ(oms.get_order("abex-filled-off")->status, OrderStatus::FILLED);
  EXPECT_EQ(oms.get_order("abex-canc-off")->status, OrderStatus::CANCELED);

  const auto lost_view = oms.get_order("abex-lost-new");
  ASSERT_TRUE(lost_view.has_value());
  EXPECT_EQ(lost_view->status, OrderStatus::REJECTED);
  EXPECT_EQ(lost_view->rejectReason, "LOST_BEFORE_SUBMISSION");

  // RiskEngine exposure conservation:
  // net_filled = 0.6 (abex-live) + 0.5 (abex-filled-off) = 1.1
  // open_buy   = 0.4 (abex-live remaining)
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").net_filled_qty, D("1.1"));
  EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0.4"));

  // RECONCILE_MARK persisted to WAL
  live_wal.close();
  std::vector<WalEntry> entries;
  ASSERT_TRUE(replay_wal(wal_path,
                         [&](const WalEntry& e) { entries.push_back(e); },
                         nullptr, &err))
      << err;
  EXPECT_EQ(entries.back().record_type, "RECONCILE_MARK");
}

TEST(ReconcilerTest, OrphanPolicyAdoptVsLogAndIgnoreWithPrefixFiltering) {
  TempDirGuard tmp("abex_reconcile_orphan");
  const auto wal_path = tmp.path() / "orphan_wal.jsonl";

  NormalizedEvent gw_orphan;
  gw_orphan.exec_key_str = "BINANCE:EX-ORPHAN-1:LIVE";
  gw_orphan.source = EventSource::RECONCILE;
  gw_orphan.venue = Venue::BINANCE;
  gw_orphan.symbol = "BTCUSDT";
  gw_orphan.client_order_id = "abex-orphan-1";
  gw_orphan.venue_cid = "abex-orphan-1";
  gw_orphan.exchange_order_id = "EX-ORPHAN-1";
  gw_orphan.status = OrderStatus::PARTIALLY_FILLED;
  gw_orphan.price = D("60000");
  gw_orphan.quantity = D("1.0");
  gw_orphan.leg_cum_filled_qty = D("0.25");
  gw_orphan.leg_cum_filled_quote = D("15000");

  NormalizedEvent manual_orphan;
  manual_orphan.exec_key_str = "BINANCE:EX-MANUAL-1:LIVE";
  manual_orphan.source = EventSource::RECONCILE;
  manual_orphan.venue = Venue::BINANCE;
  manual_orphan.symbol = "BTCUSDT";
  manual_orphan.client_order_id = "manual-web-999";
  manual_orphan.exchange_order_id = "EX-MANUAL-1";
  manual_orphan.status = OrderStatus::LIVE;
  manual_orphan.price = D("59000");
  manual_orphan.quantity = D("2.0");

  // Case A: OrphanPolicy::ADOPT with adopt_prefix = "abex-"
  {
    RiskEngine risk;
    std::string err;
    ASSERT_TRUE(risk.apply_config(make_risk_config(), &err)) << err;
    WalWriter wal;
    ASSERT_TRUE(wal.open_sync(wal_path, &err)) << err;
    ReconcileMockRouter router;
    router.binance_open_orders = {gw_orphan, manual_orphan};

    OrderManager oms(risk, &router, &wal);
    Reconciler reconciler(oms, router, &wal,
                          ReconcilerConfig{
                              .adopt_prefix = "abex-",
                              .orphan_policy = OrphanPolicy::ADOPT,
                          });

    ReconcileStats stats;
    ASSERT_TRUE(reconciler.run_startup_recovery(wal_path, {Venue::BINANCE},
                                                &stats, &err))
        << err;
    EXPECT_EQ(stats.adopted_orders, 1U);
    EXPECT_EQ(stats.ignored_orphans, 1U);
    EXPECT_FALSE(stats.warnings.empty());

    const auto adopted = oms.get_order("abex-orphan-1");
    ASSERT_TRUE(adopted.has_value());
    EXPECT_EQ(adopted->status, OrderStatus::PARTIALLY_FILLED);
    EXPECT_EQ(adopted->filledQuantity, "0.25");
    EXPECT_EQ(adopted->remainingQuantity, "0.75");
    EXPECT_FALSE(oms.get_order("manual-web-999").has_value());

    // RiskEngine tracks adopted order's filled and remaining open exposure
    EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").net_filled_qty,
              D("0.25"));
    EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0.75"));
  }

  // Case B: OrphanPolicy::LOG_AND_IGNORE ignores both orphans
  {
    RiskEngine risk;
    std::string err;
    ASSERT_TRUE(risk.apply_config(make_risk_config(), &err)) << err;
    ReconcileMockRouter router;
    router.binance_open_orders = {gw_orphan, manual_orphan};

    OrderManager oms(risk, &router);
    Reconciler reconciler(oms, router, nullptr,
                          ReconcilerConfig{
                              .adopt_prefix = "abex-",
                              .orphan_policy = OrphanPolicy::LOG_AND_IGNORE,
                          });

    reconciler.begin_reconcile(Venue::BINANCE);
    ReconcileStats stats;
    ASSERT_TRUE(reconciler.reconcile_venue(Venue::BINANCE, &stats, &err))
        << err;
    EXPECT_EQ(stats.adopted_orders, 0U);
    EXPECT_EQ(stats.ignored_orphans, 2U);
    EXPECT_EQ(stats.warnings.size(), 2U);
    EXPECT_EQ(oms.order_count(), 0U);
    EXPECT_EQ(risk.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, D("0"));
  }
}

}  // namespace
