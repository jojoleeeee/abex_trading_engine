#include "gateway/oms/state_machine.h"

#include <gtest/gtest.h>

#include <string>

namespace {

using abex::Decimal;
using abex::ErrorCode;
using abex::EventSource;
using abex::ModifyOutcome;
using abex::NormalizedEvent;
using abex::OrderRecord;
using abex::OrderStatus;
using abex::OrderType;
using abex::Side;
using abex::TimeInForce;
using abex::Venue;
using abex::oms::ApplyResult;
using abex::oms::ManagedOrder;
using abex::oms::apply_event;
using abex::oms::is_superseded_leg;

Decimal D(const char* s) {
  return Decimal::parse(s).value();
}

ManagedOrder make_new_order(const char* qty = "1.0", const char* price = "60000",
                            Venue venue = Venue::BINANCE) {
  ManagedOrder mo;
  mo.record.client_order_id = "cid-1";
  mo.record.venue = venue;
  mo.record.symbol = (venue == Venue::BINANCE) ? "BTCUSDT" : "BTC-PERPETUAL";
  mo.record.side = Side::BUY;
  mo.record.type = OrderType::LIMIT;
  mo.record.price = D(price);
  mo.record.quantity = D(qty);
  mo.record.tif = TimeInForce::GTC;
  mo.record.status = OrderStatus::NEW;
  mo.record.active_venue_cid = "cid-1";
  mo.record.version = 1;
  mo.record.created_at_ms = 1000;
  mo.record.updated_at_ms = 1000;
  return mo;
}

NormalizedEvent make_event(std::uint64_t exec_key, OrderStatus status,
                           const char* exch_id = "E1",
                           const char* cum_qty = "0",
                           const char* cum_quote = "0",
                           EventSource src = EventSource::EXCHANGE_WS) {
  NormalizedEvent ev;
  ev.exec_key = exec_key;
  ev.source = src;
  ev.venue = Venue::BINANCE;
  ev.symbol = "BTCUSDT";
  ev.client_order_id = "cid-1";
  ev.exchange_order_id = exch_id;
  ev.status = status;
  ev.leg_cum_filled_qty = D(cum_qty);
  ev.leg_cum_filled_quote = D(cum_quote);
  ev.exchange_ts_ms = 2000;
  ev.recv_ts_ms = 2001;
  return ev;
}

TEST(StateMachineTest, LegalTransitionNewLivePartiallyFilledFilled) {
  ManagedOrder mo = make_new_order("1.0", "60000");

  // NEW -> LIVE
  auto ack = make_event(101, OrderStatus::LIVE, "E1", "0", "0",
                        EventSource::EXCHANGE_ACK);
  ack.price = D("60000");
  ack.quantity = D("1.0");
  ApplyResult r1 = apply_event(mo, ack);
  EXPECT_TRUE(r1.applied);
  EXPECT_FALSE(r1.ignored_duplicate);
  EXPECT_FALSE(r1.ignored_stale);
  EXPECT_EQ(mo.record.status, OrderStatus::LIVE);
  EXPECT_EQ(mo.record.exchange_order_id, "E1");
  ASSERT_TRUE(r1.newly_bound_exchange_order_id.has_value());
  EXPECT_EQ(*r1.newly_bound_exchange_order_id, "E1");
  EXPECT_EQ(r1.delta_filled_qty, D("0"));
  EXPECT_EQ(r1.delta_open_qty_released, D("0"));
  EXPECT_EQ(mo.record.version, 2U);
  EXPECT_EQ(mo.record.remaining_quantity(), D("1.0"));

  // LIVE -> PARTIALLY_FILLED (0.4 @ 60000)
  auto pf1 = make_event(102, OrderStatus::PARTIALLY_FILLED, "E1", "0.4", "24000");
  pf1.exchange_ts_ms = 2100;
  pf1.recv_ts_ms = 2101;
  ApplyResult r2 = apply_event(mo, pf1);
  EXPECT_TRUE(r2.applied);
  EXPECT_EQ(mo.record.status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(r2.delta_filled_qty, D("0.4"));
  EXPECT_EQ(mo.record.filled_quantity(), D("0.4"));
  EXPECT_EQ(mo.record.remaining_quantity(), D("0.6"));
  EXPECT_EQ(mo.record.avg_fill_price(), D("60000"));
  EXPECT_EQ(mo.record.version, 3U);

  // PARTIALLY_FILLED -> PARTIALLY_FILLED (total 0.7: +0.3 @ 61000)
  auto pf2 = make_event(103, OrderStatus::PARTIALLY_FILLED, "E1", "0.7", "42300");
  pf2.exchange_ts_ms = 2200;
  pf2.recv_ts_ms = 2201;
  ApplyResult r3 = apply_event(mo, pf2);
  EXPECT_TRUE(r3.applied);
  EXPECT_EQ(mo.record.status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(r3.delta_filled_qty, D("0.3"));
  EXPECT_EQ(mo.record.filled_quantity(), D("0.7"));
  EXPECT_EQ(mo.record.remaining_quantity(), D("0.3"));
  EXPECT_EQ(mo.record.version, 4U);

  // PARTIALLY_FILLED -> FILLED (total 1.0: +0.3 @ 62000 -> quote 60900)
  auto fill = make_event(104, OrderStatus::FILLED, "E1", "1.0", "60900");
  fill.exchange_ts_ms = 2300;
  fill.recv_ts_ms = 2301;
  ApplyResult r4 = apply_event(mo, fill);
  EXPECT_TRUE(r4.applied);
  EXPECT_EQ(mo.record.status, OrderStatus::FILLED);
  EXPECT_EQ(r4.delta_filled_qty, D("0.3"));
  EXPECT_EQ(r4.delta_open_qty_released, D("0"));
  EXPECT_EQ(mo.record.filled_quantity(), D("1.0"));
  EXPECT_EQ(mo.record.remaining_quantity(), D("0"));
  EXPECT_EQ(mo.record.avg_fill_price(), D("60900"));
  EXPECT_EQ(mo.record.version, 5U);
}

TEST(StateMachineTest, LegalTransitionNewToRejected) {
  ManagedOrder mo = make_new_order("2.5", "60000");

  auto rej = make_event(201, OrderStatus::REJECTED, "", "0", "0",
                        EventSource::RISK_REJECT);
  rej.error_code = ErrorCode::RISK_MAX_NOTIONAL;
  rej.error_message = std::string("Notional limit exceeded");
  ApplyResult res = apply_event(mo, rej);

  EXPECT_TRUE(res.applied);
  EXPECT_EQ(mo.record.status, OrderStatus::REJECTED);
  EXPECT_EQ(res.delta_open_qty_released, D("2.5"));
  EXPECT_EQ(res.delta_filled_qty, D("0"));
  EXPECT_EQ(mo.record.remaining_quantity(), D("0"));
  EXPECT_EQ(mo.record.reject_code, ErrorCode::RISK_MAX_NOTIONAL);
  EXPECT_EQ(mo.record.reject_reason, "Notional limit exceeded");
  EXPECT_EQ(mo.record.version, 2U);
}

TEST(StateMachineTest, LegalTransitionNewToCanceled) {
  ManagedOrder mo = make_new_order("1.5", "60000");

  // Cancel while still NEW without an exchangeOrderId
  auto cxl = make_event(301, OrderStatus::CANCELED, "", "0", "0",
                        EventSource::EXCHANGE_ACK);
  ApplyResult res = apply_event(mo, cxl);

  EXPECT_TRUE(res.applied);
  EXPECT_EQ(mo.record.status, OrderStatus::CANCELED);
  EXPECT_EQ(res.delta_open_qty_released, D("1.5"));
  EXPECT_EQ(res.delta_filled_qty, D("0"));
  EXPECT_EQ(mo.record.remaining_quantity(), D("0"));
  EXPECT_EQ(mo.record.version, 2U);
}

TEST(StateMachineTest, LegalTransitionLiveToCanceled) {
  ManagedOrder mo = make_new_order("1.5", "60000");
  ASSERT_TRUE(apply_event(mo, make_event(401, OrderStatus::LIVE, "E1")).applied);

  auto cxl = make_event(402, OrderStatus::CANCELED, "E1", "0", "0");
  ApplyResult res = apply_event(mo, cxl);

  EXPECT_TRUE(res.applied);
  EXPECT_EQ(mo.record.status, OrderStatus::CANCELED);
  EXPECT_EQ(res.delta_open_qty_released, D("1.5"));
  EXPECT_EQ(res.delta_filled_qty, D("0"));
  EXPECT_EQ(mo.record.remaining_quantity(), D("0"));
  EXPECT_EQ(mo.record.version, 3U);
}

TEST(StateMachineTest, LegalTransitionPartiallyFilledToCanceled) {
  ManagedOrder mo = make_new_order("1.0", "60000");
  ASSERT_TRUE(apply_event(mo, make_event(501, OrderStatus::LIVE, "E1")).applied);
  ASSERT_TRUE(
      apply_event(mo, make_event(502, OrderStatus::PARTIALLY_FILLED, "E1", "0.4", "24000"))
          .applied);

  auto cxl = make_event(503, OrderStatus::CANCELED, "E1", "0.4", "24000");
  ApplyResult res = apply_event(mo, cxl);

  EXPECT_TRUE(res.applied);
  EXPECT_EQ(mo.record.status, OrderStatus::CANCELED);
  EXPECT_EQ(res.delta_filled_qty, D("0"));
  EXPECT_EQ(res.delta_open_qty_released, D("0.6"));
  EXPECT_EQ(mo.record.filled_quantity(), D("0.4"));
  EXPECT_EQ(mo.record.remaining_quantity(), D("0"));
  EXPECT_EQ(mo.record.version, 4U);
}

TEST(StateMachineTest, WsBeforeRestAckRaceConvergesToFilled) {
  ManagedOrder mo = make_new_order("1.0", "60000");
  EXPECT_TRUE(mo.record.exchange_order_id.empty());

  // WS FILLED arrives before REST ACK
  auto ws_fill = make_event(601, OrderStatus::FILLED, "E99", "1.0", "60000",
                            EventSource::EXCHANGE_WS);
  ApplyResult r1 = apply_event(mo, ws_fill);
  EXPECT_TRUE(r1.applied);
  EXPECT_EQ(mo.record.status, OrderStatus::FILLED);
  EXPECT_EQ(mo.record.exchange_order_id, "E99");
  ASSERT_TRUE(r1.newly_bound_exchange_order_id.has_value());
  EXPECT_EQ(*r1.newly_bound_exchange_order_id, "E99");
  EXPECT_EQ(r1.delta_filled_qty, D("1.0"));
  EXPECT_EQ(mo.record.version, 2U);

  // Late REST ACK (LIVE, cum=0) arrives afterwards -> harmlessly ignored
  auto late_ack = make_event(602, OrderStatus::LIVE, "E99", "0", "0",
                             EventSource::EXCHANGE_ACK);
  ApplyResult r2 = apply_event(mo, late_ack);
  EXPECT_FALSE(r2.applied);
  EXPECT_TRUE(r2.ignored_stale);
  EXPECT_EQ(mo.record.status, OrderStatus::FILLED);
  EXPECT_EQ(mo.record.filled_quantity(), D("1.0"));
  EXPECT_EQ(r2.delta_filled_qty, D("0"));
  EXPECT_EQ(mo.record.version, 2U);
}

TEST(StateMachineTest, WsPartialBeforeRestAckRaceDoesNotDowngrade) {
  ManagedOrder mo = make_new_order("1.0", "60000");

  auto ws_pf = make_event(611, OrderStatus::PARTIALLY_FILLED, "E88", "0.5", "30000",
                          EventSource::EXCHANGE_WS);
  ApplyResult r1 = apply_event(mo, ws_pf);
  EXPECT_TRUE(r1.applied);
  EXPECT_EQ(mo.record.status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(mo.record.exchange_order_id, "E88");

  auto late_ack = make_event(612, OrderStatus::LIVE, "E88", "0", "0",
                             EventSource::EXCHANGE_ACK);
  ApplyResult r2 = apply_event(mo, late_ack);
  EXPECT_FALSE(r2.applied);
  EXPECT_TRUE(r2.ignored_stale);
  EXPECT_EQ(mo.record.status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(mo.record.filled_quantity(), D("0.5"));
  EXPECT_EQ(mo.record.version, 2U);
}

TEST(StateMachineTest, OutOfOrderFillRegressionIgnored) {
  ManagedOrder mo = make_new_order("1.0", "60000");
  ASSERT_TRUE(apply_event(mo, make_event(701, OrderStatus::LIVE, "E1")).applied);
  ASSERT_TRUE(
      apply_event(mo, make_event(702, OrderStatus::PARTIALLY_FILLED, "E1", "0.6", "36000"))
          .applied);
  EXPECT_EQ(mo.record.version, 3U);

  auto stale_pf = make_event(703, OrderStatus::PARTIALLY_FILLED, "E1", "0.2", "12000");
  ApplyResult res = apply_event(mo, stale_pf);

  EXPECT_FALSE(res.applied);
  EXPECT_TRUE(res.ignored_stale);
  EXPECT_EQ(res.delta_filled_qty, D("0"));
  EXPECT_EQ(mo.record.filled_quantity(), D("0.6"));
  EXPECT_EQ(mo.record.status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(mo.record.version, 3U);
}

TEST(StateMachineTest, DuplicateSuppressionByNumericAndStringKeys) {
  ManagedOrder mo = make_new_order("1.0", "60000");

  auto ev1 = make_event(801, OrderStatus::PARTIALLY_FILLED, "E1", "0.3", "18000");
  ev1.exec_key_str = "BINANCE:E1:TRADE:55";
  ApplyResult r1 = apply_event(mo, ev1);
  EXPECT_TRUE(r1.applied);
  EXPECT_EQ(r1.delta_filled_qty, D("0.3"));
  EXPECT_EQ(mo.record.version, 2U);

  // Exact replay
  ApplyResult r2 = apply_event(mo, ev1);
  EXPECT_FALSE(r2.applied);
  EXPECT_TRUE(r2.ignored_duplicate);
  EXPECT_EQ(r2.delta_filled_qty, D("0"));
  EXPECT_EQ(mo.record.version, 2U);
  EXPECT_EQ(mo.record.filled_quantity(), D("0.3"));

  // Collision guard: same numeric exec_key, different exec_key_str -> NOT suppressed
  auto ev2 = make_event(801, OrderStatus::PARTIALLY_FILLED, "E1", "0.5", "30000");
  ev2.exec_key_str = "BINANCE:E1:TRADE:56";
  ApplyResult r3 = apply_event(mo, ev2);
  EXPECT_TRUE(r3.applied);
  EXPECT_FALSE(r3.ignored_duplicate);
  EXPECT_EQ(r3.delta_filled_qty, D("0.2"));
  EXPECT_EQ(mo.record.version, 3U);

  // Numeric-only dedup (empty exec_key_str)
  auto ev3 = make_event(9001, OrderStatus::PARTIALLY_FILLED, "E1", "0.6", "36000");
  EXPECT_TRUE(apply_event(mo, ev3).applied);
  ApplyResult r4 = apply_event(mo, ev3);
  EXPECT_FALSE(r4.applied);
  EXPECT_TRUE(r4.ignored_duplicate);
  EXPECT_EQ(mo.record.version, 4U);
}

TEST(StateMachineTest, BinanceCancelReplaceFullSuccessMultiLegAndAvgPrice) {
  ManagedOrder mo = make_new_order("1.0", "60000", Venue::BINANCE);

  // Leg 1 LIVE and fills 0.4 @ 60000
  ASSERT_TRUE(apply_event(mo, make_event(1001, OrderStatus::LIVE, "E1")).applied);
  ASSERT_TRUE(
      apply_event(mo, make_event(1002, OrderStatus::PARTIALLY_FILLED, "E1", "0.4", "24000"))
          .applied);
  EXPECT_EQ(mo.record.version, 3U);

  // FULL_SUCCESS cancelReplace: logical qty 1.2 @ 61500, E1 -> E2
  NormalizedEvent amend;
  amend.exec_key = 1003;
  amend.source = EventSource::EXCHANGE_ACK;
  amend.venue = Venue::BINANCE;
  amend.symbol = "BTCUSDT";
  amend.client_order_id = "cid-1";
  amend.venue_cid = "cid-1_r1";
  amend.exchange_order_id = "E2";
  amend.replaced_exchange_order_id = "E1";
  amend.status = OrderStatus::LIVE;
  amend.modify_outcome = ModifyOutcome::FULL_SUCCESS;
  amend.price = D("61500");
  amend.quantity = D("1.2");
  amend.leg_cum_filled_qty = D("0");
  amend.leg_cum_filled_quote = D("0");
  amend.exchange_ts_ms = 3000;
  amend.recv_ts_ms = 3001;

  ApplyResult r_amend = apply_event(mo, amend);
  EXPECT_TRUE(r_amend.applied);
  EXPECT_TRUE(is_superseded_leg(mo.record, "E1"));
  ASSERT_TRUE(r_amend.newly_superseded_exchange_order_id.has_value());
  EXPECT_EQ(*r_amend.newly_superseded_exchange_order_id, "E1");
  ASSERT_TRUE(r_amend.newly_bound_exchange_order_id.has_value());
  EXPECT_EQ(*r_amend.newly_bound_exchange_order_id, "E2");
  EXPECT_EQ(mo.record.exchange_order_id, "E2");
  EXPECT_EQ(mo.record.active_venue_cid, "cid-1_r1");
  EXPECT_EQ(mo.record.price, D("61500"));
  EXPECT_EQ(mo.record.quantity, D("1.2"));
  EXPECT_EQ(mo.record.prior_legs_filled_qty, D("0.4"));
  EXPECT_EQ(mo.record.prior_legs_filled_quote, D("24000"));
  EXPECT_EQ(mo.record.active_leg_filled_qty, D("0"));
  EXPECT_EQ(mo.record.filled_quantity(), D("0.4"));
  EXPECT_EQ(mo.record.remaining_quantity(), D("0.8"));
  EXPECT_EQ(mo.record.status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(mo.record.revision, 1U);
  EXPECT_EQ(mo.record.version, 4U);

  // Old leg E1 CANCELED report arrives -> ignored without canceling logical order
  auto old_cxl = make_event(1004, OrderStatus::CANCELED, "E1", "0.4", "24000");
  old_cxl.exchange_ts_ms = 3005;
  old_cxl.recv_ts_ms = 3006;
  ApplyResult r_old_cxl = apply_event(mo, old_cxl);
  EXPECT_FALSE(r_old_cxl.applied);
  EXPECT_TRUE(r_old_cxl.ignored_superseded_leg);
  EXPECT_EQ(mo.record.status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(mo.record.exchange_order_id, "E2");
  EXPECT_EQ(mo.record.version, 4U);

  // Leg 2 WS LIVE report carries leg-scoped q="0.8" -> must NOT shrink logical qty 1.2!
  auto leg2_live = make_event(1005, OrderStatus::LIVE, "E2", "0", "0");
  leg2_live.price = D("61500");
  leg2_live.quantity = D("0.8");
  leg2_live.exchange_ts_ms = 3010;
  leg2_live.recv_ts_ms = 3011;
  ApplyResult r_leg2_live = apply_event(mo, leg2_live);
  EXPECT_FALSE(r_leg2_live.applied);
  EXPECT_EQ(mo.record.quantity, D("1.2"));
  EXPECT_EQ(mo.record.status, OrderStatus::PARTIALLY_FILLED);

  // Leg 2 fills remaining 0.8 @ 61500 (quote = 49200)
  // Total quote = 24000 + 49200 = 73200; total qty = 1.2 -> exact avgFillPrice = 61000
  auto leg2_fill = make_event(1006, OrderStatus::FILLED, "E2", "0.8", "49200");
  leg2_fill.quantity = D("0.8");
  leg2_fill.exchange_ts_ms = 3100;
  leg2_fill.recv_ts_ms = 3101;
  ApplyResult r_fill = apply_event(mo, leg2_fill);
  EXPECT_TRUE(r_fill.applied);
  EXPECT_EQ(r_fill.delta_filled_qty, D("0.8"));
  EXPECT_EQ(r_fill.delta_open_qty_released, D("0"));
  EXPECT_EQ(mo.record.filled_quantity(), D("1.2"));
  EXPECT_EQ(mo.record.remaining_quantity(), D("0"));
  EXPECT_EQ(mo.record.status, OrderStatus::FILLED);
  EXPECT_EQ(mo.record.avg_fill_price(), D("61000"));
  EXPECT_EQ(mo.record.version, 5U);
}

TEST(StateMachineTest, SupersededLegCapturesLatePreCancelFillWithoutCanceling) {
  ManagedOrder mo = make_new_order("1.0", "60000", Venue::BINANCE);
  ASSERT_TRUE(apply_event(mo, make_event(1101, OrderStatus::LIVE, "E1")).applied);
  ASSERT_TRUE(
      apply_event(mo, make_event(1102, OrderStatus::PARTIALLY_FILLED, "E1", "0.3", "18000"))
          .applied);

  NormalizedEvent amend;
  amend.exec_key = 1103;
  amend.source = EventSource::EXCHANGE_ACK;
  amend.exchange_order_id = "E2";
  amend.replaced_exchange_order_id = "E1";
  amend.status = OrderStatus::LIVE;
  amend.modify_outcome = ModifyOutcome::FULL_SUCCESS;
  amend.price = D("60000");
  amend.quantity = D("1.0");
  amend.exchange_ts_ms = 3000;
  amend.recv_ts_ms = 3001;
  ASSERT_TRUE(apply_event(mo, amend).applied);

  // Superseded leg E1 CANCELED report arrives with a higher cum fill 0.4 (quote 24000)
  auto late_old_cxl = make_event(1104, OrderStatus::CANCELED, "E1", "0.4", "24000");
  ApplyResult r = apply_event(mo, late_old_cxl);
  EXPECT_TRUE(r.applied);
  EXPECT_TRUE(r.ignored_superseded_leg);
  EXPECT_EQ(r.delta_filled_qty, D("0.1"));
  EXPECT_EQ(mo.record.prior_legs_filled_qty, D("0.4"));
  EXPECT_EQ(mo.record.prior_legs_filled_quote, D("24000"));
  EXPECT_EQ(mo.record.filled_quantity(), D("0.4"));
  EXPECT_EQ(mo.record.status, OrderStatus::PARTIALLY_FILLED);
  EXPECT_EQ(mo.record.exchange_order_id, "E2");
}

TEST(StateMachineTest, BinanceCancelReplacePartialCancelOnlyTransitionsToCanceled) {
  ManagedOrder mo = make_new_order("1.0", "60000", Venue::BINANCE);
  ASSERT_TRUE(apply_event(mo, make_event(1201, OrderStatus::LIVE, "E1")).applied);
  ASSERT_TRUE(
      apply_event(mo, make_event(1202, OrderStatus::PARTIALLY_FILLED, "E1", "0.25", "15000"))
          .applied);

  NormalizedEvent partial_fail;
  partial_fail.exec_key = 1203;
  partial_fail.source = EventSource::EXCHANGE_ACK;
  partial_fail.venue = Venue::BINANCE;
  partial_fail.symbol = "BTCUSDT";
  partial_fail.client_order_id = "cid-1";
  partial_fail.exchange_order_id = "E1";
  partial_fail.status = OrderStatus::CANCELED;
  partial_fail.modify_outcome = ModifyOutcome::PARTIAL_CANCEL_ONLY;
  partial_fail.leg_cum_filled_qty = D("0.25");
  partial_fail.leg_cum_filled_quote = D("15000");
  partial_fail.error_code = ErrorCode::EXCHANGE_REJECTED;
  partial_fail.error_message = std::string("Filter failure on new order leg");
  partial_fail.exchange_ts_ms = 3000;
  partial_fail.recv_ts_ms = 3001;

  ApplyResult res = apply_event(mo, partial_fail);
  EXPECT_TRUE(res.applied);
  EXPECT_FALSE(is_superseded_leg(mo.record, "E1"));
  EXPECT_TRUE(mo.record.superseded_exchange_order_ids.empty());
  EXPECT_EQ(mo.record.status, OrderStatus::CANCELED);
  EXPECT_EQ(res.delta_open_qty_released, D("0.75"));
  EXPECT_EQ(res.delta_filled_qty, D("0"));
  EXPECT_EQ(mo.record.remaining_quantity(), D("0"));
  EXPECT_EQ(mo.record.reject_code, ErrorCode::EXCHANGE_REJECTED);
  EXPECT_EQ(mo.record.reject_reason, "Filter failure on new order leg");
  EXPECT_EQ(mo.record.version, 4U);
}

TEST(StateMachineTest, ModifyOutcomeRejectedLeavesOrderUntouched) {
  ManagedOrder mo = make_new_order("1.0", "60000", Venue::BINANCE);
  ASSERT_TRUE(apply_event(mo, make_event(1301, OrderStatus::LIVE, "E1")).applied);
  const auto ver_before = mo.record.version;

  NormalizedEvent mod_rej;
  mod_rej.exec_key = 1302;
  mod_rej.source = EventSource::EXCHANGE_ACK;
  mod_rej.exchange_order_id = "E1";
  mod_rej.status = OrderStatus::REJECTED;
  mod_rej.modify_outcome = ModifyOutcome::REJECTED;
  mod_rej.error_code = ErrorCode::EXCHANGE_REJECTED;
  mod_rej.error_message = std::string("CancelReplace failed");

  ApplyResult res = apply_event(mo, mod_rej);
  EXPECT_FALSE(res.applied);
  EXPECT_EQ(mo.record.status, OrderStatus::LIVE);
  EXPECT_EQ(mo.record.version, ver_before);
  EXPECT_FALSE(mo.record.reject_code.has_value());
}

TEST(StateMachineTest, TerminalImmutabilityRejectsCrossTerminalAndNonTerminal) {
  // FILLED ignores CANCELED, REJECTED, LIVE
  {
    ManagedOrder mo = make_new_order("1.0", "60000");
    ASSERT_TRUE(
        apply_event(mo, make_event(1401, OrderStatus::FILLED, "E1", "1.0", "60000"))
            .applied);
    for (OrderStatus bad :
         {OrderStatus::NEW, OrderStatus::LIVE, OrderStatus::PARTIALLY_FILLED,
          OrderStatus::CANCELED, OrderStatus::REJECTED}) {
      ApplyResult r = apply_event(
          mo, make_event(1410 + static_cast<std::uint64_t>(bad), bad, "E1", "0", "0"));
      EXPECT_FALSE(r.applied);
      EXPECT_TRUE(r.ignored_stale);
      EXPECT_EQ(mo.record.status, OrderStatus::FILLED);
      EXPECT_EQ(mo.record.version, 2U);
    }
  }

  // CANCELED ignores FILLED, REJECTED, LIVE
  {
    ManagedOrder mo = make_new_order("1.0", "60000");
    ASSERT_TRUE(apply_event(mo, make_event(1501, OrderStatus::CANCELED, "E1")).applied);
    for (OrderStatus bad :
         {OrderStatus::NEW, OrderStatus::LIVE, OrderStatus::PARTIALLY_FILLED,
          OrderStatus::FILLED, OrderStatus::REJECTED}) {
      ApplyResult r = apply_event(
          mo, make_event(1510 + static_cast<std::uint64_t>(bad), bad, "E1", "1.0", "60000"));
      EXPECT_FALSE(r.applied);
      EXPECT_TRUE(r.ignored_stale);
      EXPECT_EQ(mo.record.status, OrderStatus::CANCELED);
      EXPECT_EQ(mo.record.filled_quantity(), D("0"));
      EXPECT_EQ(mo.record.version, 2U);
    }
  }

  // REJECTED ignores FILLED, CANCELED, LIVE
  {
    ManagedOrder mo = make_new_order("1.0", "60000");
    ASSERT_TRUE(apply_event(mo, make_event(1601, OrderStatus::REJECTED, "")).applied);
    for (OrderStatus bad :
         {OrderStatus::NEW, OrderStatus::LIVE, OrderStatus::PARTIALLY_FILLED,
          OrderStatus::FILLED, OrderStatus::CANCELED}) {
      ApplyResult r = apply_event(
          mo, make_event(1610 + static_cast<std::uint64_t>(bad), bad, "E1", "1.0", "60000"));
      EXPECT_FALSE(r.applied);
      EXPECT_TRUE(r.ignored_stale);
      EXPECT_EQ(mo.record.status, OrderStatus::REJECTED);
      EXPECT_EQ(mo.record.version, 2U);
    }
  }
}

TEST(StateMachineTest, SameLegAmendTimestampOrderingAndDeribitInPlaceEdit) {
  ManagedOrder mo = make_new_order("100", "60000", Venue::DERIBIT);

  // Newer in-place edit at ts=2000
  auto ev_new = make_event(1701, OrderStatus::LIVE, "DB-1", "0", "0");
  ev_new.venue = Venue::DERIBIT;
  ev_new.price = D("62000");
  ev_new.quantity = D("200");
  ev_new.exchange_ts_ms = 2000;
  ASSERT_TRUE(apply_event(mo, ev_new).applied);
  EXPECT_EQ(mo.record.price, D("62000"));
  EXPECT_EQ(mo.record.quantity, D("200"));
  EXPECT_EQ(mo.record.last_exchange_ts, 2000);

  // Older LIVE report at ts=1500 must NOT overwrite price/quantity
  auto ev_old = make_event(1702, OrderStatus::LIVE, "DB-1", "0", "0");
  ev_old.venue = Venue::DERIBIT;
  ev_old.price = D("59000");
  ev_old.quantity = D("50");
  ev_old.exchange_ts_ms = 1500;
  ApplyResult r_old = apply_event(mo, ev_old);
  EXPECT_FALSE(r_old.applied);
  EXPECT_TRUE(r_old.ignored_stale);
  EXPECT_EQ(mo.record.price, D("62000"));
  EXPECT_EQ(mo.record.quantity, D("200"));

  // In-place FULL_SUCCESS edit at ts=2500 updates price/qty and increments revision
  auto edit = make_event(1703, OrderStatus::LIVE, "DB-1", "0", "0",
                         EventSource::EXCHANGE_ACK);
  edit.venue = Venue::DERIBIT;
  edit.modify_outcome = ModifyOutcome::FULL_SUCCESS;
  edit.price = D("63000");
  edit.quantity = D("150");
  edit.exchange_ts_ms = 2500;
  ApplyResult r_edit = apply_event(mo, edit);
  EXPECT_TRUE(r_edit.applied);
  EXPECT_EQ(mo.record.price, D("63000"));
  EXPECT_EQ(mo.record.quantity, D("150"));
  EXPECT_EQ(mo.record.revision, 1U);
  EXPECT_TRUE(mo.record.superseded_exchange_order_ids.empty());
}

TEST(StateMachineTest, ActiveOrderCannotTransitionToRejected) {
  ManagedOrder mo = make_new_order("1.0", "60000");
  ASSERT_TRUE(apply_event(mo, make_event(1801, OrderStatus::LIVE, "E1")).applied);

  auto bad_rej = make_event(1802, OrderStatus::REJECTED, "E1");
  ApplyResult r = apply_event(mo, bad_rej);
  EXPECT_FALSE(r.applied);
  EXPECT_TRUE(r.ignored_stale);
  EXPECT_EQ(mo.record.status, OrderStatus::LIVE);
}

TEST(StateMachineTest, ThreeLegCancelReplaceChainPreservesTotals) {
  ManagedOrder mo = make_new_order("1.0", "60000", Venue::BINANCE);
  ASSERT_TRUE(apply_event(mo, make_event(1901, OrderStatus::LIVE, "E1")).applied);
  ASSERT_TRUE(
      apply_event(mo, make_event(1902, OrderStatus::PARTIALLY_FILLED, "E1", "0.2", "12000"))
          .applied);

  // Amend 1: E1 -> E2, total qty 1.2 @ 60500
  NormalizedEvent a1 = make_event(1903, OrderStatus::LIVE, "E2", "0", "0",
                                  EventSource::EXCHANGE_ACK);
  a1.modify_outcome = ModifyOutcome::FULL_SUCCESS;
  a1.replaced_exchange_order_id = "E1";
  a1.venue_cid = "cid-1_r1";
  a1.price = D("60500");
  a1.quantity = D("1.2");
  ASSERT_TRUE(apply_event(mo, a1).applied);

  // Fill 0.3 on E2 @ 60500 (quote 18150)
  ASSERT_TRUE(
      apply_event(mo, make_event(1904, OrderStatus::PARTIALLY_FILLED, "E2", "0.3", "18150"))
          .applied);

  // Amend 2: E2 -> E3, total qty 1.5 @ 61000
  NormalizedEvent a2 = make_event(1905, OrderStatus::LIVE, "E3", "0", "0",
                                  EventSource::EXCHANGE_ACK);
  a2.modify_outcome = ModifyOutcome::FULL_SUCCESS;
  a2.replaced_exchange_order_id = "E2";
  a2.venue_cid = "cid-1_r2";
  a2.price = D("61000");
  a2.quantity = D("1.5");
  ASSERT_TRUE(apply_event(mo, a2).applied);
  EXPECT_EQ(mo.record.revision, 2U);
  EXPECT_TRUE(is_superseded_leg(mo.record, "E1"));
  EXPECT_TRUE(is_superseded_leg(mo.record, "E2"));
  EXPECT_EQ(mo.record.prior_legs_filled_qty, D("0.5"));
  EXPECT_EQ(mo.record.prior_legs_filled_quote, D("30150"));

  // Late CANCELED on E1 and E2 are both ignored
  ApplyResult r_c1 = apply_event(mo, make_event(1906, OrderStatus::CANCELED, "E1", "0.2", "12000"));
  EXPECT_FALSE(r_c1.applied);
  EXPECT_TRUE(r_c1.ignored_superseded_leg);

  ApplyResult r_c2 = apply_event(mo, make_event(1907, OrderStatus::CANCELED, "E2", "0.3", "18150"));
  EXPECT_FALSE(r_c2.applied);
  EXPECT_TRUE(r_c2.ignored_superseded_leg);

  // Final fill 1.0 on E3 @ 61000 (quote 61000) -> total 1.5, quote 91150
  ApplyResult r_f3 = apply_event(mo, make_event(1908, OrderStatus::FILLED, "E3", "1.0", "61000"));
  EXPECT_TRUE(r_f3.applied);
  EXPECT_EQ(mo.record.status, OrderStatus::FILLED);
  EXPECT_EQ(mo.record.filled_quantity(), D("1.5"));
  EXPECT_EQ(mo.record.filled_quote(), D("91150"));
}

TEST(StateMachineTest, AutoPromotesToFilledWhenCumFillReachesQuantity) {
  ManagedOrder mo = make_new_order("1.0", "60000");
  auto ev = make_event(2001, OrderStatus::PARTIALLY_FILLED, "E1", "1.0", "60000");
  ApplyResult r = apply_event(mo, ev);
  EXPECT_TRUE(r.applied);
  EXPECT_EQ(mo.record.status, OrderStatus::FILLED);
  EXPECT_EQ(mo.record.remaining_quantity(), D("0"));
}

}  // namespace
