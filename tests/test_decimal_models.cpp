#include "common/decimal/fixed_decimal.h"
#include "common/errors/error_codes.h"
#include "common/metrics/metrics.h"
#include "common/models/commands.h"
#include "common/models/events.h"
#include "common/models/order.h"
#include "common/time/clock.h"

#include <gtest/gtest.h>
#include <glaze/glaze.hpp>

#include <cstdint>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using namespace abex;

// ============================================================================
// Decimal tests
// ============================================================================

TEST(DecimalTest, ParseAndFormatCanonicalNoScientificNotation) {
  const auto satoshi = Decimal::parse("0.00000001");
  ASSERT_TRUE(satoshi.has_value());
  EXPECT_EQ(satoshi->raw(), 1);
  EXPECT_EQ(satoshi->to_string(), "0.00000001");

  const auto neg_satoshi = Decimal::parse("-0.00000001");
  ASSERT_TRUE(neg_satoshi.has_value());
  EXPECT_EQ(neg_satoshi->raw(), -1);
  EXPECT_EQ(neg_satoshi->to_string(), "-0.00000001");

  const auto price = Decimal::parse("60000.00");
  ASSERT_TRUE(price.has_value());
  EXPECT_EQ(price->to_string(), "60000");

  const auto qty = Decimal::parse("0.100");
  ASSERT_TRUE(qty.has_value());
  EXPECT_EQ(qty->to_string(), "0.1");

  const auto zero = Decimal::parse("0");
  ASSERT_TRUE(zero.has_value());
  EXPECT_TRUE(zero->is_zero());
  EXPECT_EQ(zero->to_string(), "0");

  const auto neg_zero = Decimal::parse("-0.00000000");
  ASSERT_TRUE(neg_zero.has_value());
  EXPECT_TRUE(neg_zero->is_zero());
  EXPECT_EQ(neg_zero->raw(), 0);
  EXPECT_EQ(neg_zero->to_string(), "0");
  EXPECT_EQ(*neg_zero, Decimal::zero());
}

TEST(DecimalTest, ParseRejectsInvalidInputs) {
  const std::vector<std::string_view> invalid = {
      "",
      " ",
      " 1.0",
      "1.0 ",
      "+1.0",
      "1e-8",
      "1E-8",
      "1e8",
      "1.2.3",
      "..",
      ".5",
      "5.",
      "-.",
      "-",
      "abc",
      "12.34a",
      "0.000000001",   // 9 fractional digits
      "0.000000010",   // >8 fractional digits even with trailing zero
      "92233720368.54775808",   // INT64_MAX + 1
      "-92233720368.54775809",  // INT64_MIN - 1
      "99999999999999999999",
  };

  for (const auto s : invalid) {
    EXPECT_FALSE(Decimal::parse(s).has_value()) << "Expected rejection for: '" << s << "'";
  }
}

TEST(DecimalTest, ExtremeRepresentableValues) {
  const auto max_val = Decimal::from_raw(std::numeric_limits<std::int64_t>::max());
  EXPECT_EQ(max_val.to_string(), "92233720368.54775807");
  EXPECT_EQ(Decimal::parse("92233720368.54775807"), max_val);

  const auto min_val = Decimal::from_raw(std::numeric_limits<std::int64_t>::min());
  EXPECT_EQ(min_val.to_string(), "-92233720368.54775808");
  EXPECT_EQ(Decimal::parse("-92233720368.54775808"), min_val);

  EXPECT_FALSE(min_val.checked_neg().has_value());
  EXPECT_FALSE(min_val.checked_abs().has_value());
  EXPECT_THROW((void)(-min_val), std::overflow_error);
  EXPECT_THROW((void)min_val.abs(), std::overflow_error);
}

TEST(DecimalTest, FromIntAndPredicates) {
  const auto ten = Decimal::from_int(10);
  ASSERT_TRUE(ten.has_value());
  EXPECT_EQ(ten->to_string(), "10");
  EXPECT_TRUE(ten->is_positive());
  EXPECT_FALSE(ten->is_negative());
  EXPECT_FALSE(ten->is_zero());

  const auto neg = Decimal::from_int(-5);
  ASSERT_TRUE(neg.has_value());
  EXPECT_TRUE(neg->is_negative());
  EXPECT_EQ(neg->abs().to_string(), "5");

  EXPECT_FALSE(Decimal::from_int(100'000'000'000LL).has_value());
  EXPECT_FALSE(Decimal::from_int(-100'000'000'000LL).has_value());
}

TEST(DecimalTest, ArithmeticAndInt128Intermediates) {
  const auto a = *Decimal::parse("60000");
  const auto b = *Decimal::parse("1000");
  // raw_ * raw_ = 6e12 * 1e11 = 6e23 (exceeds int64_t, requires __int128 intermediate)
  const auto prod = a * b;
  EXPECT_EQ(prod.to_string(), "60000000");

  const auto p = *Decimal::parse("61234.56789012");
  const auto q = *Decimal::parse("0.001");
  EXPECT_EQ((p * q).to_string(), "61.23456789");

  // Division using __int128 intermediate
  const auto large_num = *Decimal::parse("50000000000");
  const auto small_den = *Decimal::parse("0.5");
  // 50000000000 / 0.5 = 100000000000 -> overflows int64_t (max ~9.22e10)
  EXPECT_FALSE(large_num.checked_div(small_den).has_value());

  const auto one = *Decimal::parse("1");
  const auto three = *Decimal::parse("3");
  EXPECT_EQ((one / three).to_string(), "0.33333333");

  const auto neg_one = *Decimal::parse("-1");
  EXPECT_EQ((neg_one / three).to_string(), "-0.33333333");

  const auto sat = *Decimal::parse("0.00000001");
  const auto scale_up = *Decimal::parse("100000000");
  EXPECT_EQ((sat * scale_up).to_string(), "1");

  Decimal acc = *Decimal::parse("10.5");
  acc += *Decimal::parse("2.25");
  EXPECT_EQ(acc.to_string(), "12.75");
  acc -= *Decimal::parse("0.75");
  EXPECT_EQ(acc.to_string(), "12");
  acc *= *Decimal::parse("1.5");
  EXPECT_EQ(acc.to_string(), "18");
  acc /= *Decimal::parse("4");
  EXPECT_EQ(acc.to_string(), "4.5");

  EXPECT_LT(sat, one);
  EXPECT_GT(one, sat);
  EXPECT_EQ(-(-one), one);
}

TEST(DecimalTest, OverflowAndDivideByZeroHandling) {
  const auto max_val = Decimal::from_raw(std::numeric_limits<std::int64_t>::max());
  const auto min_val = Decimal::from_raw(std::numeric_limits<std::int64_t>::min());
  const auto one = *Decimal::parse("1");
  const auto sat = *Decimal::parse("0.00000001");
  const auto zero = Decimal::zero();

  EXPECT_FALSE(max_val.checked_add(sat).has_value());
  EXPECT_FALSE(min_val.checked_sub(sat).has_value());
  EXPECT_FALSE(max_val.checked_mul(*Decimal::parse("2")).has_value());
  EXPECT_FALSE(one.checked_div(zero).has_value());

  EXPECT_THROW((void)(max_val + sat), std::overflow_error);
  EXPECT_THROW((void)(min_val - sat), std::overflow_error);
  EXPECT_THROW((void)(max_val * *Decimal::parse("2")), std::overflow_error);
  EXPECT_THROW((void)(one / zero), std::domain_error);
}

TEST(DecimalTest, GlazeRoundTripPreservesExactFixedPoint) {
  const Decimal orig = *Decimal::parse("0.00000001");
  std::string json;
  ASSERT_FALSE(glz::write_json(orig, json));
  EXPECT_EQ(json, "\"0.00000001\"");

  Decimal decoded;
  ASSERT_FALSE(glz::read_json(decoded, json));
  EXPECT_EQ(decoded, orig);

  Decimal invalid_dec;
  EXPECT_TRUE(static_cast<bool>(glz::read_json(invalid_dec, "\"1e-8\"")));
}

// ============================================================================
// ErrorCode & GatewayError tests
// ============================================================================

TEST(ErrorCodesTest, All12GatewayCodesAndOkMappings) {
  struct Case {
    ErrorCode code;
    int http;
    std::string_view name;
    bool retryable;
  };

  const std::vector<Case> cases = {
      {ErrorCode::OK, 200, "OK", false},
      {ErrorCode::VALIDATION_ERROR, 400, "VALIDATION_ERROR", false},
      {ErrorCode::ORDER_NOT_FOUND, 404, "ORDER_NOT_FOUND", false},
      {ErrorCode::CLIENT_ORDER_ID_CONFLICT, 409, "CLIENT_ORDER_ID_CONFLICT", false},
      {ErrorCode::INVALID_ORDER_STATE, 409, "INVALID_ORDER_STATE", false},
      {ErrorCode::RISK_MAX_ORDER_SIZE, 422, "RISK_MAX_ORDER_SIZE", false},
      {ErrorCode::RISK_MAX_NOTIONAL, 422, "RISK_MAX_NOTIONAL", false},
      {ErrorCode::RISK_POSITION_LIMIT, 422, "RISK_POSITION_LIMIT", false},
      {ErrorCode::EXCHANGE_REJECTED, 422, "EXCHANGE_REJECTED", false},
      {ErrorCode::RATE_LIMIT_EXCEEDED, 429, "RATE_LIMIT_EXCEEDED", true},
      {ErrorCode::VENUE_DISCONNECTED, 503, "VENUE_DISCONNECTED", true},
      {ErrorCode::VENUE_NOT_READY, 503, "VENUE_NOT_READY", true},
      {ErrorCode::EXCHANGE_ACK_TIMEOUT, 202, "EXCHANGE_ACK_TIMEOUT", true},
  };

  EXPECT_EQ(cases.size(), 13u);
  for (const auto& c : cases) {
    EXPECT_EQ(http_status(c.code), c.http);
    EXPECT_EQ(to_string(c.code), c.name);
    EXPECT_EQ(is_retryable(c.code), c.retryable);
    EXPECT_EQ(parse_error_code(c.name), c.code);
  }
  EXPECT_FALSE(parse_error_code("NON_EXISTENT").has_value());
}

TEST(ErrorCodesTest, GatewayErrorGlazeRoundTrip) {
  const GatewayError err{
      .code = ErrorCode::RATE_LIMIT_EXCEEDED,
      .message = "Rate limit exceeded on BINANCE",
      .retryable = true,
      .venue = "BINANCE",
      .venueErrorCode = "-1015",
      .retryAfterMs = 1500,
  };

  std::string json;
  ASSERT_FALSE((glz::write<glz::opts{.skip_null_members = false}>(err, json)));
  EXPECT_NE(json.find("\"RATE_LIMIT_EXCEEDED\""), std::string::npos);

  GatewayError decoded{};
  ASSERT_FALSE(glz::read_json(decoded, json));
  EXPECT_EQ(decoded.code, err.code);
  EXPECT_EQ(decoded.message, err.message);
  EXPECT_EQ(decoded.retryable, err.retryable);
  EXPECT_EQ(decoded.venue, err.venue);
  EXPECT_EQ(decoded.venueErrorCode, err.venueErrorCode);
  EXPECT_EQ(decoded.retryAfterMs, err.retryAfterMs);

  const GatewayError null_fields{
      .code = ErrorCode::RISK_MAX_NOTIONAL,
      .message = "Exceeds max_notional",
      .retryable = false,
      .venue = "BINANCE",
      .venueErrorCode = std::nullopt,
      .retryAfterMs = std::nullopt,
  };
  std::string json_with_nulls;
  ASSERT_FALSE((glz::write<glz::opts{.skip_null_members = false}>(null_fields, json_with_nulls)));
  EXPECT_NE(json_with_nulls.find("\"venueErrorCode\":null"), std::string::npos);
  EXPECT_NE(json_with_nulls.find("\"retryAfterMs\":null"), std::string::npos);
}

// ============================================================================
// Order enums, OrderRecord & OrderView tests
// ============================================================================

TEST(OrderModelsTest, EnumHelpersAndStatusRank) {
  EXPECT_EQ(to_string(Venue::DERIBIT), "DERIBIT");
  EXPECT_EQ(to_string(Venue::BINANCE), "BINANCE");
  EXPECT_EQ(parse_venue("DERIBIT"), Venue::DERIBIT);
  EXPECT_EQ(parse_venue("BINANCE"), Venue::BINANCE);
  EXPECT_FALSE(parse_venue("KRAKEN").has_value());

  EXPECT_EQ(to_string(Side::BUY), "BUY");
  EXPECT_EQ(to_string(Side::SELL), "SELL");
  EXPECT_EQ(parse_side("BUY"), Side::BUY);
  EXPECT_EQ(parse_side("SELL"), Side::SELL);
  EXPECT_FALSE(parse_side("HOLD").has_value());

  EXPECT_EQ(to_string(OrderType::LIMIT), "LIMIT");
  EXPECT_EQ(to_string(OrderType::MARKET), "MARKET");
  EXPECT_EQ(parse_order_type("LIMIT"), OrderType::LIMIT);
  EXPECT_EQ(parse_order_type("MARKET"), OrderType::MARKET);
  EXPECT_FALSE(parse_order_type("STOP").has_value());

  EXPECT_EQ(to_string(TimeInForce::GTC), "GTC");
  EXPECT_EQ(to_string(TimeInForce::IOC), "IOC");
  EXPECT_EQ(to_string(TimeInForce::FOK), "FOK");
  EXPECT_EQ(parse_time_in_force("GTC"), TimeInForce::GTC);
  EXPECT_EQ(parse_time_in_force("IOC"), TimeInForce::IOC);
  EXPECT_EQ(parse_time_in_force("FOK"), TimeInForce::FOK);
  EXPECT_FALSE(parse_time_in_force("DAY").has_value());

  EXPECT_FALSE(is_terminal(OrderStatus::NEW));
  EXPECT_FALSE(is_terminal(OrderStatus::LIVE));
  EXPECT_FALSE(is_terminal(OrderStatus::PARTIALLY_FILLED));
  EXPECT_TRUE(is_terminal(OrderStatus::FILLED));
  EXPECT_TRUE(is_terminal(OrderStatus::CANCELED));
  EXPECT_TRUE(is_terminal(OrderStatus::REJECTED));

  EXPECT_EQ(status_rank(OrderStatus::NEW), 0);
  EXPECT_EQ(status_rank(OrderStatus::LIVE), 1);
  EXPECT_EQ(status_rank(OrderStatus::PARTIALLY_FILLED), 2);
  EXPECT_EQ(status_rank(OrderStatus::FILLED), 3);
  EXPECT_EQ(status_rank(OrderStatus::CANCELED), 3);
  EXPECT_EQ(status_rank(OrderStatus::REJECTED), 3);
}

TEST(OrderModelsTest, MultiLegOrderRecordDerivedQuantitiesAndAvgPrice) {
  OrderRecord rec;
  rec.client_order_id = "ord-multileg-1";
  rec.exchange_order_id = "ex-leg-2";
  rec.venue = Venue::BINANCE;
  rec.symbol = "BTCUSDT";
  rec.side = Side::BUY;
  rec.type = OrderType::LIMIT;
  rec.price = *Decimal::parse("61000");
  rec.quantity = *Decimal::parse("1.0");
  rec.tif = TimeInForce::GTC;
  rec.status = OrderStatus::NEW;
  rec.created_at_ms = 1796875200123LL;
  rec.updated_at_ms = 1796875200245LL;

  // Unfilled order
  EXPECT_TRUE(rec.filled_quantity().is_zero());
  EXPECT_EQ(rec.remaining_quantity(), *Decimal::parse("1"));
  EXPECT_FALSE(rec.avg_fill_price().has_value());

  // Leg 1 filled 0.2 @ 60000 = 12000 quote, then amended via cancelReplace
  rec.prior_legs_filled_qty = *Decimal::parse("0.2");
  rec.prior_legs_filled_quote = *Decimal::parse("12000");
  rec.superseded_exchange_order_ids.push_back("ex-leg-1");
  rec.revision = 1;
  rec.version = 3;
  rec.status = OrderStatus::PARTIALLY_FILLED;

  // Leg 2 filled 0.3 @ 61000 = 18300 quote
  rec.active_leg_filled_qty = *Decimal::parse("0.3");
  rec.active_leg_filled_quote = *Decimal::parse("18300");

  EXPECT_EQ(rec.filled_quantity(), *Decimal::parse("0.5"));
  EXPECT_EQ(rec.filled_quote(), *Decimal::parse("30300"));
  EXPECT_EQ(rec.remaining_quantity(), *Decimal::parse("0.5"));
  ASSERT_TRUE(rec.avg_fill_price().has_value());
  EXPECT_EQ(*rec.avg_fill_price(), *Decimal::parse("60600"));

  // Once canceled with partial fills, remaining_quantity becomes 0 while filled stays 0.5
  rec.status = OrderStatus::CANCELED;
  EXPECT_EQ(rec.filled_quantity(), *Decimal::parse("0.5"));
  EXPECT_EQ(rec.remaining_quantity(), Decimal::zero());
}

TEST(OrderModelsTest, OrderViewConversionAndGlazeRoundTrip) {
  OrderRecord rec;
  rec.client_order_id = "order-123";
  rec.exchange_order_id = "987654321";
  rec.venue = Venue::BINANCE;
  rec.symbol = "BTCUSDT";
  rec.side = Side::BUY;
  rec.type = OrderType::LIMIT;
  rec.price = *Decimal::parse("60000.00");
  rec.quantity = *Decimal::parse("0.001");
  rec.tif = TimeInForce::GTC;
  rec.status = OrderStatus::LIVE;
  rec.version = 2;
  rec.created_at_ms = 1796875200123LL;
  rec.updated_at_ms = 1796875200245LL;

  const OrderView view = to_order_view(rec);
  EXPECT_EQ(view.clientOrderId, "order-123");
  EXPECT_EQ(view.exchangeOrderId, "987654321");
  EXPECT_EQ(view.price, "60000");
  EXPECT_EQ(view.quantity, "0.001");
  EXPECT_EQ(view.filledQuantity, "0");
  EXPECT_EQ(view.remainingQuantity, "0.001");
  EXPECT_FALSE(view.avgFillPrice.has_value());
  EXPECT_FALSE(view.rejectCode.has_value());

  std::string json;
  ASSERT_FALSE((glz::write<glz::opts{.skip_null_members = false}>(view, json)));
  EXPECT_NE(json.find("\"clientOrderId\":\"order-123\""), std::string::npos);
  EXPECT_NE(json.find("\"venue\":\"BINANCE\""), std::string::npos);
  EXPECT_NE(json.find("\"avgFillPrice\":null"), std::string::npos);

  OrderView decoded{};
  ASSERT_FALSE(glz::read_json(decoded, json));
  EXPECT_EQ(decoded.clientOrderId, view.clientOrderId);
  EXPECT_EQ(decoded.exchangeOrderId, view.exchangeOrderId);
  EXPECT_EQ(decoded.venue, Venue::BINANCE);
  EXPECT_EQ(decoded.status, OrderStatus::LIVE);
  EXPECT_EQ(decoded.version, 2u);

  // Market order with zero price omits price (null)
  OrderRecord mkt;
  mkt.client_order_id = "mkt-1";
  mkt.venue = Venue::DERIBIT;
  mkt.symbol = "BTC-PERPETUAL";
  mkt.side = Side::SELL;
  mkt.type = OrderType::MARKET;
  mkt.quantity = *Decimal::parse("100");
  mkt.tif = TimeInForce::IOC;
  mkt.status = OrderStatus::REJECTED;
  mkt.reject_code = ErrorCode::RISK_MAX_NOTIONAL;
  mkt.reject_reason = "Exceeds limit";
  const OrderView mkt_view = to_order_view(mkt);
  EXPECT_FALSE(mkt_view.price.has_value());
  EXPECT_EQ(mkt_view.rejectCode, "RISK_MAX_NOTIONAL");
  EXPECT_EQ(mkt_view.remainingQuantity, "0");
}

// ============================================================================
// Commands & Fingerprint tests
// ============================================================================

TEST(CommandsTest, SendOrderFingerprintDeterminismAndSensitivity) {
  SendOrderCmd base{
      .client_order_id = "cid-1",
      .venue = Venue::BINANCE,
      .symbol = "BTCUSDT",
      .side = Side::BUY,
      .type = OrderType::LIMIT,
      .price = *Decimal::parse("60000.00"),
      .quantity = *Decimal::parse("0.100"),
      .tif = TimeInForce::GTC,
      .active_venue_cid = "cid-1_r0",
      .created_at_ms = 1000,
  };

  const std::string fp_base = compute_send_fingerprint(base);
  EXPECT_EQ(fp_base.size(), 64u);

  // Equivalent numeric formatting + different client metadata => identical fingerprint
  SendOrderCmd equiv = base;
  equiv.client_order_id = "cid-retry";
  equiv.active_venue_cid = "cid-1_r1";
  equiv.created_at_ms = 999999;
  equiv.price = *Decimal::parse("60000");
  equiv.quantity = *Decimal::parse("0.1");
  EXPECT_EQ(compute_send_fingerprint(equiv), fp_base);

  // Field sensitivities
  auto diff_venue = base;
  diff_venue.venue = Venue::DERIBIT;
  EXPECT_NE(compute_send_fingerprint(diff_venue), fp_base);

  auto diff_symbol = base;
  diff_symbol.symbol = "ETHUSDT";
  EXPECT_NE(compute_send_fingerprint(diff_symbol), fp_base);

  auto diff_side = base;
  diff_side.side = Side::SELL;
  EXPECT_NE(compute_send_fingerprint(diff_side), fp_base);

  auto diff_type = base;
  diff_type.type = OrderType::MARKET;
  EXPECT_NE(compute_send_fingerprint(diff_type), fp_base);

  auto diff_price = base;
  diff_price.price = *Decimal::parse("60001");
  EXPECT_NE(compute_send_fingerprint(diff_price), fp_base);

  auto null_price = base;
  null_price.price = std::nullopt;
  EXPECT_NE(compute_send_fingerprint(null_price), fp_base);

  auto zero_price = base;
  zero_price.price = Decimal::zero();
  EXPECT_NE(compute_send_fingerprint(zero_price), compute_send_fingerprint(null_price));

  auto diff_qty = base;
  diff_qty.quantity = *Decimal::parse("0.10000001");
  EXPECT_NE(compute_send_fingerprint(diff_qty), fp_base);

  auto diff_tif = base;
  diff_tif.tif = TimeInForce::IOC;
  EXPECT_NE(compute_send_fingerprint(diff_tif), fp_base);
}

TEST(CommandsTest, GlazeRoundTripForAllCommands) {
  SendOrderCmd send{
      .client_order_id = "s-1",
      .venue = Venue::DERIBIT,
      .symbol = "BTC-PERPETUAL",
      .side = Side::BUY,
      .type = OrderType::LIMIT,
      .price = *Decimal::parse("65000.5"),
      .quantity = *Decimal::parse("100"),
      .tif = TimeInForce::GTC,
      .active_venue_cid = "s-1",
      .created_at_ms = 123456,
  };
  std::string json;
  ASSERT_FALSE(glz::write_json(send, json));
  SendOrderCmd send_out{};
  ASSERT_FALSE(glz::read_json(send_out, json));
  EXPECT_EQ(send_out.price, send.price);
  EXPECT_EQ(send_out.quantity, send.quantity);
  EXPECT_EQ(send_out.venue, Venue::DERIBIT);

  ModifyOrderCmd mod{
      .client_order_id = "s-1",
      .venue = Venue::BINANCE,
      .symbol = "BTCUSDT",
      .exchange_order_id = "999",
      .new_price = *Decimal::parse("64000"),
      .new_quantity = *Decimal::parse("0.5"),
      .remaining_quantity = *Decimal::parse("0.3"),
      .active_venue_cid = "s-1_r0",
      .new_venue_cid = "s-1_r1",
      .revision = 1,
  };
  json.clear();
  ASSERT_FALSE(glz::write_json(mod, json));
  ModifyOrderCmd mod_out{};
  ASSERT_FALSE(glz::read_json(mod_out, json));
  EXPECT_EQ(mod_out.remaining_quantity, mod.remaining_quantity);
  EXPECT_EQ(mod_out.revision, 1u);

  CancelOrderCmd cancel{
      .client_order_id = "s-1",
      .venue = Venue::BINANCE,
      .symbol = "BTCUSDT",
      .exchange_order_id = "999",
      .active_venue_cid = "s-1_r1",
  };
  json.clear();
  ASSERT_FALSE(glz::write_json(cancel, json));
  CancelOrderCmd cancel_out{};
  ASSERT_FALSE(glz::read_json(cancel_out, json));
  EXPECT_EQ(cancel_out.exchange_order_id, "999");

  QueryOpenOrdersCmd qopen{.venue = Venue::BINANCE, .symbol = "BTCUSDT"};
  json.clear();
  ASSERT_FALSE(glz::write_json(qopen, json));
  QueryOpenOrdersCmd qopen_out{};
  ASSERT_FALSE(glz::read_json(qopen_out, json));
  EXPECT_EQ(qopen_out.venue, Venue::BINANCE);
  EXPECT_EQ(qopen_out.symbol, "BTCUSDT");

  QueryOrderStatusCmd qstatus{
      .client_order_id = "s-1",
      .venue = Venue::DERIBIT,
      .symbol = "BTC-PERPETUAL",
      .exchange_order_id = "d-123",
      .active_venue_cid = "s-1",
  };
  json.clear();
  ASSERT_FALSE(glz::write_json(qstatus, json));
  QueryOrderStatusCmd qstatus_out{};
  ASSERT_FALSE(glz::read_json(qstatus_out, json));
  EXPECT_EQ(qstatus_out.exchange_order_id, "d-123");
}

// ============================================================================
// Events tests
// ============================================================================

TEST(EventsTest, GlazeRoundTripAndEnumHelpers) {
  EXPECT_EQ(to_string(EventSource::GATEWAY_NEW), "GATEWAY_NEW");
  EXPECT_EQ(to_string(EventSource::RISK_REJECT), "RISK_REJECT");
  EXPECT_EQ(to_string(EventSource::EXCHANGE_ACK), "EXCHANGE_ACK");
  EXPECT_EQ(to_string(EventSource::EXCHANGE_WS), "EXCHANGE_WS");
  EXPECT_EQ(to_string(EventSource::RECONCILE), "RECONCILE");
  EXPECT_EQ(parse_event_source("RECONCILE"), EventSource::RECONCILE);
  EXPECT_FALSE(parse_event_source("OTHER").has_value());

  EXPECT_EQ(to_string(ModifyOutcome::NONE), "NONE");
  EXPECT_EQ(to_string(ModifyOutcome::FULL_SUCCESS), "FULL_SUCCESS");
  EXPECT_EQ(to_string(ModifyOutcome::PARTIAL_CANCEL_ONLY), "PARTIAL_CANCEL_ONLY");
  EXPECT_EQ(to_string(ModifyOutcome::REJECTED), "REJECTED");
  EXPECT_EQ(parse_modify_outcome("PARTIAL_CANCEL_ONLY"), ModifyOutcome::PARTIAL_CANCEL_ONLY);
  EXPECT_FALSE(parse_modify_outcome("BAD").has_value());

  NormalizedEvent ev{
      .exec_key = 0x123456789abcdef0ULL,
      .exec_key_str = "BINANCE:999:TRADE:42",
      .source = EventSource::EXCHANGE_WS,
      .venue = Venue::BINANCE,
      .symbol = "BTCUSDT",
      .client_order_id = "ord-1",
      .venue_cid = "ord-1_r0",
      .exchange_order_id = "999",
      .replaced_exchange_order_id = "",
      .status = OrderStatus::PARTIALLY_FILLED,
      .modify_outcome = ModifyOutcome::NONE,
      .price = *Decimal::parse("60000"),
      .quantity = *Decimal::parse("0.1"),
      .leg_cum_filled_qty = *Decimal::parse("0.05"),
      .leg_cum_filled_quote = *Decimal::parse("3000"),
      .last_fill_qty = *Decimal::parse("0.05"),
      .last_fill_price = *Decimal::parse("60000"),
      .trade_id = "42",
      .error_code = std::nullopt,
      .exchange_ts_ms = 1796875200500LL,
      .recv_ts_ms = 1796875200505LL,
  };

  std::string json;
  ASSERT_FALSE(glz::write_json(ev, json));
  NormalizedEvent ev_out{};
  ASSERT_FALSE(glz::read_json(ev_out, json));
  EXPECT_EQ(ev_out.exec_key, ev.exec_key);
  EXPECT_EQ(ev_out.leg_cum_filled_qty, ev.leg_cum_filled_qty);
  EXPECT_EQ(ev_out.last_fill_price, ev.last_fill_price);
  EXPECT_EQ(ev_out.trade_id, "42");

  TradeEvent tr{
      .venue = Venue::DERIBIT,
      .symbol = "BTC-PERPETUAL",
      .trade_id = "tr-9001",
      .exchange_order_id = "db-111",
      .client_order_id = "ord-2",
      .side = Side::SELL,
      .price = *Decimal::parse("65000"),
      .quantity = *Decimal::parse("100"),
      .fee = *Decimal::parse("0.0000075"),
      .fee_currency = "BTC",
      .exchange_ts_ms = 1796875200600LL,
      .recv_ts_ms = 1796875200602LL,
  };
  json.clear();
  ASSERT_FALSE(glz::write_json(tr, json));
  TradeEvent tr_out{};
  ASSERT_FALSE(glz::read_json(tr_out, json));
  EXPECT_EQ(tr_out.fee, *Decimal::parse("0.0000075"));
  EXPECT_EQ(tr_out.fee_currency, "BTC");

  VenueHealthSnapshot vh{
      .venue = Venue::BINANCE,
      .oe_connected = true,
      .exchange_ws_connected = true,
      .authenticated = true,
      .ready = true,
      .clock_offset_ms = -12,
      .last_heartbeat_ms = 1796875201000LL,
      .active_oe_instance_id = 1,
      .rate_limit_used_pct = 15,
      .rate_limit_cooldown_until_ms = 0,
      .detail = "healthy",
  };
  json.clear();
  ASSERT_FALSE(glz::write_json(vh, json));
  VenueHealthSnapshot vh_out{};
  ASSERT_FALSE(glz::read_json(vh_out, json));
  EXPECT_EQ(vh_out.clock_offset_ms, -12);
  EXPECT_TRUE(vh_out.ready);
}

// ============================================================================
// Clock & ClockOffset tests
// ============================================================================

TEST(ClockTest, MonotonicAndRealtime) {
  const std::int64_t m1 = monotonic_ns();
  const std::int64_t m2 = monotonic_ns();
  EXPECT_LE(m1, m2);

  const std::int64_t r_ms = realtime_ms();
  const std::int64_t r_ns = realtime_ns();
  EXPECT_GT(r_ms, 1700000000000LL);
  EXPECT_LE(std::abs((r_ns / 1'000'000) - r_ms), 50);
}

TEST(ClockTest, FormatIso8601Utc) {
  EXPECT_EQ(format_iso8601_utc(0), "1970-01-01T00:00:00.000Z");
  EXPECT_EQ(format_iso8601_utc(123), "1970-01-01T00:00:00.123Z");
  // 2024-02-29T23:59:59.999Z (leap year) -> 1709251199999 ms
  EXPECT_EQ(format_iso8601_utc(1709251199999LL), "2024-02-29T23:59:59.999Z");
  // Pre-epoch negative timestamp
  EXPECT_EQ(format_iso8601_utc(-1), "1969-12-31T23:59:59.999Z");
}

TEST(ClockTest, ClockOffsetUpdateAndConcurrency) {
  ClockOffset offset;
  EXPECT_EQ(offset.offset_ms(), 0);

  offset.update(1000500, 1000000);
  EXPECT_EQ(offset.offset_ms(), 500);
  EXPECT_EQ(offset.adjust(2000), 2500);
  EXPECT_GE(offset.adjusted_ms(), realtime_ms());

  offset.update(1000000, 1000250);
  EXPECT_EQ(offset.offset_ms(), -250);
  EXPECT_EQ(offset.adjust(2000), 1750);

  // Concurrent writer/reader stress
  std::thread writer([&]() {
    for (std::int64_t i = 0; i < 10000; ++i) {
      offset.update(1000 + i, 1000);
    }
  });
  std::thread reader([&]() {
    for (int i = 0; i < 10000; ++i) {
      const auto v = offset.offset_ms();
      EXPECT_GE(v, -250);
    }
  });
  writer.join();
  reader.join();
  EXPECT_EQ(offset.offset_ms(), 9999);
}

// ============================================================================
// Metrics tests
// ============================================================================

TEST(MetricsTest, CounterAndLatencyHistogram) {
  Counter cnt;
  EXPECT_EQ(cnt.get(), 0u);
  cnt.inc();
  cnt.inc(4);
  EXPECT_EQ(cnt.get(), 5u);

  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&]() {
      for (int i = 0; i < 1000; ++i) {
        cnt.inc();
      }
    });
  }
  for (auto& th : threads) th.join();
  EXPECT_EQ(cnt.get(), 4005u);
  cnt.reset();
  EXPECT_EQ(cnt.get(), 0u);

  LatencyHistogram empty_hist(16);
  EXPECT_EQ(empty_hist.count(), 0u);
  EXPECT_EQ(empty_hist.min(), 0);
  EXPECT_EQ(empty_hist.max(), 0);
  EXPECT_DOUBLE_EQ(empty_hist.mean(), 0.0);
  EXPECT_EQ(empty_hist.p50(), 0);
  EXPECT_EQ(empty_hist.p95(), 0);
  EXPECT_EQ(empty_hist.p99(), 0);

  // 1..100 into capacity 100
  LatencyHistogram hist(100);
  for (int i = 100; i >= 1; --i) {
    hist.record(i);
  }
  EXPECT_EQ(hist.count(), 100u);
  EXPECT_EQ(hist.min(), 1);
  EXPECT_EQ(hist.max(), 100);
  EXPECT_DOUBLE_EQ(hist.mean(), 50.5);
  EXPECT_EQ(hist.p50(), 50);
  EXPECT_EQ(hist.p95(), 95);
  EXPECT_EQ(hist.p99(), 99);

  // Bounded ring wraparound: push 1001..1100, overwriting 1..100 in window
  for (int i = 1001; i <= 1100; ++i) {
    hist.record(i);
  }
  EXPECT_EQ(hist.count(), 200u);
  EXPECT_EQ(hist.min(), 1);
  EXPECT_EQ(hist.max(), 1100);
  EXPECT_EQ(hist.p50(), 1050);
  EXPECT_EQ(hist.p95(), 1095);
  EXPECT_EQ(hist.p99(), 1099);

  hist.reset();
  EXPECT_EQ(hist.count(), 0u);
  EXPECT_EQ(hist.p99(), 0);
}

TEST(MetricsTest, LatencyHistogramConcurrentStress) {
  LatencyHistogram hist(256);
  std::vector<std::thread> writers;
  for (int t = 0; t < 4; ++t) {
    writers.emplace_back([&hist, t]() {
      for (int i = 1; i <= 500; ++i) {
        hist.record(t * 1000 + i);
      }
    });
  }
  std::thread reader([&hist]() {
    for (int i = 0; i < 500; ++i) {
      const auto p50 = hist.p50();
      const auto p99 = hist.p99();
      EXPECT_LE(p50, p99);
    }
  });
  for (auto& w : writers) w.join();
  reader.join();
  EXPECT_EQ(hist.count(), 2000u);
}

}  // namespace
