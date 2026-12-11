#include "gateway/risk/risk_engine.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using abex::Decimal;
using abex::ErrorCode;
using abex::OrderRecord;
using abex::OrderStatus;
using abex::OrderType;
using abex::SendOrderCmd;
using abex::Side;
using abex::TimeInForce;
using abex::Venue;
using abex::config::InstrumentRiskLimit;
using abex::config::ReloadStatus;
using abex::config::RiskLimitsConfig;
using abex::risk::InstrumentExposure;
using abex::risk::RiskCheckResult;
using abex::risk::RiskEngine;

Decimal dec(std::string_view s) {
  const auto parsed = Decimal::parse(s);
  EXPECT_TRUE(parsed.has_value()) << "Failed to parse Decimal: " << s;
  return parsed.value_or(Decimal::zero());
}

SendOrderCmd make_send_cmd(Venue venue,
                           std::string symbol,
                           Side side,
                           OrderType type,
                           std::optional<std::string_view> price_str,
                           std::string_view qty_str) {
  SendOrderCmd cmd;
  cmd.client_order_id = "cid-1";
  cmd.venue = venue;
  cmd.symbol = std::move(symbol);
  cmd.side = side;
  cmd.type = type;
  if (price_str.has_value()) {
    cmd.price = dec(*price_str);
  }
  cmd.quantity = dec(qty_str);
  cmd.tif = TimeInForce::GTC;
  return cmd;
}

OrderRecord make_live_order(Venue venue,
                            std::string symbol,
                            Side side,
                            std::string_view price_str,
                            std::string_view qty_str,
                            std::string_view filled_str = "0") {
  OrderRecord rec;
  rec.client_order_id = "cid-live";
  rec.venue = venue;
  rec.symbol = std::move(symbol);
  rec.side = side;
  rec.type = OrderType::LIMIT;
  rec.price = dec(price_str);
  rec.quantity = dec(qty_str);
  rec.status = dec(filled_str).is_positive() ? OrderStatus::PARTIALLY_FILLED
                                             : OrderStatus::LIVE;
  rec.active_leg_filled_qty = dec(filled_str);
  return rec;
}

RiskLimitsConfig make_default_test_config() {
  RiskLimitsConfig cfg;
  cfg.seed_positions_from_exchange = false;
  cfg.limits = {
      InstrumentRiskLimit{
          .venue = "BINANCE",
          .symbol = "BTCUSDT",
          .max_order_size = "0.5",
          .min_order_size = "0",
          .max_notional = "5000",
          .min_notional = "0",
          .max_position = "1.0",
      },
      InstrumentRiskLimit{
          .venue = "DERIBIT",
          .symbol = "BTC-PERPETUAL",
          .max_order_size = "1000",
          .min_order_size = "0",
          .max_notional = "1000",
          .min_notional = "0",
          .max_position = "5000",
      },
  };
  return cfg;
}

class TempFileGuard {
 public:
  explicit TempFileGuard(std::filesystem::path p) : path_(std::move(p)) {}
  ~TempFileGuard() {
    std::error_code ec;
    std::filesystem::remove(path_, ec);
  }
  const std::filesystem::path& path() const { return path_; }

 private:
  std::filesystem::path path_;
};

void write_text_file(const std::filesystem::path& p, const std::string& content) {
  std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
  ASSERT_TRUE(ofs.is_open()) << "Failed to open " << p;
  ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
  ASSERT_TRUE(ofs.good());
}

TEST(RiskEngineTest, RejectsUnconfiguredEngineAndUnknownInstrument) {
  RiskEngine engine;
  const auto cmd = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "50000", "0.01");

  const RiskCheckResult r1 = engine.check_and_reserve_new(cmd);
  EXPECT_FALSE(r1.allowed);
  EXPECT_NE(r1.code, ErrorCode::OK);
  EXPECT_FALSE(r1.reason.empty());
  EXPECT_EQ(engine.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, Decimal::zero());

  std::string err;
  ASSERT_TRUE(engine.apply_config(make_default_test_config(), &err)) << err;

  const auto unknown_cmd = make_send_cmd(
      Venue::BINANCE, "ETHUSDT", Side::BUY, OrderType::LIMIT, "3000", "0.1");
  const RiskCheckResult r2 = engine.check_and_reserve_new(unknown_cmd);
  EXPECT_FALSE(r2.allowed);
  EXPECT_NE(r2.code, ErrorCode::OK);
  EXPECT_FALSE(r2.reason.empty());
  EXPECT_EQ(engine.exposure(Venue::BINANCE, "ETHUSDT").open_buy_qty, Decimal::zero());
}

TEST(RiskEngineTest, EnforcesMaxAndOptionalMinOrderSize) {
  RiskEngine engine;
  auto cfg = make_default_test_config();
  std::string err;
  ASSERT_TRUE(engine.apply_config(cfg, &err)) << err;

  // min_order_size == 0 allows very small orders (to allow exchange filter tests).
  const auto tiny = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "50000", "0.00001");
  EXPECT_TRUE(engine.check_and_reserve_new(tiny).allowed);
  engine.on_release(Venue::BINANCE, "BTCUSDT", Side::BUY, dec("0.00001"));

  // Exact max_order_size allowed when notional fits.
  const auto exact_max = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "10000", "0.5");
  EXPECT_TRUE(engine.check_and_reserve_new(exact_max).allowed);
  engine.on_release(Venue::BINANCE, "BTCUSDT", Side::BUY, dec("0.5"));

  // Above max_order_size rejected with RISK_MAX_ORDER_SIZE and no reservation.
  const auto too_big = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "1000", "0.50000001");
  const auto res_big = engine.check_and_reserve_new(too_big);
  EXPECT_FALSE(res_big.allowed);
  EXPECT_EQ(res_big.code, ErrorCode::RISK_MAX_ORDER_SIZE);
  EXPECT_EQ(engine.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, Decimal::zero());

  // Non-positive quantity rejected with VALIDATION_ERROR.
  const auto zero_qty = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "1000", "0");
  EXPECT_EQ(engine.check_and_reserve_new(zero_qty).code, ErrorCode::VALIDATION_ERROR);

  // Configure non-zero min_order_size and test lower bound.
  cfg.limits[0].min_order_size = "0.01";
  ASSERT_TRUE(engine.apply_config(cfg, &err)) << err;

  const auto below_min = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "50000", "0.0099");
  const auto res_min = engine.check_and_reserve_new(below_min);
  EXPECT_FALSE(res_min.allowed);
  EXPECT_EQ(res_min.code, ErrorCode::RISK_MAX_ORDER_SIZE);

  const auto at_min = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "50000", "0.01");
  EXPECT_TRUE(engine.check_and_reserve_new(at_min).allowed);
}

TEST(RiskEngineTest, EnforcesBinanceVsDeribitNotionalSemantics) {
  RiskEngine engine;
  std::string err;
  ASSERT_TRUE(engine.apply_config(make_default_test_config(), &err)) << err;

  // Binance LIMIT: 60000 * 0.1 = 6000 > 5000 -> rejected.
  const auto bn_over = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "60000", "0.1");
  const auto r_bn_over = engine.check_and_reserve_new(bn_over);
  EXPECT_FALSE(r_bn_over.allowed);
  EXPECT_EQ(r_bn_over.code, ErrorCode::RISK_MAX_NOTIONAL);
  EXPECT_EQ(engine.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, Decimal::zero());

  // Binance LIMIT: 50000 * 0.1 = 5000 == max_notional -> allowed.
  const auto bn_exact = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "50000", "0.1");
  EXPECT_TRUE(engine.check_and_reserve_new(bn_exact).allowed);

  // Binance LIMIT without price -> VALIDATION_ERROR.
  const auto bn_no_price = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, std::nullopt, "0.01");
  EXPECT_EQ(engine.check_and_reserve_new(bn_no_price).code, ErrorCode::VALIDATION_ERROR);

  // Binance LIMIT notional overflow -> RISK_MAX_NOTIONAL without exception.
  const auto bn_overflow = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "90000000000", "0.5");
  EXPECT_EQ(engine.check_and_reserve_new(bn_overflow).code, ErrorCode::RISK_MAX_NOTIONAL);

  // Deribit BTC-PERPETUAL: notional == quantity (USD face value), regardless of price.
  const auto db_ok = make_send_cmd(
      Venue::DERIBIT, "BTC-PERPETUAL", Side::SELL, OrderType::LIMIT, "100000", "1000");
  EXPECT_TRUE(engine.check_and_reserve_new(db_ok).allowed);
  EXPECT_EQ(engine.exposure(Venue::DERIBIT, "BTC-PERPETUAL").open_sell_qty, dec("1000"));

  // Deribit MARKET also uses quantity as notional without needing ReferencePriceProvider.
  const auto db_mkt = make_send_cmd(
      Venue::DERIBIT, "BTC-PERPETUAL", Side::BUY, OrderType::MARKET, std::nullopt, "500");
  EXPECT_TRUE(engine.check_and_reserve_new(db_mkt).allowed);

  // Deribit exceeding max_notional (when max_order_size is higher than max_notional).
  auto cfg = make_default_test_config();
  cfg.limits[1].max_order_size = "2000";
  cfg.limits[1].max_notional = "1000";
  cfg.limits[0].min_notional = "100";
  ASSERT_TRUE(engine.apply_config(cfg, &err)) << err;

  const auto db_over = make_send_cmd(
      Venue::DERIBIT, "BTC-PERPETUAL", Side::BUY, OrderType::LIMIT, "60000", "1500");
  EXPECT_EQ(engine.check_and_reserve_new(db_over).code, ErrorCode::RISK_MAX_NOTIONAL);

  // Binance min_notional check: 50000 * 0.001 = 50 < 100 -> rejected.
  const auto bn_under_min = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "50000", "0.001");
  EXPECT_EQ(engine.check_and_reserve_new(bn_under_min).code, ErrorCode::RISK_MAX_NOTIONAL);
}

TEST(RiskEngineTest, MarketOrderReferencePriceCachingAndFailureModes) {
  std::int64_t fake_now_ms = 10'000;
  int provider_calls = 0;
  std::optional<Decimal> next_price = dec("60000");

  RiskEngine engine(RiskEngine::Options{
      .ref_price_provider =
          [&](Venue v, std::string_view sym) -> std::optional<Decimal> {
        EXPECT_EQ(v, Venue::BINANCE);
        EXPECT_EQ(sym, "BTCUSDT");
        ++provider_calls;
        return next_price;
      },
      .clock_ms = [&]() { return fake_now_ms; },
      .ref_price_ttl_ms = RiskEngine::kDefaultRefPriceTtlMs,
  });

  std::string err;
  ASSERT_TRUE(engine.apply_config(make_default_test_config(), &err)) << err;

  // 1. Initial MARKET order fetches ref price (60000): 60000 * 0.05 = 3000 <= 5000 -> OK.
  const auto mkt1 = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::MARKET, std::nullopt, "0.05");
  EXPECT_TRUE(engine.check_and_reserve_new(mkt1).allowed);
  EXPECT_EQ(provider_calls, 1);

  // 2. Within 5s TTL (+4999ms): cache hit -> provider NOT called.
  fake_now_ms += 4999;
  const auto mkt2 = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::MARKET, std::nullopt, "0.09");
  // 60000 * 0.09 = 5400 > 5000 -> rejected using cached 60000!
  const auto r2 = engine.check_and_reserve_new(mkt2);
  EXPECT_FALSE(r2.allowed);
  EXPECT_EQ(r2.code, ErrorCode::RISK_MAX_NOTIONAL);
  EXPECT_EQ(provider_calls, 1);

  // 3. Exactly at 5s TTL (+1ms => elapsed 5000ms): cache expired -> provider called again.
  fake_now_ms += 1;
  next_price = dec("50000");
  // 50000 * 0.09 = 4500 <= 5000 -> allowed!
  EXPECT_TRUE(engine.check_and_reserve_new(mkt2).allowed);
  EXPECT_EQ(provider_calls, 2);

  // 4. After expiry, if provider returns nullopt (or non-positive), reject with RISK_MAX_NOTIONAL
  // and do NOT fall back to stale expired quote.
  fake_now_ms += 5000;
  next_price = std::nullopt;
  const auto mkt3 = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::MARKET, std::nullopt, "0.01");
  const auto r3 = engine.check_and_reserve_new(mkt3);
  EXPECT_FALSE(r3.allowed);
  EXPECT_EQ(r3.code, ErrorCode::RISK_MAX_NOTIONAL);
  EXPECT_EQ(provider_calls, 3);

  next_price = dec("0");
  const auto r4 = engine.check_and_reserve_new(mkt3);
  EXPECT_FALSE(r4.allowed);
  EXPECT_EQ(r4.code, ErrorCode::RISK_MAX_NOTIONAL);
  EXPECT_EQ(provider_calls, 4);

  // 5. Explicit update_reference_price populates cache cleanly.
  engine.update_reference_price(Venue::BINANCE, "BTCUSDT", dec("55000"));
  EXPECT_TRUE(engine.check_and_reserve_new(mkt3).allowed);
  EXPECT_EQ(provider_calls, 4);

  // 6. Engine without ReferencePriceProvider rejects MARKET orders cleanly.
  RiskEngine no_provider_engine;
  ASSERT_TRUE(no_provider_engine.apply_config(make_default_test_config(), &err)) << err;
  EXPECT_EQ(no_provider_engine.check_and_reserve_new(mkt1).code,
            ErrorCode::RISK_MAX_NOTIONAL);
}

TEST(RiskEngineTest, ModifyOrderRevalidatesNotionalAndUpdatesExposureAtomically) {
  RiskEngine engine;
  std::string err;
  ASSERT_TRUE(engine.apply_config(make_default_test_config(), &err)) << err;

  // Reserve initial BUY LIMIT: price=40000, qty=0.1 -> notional=4000 <= 5000.
  const auto init_cmd = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "40000", "0.1");
  ASSERT_TRUE(engine.check_and_reserve_new(init_cmd).allowed);
  EXPECT_EQ(engine.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, dec("0.1"));

  const OrderRecord existing =
      make_live_order(Venue::BINANCE, "BTCUSDT", Side::BUY, "40000", "0.1");

  // 1. Price-only increase breaching max_notional (60000 * 0.1 = 6000 > 5000) MUST reject
  //    and leave existing exposure untouched!
  const auto price_breach =
      engine.check_and_apply_modify(existing, dec("60000"), dec("0.1"));
  EXPECT_FALSE(price_breach.allowed);
  EXPECT_EQ(price_breach.code, ErrorCode::RISK_MAX_NOTIONAL);
  EXPECT_EQ(engine.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, dec("0.1"));

  // 2. Price-only increase within max_notional (50000 * 0.1 = 5000) succeeds.
  const auto price_ok =
      engine.check_and_apply_modify(existing, dec("50000"), dec("0.1"));
  EXPECT_TRUE(price_ok.allowed);
  EXPECT_EQ(engine.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, dec("0.1"));

  const OrderRecord after_price_bump =
      make_live_order(Venue::BINANCE, "BTCUSDT", Side::BUY, "50000", "0.1");

  // 3. Quantity decrease releases open exposure.
  const auto qty_dec =
      engine.check_and_apply_modify(after_price_bump, dec("50000"), dec("0.04"));
  EXPECT_TRUE(qty_dec.allowed);
  EXPECT_EQ(engine.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, dec("0.04"));

  // 4. Quantity increase checks max_position and reserves delta.
  // First seed net_filled_qty = 0.90 so max_position(1.0) - 0.90 - 0.04 = 0.06 remaining headroom.
  engine.seed_position(Venue::BINANCE, "BTCUSDT", dec("0.90"));
  const OrderRecord at_004 =
      make_live_order(Venue::BINANCE, "BTCUSDT", Side::BUY, "50000", "0.04");

  // Increasing to 0.11 (delta=+0.07): 0.90 + 0.04 + 0.07 = 1.01 > 1.0 -> RISK_POSITION_LIMIT,
  // exposure untouched at 0.04.
  const auto qty_pos_breach =
      engine.check_and_apply_modify(at_004, dec("40000"), dec("0.11"));
  EXPECT_FALSE(qty_pos_breach.allowed);
  EXPECT_EQ(qty_pos_breach.code, ErrorCode::RISK_POSITION_LIMIT);
  EXPECT_EQ(engine.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, dec("0.04"));

  // Increasing to 0.10 (delta=+0.06): 0.90 + 0.10 = 1.0 <= 1.0 and 40000 * 0.10 = 4000 <= 5000 -> OK!
  const auto qty_pos_ok =
      engine.check_and_apply_modify(at_004, dec("40000"), dec("0.10"));
  EXPECT_TRUE(qty_pos_ok.allowed);
  EXPECT_EQ(engine.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, dec("0.10"));

  // 5. Modify below or equal to filledQuantity is rejected with VALIDATION_ERROR.
  const OrderRecord partial =
      make_live_order(Venue::BINANCE, "BTCUSDT", Side::BUY, "40000", "0.10", "0.05");
  EXPECT_EQ(engine.check_and_apply_modify(partial, dec("40000"), dec("0.05")).code,
            ErrorCode::VALIDATION_ERROR);
  EXPECT_EQ(engine.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, dec("0.10"));
}

TEST(RiskEngineTest, WorstCaseConcurrentBuyAndSellPositionLimitsAndLifecycle) {
  RiskEngine engine;
  auto cfg = make_default_test_config();
  cfg.limits[0].max_order_size = "2.5";
  cfg.limits[0].max_notional = "100000";
  cfg.limits[0].max_position = "1.0";

  std::string err;
  ASSERT_TRUE(engine.apply_config(cfg, &err)) << err;

  // Open BUY 0.7 and SELL 0.7 simultaneously:
  // worst-case long = |0 + 0.7| = 0.7 <= 1.0
  // worst-case short = |0 - 0.7| = 0.7 <= 1.0
  ASSERT_TRUE(engine.check_and_reserve_new(
      make_send_cmd(Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "10000", "0.7")).allowed);
  ASSERT_TRUE(engine.check_and_reserve_new(
      make_send_cmd(Venue::BINANCE, "BTCUSDT", Side::SELL, OrderType::LIMIT, "10000", "0.7")).allowed);

  // Additional BUY 0.4 must be rejected even though SELL 0.7 is open!
  const auto buy_breach = engine.check_and_reserve_new(
      make_send_cmd(Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "10000", "0.4"));
  EXPECT_FALSE(buy_breach.allowed);
  EXPECT_EQ(buy_breach.code, ErrorCode::RISK_POSITION_LIMIT);

  // Additional SELL 0.4 must also be rejected!
  const auto sell_breach = engine.check_and_reserve_new(
      make_send_cmd(Venue::BINANCE, "BTCUSDT", Side::SELL, OrderType::LIMIT, "10000", "0.4"));
  EXPECT_FALSE(sell_breach.allowed);
  EXPECT_EQ(sell_breach.code, ErrorCode::RISK_POSITION_LIMIT);

  // Partial fill on BUY (0.5): moves 0.5 from open_buy_qty -> net_filled_qty (+0.5).
  engine.on_fill(Venue::BINANCE, "BTCUSDT", Side::BUY, dec("0.5"));
  auto exp = engine.exposure(Venue::BINANCE, "BTCUSDT");
  EXPECT_EQ(exp.net_filled_qty, dec("0.5"));
  EXPECT_EQ(exp.open_buy_qty, dec("0.2"));
  EXPECT_EQ(exp.open_sell_qty, dec("0.7"));

  // Now SELL worst case is |0.5 - 0.7 - delta| = |-0.2 - delta|.
  // Adding SELL 0.8 gives |-0.2 - 0.8| = 1.0 <= 1.0 -> allowed!
  ASSERT_TRUE(engine.check_and_reserve_new(
      make_send_cmd(Venue::BINANCE, "BTCUSDT", Side::SELL, OrderType::LIMIT, "10000", "0.8")).allowed);

  // Cancel remaining BUY 0.2 and fill SELL 1.5 -> net_filled_qty = 0.5 - 1.5 = -1.0.
  engine.on_release(Venue::BINANCE, "BTCUSDT", Side::BUY, dec("0.2"));
  engine.on_fill(Venue::BINANCE, "BTCUSDT", Side::SELL, dec("1.5"));
  exp = engine.exposure(Venue::BINANCE, "BTCUSDT");
  EXPECT_EQ(exp.net_filled_qty, dec("-1.0"));
  EXPECT_EQ(exp.open_buy_qty, Decimal::zero());
  EXPECT_EQ(exp.open_sell_qty, Decimal::zero());

  // From net short -1.0, BUY 1.8 gives |-1.0 + 1.8| = 0.8 <= 1.0 -> allowed!
  EXPECT_TRUE(engine.check_and_reserve_new(
      make_send_cmd(Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "10000", "1.8")).allowed);

  // Over-release / over-fill clamps open_qty safely at 0.
  engine.on_release(Venue::BINANCE, "BTCUSDT", Side::BUY, dec("5.0"));
  EXPECT_EQ(engine.exposure(Venue::BINANCE, "BTCUSDT").open_buy_qty, Decimal::zero());
}

TEST(RiskEngineTest, HotReloadChangesThresholdsAndRollsBackOnFailure) {
  const auto temp_path =
      std::filesystem::temp_directory_path() / "abex_risk_engine_hot_reload_test.json";
  TempFileGuard guard(temp_path);

  write_text_file(temp_path, R"({
    "seed_positions_from_exchange": false,
    "limits": [
      {
        "venue": "BINANCE",
        "symbol": "BTCUSDT",
        "max_order_size": "0.05",
        "min_order_size": "0",
        "max_notional": "1000",
        "min_notional": "0",
        "max_position": "0.1"
      }
    ]
  })");

  RiskEngine engine;
  std::string err;
  ASSERT_TRUE(engine.load_from_file(temp_path, &err)) << err;
  EXPECT_EQ(engine.config_version(), 1u);
  EXPECT_FALSE(engine.seed_positions_from_exchange());

  // Order with notional 2000 exceeds initial max_notional 1000 -> rejected.
  const auto cmd_2000 = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "50000", "0.04");
  EXPECT_EQ(engine.check_and_reserve_new(cmd_2000).code, ErrorCode::RISK_MAX_NOTIONAL);

  // Unchanged file -> Unchanged.
  EXPECT_EQ(engine.reload_from_file().status, ReloadStatus::Unchanged);

  // Invalid JSON -> Failed, preserving old limits (max_notional = 1000).
  write_text_file(temp_path, "{ broken json");
  const auto bad_json_res = engine.reload_from_file();
  EXPECT_EQ(bad_json_res.status, ReloadStatus::Failed);
  EXPECT_FALSE(bad_json_res.error.empty());
  EXPECT_EQ(engine.config_version(), 1u);
  EXPECT_EQ(engine.check_and_reserve_new(cmd_2000).code, ErrorCode::RISK_MAX_NOTIONAL);

  // Invalid threshold (max_notional <= 0) -> Failed, preserving old limits.
  write_text_file(temp_path, R"({
    "seed_positions_from_exchange": true,
    "limits": [
      {
        "venue": "BINANCE",
        "symbol": "BTCUSDT",
        "max_order_size": "0.05",
        "min_order_size": "0",
        "max_notional": "0",
        "min_notional": "0",
        "max_position": "0.1"
      }
    ]
  })");
  const auto bad_val_res = engine.reload_from_file();
  EXPECT_EQ(bad_val_res.status, ReloadStatus::Failed);
  EXPECT_EQ(engine.config_version(), 1u);
  EXPECT_FALSE(engine.seed_positions_from_exchange());
  EXPECT_EQ(engine.check_and_reserve_new(cmd_2000).code, ErrorCode::RISK_MAX_NOTIONAL);

  // Valid live reload raising max_notional to 5000 -> Reloaded immediately.
  write_text_file(temp_path, R"({
    "seed_positions_from_exchange": true,
    "limits": [
      {
        "venue": "BINANCE",
        "symbol": "BTCUSDT",
        "max_order_size": "0.05",
        "min_order_size": "0",
        "max_notional": "5000",
        "min_notional": "0",
        "max_position": "0.1"
      }
    ]
  })");
  const auto ok_reload = engine.reload_from_file();
  EXPECT_EQ(ok_reload.status, ReloadStatus::Reloaded);
  EXPECT_EQ(engine.config_version(), 2u);
  EXPECT_TRUE(engine.seed_positions_from_exchange());
  EXPECT_TRUE(engine.check_and_reserve_new(cmd_2000).allowed);
}

TEST(RiskEngineTest, LoadsRepositoryRiskLimitsConfig) {
  const auto repo_cfg =
      std::filesystem::path(ABEX_SOURCE_DIR) / "config" / "risk_limits.json";
  RiskEngine engine;
  std::string err;
  ASSERT_TRUE(engine.load_from_file(repo_cfg, &err)) << err;

  const auto bn_ok = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "60000", "0.05");
  EXPECT_TRUE(engine.check_and_reserve_new(bn_ok).allowed);

  const auto db_ok = make_send_cmd(
      Venue::DERIBIT, "BTC-PERPETUAL", Side::SELL, OrderType::LIMIT, "60000", "1000");
  EXPECT_TRUE(engine.check_and_reserve_new(db_ok).allowed);
}

TEST(RiskEngineTest, ConcurrentReloadWhileCoreChecksExposure) {
  const auto temp_path =
      std::filesystem::temp_directory_path() / "abex_risk_engine_concurrency_test.json";
  TempFileGuard guard(temp_path);

  const std::string valid_v1 = R"({
    "seed_positions_from_exchange": false,
    "limits": [
      {
        "venue": "BINANCE",
        "symbol": "BTCUSDT",
        "max_order_size": "1",
        "min_order_size": "0",
        "max_notional": "10000",
        "min_notional": "0",
        "max_position": "10"
      }
    ]
  })";
  const std::string valid_v2 = R"({
    "seed_positions_from_exchange": false,
    "limits": [
      {
        "venue": "BINANCE",
        "symbol": "BTCUSDT",
        "max_order_size": "1",
        "min_order_size": "0",
        "max_notional": "20000",
        "min_notional": "0",
        "max_position": "10"
      }
    ]
  })";
  const std::string invalid_v = R"({
    "seed_positions_from_exchange": false,
    "limits": [
      {
        "venue": "BINANCE",
        "symbol": "BTCUSDT",
        "max_order_size": "1",
        "min_order_size": "0",
        "max_notional": "-5",
        "min_notional": "0",
        "max_position": "10"
      }
    ]
  })";

  write_text_file(temp_path, valid_v1);
  RiskEngine engine;
  std::string err;
  ASSERT_TRUE(engine.load_from_file(temp_path, &err)) << err;

  std::atomic<bool> stop{false};
  std::thread reload_thread([&]() {
    for (int i = 0; i < 60 && !stop.load(std::memory_order_relaxed); ++i) {
      if (i % 3 == 0) {
        write_text_file(temp_path, invalid_v);
        const auto res = engine.reload_from_file();
        EXPECT_EQ(res.status, ReloadStatus::Failed);
      } else if (i % 3 == 1) {
        write_text_file(temp_path, valid_v2);
        const auto res = engine.reload_from_file();
        EXPECT_TRUE(res.status == ReloadStatus::Reloaded ||
                    res.status == ReloadStatus::Unchanged);
      } else {
        write_text_file(temp_path, valid_v1);
        const auto res = engine.reload_from_file();
        EXPECT_TRUE(res.status == ReloadStatus::Reloaded ||
                    res.status == ReloadStatus::Unchanged);
      }
    }
    stop.store(true, std::memory_order_release);
  });

  // Core thread runs continuous reserve/fill/release cycles while reloads occur.
  const auto safe_cmd = make_send_cmd(
      Venue::BINANCE, "BTCUSDT", Side::BUY, OrderType::LIMIT, "50000", "0.1");
  int cycles = 0;
  while (!stop.load(std::memory_order_acquire) || cycles < 200) {
    const auto res = engine.check_and_reserve_new(safe_cmd);
    ASSERT_TRUE(res.allowed) << res.reason;
    engine.on_release(Venue::BINANCE, "BTCUSDT", Side::BUY, dec("0.1"));
    ++cycles;
    if (cycles >= 2000) {
      stop.store(true, std::memory_order_release);
      break;
    }
  }

  reload_thread.join();
  const auto final_exp = engine.exposure(Venue::BINANCE, "BTCUSDT");
  EXPECT_EQ(final_exp.open_buy_qty, Decimal::zero());
  EXPECT_EQ(final_exp.open_sell_qty, Decimal::zero());
  EXPECT_EQ(final_exp.net_filled_qty, Decimal::zero());
}

}  // namespace
