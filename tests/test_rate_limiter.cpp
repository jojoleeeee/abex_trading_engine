#include <gtest/gtest.h>

#include "order_entry/common/rate_limiter.h"

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace {

using abex::ErrorCode;
using abex::oe::BinanceRateLimitEntry;
using abex::oe::BinanceRateLimiter;
using abex::oe::BinanceRateLimiterConfig;
using abex::oe::DeribitRateLimiter;
using abex::oe::DeribitRateLimiterConfig;
using abex::oe::RateLimitDecision;
using abex::oe::RateLimitOp;

struct MockClock {
  std::int64_t now_ms{1'000'000};
  abex::oe::ClockFn fn() {
    return [this]() noexcept { return now_ms; };
  }
};

// =============================================================================
// BinanceRateLimiter Tests
// =============================================================================

TEST(BinanceRateLimiterTest, DefaultLimitsAllowNormalTrafficAndTrackPct) {
  MockClock clk;
  BinanceRateLimiter limiter(BinanceRateLimiterConfig{}, clk.fn());

  EXPECT_EQ(limiter.order_limit_10s(), 50u);
  EXPECT_EQ(limiter.weight_limit_1m(), 6000u);
  EXPECT_EQ(limiter.used_pct(), 0u);

  const auto d1 = limiter.try_acquire(RateLimitOp::NEW_ORDER, 1);
  EXPECT_TRUE(d1.allowed);
  EXPECT_EQ(d1.code, ErrorCode::OK);
  EXPECT_EQ(d1.retry_after_ms, 0);
  EXPECT_EQ(limiter.order_count_10s(), 1u);
  EXPECT_EQ(limiter.weight_count_1m(), 1u);

  const auto d2 = limiter.try_acquire(RateLimitOp::MODIFY_ORDER, 2);
  EXPECT_TRUE(d2.allowed);
  EXPECT_EQ(limiter.order_count_10s(), 2u);
  EXPECT_EQ(limiter.weight_count_1m(), 3u);

  // Cancel and query consume weight but do not increment 10s order count.
  const auto d3 = limiter.try_acquire(RateLimitOp::CANCEL_ORDER, 1);
  EXPECT_TRUE(d3.allowed);
  const auto d4 = limiter.try_acquire(RateLimitOp::QUERY, 10);
  EXPECT_TRUE(d4.allowed);
  EXPECT_EQ(limiter.order_count_10s(), 2u);
  EXPECT_EQ(limiter.weight_count_1m(), 14u);
}

TEST(BinanceRateLimiterTest, PacingAt85PctBlocksNonCancelsButAllowsCancelUpTo98Pct) {
  MockClock clk;
  BinanceRateLimiterConfig cfg;
  cfg.order_limit_10s = 100;
  cfg.request_weight_limit_1m = 6000;
  cfg.pacing_threshold_pct = 85;
  cfg.cancel_headroom_pct = 98;
  BinanceRateLimiter limiter(cfg, clk.fn());

  // 84% -> NEW_ORDER allowed, bumping count to 85 (85%).
  limiter.sync_from_exchange_header("ORDERS", "SECOND", 84, 100, 10);
  EXPECT_EQ(limiter.used_pct(), 84u);
  EXPECT_TRUE(limiter.try_acquire(RateLimitOp::NEW_ORDER).allowed);
  EXPECT_EQ(limiter.order_count_10s(), 85u);
  EXPECT_EQ(limiter.used_pct(), 85u);

  // At 85%: NEW_ORDER, MODIFY_ORDER, QUERY are rejected for pacing.
  for (const auto op : {RateLimitOp::NEW_ORDER, RateLimitOp::MODIFY_ORDER,
                        RateLimitOp::QUERY}) {
    const auto d = limiter.try_acquire(op);
    EXPECT_FALSE(d.allowed);
    EXPECT_EQ(d.code, ErrorCode::RATE_LIMIT_EXCEEDED);
    EXPECT_GT(d.retry_after_ms, 0);
    EXPECT_LE(d.retry_after_ms, 10000);
    EXPECT_EQ(d.used_pct, 85u);
    EXPECT_FALSE(d.reason.empty());
  }

  // Emergency CANCEL_ORDER remains allowed at 85%, 95%, and 98%.
  EXPECT_TRUE(limiter.try_acquire(RateLimitOp::CANCEL_ORDER).allowed);

  limiter.sync_from_exchange_header("ORDERS", "10s", 98, 100);
  EXPECT_EQ(limiter.used_pct(), 98u);
  EXPECT_FALSE(limiter.try_acquire(RateLimitOp::NEW_ORDER).allowed);
  EXPECT_TRUE(limiter.try_acquire(RateLimitOp::CANCEL_ORDER).allowed);

  // Above 98% (e.g., 99%), even CANCEL_ORDER is rejected.
  limiter.sync_from_exchange_header("ORDERS", "10s", 99, 100);
  const auto cancel_over = limiter.try_acquire(RateLimitOp::CANCEL_ORDER);
  EXPECT_FALSE(cancel_over.allowed);
  EXPECT_EQ(cancel_over.code, ErrorCode::RATE_LIMIT_EXCEEDED);
  EXPECT_GT(cancel_over.retry_after_ms, 0);
}

TEST(BinanceRateLimiterTest, WeightLimitPacingAndEmergencyCancelHeadroom) {
  MockClock clk;
  BinanceRateLimiterConfig cfg;
  cfg.order_limit_10s = 50;
  cfg.request_weight_limit_1m = 1000;
  BinanceRateLimiter limiter(cfg, clk.fn());

  limiter.sync_from_exchange_header("REQUEST_WEIGHT", "MINUTE", 860, 1000, 1);
  EXPECT_EQ(limiter.weight_1m_used_pct(), 86u);
  EXPECT_EQ(limiter.used_pct(), 86u);

  const auto q = limiter.try_acquire(RateLimitOp::QUERY, 10);
  EXPECT_FALSE(q.allowed);
  EXPECT_EQ(q.code, ErrorCode::RATE_LIMIT_EXCEEDED);
  EXPECT_GT(q.retry_after_ms, 0);
  EXPECT_LE(q.retry_after_ms, 60000);

  // Cancel still allowed up to 98%.
  EXPECT_TRUE(limiter.try_acquire(RateLimitOp::CANCEL_ORDER, 1).allowed);

  limiter.sync_from_exchange_header("REQUEST_WEIGHT", "1m", 990, 1000);
  const auto c = limiter.try_acquire(RateLimitOp::CANCEL_ORDER, 1);
  EXPECT_FALSE(c.allowed);
  EXPECT_EQ(c.code, ErrorCode::RATE_LIMIT_EXCEEDED);
}

TEST(BinanceRateLimiterTest, SyncFromJsonSupportsArrayAndWrappedFormats) {
  MockClock clk;
  BinanceRateLimiter limiter(BinanceRateLimiterConfig{}, clk.fn());

  const std::string wrapped_json = R"({
    "rateLimits": [
      {"rateLimitType": "REQUEST_WEIGHT", "interval": "MINUTE", "intervalNum": 1, "limit": 6000, "count": 3000},
      {"rateLimitType": "ORDERS", "interval": "SECOND", "intervalNum": 10, "limit": 50, "count": 45}
    ]
  })";
  std::string err;
  ASSERT_TRUE(limiter.sync_from_json(wrapped_json, &err)) << err;
  EXPECT_EQ(limiter.weight_count_1m(), 3000u);
  EXPECT_EQ(limiter.weight_limit_1m(), 6000u);
  EXPECT_EQ(limiter.order_count_10s(), 45u);
  EXPECT_EQ(limiter.order_limit_10s(), 50u);
  EXPECT_EQ(limiter.used_pct(), 90u);

  const std::string array_json = R"([
    {"rateLimitType": "REQUEST_WEIGHT", "interval": "MINUTE", "intervalNum": 1, "limit": 6000, "count": 600},
    {"rateLimitType": "ORDERS", "interval": "SECOND", "intervalNum": 10, "limit": 50, "count": 5}
  ])";
  ASSERT_TRUE(limiter.sync_from_json(array_json, &err)) << err;
  EXPECT_EQ(limiter.weight_count_1m(), 600u);
  EXPECT_EQ(limiter.order_count_10s(), 5u);
  EXPECT_EQ(limiter.used_pct(), 10u);

  EXPECT_FALSE(limiter.sync_from_json("{invalid json", &err));
  EXPECT_FALSE(err.empty());
}

TEST(BinanceRateLimiterTest, WindowRolloverClearsCountersOnClockAdvance) {
  MockClock clk;
  BinanceRateLimiterConfig cfg;
  cfg.order_limit_10s = 50;
  cfg.request_weight_limit_1m = 100;
  BinanceRateLimiter limiter(cfg, clk.fn());

  // First test 10s ORDERS window rollover alone.
  limiter.sync_from_exchange_header("ORDERS", "SECOND", 45, 50, 10);
  EXPECT_FALSE(limiter.try_acquire(RateLimitOp::NEW_ORDER).allowed);

  // Just before 10s rollover: order window still active with 1ms left.
  clk.now_ms += 9999;
  const auto still_blocked = limiter.try_acquire(RateLimitOp::NEW_ORDER);
  EXPECT_FALSE(still_blocked.allowed);
  EXPECT_EQ(still_blocked.retry_after_ms, 1);

  // At +10000ms: 10s ORDERS window resets and NEW_ORDER succeeds.
  clk.now_ms += 1;
  EXPECT_EQ(limiter.order_count_10s(), 0u);
  EXPECT_TRUE(limiter.try_acquire(RateLimitOp::NEW_ORDER).allowed);

  // Now saturate 1m REQUEST_WEIGHT and verify 60s rollover.
  limiter.sync_from_exchange_header("REQUEST_WEIGHT", "MINUTE", 90, 100, 1);
  const auto w_blocked = limiter.try_acquire(RateLimitOp::NEW_ORDER);
  EXPECT_FALSE(w_blocked.allowed);
  EXPECT_EQ(w_blocked.retry_after_ms, 50000);

  clk.now_ms += 49999;
  EXPECT_EQ(limiter.try_acquire(RateLimitOp::NEW_ORDER).retry_after_ms, 1);

  clk.now_ms += 1;
  EXPECT_EQ(limiter.weight_count_1m(), 0u);
  EXPECT_EQ(limiter.used_pct(), 0u);
  EXPECT_TRUE(limiter.try_acquire(RateLimitOp::NEW_ORDER).allowed);
}

TEST(BinanceRateLimiterTest, ExchangeRateLimit429Minus1015And418Cooldowns) {
  MockClock clk;
  BinanceRateLimiter limiter(BinanceRateLimiterConfig{}, clk.fn());

  // 429 with default 1000ms cooldown blocks all ops including CANCEL_ORDER.
  limiter.on_exchange_rate_limit(429, std::nullopt);
  EXPECT_EQ(limiter.cooldown_until_ms(), clk.now_ms + 1000);

  const auto during_cd = limiter.try_acquire(RateLimitOp::CANCEL_ORDER);
  EXPECT_FALSE(during_cd.allowed);
  EXPECT_EQ(during_cd.code, ErrorCode::RATE_LIMIT_EXCEEDED);
  EXPECT_EQ(during_cd.retry_after_ms, 1000);
  EXPECT_EQ(during_cd.cooldown_until_ms, clk.now_ms + 1000);

  clk.now_ms += 999;
  EXPECT_EQ(limiter.try_acquire(RateLimitOp::NEW_ORDER).retry_after_ms, 1);
  clk.now_ms += 1;
  EXPECT_TRUE(limiter.try_acquire(RateLimitOp::NEW_ORDER).allowed);

  // -1015 with explicit retry_after_ms.
  limiter.on_exchange_rate_limit(-1015, 2500);
  EXPECT_EQ(limiter.cooldown_until_ms(), clk.now_ms + 2500);
  EXPECT_FALSE(limiter.try_acquire(RateLimitOp::CANCEL_ORDER).allowed);

  // 418 IP ban extends cooldown to default 120000ms.
  clk.now_ms += 2500;
  limiter.on_exchange_rate_limit(418, std::nullopt);
  EXPECT_EQ(limiter.cooldown_until_ms(), clk.now_ms + 120000);
  const auto ban_dec = limiter.try_acquire(RateLimitOp::QUERY);
  EXPECT_FALSE(ban_dec.allowed);
  EXPECT_EQ(ban_dec.retry_after_ms, 120000);
}

TEST(BinanceRateLimiterTest, ConcurrentAccessStressTest) {
  std::atomic<std::int64_t> ts{10'000};
  BinanceRateLimiter limiter(BinanceRateLimiterConfig{},
                             [&ts]() { return ts.load(std::memory_order_relaxed); });

  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&, t]() {
      for (int i = 0; i < 500; ++i) {
        const auto op = static_cast<RateLimitOp>(i % 4);
        (void)limiter.try_acquire(op, 1);
        (void)limiter.used_pct();
        (void)limiter.cooldown_until_ms();
        if (t == 0 && i % 50 == 0) {
          ts.fetch_add(1000, std::memory_order_relaxed);
          limiter.sync_from_exchange_header("ORDERS", "SECOND", 5, 50, 10);
        }
      }
    });
  }
  for (auto& th : threads) {
    th.join();
  }
  SUCCEED();
}

// =============================================================================
// DeribitRateLimiter Tests
// =============================================================================

TEST(DeribitRateLimiterTest, DualBucketsIsolateMatchingAndNonMatchingAndRefill) {
  MockClock clk;
  DeribitRateLimiterConfig cfg;
  cfg.matching_capacity = 5.0;
  cfg.matching_refill_per_sec = 2.0;
  cfg.matching_cancel_reserve = 0.0;
  cfg.non_matching_capacity = 4.0;
  cfg.non_matching_refill_per_sec = 4.0;
  DeribitRateLimiter limiter(cfg, clk.fn());

  EXPECT_EQ(limiter.used_pct(), 0u);

  // Drain matching bucket completely.
  for (int i = 0; i < 5; ++i) {
    EXPECT_TRUE(limiter.try_acquire(RateLimitOp::NEW_ORDER).allowed);
  }
  EXPECT_EQ(limiter.used_pct(), 100u);
  const auto blocked = limiter.try_acquire(RateLimitOp::NEW_ORDER);
  EXPECT_FALSE(blocked.allowed);
  EXPECT_EQ(blocked.code, ErrorCode::RATE_LIMIT_EXCEEDED);
  EXPECT_EQ(blocked.retry_after_ms, 500);

  // Non-matching QUERY bucket remains independent and available.
  EXPECT_TRUE(limiter.try_acquire(RateLimitOp::QUERY).allowed);
  EXPECT_TRUE(limiter.try_acquire(RateLimitOp::QUERY).allowed);

  // Advance clock by 500ms -> 1 matching token refilled (2/sec * 0.5s = 1.0).
  clk.now_ms += 500;
  EXPECT_NEAR(limiter.matching_tokens(), 1.0, 1e-6);
  EXPECT_TRUE(limiter.try_acquire(RateLimitOp::MODIFY_ORDER).allowed);
  EXPECT_FALSE(limiter.try_acquire(RateLimitOp::MODIFY_ORDER).allowed);
}

TEST(DeribitRateLimiterTest, EmergencyCancelReserveHeadroomUnderBurst) {
  MockClock clk;
  DeribitRateLimiterConfig cfg;
  cfg.matching_capacity = 10.0;
  cfg.matching_refill_per_sec = 5.0;
  cfg.matching_cancel_reserve = 2.0;
  DeribitRateLimiter limiter(cfg, clk.fn());

  // 8 NEW_ORDERs consume down to reserve = 2.0 tokens.
  for (int i = 0; i < 8; ++i) {
    EXPECT_TRUE(limiter.try_acquire(RateLimitOp::NEW_ORDER).allowed);
  }
  EXPECT_NEAR(limiter.matching_tokens(), 2.0, 1e-6);

  // 9th NEW_ORDER and MODIFY_ORDER are rejected to protect cancel reserve.
  EXPECT_FALSE(limiter.try_acquire(RateLimitOp::NEW_ORDER).allowed);
  EXPECT_FALSE(limiter.try_acquire(RateLimitOp::MODIFY_ORDER).allowed);

  // 2 CANCEL_ORDERs can consume the reserved emergency tokens.
  EXPECT_TRUE(limiter.try_acquire(RateLimitOp::CANCEL_ORDER).allowed);
  EXPECT_TRUE(limiter.try_acquire(RateLimitOp::CANCEL_ORDER).allowed);
  EXPECT_FALSE(limiter.try_acquire(RateLimitOp::CANCEL_ORDER).allowed);
}

TEST(DeribitRateLimiterTest, ExponentialBackoffOn10028AndResetAfterCooldown) {
  MockClock clk;
  DeribitRateLimiter limiter(DeribitRateLimiterConfig{}, clk.fn());

  // 1st 10028 -> 1000ms
  limiter.on_too_many_requests();
  EXPECT_EQ(limiter.consecutive_rate_limits(), 1u);
  EXPECT_EQ(limiter.cooldown_until_ms(), clk.now_ms + 1000);
  EXPECT_FALSE(limiter.try_acquire(RateLimitOp::CANCEL_ORDER).allowed);

  // on_success() while still in cooldown must NOT reset backoff counter.
  clk.now_ms += 500;
  limiter.on_success();
  EXPECT_EQ(limiter.consecutive_rate_limits(), 1u);

  // Subsequent 10028 escalates: 2000 -> 4000 -> 8000 -> 16000 -> 30000 (cap).
  limiter.on_too_many_requests();
  EXPECT_EQ(limiter.cooldown_until_ms(), clk.now_ms + 2000);
  limiter.on_too_many_requests();
  EXPECT_EQ(limiter.cooldown_until_ms(), clk.now_ms + 4000);
  limiter.on_too_many_requests();
  EXPECT_EQ(limiter.cooldown_until_ms(), clk.now_ms + 8000);
  limiter.on_too_many_requests();
  EXPECT_EQ(limiter.cooldown_until_ms(), clk.now_ms + 16000);
  limiter.on_too_many_requests();
  EXPECT_EQ(limiter.cooldown_until_ms(), clk.now_ms + 30000);
  limiter.on_too_many_requests();
  EXPECT_EQ(limiter.cooldown_until_ms(), clk.now_ms + 30000);

  // Advance past cooldown and call on_success() -> backoff resets.
  clk.now_ms += 30000;
  limiter.on_success();
  EXPECT_EQ(limiter.consecutive_rate_limits(), 0u);

  // Next 10028 starts back at 1000ms.
  limiter.on_too_many_requests();
  EXPECT_EQ(limiter.consecutive_rate_limits(), 1u);
  EXPECT_EQ(limiter.cooldown_until_ms(), clk.now_ms + 1000);
}

TEST(DeribitRateLimiterTest, ConcurrentAccessStressTest) {
  std::atomic<std::int64_t> ts{10'000};
  DeribitRateLimiter limiter(DeribitRateLimiterConfig{},
                             [&ts]() { return ts.load(std::memory_order_relaxed); });

  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&, t]() {
      for (int i = 0; i < 500; ++i) {
        const auto op = static_cast<RateLimitOp>(i % 4);
        const auto d = limiter.try_acquire(op, 1);
        if (d.allowed) {
          limiter.on_success();
        }
        (void)limiter.used_pct();
        if (t == 0 && i % 50 == 0) {
          ts.fetch_add(500, std::memory_order_relaxed);
        }
      }
    });
  }
  for (auto& th : threads) {
    th.join();
  }
  SUCCEED();
}

}  // namespace
