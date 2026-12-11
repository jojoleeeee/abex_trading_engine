#pragma once

#include "common/errors/error_codes.h"

#include <glaze/glaze.hpp>

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace abex::oe {

/// Injectable millisecond clock functor for deterministic unit testing and
/// production monotonic timing. Must return non-decreasing millisecond timestamps.
using ClockFn = std::function<std::int64_t()>;

/// Default monotonic steady clock returning milliseconds since steady_clock epoch.
[[nodiscard]] std::int64_t default_steady_ms() noexcept;

/// Operation classification used by venue rate limiters to apply pacing and
/// emergency cancel headroom policies.
enum class RateLimitOp : std::uint8_t {
  NEW_ORDER = 0,
  MODIFY_ORDER = 1,
  CANCEL_ORDER = 2,
  QUERY = 3,
};

/// Returns the canonical uppercase string name for `op`.
[[nodiscard]] constexpr std::string_view to_string(RateLimitOp op) noexcept {
  switch (op) {
    case RateLimitOp::NEW_ORDER:
      return "NEW_ORDER";
    case RateLimitOp::MODIFY_ORDER:
      return "MODIFY_ORDER";
    case RateLimitOp::CANCEL_ORDER:
      return "CANCEL_ORDER";
    case RateLimitOp::QUERY:
      return "QUERY";
  }
  return "UNKNOWN";
}

/// Decision returned by `try_acquire()` on a venue rate limiter.
///
/// Invariants:
/// - When `allowed == true`: `code == ErrorCode::OK` and `retry_after_ms == 0`.
/// - When `allowed == false`: `code == ErrorCode::RATE_LIMIT_EXCEEDED`,
///   `retry_after_ms >= 1`, and `reason` contains a diagnostic explanation.
/// - `used_pct` is clamped to `[0, 100]` reflecting current peak utilization.
struct RateLimitDecision {
  bool allowed{true};
  abex::ErrorCode code{abex::ErrorCode::OK};
  std::int64_t retry_after_ms{0};
  std::uint64_t used_pct{0};
  std::int64_t cooldown_until_ms{0};
  std::string reason;
};

/// Glaze-serializable entry matching Binance Spot WS API / REST `rateLimits`
/// objects. Declared in named namespace `abex::oe` for glaze reflection.
struct BinanceRateLimitEntry {
  std::string rateLimitType;
  std::string interval;
  std::uint32_t intervalNum{1};
  std::uint64_t limit{0};
  std::uint64_t count{0};
};

/// Optional wrapper struct for parsing `{"rateLimits": [...]}` payloads via glaze.
struct BinanceRateLimitsPayload {
  std::vector<BinanceRateLimitEntry> rateLimits;
};

/// Configuration parameters for `BinanceRateLimiter`.
///
/// Defaults match Binance Spot Demo / API v3 baseline quotas:
/// - `order_limit_10s = 50`
/// - `request_weight_limit_1m = 6000`
/// - `pacing_threshold_pct = 85` (rejects NEW_ORDER, MODIFY_ORDER, QUERY)
/// - `cancel_headroom_pct = 98` (CANCEL_ORDER allowed up to <= 98% used_pct)
struct BinanceRateLimiterConfig {
  std::uint64_t order_limit_10s{50};
  std::uint64_t request_weight_limit_1m{6000};
  std::uint64_t pacing_threshold_pct{85};
  std::uint64_t cancel_headroom_pct{98};
  std::int64_t default_rate_limit_cooldown_ms{1000};
  std::int64_t default_ban_cooldown_ms{120000};
};

/// Deterministic, clock-injectable rate limiter for Binance Spot WS API v3
/// and REST (DESIGN_API.md Section 8.2).
///
/// Contracts & Invariants:
/// - Tracks a 10-second `ORDERS` window and a 1-minute `REQUEST_WEIGHT` window.
///   Windows roll over automatically as the injected clock advances.
/// - `sync_from_exchange_header()`, `sync_from_entries()`, and `sync_from_json()`
///   reconcile local counters against authoritative `rateLimits` telemetry
///   returned by Binance responses.
/// - Hard cooldown (`now < cooldown_until_ms`) rejects ALL operations including
///   `CANCEL_ORDER` until the cooldown expires.
/// - Soft pacing (`used_pct >= pacing_threshold_pct`, default 85%) rejects
///   `NEW_ORDER`, `MODIFY_ORDER`, and `QUERY`, while preserving emergency cancel
///   headroom for `CANCEL_ORDER` up to `cancel_headroom_pct` (default 98%).
/// - `on_exchange_rate_limit()` sets `cooldown_until_ms` on HTTP/WS codes such as
///   `429`, `-1015`, or `418` (using `retry_after_ms` when provided, otherwise
///   configured backoff defaults).
///
/// Thread-safety:
/// - All public methods are protected by an internal mutex and are safe to call
///   concurrently from reactor and health-reporting threads.
/// - If a custom `ClockFn` is supplied, the caller must ensure it remains valid
///   for the lifetime of `BinanceRateLimiter` and is safe under concurrent calls
///   if multiple threads invoke the limiter.
class BinanceRateLimiter {
 public:
  explicit BinanceRateLimiter(BinanceRateLimiterConfig config = {},
                              ClockFn clock = {});
  explicit BinanceRateLimiter(ClockFn clock);

  /// Updates the matching local window counter/limit from an exchange header or
  /// parsed `rateLimits` entry.
  /// Recognizes `rate_limit_type` `"ORDERS"` (interval `"SECOND"` with
  /// `interval_num == 10`, or shorthand `"10s"`) and `"REQUEST_WEIGHT"`
  /// (interval `"MINUTE"` with `interval_num == 1`, or shorthand `"1m"`).
  void sync_from_exchange_header(std::string_view rate_limit_type,
                                 std::string_view interval,
                                 std::uint64_t count,
                                 std::uint64_t limit,
                                 std::uint32_t interval_num = 1);

  /// Applies a batch of parsed `BinanceRateLimitEntry` records.
  void sync_from_entries(std::span<const BinanceRateLimitEntry> entries);

  /// Parses either a JSON array `[{...}]` or an object `{"rateLimits": [{...}]}`
  /// and synchronizes internal counters. Returns `false` and sets `err` on invalid JSON.
  [[nodiscard]] bool sync_from_json(std::string_view rate_limits_json,
                                    std::string* err = nullptr);

  /// Attempts to acquire quota for `op` with request `weight` (defaults to 1).
  /// On success, consumes quota for the active window(s) and returns `allowed == true`.
  [[nodiscard]] RateLimitDecision try_acquire(RateLimitOp op,
                                              std::uint32_t weight = 1);

  /// Records an exchange-side rate-limit or IP-ban rejection (`429`, `-1015`,
  /// `418`), activating a hard cooldown until `now + effective_backoff_ms`.
  void on_exchange_rate_limit(
      int http_or_ws_code,
      std::optional<std::int64_t> retry_after_ms = std::nullopt);

  /// Returns current peak utilization percentage `[0, 100]` across tracked windows.
  [[nodiscard]] std::uint64_t used_pct() const;
  [[nodiscard]] std::uint64_t orders_10s_used_pct() const;
  [[nodiscard]] std::uint64_t weight_1m_used_pct() const;
  [[nodiscard]] std::uint64_t order_count_10s() const;
  [[nodiscard]] std::uint64_t order_limit_10s() const;
  [[nodiscard]] std::uint64_t weight_count_1m() const;
  [[nodiscard]] std::uint64_t weight_limit_1m() const;

  /// Returns the current hard cooldown deadline in clock milliseconds (0 if none).
  [[nodiscard]] std::int64_t cooldown_until_ms() const;

  /// Resets counters, window timestamps, and cooldown state to initial values.
  void reset();

 private:
  static constexpr std::int64_t kOrderWindowMs = 10'000;
  static constexpr std::int64_t kWeightWindowMs = 60'000;

  std::int64_t now_ms() const;
  void rollover_locked(std::int64_t now);
  std::uint64_t orders_pct_locked() const noexcept;
  std::uint64_t weight_pct_locked() const noexcept;
  std::uint64_t max_pct_locked() const noexcept;
  std::int64_t window_retry_ms_locked(std::int64_t now,
                                      bool order_bound,
                                      bool weight_bound) const noexcept;

  mutable std::mutex mu_;
  BinanceRateLimiterConfig config_;
  ClockFn clock_;

  std::uint64_t order_count_10s_{0};
  std::uint64_t weight_count_1m_{0};
  std::int64_t order_window_start_ms_{0};
  std::int64_t weight_window_start_ms_{0};
  std::int64_t cooldown_until_ms_{0};
};

/// Configuration parameters for `DeribitRateLimiter`.
///
/// Contracts:
/// - `matching_capacity` and `non_matching_capacity` must be > 0.
/// - `matching_cancel_reserve` specifies tokens in the matching bucket
///   reserved exclusively for `CANCEL_ORDER` (set to `0.0` to disable reserve).
///   Must be `< matching_capacity` for non-cancel matching ops to succeed.
struct DeribitRateLimiterConfig {
  double matching_capacity{20.0};
  double matching_refill_per_sec{5.0};
  double matching_cancel_reserve{2.0};
  double non_matching_capacity{50.0};
  double non_matching_refill_per_sec{20.0};
  std::int64_t initial_backoff_ms{1000};
  std::int64_t max_backoff_ms{30000};
};

/// Deterministic, clock-injectable dual token-bucket rate limiter for
/// Deribit Testnet REST + WS (DESIGN_API.md Section 8.2).
///
/// Contracts & Invariants:
/// - Uses two independent continuous-refill token buckets:
///   1. `matching` bucket: consumed by `NEW_ORDER`, `MODIFY_ORDER`, `CANCEL_ORDER`.
///   2. `non_matching` bucket: consumed by `QUERY` (and auth/status queries).
/// - When `matching_cancel_reserve > 0`, `NEW_ORDER` and `MODIFY_ORDER` leave at
///   least `matching_cancel_reserve` tokens available so emergency `CANCEL_ORDER`
///   requests retain headroom under burst load.
/// - `on_too_many_requests()` (Deribit `10028`) triggers exponential backoff
///   cooldown (`1000ms -> 2000ms -> 4000ms ...`, capped at `max_backoff_ms`).
/// - `on_success()` resets the consecutive backoff exponent ONLY after the active
///   cooldown window has expired (`now >= cooldown_until_ms`).
///
/// Thread-safety:
/// - All public methods are protected by an internal mutex and are safe across
///   reactor and health-reporting threads.
/// - Caller-supplied `ClockFn` must remain valid for the object's lifetime.
class DeribitRateLimiter {
 public:
  explicit DeribitRateLimiter(DeribitRateLimiterConfig config = {},
                              ClockFn clock = {});
  explicit DeribitRateLimiter(ClockFn clock);

  /// Attempts to consume `cost` tokens from the matching (`NEW_ORDER`,
  /// `MODIFY_ORDER`, `CANCEL_ORDER`) or non-matching (`QUERY`) bucket.
  [[nodiscard]] RateLimitDecision try_acquire(RateLimitOp op,
                                              std::uint32_t cost = 1);

  /// Handles Deribit error `10028 (too_many_requests)`, activating exponential
  /// cooldown (`initial_backoff_ms * 2^k`, capped at `max_backoff_ms`).
  void on_too_many_requests();

  /// Marks a successful exchange response; resets the exponential backoff
  /// counter once any active cooldown deadline has passed.
  void on_success();

  /// Returns peak depletion percentage `[0, 100]` across both token buckets.
  [[nodiscard]] std::uint64_t used_pct() const;
  [[nodiscard]] double matching_tokens() const;
  [[nodiscard]] double non_matching_tokens() const;
  [[nodiscard]] std::int64_t cooldown_until_ms() const;
  [[nodiscard]] std::uint32_t consecutive_rate_limits() const;

  /// Refills both buckets to full capacity and clears backoff/cooldown state.
  void reset();

 private:
  std::int64_t now_ms() const;
  void refill_locked(std::int64_t now);
  std::uint64_t used_pct_locked() const noexcept;

  mutable std::mutex mu_;
  DeribitRateLimiterConfig config_;
  ClockFn clock_;

  double matching_tokens_{0.0};
  double non_matching_tokens_{0.0};
  std::int64_t last_refill_ms_{0};
  std::int64_t cooldown_until_ms_{0};
  std::uint32_t consecutive_rate_limits_{0};
};

}  // namespace abex::oe
