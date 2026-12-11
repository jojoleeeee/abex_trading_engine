#include "order_entry/common/rate_limiter.h"

#include "common/time/clock.h"

#include <algorithm>
#include <cmath>

namespace abex::oe {

namespace {

ClockFn normalize_clock(ClockFn clock) {
  if (clock) {
    return clock;
  }
  return []() noexcept { return default_steady_ms(); };
}

std::uint64_t compute_clamped_pct(std::uint64_t count,
                                  std::uint64_t limit) noexcept {
  if (limit == 0u) {
    return 100u;
  }
  const unsigned __int128 num = static_cast<unsigned __int128>(count) * 100u;
  const std::uint64_t pct =
      static_cast<std::uint64_t>(num / static_cast<unsigned __int128>(limit));
  return std::min<std::uint64_t>(100u, pct);
}

std::string trim_leading_ws(std::string_view sv) noexcept {
  std::size_t pos = 0;
  while (pos < sv.size() &&
         (sv[pos] == ' ' || sv[pos] == '\t' || sv[pos] == '\n' ||
          sv[pos] == '\r')) {
    ++pos;
  }
  return std::string(sv.substr(pos));
}

bool is_binance_10s_orders(std::string_view rate_limit_type,
                           std::string_view interval,
                           std::uint32_t interval_num) noexcept {
  if (rate_limit_type != "ORDERS") {
    return false;
  }
  return (interval == "SECOND" && interval_num == 10u) ||
         interval == "10s" || interval == "10S";
}

bool is_binance_1m_weight(std::string_view rate_limit_type,
                          std::string_view interval,
                          std::uint32_t interval_num) noexcept {
  if (rate_limit_type != "REQUEST_WEIGHT") {
    return false;
  }
  return (interval == "MINUTE" && interval_num == 1u) ||
         interval == "1m" || interval == "1M";
}

}  // namespace

std::int64_t default_steady_ms() noexcept {
  return abex::monotonic_ns() / 1'000'000;
}

// =============================================================================
// BinanceRateLimiter
// =============================================================================

BinanceRateLimiter::BinanceRateLimiter(BinanceRateLimiterConfig config,
                                       ClockFn clock)
    : config_(config), clock_(normalize_clock(std::move(clock))) {
  const std::int64_t now = now_ms();
  order_window_start_ms_ = now;
  weight_window_start_ms_ = now;
}

BinanceRateLimiter::BinanceRateLimiter(ClockFn clock)
    : BinanceRateLimiter(BinanceRateLimiterConfig{}, std::move(clock)) {}

std::int64_t BinanceRateLimiter::now_ms() const { return clock_(); }

void BinanceRateLimiter::rollover_locked(std::int64_t now) {
  if (now >= order_window_start_ms_ &&
      (now - order_window_start_ms_) >= kOrderWindowMs) {
    order_count_10s_ = 0;
    order_window_start_ms_ = now;
  }
  if (now >= weight_window_start_ms_ &&
      (now - weight_window_start_ms_) >= kWeightWindowMs) {
    weight_count_1m_ = 0;
    weight_window_start_ms_ = now;
  }
}

std::uint64_t BinanceRateLimiter::orders_pct_locked() const noexcept {
  return compute_clamped_pct(order_count_10s_, config_.order_limit_10s);
}

std::uint64_t BinanceRateLimiter::weight_pct_locked() const noexcept {
  return compute_clamped_pct(weight_count_1m_, config_.request_weight_limit_1m);
}

std::uint64_t BinanceRateLimiter::max_pct_locked() const noexcept {
  return std::max(orders_pct_locked(), weight_pct_locked());
}

std::int64_t BinanceRateLimiter::window_retry_ms_locked(
    std::int64_t now,
    bool order_bound,
    bool weight_bound) const noexcept {
  std::int64_t retry = 0;
  if (order_bound) {
    const std::int64_t rem = (order_window_start_ms_ + kOrderWindowMs) - now;
    retry = std::max(retry, rem);
  }
  if (weight_bound) {
    const std::int64_t rem = (weight_window_start_ms_ + kWeightWindowMs) - now;
    retry = std::max(retry, rem);
  }
  return std::max<std::int64_t>(1, retry);
}

void BinanceRateLimiter::sync_from_exchange_header(
    std::string_view rate_limit_type,
    std::string_view interval,
    std::uint64_t count,
    std::uint64_t limit,
    std::uint32_t interval_num) {
  std::lock_guard<std::mutex> lk(mu_);
  const std::int64_t now = now_ms();
  rollover_locked(now);

  if (is_binance_10s_orders(rate_limit_type, interval, interval_num)) {
    if (limit > 0u) {
      config_.order_limit_10s = limit;
    }
    order_count_10s_ = count;
  } else if (is_binance_1m_weight(rate_limit_type, interval, interval_num)) {
    if (limit > 0u) {
      config_.request_weight_limit_1m = limit;
    }
    weight_count_1m_ = count;
  }
}

void BinanceRateLimiter::sync_from_entries(
    std::span<const BinanceRateLimitEntry> entries) {
  std::lock_guard<std::mutex> lk(mu_);
  const std::int64_t now = now_ms();
  rollover_locked(now);

  for (const auto& entry : entries) {
    if (is_binance_10s_orders(entry.rateLimitType, entry.interval,
                              entry.intervalNum)) {
      if (entry.limit > 0u) {
        config_.order_limit_10s = entry.limit;
      }
      order_count_10s_ = entry.count;
    } else if (is_binance_1m_weight(entry.rateLimitType, entry.interval,
                                    entry.intervalNum)) {
      if (entry.limit > 0u) {
        config_.request_weight_limit_1m = entry.limit;
      }
      weight_count_1m_ = entry.count;
    }
  }
}

bool BinanceRateLimiter::sync_from_json(std::string_view rate_limits_json,
                                        std::string* err) {
  const std::string trimmed = trim_leading_ws(rate_limits_json);
  if (trimmed.empty()) {
    if (err != nullptr) {
      *err = "empty rateLimits JSON";
    }
    return false;
  }

  if (trimmed.front() == '[') {
    std::vector<BinanceRateLimitEntry> entries;
    const auto ec = glz::read_json(entries, trimmed);
    if (ec) {
      if (err != nullptr) {
        *err = glz::format_error(ec, trimmed);
      }
      return false;
    }
    sync_from_entries(entries);
    return true;
  }

  BinanceRateLimitsPayload payload;
  const auto ec = glz::read_json(payload, trimmed);
  if (ec) {
    if (err != nullptr) {
      *err = glz::format_error(ec, trimmed);
    }
    return false;
  }
  sync_from_entries(payload.rateLimits);
  return true;
}

RateLimitDecision BinanceRateLimiter::try_acquire(RateLimitOp op,
                                                  std::uint32_t weight) {
  std::lock_guard<std::mutex> lk(mu_);
  const std::int64_t now = now_ms();
  rollover_locked(now);

  const std::uint64_t o_pct = orders_pct_locked();
  const std::uint64_t w_pct = weight_pct_locked();
  const std::uint64_t peak_pct = std::max(o_pct, w_pct);

  if (now < cooldown_until_ms_) {
    return RateLimitDecision{
        .allowed = false,
        .code = abex::ErrorCode::RATE_LIMIT_EXCEEDED,
        .retry_after_ms = std::max<std::int64_t>(1, cooldown_until_ms_ - now),
        .used_pct = peak_pct,
        .cooldown_until_ms = cooldown_until_ms_,
        .reason = "Binance hard rate-limit cooldown active",
    };
  }

  const std::uint64_t w = static_cast<std::uint64_t>(weight);

  if (op == RateLimitOp::CANCEL_ORDER) {
    const bool over_headroom = peak_pct > config_.cancel_headroom_pct;
    const bool over_weight =
        config_.request_weight_limit_1m == 0u ||
        (weight_count_1m_ + w > config_.request_weight_limit_1m);
    if (over_headroom || over_weight) {
      const bool order_bound = o_pct > config_.cancel_headroom_pct;
      const bool weight_bound =
          w_pct > config_.cancel_headroom_pct || over_weight;
      return RateLimitDecision{
          .allowed = false,
          .code = abex::ErrorCode::RATE_LIMIT_EXCEEDED,
          .retry_after_ms =
              window_retry_ms_locked(now, order_bound, weight_bound),
          .used_pct = peak_pct,
          .cooldown_until_ms = cooldown_until_ms_,
          .reason = "Binance emergency cancel headroom exceeded",
      };
    }
    weight_count_1m_ += w;
    return RateLimitDecision{
        .allowed = true,
        .code = abex::ErrorCode::OK,
        .retry_after_ms = 0,
        .used_pct = max_pct_locked(),
        .cooldown_until_ms = cooldown_until_ms_,
        .reason = {},
    };
  }

  const bool is_order_op =
      (op == RateLimitOp::NEW_ORDER || op == RateLimitOp::MODIFY_ORDER);
  const bool order_limit_hit =
      is_order_op && (config_.order_limit_10s == 0u ||
                      order_count_10s_ + 1u > config_.order_limit_10s);
  const bool weight_limit_hit =
      config_.request_weight_limit_1m == 0u ||
      (weight_count_1m_ + w > config_.request_weight_limit_1m);
  const bool pacing_hit = peak_pct >= config_.pacing_threshold_pct;

  if (pacing_hit || order_limit_hit || weight_limit_hit) {
    const bool order_bound =
        o_pct >= config_.pacing_threshold_pct || order_limit_hit;
    const bool weight_bound =
        w_pct >= config_.pacing_threshold_pct || weight_limit_hit;
    return RateLimitDecision{
        .allowed = false,
        .code = abex::ErrorCode::RATE_LIMIT_EXCEEDED,
        .retry_after_ms =
            window_retry_ms_locked(now, order_bound, weight_bound),
        .used_pct = peak_pct,
        .cooldown_until_ms = cooldown_until_ms_,
        .reason = "Binance pacing threshold reached",
    };
  }

  if (is_order_op) {
    order_count_10s_ += 1u;
  }
  weight_count_1m_ += w;

  return RateLimitDecision{
      .allowed = true,
      .code = abex::ErrorCode::OK,
      .retry_after_ms = 0,
      .used_pct = max_pct_locked(),
      .cooldown_until_ms = cooldown_until_ms_,
      .reason = {},
  };
}

void BinanceRateLimiter::on_exchange_rate_limit(
    int http_or_ws_code,
    std::optional<std::int64_t> retry_after_ms) {
  std::lock_guard<std::mutex> lk(mu_);
  const std::int64_t now = now_ms();

  std::int64_t backoff_ms = 0;
  if (retry_after_ms.has_value() && *retry_after_ms > 0) {
    backoff_ms = *retry_after_ms;
  } else if (http_or_ws_code == 418) {
    backoff_ms = std::max<std::int64_t>(1, config_.default_ban_cooldown_ms);
  } else {
    backoff_ms =
        std::max<std::int64_t>(1, config_.default_rate_limit_cooldown_ms);
  }

  cooldown_until_ms_ = std::max(cooldown_until_ms_, now + backoff_ms);
}

std::uint64_t BinanceRateLimiter::used_pct() const {
  std::lock_guard<std::mutex> lk(mu_);
  const_cast<BinanceRateLimiter*>(this)->rollover_locked(now_ms());
  return max_pct_locked();
}

std::uint64_t BinanceRateLimiter::orders_10s_used_pct() const {
  std::lock_guard<std::mutex> lk(mu_);
  const_cast<BinanceRateLimiter*>(this)->rollover_locked(now_ms());
  return orders_pct_locked();
}

std::uint64_t BinanceRateLimiter::weight_1m_used_pct() const {
  std::lock_guard<std::mutex> lk(mu_);
  const_cast<BinanceRateLimiter*>(this)->rollover_locked(now_ms());
  return weight_pct_locked();
}

std::uint64_t BinanceRateLimiter::order_count_10s() const {
  std::lock_guard<std::mutex> lk(mu_);
  const_cast<BinanceRateLimiter*>(this)->rollover_locked(now_ms());
  return order_count_10s_;
}

std::uint64_t BinanceRateLimiter::order_limit_10s() const {
  std::lock_guard<std::mutex> lk(mu_);
  return config_.order_limit_10s;
}

std::uint64_t BinanceRateLimiter::weight_count_1m() const {
  std::lock_guard<std::mutex> lk(mu_);
  const_cast<BinanceRateLimiter*>(this)->rollover_locked(now_ms());
  return weight_count_1m_;
}

std::uint64_t BinanceRateLimiter::weight_limit_1m() const {
  std::lock_guard<std::mutex> lk(mu_);
  return config_.request_weight_limit_1m;
}

std::int64_t BinanceRateLimiter::cooldown_until_ms() const {
  std::lock_guard<std::mutex> lk(mu_);
  return cooldown_until_ms_;
}

void BinanceRateLimiter::reset() {
  std::lock_guard<std::mutex> lk(mu_);
  const std::int64_t now = now_ms();
  order_count_10s_ = 0;
  weight_count_1m_ = 0;
  order_window_start_ms_ = now;
  weight_window_start_ms_ = now;
  cooldown_until_ms_ = 0;
}

// =============================================================================
// DeribitRateLimiter
// =============================================================================

DeribitRateLimiter::DeribitRateLimiter(DeribitRateLimiterConfig config,
                                       ClockFn clock)
    : config_(config),
      clock_(normalize_clock(std::move(clock))),
      matching_tokens_(std::max(0.0, config.matching_capacity)),
      non_matching_tokens_(std::max(0.0, config.non_matching_capacity)),
      last_refill_ms_(now_ms()) {}

DeribitRateLimiter::DeribitRateLimiter(ClockFn clock)
    : DeribitRateLimiter(DeribitRateLimiterConfig{}, std::move(clock)) {}

std::int64_t DeribitRateLimiter::now_ms() const { return clock_(); }

void DeribitRateLimiter::refill_locked(std::int64_t now) {
  if (now <= last_refill_ms_) {
    return;
  }
  const double elapsed_sec =
      static_cast<double>(now - last_refill_ms_) / 1000.0;
  if (config_.matching_capacity > 0.0 && config_.matching_refill_per_sec > 0.0) {
    matching_tokens_ =
        std::min(config_.matching_capacity,
                 matching_tokens_ + elapsed_sec * config_.matching_refill_per_sec);
  }
  if (config_.non_matching_capacity > 0.0 &&
      config_.non_matching_refill_per_sec > 0.0) {
    non_matching_tokens_ = std::min(
        config_.non_matching_capacity,
        non_matching_tokens_ +
            elapsed_sec * config_.non_matching_refill_per_sec);
  }
  last_refill_ms_ = now;
}

std::uint64_t DeribitRateLimiter::used_pct_locked() const noexcept {
  const auto bucket_pct = [](double tokens, double cap) -> std::uint64_t {
    if (cap <= 0.0) {
      return 100u;
    }
    const double depleted = std::clamp(cap - tokens, 0.0, cap);
    const double pct = std::floor((depleted / cap) * 100.0 + 1e-9);
    return static_cast<std::uint64_t>(std::clamp(pct, 0.0, 100.0));
  };
  return std::max(bucket_pct(matching_tokens_, config_.matching_capacity),
                  bucket_pct(non_matching_tokens_, config_.non_matching_capacity));
}

RateLimitDecision DeribitRateLimiter::try_acquire(RateLimitOp op,
                                                  std::uint32_t cost) {
  std::lock_guard<std::mutex> lk(mu_);
  const std::int64_t now = now_ms();
  refill_locked(now);

  if (now < cooldown_until_ms_) {
    return RateLimitDecision{
        .allowed = false,
        .code = abex::ErrorCode::RATE_LIMIT_EXCEEDED,
        .retry_after_ms = std::max<std::int64_t>(1, cooldown_until_ms_ - now),
        .used_pct = used_pct_locked(),
        .cooldown_until_ms = cooldown_until_ms_,
        .reason = "Deribit 10028 backoff cooldown active",
    };
  }

  const double req_cost = static_cast<double>(cost);
  if (op == RateLimitOp::QUERY) {
    if (non_matching_tokens_ + 1e-12 < req_cost) {
      const double deficit = req_cost - non_matching_tokens_;
      const std::int64_t wait_ms =
          (config_.non_matching_refill_per_sec > 0.0)
              ? std::max<std::int64_t>(
                    1, static_cast<std::int64_t>(std::ceil(
                           (deficit / config_.non_matching_refill_per_sec) *
                           1000.0)))
              : std::max<std::int64_t>(1, config_.max_backoff_ms);
      return RateLimitDecision{
          .allowed = false,
          .code = abex::ErrorCode::RATE_LIMIT_EXCEEDED,
          .retry_after_ms = wait_ms,
          .used_pct = used_pct_locked(),
          .cooldown_until_ms = cooldown_until_ms_,
          .reason = "Deribit non-matching token bucket exhausted",
      };
    }
    non_matching_tokens_ = std::max(0.0, non_matching_tokens_ - req_cost);
    return RateLimitDecision{
        .allowed = true,
        .code = abex::ErrorCode::OK,
        .retry_after_ms = 0,
        .used_pct = used_pct_locked(),
        .cooldown_until_ms = cooldown_until_ms_,
        .reason = {},
    };
  }

  const double reserve = (op == RateLimitOp::CANCEL_ORDER)
                             ? 0.0
                             : std::max(0.0, config_.matching_cancel_reserve);
  const double required = req_cost + reserve;
  if (matching_tokens_ + 1e-12 < required) {
    const double deficit = required - matching_tokens_;
    const std::int64_t wait_ms =
        (config_.matching_refill_per_sec > 0.0)
            ? std::max<std::int64_t>(
                  1, static_cast<std::int64_t>(std::ceil(
                         (deficit / config_.matching_refill_per_sec) * 1000.0)))
            : std::max<std::int64_t>(1, config_.max_backoff_ms);
    return RateLimitDecision{
        .allowed = false,
        .code = abex::ErrorCode::RATE_LIMIT_EXCEEDED,
        .retry_after_ms = wait_ms,
        .used_pct = used_pct_locked(),
        .cooldown_until_ms = cooldown_until_ms_,
        .reason = (op == RateLimitOp::CANCEL_ORDER)
                      ? "Deribit matching token bucket exhausted"
                      : "Deribit matching bucket reserved for cancels",
    };
  }

  matching_tokens_ = std::max(0.0, matching_tokens_ - req_cost);
  return RateLimitDecision{
      .allowed = true,
      .code = abex::ErrorCode::OK,
      .retry_after_ms = 0,
      .used_pct = used_pct_locked(),
      .cooldown_until_ms = cooldown_until_ms_,
      .reason = {},
  };
}

void DeribitRateLimiter::on_too_many_requests() {
  std::lock_guard<std::mutex> lk(mu_);
  const std::int64_t now = now_ms();
  refill_locked(now);

  const std::int64_t base = std::max<std::int64_t>(1, config_.initial_backoff_ms);
  const std::int64_t cap = std::max(base, config_.max_backoff_ms);
  std::int64_t backoff = base;
  for (std::uint32_t i = 0; i < consecutive_rate_limits_; ++i) {
    if (backoff >= cap) {
      backoff = cap;
      break;
    }
    if (backoff > cap / 2) {
      backoff = cap;
      break;
    }
    backoff *= 2;
  }

  ++consecutive_rate_limits_;
  cooldown_until_ms_ = std::max(cooldown_until_ms_, now + backoff);
}

void DeribitRateLimiter::on_success() {
  std::lock_guard<std::mutex> lk(mu_);
  const std::int64_t now = now_ms();
  refill_locked(now);
  if (now >= cooldown_until_ms_) {
    consecutive_rate_limits_ = 0;
    cooldown_until_ms_ = 0;
  }
}

std::uint64_t DeribitRateLimiter::used_pct() const {
  std::lock_guard<std::mutex> lk(mu_);
  const_cast<DeribitRateLimiter*>(this)->refill_locked(now_ms());
  return used_pct_locked();
}

double DeribitRateLimiter::matching_tokens() const {
  std::lock_guard<std::mutex> lk(mu_);
  const_cast<DeribitRateLimiter*>(this)->refill_locked(now_ms());
  return matching_tokens_;
}

double DeribitRateLimiter::non_matching_tokens() const {
  std::lock_guard<std::mutex> lk(mu_);
  const_cast<DeribitRateLimiter*>(this)->refill_locked(now_ms());
  return non_matching_tokens_;
}

std::int64_t DeribitRateLimiter::cooldown_until_ms() const {
  std::lock_guard<std::mutex> lk(mu_);
  return cooldown_until_ms_;
}

std::uint32_t DeribitRateLimiter::consecutive_rate_limits() const {
  std::lock_guard<std::mutex> lk(mu_);
  return consecutive_rate_limits_;
}

void DeribitRateLimiter::reset() {
  std::lock_guard<std::mutex> lk(mu_);
  matching_tokens_ = std::max(0.0, config_.matching_capacity);
  non_matching_tokens_ = std::max(0.0, config_.non_matching_capacity);
  last_refill_ms_ = now_ms();
  cooldown_until_ms_ = 0;
  consecutive_rate_limits_ = 0;
}

}  // namespace abex::oe
