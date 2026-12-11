#pragma once

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <vector>

namespace abex {

/// Lock-free monotonic atomic counter for operational metrics.
class Counter {
 public:
  Counter() noexcept = default;

  void inc(std::uint64_t delta = 1) noexcept {
    value_.fetch_add(delta, std::memory_order_relaxed);
  }

  [[nodiscard]] std::uint64_t get() const noexcept {
    return value_.load(std::memory_order_relaxed);
  }

  void reset() noexcept { value_.store(0, std::memory_order_relaxed); }

 private:
  std::atomic<std::uint64_t> value_{0};
};

/// Bounded-memory latency histogram supporting exact percentile queries
/// (`p50`, `p95`, `p99`) over the most recent `capacity` samples, plus
/// cumulative `count`, `min`, `max`, and `mean` across all recorded samples.
///
/// Invariants:
/// - Capacity is clamped to at least 1.
/// - Percentile `q` is clamped to `[0.0, 1.0]`. Empty histogram returns 0.
/// - Ring buffer overwrites oldest samples once full so memory stays O(capacity).
///
/// Thread-safety:
/// - All methods are guarded by an internal `std::mutex`, making concurrent
///   `record()` and query calls safe across Control and Core threads.
class LatencyHistogram {
 public:
  explicit LatencyHistogram(std::size_t capacity = 4096)
      : samples_(capacity > 0 ? capacity : 1, 0),
        capacity_(capacity > 0 ? capacity : 1) {}

  /// Records a single latency observation (e.g., in microseconds or nanoseconds).
  void record(std::int64_t value) noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    samples_[write_idx_] = value;
    write_idx_ = (write_idx_ + 1) % capacity_;
    if (filled_ < capacity_) {
      ++filled_;
    }

    if (count_ == 0) {
      min_ = value;
      max_ = value;
    } else {
      if (value < min_) min_ = value;
      if (value > max_) max_ = value;
    }
    ++count_;
    sum_ += static_cast<long double>(value);
  }

  /// Returns total number of recorded observations since creation or reset.
  [[nodiscard]] std::uint64_t count() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return count_;
  }

  /// Returns minimum observed value (0 if empty).
  [[nodiscard]] std::int64_t min() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return count_ == 0 ? 0 : min_;
  }

  /// Returns maximum observed value (0 if empty).
  [[nodiscard]] std::int64_t max() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return count_ == 0 ? 0 : max_;
  }

  /// Returns cumulative arithmetic mean (0.0 if empty).
  [[nodiscard]] double mean() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    return count_ == 0 ? 0.0 : static_cast<double>(sum_ / static_cast<long double>(count_));
  }

  /// Returns the q-th quantile (`q` in [0.0, 1.0]) over the bounded ring window
  /// using nearest-rank selection (`ceil(q * N) - 1`, 0-indexed).
  [[nodiscard]] std::int64_t percentile(double q) const {
    std::vector<std::int64_t> snapshot;
    {
      std::lock_guard<std::mutex> lock(mu_);
      if (filled_ == 0) {
        return 0;
      }
      snapshot.assign(samples_.begin(),
                      samples_.begin() + static_cast<std::ptrdiff_t>(filled_));
    }

    const double clamped = std::clamp(q, 0.0, 1.0);
    if (clamped <= 0.0) {
      return *std::min_element(snapshot.begin(), snapshot.end());
    }
    const std::size_t n = snapshot.size();
    std::size_t rank = static_cast<std::size_t>(std::ceil(clamped * static_cast<double>(n)));
    if (rank > 0) {
      --rank;
    }
    if (rank >= n) {
      rank = n - 1;
    }
    auto nth = snapshot.begin() + static_cast<std::ptrdiff_t>(rank);
    std::nth_element(snapshot.begin(), nth, snapshot.end());
    return *nth;
  }

  [[nodiscard]] std::int64_t p50() const { return percentile(0.50); }
  [[nodiscard]] std::int64_t p95() const { return percentile(0.95); }
  [[nodiscard]] std::int64_t p99() const { return percentile(0.99); }

  void reset() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    write_idx_ = 0;
    filled_ = 0;
    count_ = 0;
    min_ = 0;
    max_ = 0;
    sum_ = 0.0L;
  }

 private:
  mutable std::mutex mu_;
  std::vector<std::int64_t> samples_;
  std::size_t capacity_{4096};
  std::size_t write_idx_{0};
  std::size_t filled_{0};
  std::uint64_t count_{0};
  std::int64_t min_{0};
  std::int64_t max_{0};
  long double sum_{0.0L};
};

}  // namespace abex
