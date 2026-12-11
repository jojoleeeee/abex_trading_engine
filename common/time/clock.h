#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>

namespace abex {

/// Returns monotonic clock timestamp in nanoseconds (for timeouts/latencies).
/// Guaranteed non-decreasing across system wall-clock adjustments.
[[nodiscard]] inline std::int64_t monotonic_ns() noexcept {
  const auto now = std::chrono::steady_clock::now().time_since_epoch();
  return std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
}

/// Returns wall-clock UTC timestamp in nanoseconds since Unix epoch.
[[nodiscard]] inline std::int64_t realtime_ns() noexcept {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
}

/// Returns wall-clock UTC timestamp in milliseconds since Unix epoch.
[[nodiscard]] inline std::int64_t realtime_ms() noexcept {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

/// Formats a Unix epoch timestamp in milliseconds as an ISO-8601 UTC string
/// with millisecond precision: `YYYY-MM-DDTHH:MM:SS.mmmZ`.
/// Thread-safe and locale-independent; handles negative pre-1970 timestamps
/// via Euclidean floor division.
[[nodiscard]] inline std::string format_iso8601_utc(std::int64_t epoch_ms) {
  std::int64_t total_sec = epoch_ms / 1000;
  std::int64_t ms = epoch_ms % 1000;
  if (ms < 0) {
    ms += 1000;
    --total_sec;
  }

  std::int64_t days = total_sec / 86400;
  std::int64_t sec_of_day = total_sec % 86400;
  if (sec_of_day < 0) {
    sec_of_day += 86400;
    --days;
  }

  // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
  days += 719468;
  const std::int64_t era = (days >= 0 ? days : days - 146096) / 146097;
  const std::int64_t doe = days - era * 146097;
  const std::int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  const std::int64_t y = yoe + era * 400;
  const std::int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const std::int64_t mp = (5 * doy + 2) / 153;
  const std::int64_t d = doy - (153 * mp + 2) / 5 + 1;
  const std::int64_t m = mp + (mp < 10 ? 3 : -9);
  const std::int64_t year = y + (m <= 2 ? 1 : 0);

  const int hour = static_cast<int>(sec_of_day / 3600);
  const int minute = static_cast<int>((sec_of_day % 3600) / 60);
  const int second = static_cast<int>(sec_of_day % 60);

  char buf[32];
  const auto push2 = [](char* p, int v) {
    p[0] = static_cast<char>('0' + (v / 10) % 10);
    p[1] = static_cast<char>('0' + (v % 10));
  };
  const auto push3 = [](char* p, int v) {
    p[0] = static_cast<char>('0' + (v / 100) % 10);
    p[1] = static_cast<char>('0' + (v / 10) % 10);
    p[2] = static_cast<char>('0' + (v % 10));
  };

  std::string out;
  if (year < 0) {
    out.push_back('-');
  }
  const std::int64_t abs_year = year < 0 ? -year : year;
  if (abs_year < 10000) {
    buf[0] = static_cast<char>('0' + (abs_year / 1000) % 10);
    buf[1] = static_cast<char>('0' + (abs_year / 100) % 10);
    buf[2] = static_cast<char>('0' + (abs_year / 10) % 10);
    buf[3] = static_cast<char>('0' + (abs_year % 10));
    out.append(buf, 4);
  } else {
    out.append(std::to_string(abs_year));
  }

  buf[0] = '-';
  push2(buf + 1, static_cast<int>(m));
  buf[3] = '-';
  push2(buf + 4, static_cast<int>(d));
  buf[6] = 'T';
  push2(buf + 7, hour);
  buf[9] = ':';
  push2(buf + 10, minute);
  buf[12] = ':';
  push2(buf + 13, second);
  buf[15] = '.';
  push3(buf + 16, static_cast<int>(ms));
  buf[19] = 'Z';
  out.append(buf, 20);
  return out;
}

/// Lock-free exchange clock skew tracker (`server_ms - local_ms`).
///
/// Thread-safety:
/// - All methods use atomic acquire/release operations and are safe for
///   concurrent readers and writers without locking.
class ClockOffset {
 public:
  ClockOffset() noexcept = default;

  /// Updates the offset using an observed `(server_ms, local_ms)` pair.
  void update(std::int64_t server_ms, std::int64_t local_ms) noexcept {
    offset_ms_.store(server_ms - local_ms, std::memory_order_release);
  }

  /// Returns the most recently stored offset in milliseconds.
  [[nodiscard]] std::int64_t offset_ms() const noexcept {
    return offset_ms_.load(std::memory_order_acquire);
  }

  /// Returns current local `realtime_ms()` adjusted by `offset_ms()`.
  [[nodiscard]] std::int64_t adjusted_ms() const noexcept {
    return realtime_ms() + offset_ms_.load(std::memory_order_acquire);
  }

  /// Adjusts an arbitrary local epoch millisecond timestamp by `offset_ms()`.
  [[nodiscard]] std::int64_t adjust(std::int64_t local_ms) const noexcept {
    return local_ms + offset_ms_.load(std::memory_order_acquire);
  }

 private:
  std::atomic<std::int64_t> offset_ms_{0};
};

}  // namespace abex
