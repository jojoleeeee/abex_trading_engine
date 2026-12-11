#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace abex::net {

/// Level-triggered I/O event bitmask flags shared by `Poller` and `Reactor`.
inline constexpr std::uint32_t kEventNone = 0;
inline constexpr std::uint32_t kEventRead = 1u << 0;
inline constexpr std::uint32_t kEventWrite = 1u << 1;
inline constexpr std::uint32_t kEventError = 1u << 2;
inline constexpr std::uint32_t kEventHangup = 1u << 3;

/// Ready event descriptor produced by `Poller::poll()`.
struct PollReadyEvent {
  int fd = -1;
  std::uint32_t events = kEventNone;
};

/// Cross-platform level-triggered (LT) I/O multiplexer with thread-safe wakeup.
///
/// Platform backends:
/// - Linux (`net/poller_epoll.cpp`): `epoll` + internal `eventfd`.
/// - macOS (`net/poller_kqueue.cpp`): `kqueue` + internal non-blocking `pipe`.
///
/// Contracts & Invariants:
/// - Level-triggered semantics: an armed `fd` remains ready across `poll()` calls
///   as long as the underlying condition (readable bytes, writable buffer, EOF)
///   persists.
/// - On kqueue, simultaneous `EVFILT_READ` and `EVFILT_WRITE` notifications for
///   the same `fd` within a single `poll()` batch are coalesced into one
///   `PollReadyEvent` entry with combined event flags.
/// - The internal wakeup descriptor is drained automatically inside `poll()` and
///   is never exposed in `out_events`.
/// - Callers MUST call `del_fd(fd)` before closing `fd` so kernel and internal
///   tracking state remain consistent.
///
/// Thread-safety:
/// - `add_fd()`, `mod_fd()`, `del_fd()`, and `poll()` are single-threaded
///   (owned by the `Reactor` thread).
/// - `wakeup()` is thread-safe and may be called concurrently from any thread
///   while `Poller` is alive.
class Poller {
 public:
  /// Constructs a poller and allocates its kernel multiplexer + wakeup fd.
  /// Throws `std::runtime_error` if OS initialization fails.
  Poller();
  ~Poller();

  Poller(const Poller&) = delete;
  Poller& operator=(const Poller&) = delete;
  Poller(Poller&&) = delete;
  Poller& operator=(Poller&&) = delete;

  /// Registers `fd` for the requested `events` (`kEventRead` / `kEventWrite`).
  /// Returns `false` if `fd < 0`, already registered, or the OS call fails
  /// (populating `err` when non-null).
  bool add_fd(int fd, std::uint32_t events, std::string* err = nullptr);

  /// Updates the monitored `events` bitmask for a previously added `fd`.
  /// Returns `false` if `fd` is not registered or the OS call fails.
  bool mod_fd(int fd, std::uint32_t events, std::string* err = nullptr);

  /// Removes `fd` from monitoring. Must be called before `::close(fd)`.
  /// Returns `false` if `fd` was not registered or the OS call fails.
  bool del_fd(int fd, std::string* err = nullptr);

  /// Waits up to `timeout_ms` milliseconds for ready events and appends them to
  /// `out_events` (clearing `out_events` first).
  /// - `timeout_ms < 0`: block indefinitely until I/O or `wakeup()`.
  /// - `timeout_ms == 0`: non-blocking poll.
  /// - `timeout_ms > 0`: wait up to `timeout_ms` ms.
  /// Returns the number of ready user fds (`>= 0`), or `-1` on fatal error
  /// (EINTR is handled internally and returns `0` or remaining events).
  int poll(std::vector<PollReadyEvent>& out_events, int timeout_ms);

  /// Thread-safe wakeup signal causing a blocking `poll()` to return promptly.
  /// Coalesces safely if multiple threads invoke `wakeup()` concurrently.
  void wakeup() noexcept;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace abex::net
