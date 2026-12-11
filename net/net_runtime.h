#pragma once

#include <atomic>
#include <thread>

#include "net/reactor.h"

namespace abex::net {

/// Owns and manages a dedicated background `Reactor` thread.
///
/// Contracts & Invariants:
/// - `start()` spawns the reactor thread and blocks until the `Reactor` loop is
///   active and ready to handle `stop()` / `post()` without startup races.
/// - `stop()` is idempotent, requests `reactor().stop()`, and joins the thread.
/// - Destructor automatically calls `stop()` so `NetRuntime` is RAII-safe.
/// - Non-copyable and non-movable.
class NetRuntime {
 public:
  NetRuntime() = default;
  ~NetRuntime();

  NetRuntime(const NetRuntime&) = delete;
  NetRuntime& operator=(const NetRuntime&) = delete;
  NetRuntime(NetRuntime&&) = delete;
  NetRuntime& operator=(NetRuntime&&) = delete;

  /// Starts the dedicated reactor thread if not already running.
  /// Blocks until the reactor loop has entered execution.
  void start();

  /// Stops the reactor loop and joins the background thread. Idempotent.
  void stop();

  /// Returns `true` if the runtime thread is currently running.
  [[nodiscard]] bool is_running() const noexcept;

  /// Accesses the owned `Reactor`. Valid for the lifetime of `NetRuntime`.
  [[nodiscard]] Reactor& reactor() noexcept { return reactor_; }
  [[nodiscard]] const Reactor& reactor() const noexcept { return reactor_; }

 private:
  Reactor reactor_;
  std::thread thread_;
  std::atomic<bool> started_{false};
};

}  // namespace abex::net
