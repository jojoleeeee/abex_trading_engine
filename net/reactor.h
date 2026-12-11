#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "common/containers/hash_map.h"
#include "common/containers/timer_queue.h"
#include "common/util/inplace_task.h"
#include "net/poller.h"

namespace abex::net {

/// Single-threaded event loop owning a `Poller` and an `abex::TimerQueue`.
///
/// Contracts & Invariants:
/// - `watch_fd()`, `update_fd()`, `unwatch_fd()`, `add_timer()`,
///   `cancel_timer()`, and `defer()` execute lock-free on the reactor thread
///   (or before `run()` begins). If `defer()` is invoked from a non-reactor
///   thread while `run()` is active, it safely falls back to the cross-thread
///   queue + `wakeup()`.
/// - `post()` and `stop()` are thread-safe and may be called from any thread at
///   any time; they enqueue work and wake the `Poller` so tasks/stops are
///   observed without lost wakeups.
/// - `defer(abex::InplaceTask)` stores tasks <= 32 bytes inline with zero heap
///   allocations and double-buffers its internal vector to avoid steady-state
///   reallocations.
/// - Re-entrancy: An I/O callback may safely call `watch_fd()`, `update_fd()`,
///   `unwatch_fd()`, `add_timer()`, `cancel_timer()`, `defer()`, or `stop()`,
///   including unwatched/self-removal of its own `fd`.
/// - Callers MUST call `unwatch_fd(fd)` before closing `fd`.
class Reactor {
 public:
  using IoCallback = std::function<void(int fd, std::uint32_t events)>;
  using TimerId = abex::TimerQueue::TimerId;

  Reactor();
  ~Reactor();

  Reactor(const Reactor&) = delete;
  Reactor& operator=(const Reactor&) = delete;
  Reactor(Reactor&&) = delete;
  Reactor& operator=(Reactor&&) = delete;

  /// Registers `fd` with the reactor and monitors `events`.
  /// Returns `false` if `fd` is invalid, already watched, or `Poller::add_fd` fails.
  bool watch_fd(int fd, std::uint32_t events, IoCallback cb,
                std::string* err = nullptr);

  /// Updates the monitored `events` bitmask for an already-watched `fd`.
  /// Returns `false` if `fd` is not watched or `Poller::mod_fd` fails.
  bool update_fd(int fd, std::uint32_t events, std::string* err = nullptr);

  /// Unregisters `fd` from the reactor. Must be called before closing `fd`.
  /// Returns `false` if `fd` was not watched.
  bool unwatch_fd(int fd, std::string* err = nullptr);

  /// Schedules a one-shot timer to fire after `delay_ms` milliseconds on the
  /// reactor thread. Negative delays clamp to 0 (immediate next tick).
  TimerId add_timer(std::int64_t delay_ms, std::function<void()> cb);

  /// Cancels a pending timer in O(1) average time.
  /// Returns `true` if the timer was active and is now canceled.
  bool cancel_timer(TimerId id);

  /// Queues a zero-allocation `abex::InplaceTask` to execute on the current
  /// reactor iteration before polling for I/O.
  void defer(abex::InplaceTask task);

  /// Thread-safe cross-thread task submission. Enqueues `fn` and wakes the
  /// poller if the reactor is blocked in `poll()`.
  void post(std::function<void()> fn);

  /// Runs the event loop on the calling thread until `stop()` is called.
  /// Can be re-entered after a previous `stop()` + `run()` exit.
  void run();

  /// Executes at most one event-loop iteration (draining posted/deferred tasks,
  /// expired timers, and polling for up to `max_wait_ms` milliseconds).
  ///
  /// Re-entrancy & Deadlock Prevention:
  /// - Safe to call both when `run()` is not active (e.g., single-threaded setup
  ///   or tests) AND re-entrantly from inside `run()` on the reactor thread.
  /// - Returns `false` if `poller_.poll()` returns an unrecoverable error (< 0).
  bool poll_once(int max_wait_ms = 10);

  /// Thread-safe request to exit `run()`. Wakes the poller immediately.
  void stop() noexcept;

  /// Returns `true` iff called from the thread currently executing `run()` or
  /// `poll_once()`.
  [[nodiscard]] bool is_in_reactor_thread() const noexcept;

  /// Returns `true` while `run()` is active.
  [[nodiscard]] bool is_running() const noexcept;

 private:
  struct FdEntry {
    std::uint32_t events = kEventNone;
    IoCallback callback;
  };

  void drain_posted();
  void drain_deferred();
  [[nodiscard]] int compute_timeout_ms(int max_wait_ms = -1) const;
  void dispatch_io(const PollReadyEvent& ev);
  bool step_once(std::vector<PollReadyEvent>& ready_buf, int max_wait_ms);

  Poller poller_;
  abex::TimerQueue timers_;
  abex::HashMap<int, FdEntry> fd_handlers_;

  std::vector<abex::InplaceTask> deferred_tasks_;
  std::vector<abex::InplaceTask> deferred_scratch_;
  int deferred_drain_depth_{0};

  std::mutex post_mutex_;
  std::vector<abex::InplaceTask> posted_tasks_;
  std::vector<abex::InplaceTask> posted_scratch_;
  int posted_drain_depth_{0};

  std::vector<PollReadyEvent> ready_events_;

  std::atomic<bool> running_{false};
  std::atomic<int> poll_once_depth_{0};
  std::atomic<bool> stop_requested_{false};
  std::atomic<std::thread::id> reactor_thread_id_{};
};

}  // namespace abex::net
