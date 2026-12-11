#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

#include "common/containers/set.h"

namespace abex {

/// @brief Min-heap timer queue with O(1) lazy cancellation and re-entrant
///        callback safety.
///
/// Design invariants and contracts:
/// - **Ordering**: Timers fire in strictly ascending `(deadline_ns, id)` order.
///   Equal deadlines are dispatched FIFO by monotonically increasing `TimerId`.
/// - **Lazy cancellation**: `cancel(id)` removes `id` from the active-id set in
///   O(1) average time without scanning the heap. Canceled entries are skipped
///   lazily when reaching the heap top in `next_deadline_ns()` and
///   `poll_expired()`.
/// - **Re-entrancy**: `poll_expired(now_ns)` pops the due entry and marks it
///   inactive *before* invoking its callback. Callbacks may safely call
///   `schedule(...)` (for future or immediate deadlines), `cancel(...)` (for
///   other pending timers or the currently executing timer ID), `active_count()`,
///   and `next_deadline_ns()`.
/// - **Thread-safety**: NOT thread-safe. Designed for single-writer reactor /
///   core event loop ownership.
class TimerQueue {
 public:
  using TimerId = std::uint64_t;

  TimerQueue() = default;

  /// @brief Schedules a one-shot callback to fire when `now_ns >= deadline_ns`.
  /// @return Strictly positive unique `TimerId` for this timer instance.
  TimerId schedule(std::int64_t deadline_ns, std::function<void()> cb) {
    const TimerId id = next_id_++;
    active_ids_.insert(id);
    try {
      heap_.push_back(Entry{deadline_ns, id, std::move(cb)});
      std::push_heap(heap_.begin(), heap_.end(), EntryGreater{});
    } catch (...) {
      active_ids_.erase(id);
      throw;
    }
    return id;
  }

  /// @brief Cancels a pending timer in O(1) average time.
  /// @return `true` if `id` was active and is now canceled; `false` if `id`
  ///         is unknown, already canceled, or has already fired.
  bool cancel(TimerId id) {
    const bool removed = active_ids_.erase(id) > 0;
    if (removed && active_ids_.empty()) {
      heap_.clear();
    }
    return removed;
  }

  /// @brief Returns the earliest active deadline in nanoseconds, or
  ///        `std::nullopt` if no active timers remain. Skips canceled top
  ///        heap entries.
  [[nodiscard]] std::optional<std::int64_t> next_deadline_ns() const {
    prune_top();
    if (heap_.empty()) {
      return std::nullopt;
    }
    return heap_.front().deadline_ns;
  }

  /// @brief Fires all active timers with `deadline_ns <= now_ns` in
  ///        `(deadline_ns, id)` order.
  /// @return Total number of callbacks fired (including any immediate timers
  ///         re-entrantly scheduled with `deadline_ns <= now_ns`).
  std::size_t poll_expired(std::int64_t now_ns) {
    std::size_t fired = 0;
    while (!heap_.empty()) {
      prune_top();
      if (heap_.empty() || heap_.front().deadline_ns > now_ns) {
        break;
      }

      std::pop_heap(heap_.begin(), heap_.end(), EntryGreater{});
      Entry entry = std::move(heap_.back());
      heap_.pop_back();

      active_ids_.erase(entry.id);
      ++fired;
      if (entry.callback) {
        entry.callback();
      }
    }

    if (active_ids_.empty() && !heap_.empty()) {
      heap_.clear();
    }
    return fired;
  }

  /// @brief Number of currently scheduled, un-canceled, un-fired timers.
  [[nodiscard]] std::size_t active_count() const noexcept {
    return active_ids_.size();
  }

  /// @brief Returns true if there are no active timers.
  [[nodiscard]] bool empty() const noexcept { return active_ids_.empty(); }

  /// @brief Removes all pending timers.
  void clear() noexcept {
    active_ids_.clear();
    heap_.clear();
  }

 private:
  struct Entry {
    std::int64_t deadline_ns{0};
    TimerId id{0};
    std::function<void()> callback;
  };

  struct EntryGreater {
    [[nodiscard]] bool operator()(const Entry& lhs,
                                  const Entry& rhs) const noexcept {
      if (lhs.deadline_ns != rhs.deadline_ns) {
        return lhs.deadline_ns > rhs.deadline_ns;
      }
      return lhs.id > rhs.id;
    }
  };

  void prune_top() const {
    while (!heap_.empty() && !active_ids_.contains(heap_.front().id)) {
      std::pop_heap(heap_.begin(), heap_.end(), EntryGreater{});
      heap_.pop_back();
    }
  }

  TimerId next_id_{1};
  Set<TimerId> active_ids_;
  mutable std::vector<Entry> heap_;
};

}  // namespace abex
