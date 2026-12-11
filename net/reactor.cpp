#include "net/reactor.h"

#include <algorithm>
#include <limits>
#include <utility>

#include "common/time/clock.h"

namespace abex::net {

Reactor::Reactor() {
  deferred_tasks_.reserve(64);
  deferred_scratch_.reserve(64);
  posted_tasks_.reserve(64);
  posted_scratch_.reserve(64);
  ready_events_.reserve(128);
}

Reactor::~Reactor() { stop(); }

bool Reactor::watch_fd(int fd, std::uint32_t events, IoCallback cb,
                       std::string* err) {
  if (fd < 0 || !cb) {
    if (err) {
      *err = "Reactor::watch_fd: invalid fd or empty callback";
    }
    return false;
  }
  if (fd_handlers_.contains(fd)) {
    if (err) {
      *err = "Reactor::watch_fd: fd already watched";
    }
    return false;
  }
  if (!poller_.add_fd(fd, events, err)) {
    return false;
  }
  fd_handlers_.emplace(fd, FdEntry{events, std::move(cb)});
  return true;
}

bool Reactor::update_fd(int fd, std::uint32_t events, std::string* err) {
  auto it = fd_handlers_.find(fd);
  if (it == fd_handlers_.end()) {
    if (err) {
      *err = "Reactor::update_fd: fd not watched";
    }
    return false;
  }
  if (it->second.events == events) {
    return true;
  }
  if (!poller_.mod_fd(fd, events, err)) {
    return false;
  }
  it->second.events = events;
  return true;
}

bool Reactor::unwatch_fd(int fd, std::string* err) {
  auto it = fd_handlers_.find(fd);
  if (it == fd_handlers_.end()) {
    if (err) {
      *err = "Reactor::unwatch_fd: fd not watched";
    }
    return false;
  }
  fd_handlers_.erase(it);
  return poller_.del_fd(fd, err);
}

Reactor::TimerId Reactor::add_timer(std::int64_t delay_ms,
                                    std::function<void()> cb) {
  const std::int64_t now_ns = abex::monotonic_ns();
  const std::int64_t clamped_ms = std::max<std::int64_t>(0, delay_ms);
  constexpr std::int64_t kMaxDelayMs =
      (std::numeric_limits<std::int64_t>::max() / 2) / 1'000'000LL;
  const std::int64_t safe_ms = std::min(clamped_ms, kMaxDelayMs);
  return timers_.schedule(now_ns + safe_ms * 1'000'000LL, std::move(cb));
}

bool Reactor::cancel_timer(TimerId id) { return timers_.cancel(id); }

void Reactor::defer(abex::InplaceTask task) {
  if (!task) {
    return;
  }
  if (!running_.load(std::memory_order_acquire) || is_in_reactor_thread()) {
    deferred_tasks_.push_back(std::move(task));
    return;
  }
  {
    std::lock_guard<std::mutex> lock(post_mutex_);
    posted_tasks_.push_back(std::move(task));
  }
  poller_.wakeup();
}

void Reactor::post(std::function<void()> fn) {
  if (!fn) {
    return;
  }
  {
    std::lock_guard<std::mutex> lock(post_mutex_);
    posted_tasks_.emplace_back(std::move(fn));
  }
  poller_.wakeup();
}

void Reactor::run() {
  stop_requested_.store(false, std::memory_order_release);
  reactor_thread_id_.store(std::this_thread::get_id(),
                           std::memory_order_release);
  running_.store(true, std::memory_order_release);

  while (!stop_requested_.load(std::memory_order_acquire)) {
    drain_posted();
    if (stop_requested_.load(std::memory_order_acquire)) {
      break;
    }

    drain_deferred();
    if (stop_requested_.load(std::memory_order_acquire)) {
      break;
    }

    timers_.poll_expired(abex::monotonic_ns());
    if (stop_requested_.load(std::memory_order_acquire)) {
      break;
    }

    const int timeout_ms = compute_timeout_ms();
    const int n = poller_.poll(ready_events_, timeout_ms);
    if (n < 0) {
      break;
    }

    for (int i = 0; i < n; ++i) {
      if (stop_requested_.load(std::memory_order_acquire)) {
        break;
      }
      dispatch_io(ready_events_[static_cast<std::size_t>(i)]);
    }
  }

  reactor_thread_id_.store(std::thread::id{}, std::memory_order_release);
  running_.store(false, std::memory_order_release);
}

void Reactor::stop() noexcept {
  stop_requested_.store(true, std::memory_order_release);
  poller_.wakeup();
}

bool Reactor::is_in_reactor_thread() const noexcept {
  return running_.load(std::memory_order_acquire) &&
         reactor_thread_id_.load(std::memory_order_acquire) ==
             std::this_thread::get_id();
}

bool Reactor::is_running() const noexcept {
  return running_.load(std::memory_order_acquire);
}

void Reactor::drain_posted() {
  {
    std::lock_guard<std::mutex> lock(post_mutex_);
    if (posted_tasks_.empty()) {
      return;
    }
    posted_scratch_.swap(posted_tasks_);
  }

  for (auto& task : posted_scratch_) {
    if (task) {
      task();
    }
    if (stop_requested_.load(std::memory_order_acquire)) {
      break;
    }
  }
  posted_scratch_.clear();
}

void Reactor::drain_deferred() {
  while (!deferred_tasks_.empty()) {
    deferred_scratch_.swap(deferred_tasks_);
    for (auto& task : deferred_scratch_) {
      if (task) {
        task();
      }
      if (stop_requested_.load(std::memory_order_acquire)) {
        break;
      }
    }
    deferred_scratch_.clear();
    if (stop_requested_.load(std::memory_order_acquire)) {
      break;
    }
  }
}

int Reactor::compute_timeout_ms() const {
  if (!deferred_tasks_.empty()) {
    return 0;
  }
  const auto next_dl = timers_.next_deadline_ns();
  if (!next_dl.has_value()) {
    return -1;
  }
  const std::int64_t diff_ns = *next_dl - abex::monotonic_ns();
  if (diff_ns <= 0) {
    return 0;
  }
  const std::int64_t ms = (diff_ns + 999'999LL) / 1'000'000LL;
  return static_cast<int>(std::min<std::int64_t>(ms, 10'000LL));
}

void Reactor::dispatch_io(const PollReadyEvent& ev) {
  auto it = fd_handlers_.find(ev.fd);
  if (it == fd_handlers_.end()) {
    return;
  }
  // Copy callback before invocation so self-unwatching inside the handler
  // does not destroy the callable mid-execution.
  IoCallback cb = it->second.callback;
  if (cb) {
    cb(ev.fd, ev.events);
  }
}

}  // namespace abex::net
