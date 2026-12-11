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
    if (!step_once(ready_events_, -1)) {
      break;
    }
  }

  reactor_thread_id_.store(std::thread::id{}, std::memory_order_release);
  running_.store(false, std::memory_order_release);
}

bool Reactor::poll_once(int max_wait_ms) {
  const std::thread::id prev_tid =
      reactor_thread_id_.load(std::memory_order_acquire);
  const bool was_running = running_.load(std::memory_order_acquire);
  const int prev_depth =
      poll_once_depth_.fetch_add(1, std::memory_order_acq_rel);
  if (!was_running && prev_depth == 0) {
    reactor_thread_id_.store(std::this_thread::get_id(),
                             std::memory_order_release);
  }

  struct ScopeGuard {
    Reactor& self;
    std::thread::id prev_tid;
    bool restore_tid;
    ~ScopeGuard() {
      const int rem =
          self.poll_once_depth_.fetch_sub(1, std::memory_order_acq_rel) - 1;
      if (restore_tid && rem == 0 &&
          !self.running_.load(std::memory_order_acquire)) {
        self.reactor_thread_id_.store(prev_tid, std::memory_order_release);
      }
    }
  } guard{*this, prev_tid, !was_running && prev_depth == 0};

  std::vector<PollReadyEvent> local_ready;
  local_ready.reserve(64);
  return step_once(local_ready, max_wait_ms);
}

bool Reactor::step_once(std::vector<PollReadyEvent>& ready_buf,
                        int max_wait_ms) {
  drain_posted();
  if (stop_requested_.load(std::memory_order_acquire)) {
    return true;
  }

  drain_deferred();
  if (stop_requested_.load(std::memory_order_acquire)) {
    return true;
  }

  timers_.poll_expired(abex::monotonic_ns());
  if (stop_requested_.load(std::memory_order_acquire)) {
    return true;
  }

  const int timeout_ms = compute_timeout_ms(max_wait_ms);
  const int n = poller_.poll(ready_buf, timeout_ms);
  if (n < 0) {
    return false;
  }

  for (int i = 0; i < n; ++i) {
    if (stop_requested_.load(std::memory_order_acquire)) {
      break;
    }
    dispatch_io(ready_buf[static_cast<std::size_t>(i)]);
  }
  return true;
}

void Reactor::stop() noexcept {
  stop_requested_.store(true, std::memory_order_release);
  poller_.wakeup();
}

bool Reactor::is_in_reactor_thread() const noexcept {
  return (running_.load(std::memory_order_acquire) ||
          poll_once_depth_.load(std::memory_order_acquire) > 0) &&
         reactor_thread_id_.load(std::memory_order_acquire) ==
             std::this_thread::get_id();
}

bool Reactor::is_running() const noexcept {
  return running_.load(std::memory_order_acquire);
}

void Reactor::drain_posted() {
  const bool reentrant = (posted_drain_depth_ > 0);
  std::vector<abex::InplaceTask> local_batch;
  std::vector<abex::InplaceTask>& batch =
      reentrant ? local_batch : posted_scratch_;

  {
    std::lock_guard<std::mutex> lock(post_mutex_);
    if (posted_tasks_.empty()) {
      return;
    }
    batch.swap(posted_tasks_);
  }

  ++posted_drain_depth_;
  for (auto& task : batch) {
    if (task) {
      task();
    }
    if (stop_requested_.load(std::memory_order_acquire)) {
      break;
    }
  }
  batch.clear();
  --posted_drain_depth_;
}

void Reactor::drain_deferred() {
  const bool reentrant = (deferred_drain_depth_ > 0);
  std::vector<abex::InplaceTask> local_batch;
  std::vector<abex::InplaceTask>& batch =
      reentrant ? local_batch : deferred_scratch_;

  ++deferred_drain_depth_;
  while (!deferred_tasks_.empty()) {
    batch.swap(deferred_tasks_);
    for (auto& task : batch) {
      if (task) {
        task();
      }
      if (stop_requested_.load(std::memory_order_acquire)) {
        break;
      }
    }
    batch.clear();
    if (stop_requested_.load(std::memory_order_acquire)) {
      break;
    }
  }
  --deferred_drain_depth_;
}

int Reactor::compute_timeout_ms(int max_wait_ms) const {
  if (!deferred_tasks_.empty()) {
    return 0;
  }
  int timeout_ms = -1;
  const auto next_dl = timers_.next_deadline_ns();
  if (next_dl.has_value()) {
    const std::int64_t diff_ns = *next_dl - abex::monotonic_ns();
    if (diff_ns <= 0) {
      return 0;
    }
    const std::int64_t ms = (diff_ns + 999'999LL) / 1'000'000LL;
    timeout_ms = static_cast<int>(std::min<std::int64_t>(ms, 10'000LL));
  }
  if (max_wait_ms >= 0) {
    if (timeout_ms < 0 || max_wait_ms < timeout_ms) {
      timeout_ms = max_wait_ms;
    }
  }
  return timeout_ms;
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
