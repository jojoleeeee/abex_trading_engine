#include "net/poller.h"

#if defined(__APPLE__)

#include <fcntl.h>
#include <sys/event.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include "common/containers/hash_map.h"

namespace abex::net {

namespace {

bool set_nonblock_cloexec(int fd) noexcept {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    return false;
  }
  const int fd_flags = ::fcntl(fd, F_GETFD, 0);
  if (fd_flags < 0 || ::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) < 0) {
    return false;
  }
  return true;
}

std::string format_errno(const char* op, int err_no) {
  return std::string(op) + ": " + std::strerror(err_no);
}

}  // namespace

struct Poller::Impl {
  int kq_fd = -1;
  int wake_pipe[2]{-1, -1};
  abex::HashMap<int, std::uint32_t> watched;
  std::vector<struct kevent> raw_events;
  std::vector<int> fd_index;

  Impl() : raw_events(128) {
    kq_fd = ::kqueue();
    if (kq_fd < 0) {
      throw std::runtime_error(format_errno("kqueue", errno));
    }
    const int kq_flags = ::fcntl(kq_fd, F_GETFD, 0);
    if (kq_flags >= 0) {
      ::fcntl(kq_fd, F_SETFD, kq_flags | FD_CLOEXEC);
    }

    if (::pipe(wake_pipe) < 0) {
      const int e = errno;
      ::close(kq_fd);
      throw std::runtime_error(format_errno("pipe", e));
    }
    if (!set_nonblock_cloexec(wake_pipe[0]) ||
        !set_nonblock_cloexec(wake_pipe[1])) {
      const int e = errno;
      ::close(wake_pipe[0]);
      ::close(wake_pipe[1]);
      ::close(kq_fd);
      throw std::runtime_error(format_errno("fcntl(wake_pipe)", e));
    }

    struct kevent kev {};
    EV_SET(&kev, static_cast<std::uintptr_t>(wake_pipe[0]), EVFILT_READ,
           EV_ADD | EV_ENABLE, 0, 0, nullptr);
    if (::kevent(kq_fd, &kev, 1, nullptr, 0, nullptr) < 0) {
      const int e = errno;
      ::close(wake_pipe[0]);
      ::close(wake_pipe[1]);
      ::close(kq_fd);
      throw std::runtime_error(format_errno("kevent(wake_pipe)", e));
    }
  }

  ~Impl() {
    if (wake_pipe[0] >= 0) {
      ::close(wake_pipe[0]);
    }
    if (wake_pipe[1] >= 0) {
      ::close(wake_pipe[1]);
    }
    if (kq_fd >= 0) {
      ::close(kq_fd);
    }
  }

  void drain_wakeup() const noexcept {
    char buf[128];
    for (;;) {
      const ssize_t n = ::read(wake_pipe[0], buf, sizeof(buf));
      if (n > 0) {
        continue;
      }
      if (n < 0 && errno == EINTR) {
        continue;
      }
      break;
    }
  }
};

Poller::Poller() : impl_(std::make_unique<Impl>()) {}

Poller::~Poller() = default;

bool Poller::add_fd(int fd, std::uint32_t events, std::string* err) {
  if (fd < 0 || fd == impl_->wake_pipe[0] || fd == impl_->wake_pipe[1]) {
    if (err) {
      *err = "Poller::add_fd: invalid fd";
    }
    return false;
  }
  if (impl_->watched.contains(fd)) {
    if (err) {
      *err = "Poller::add_fd: fd already registered";
    }
    return false;
  }

  struct kevent changes[2]{};
  int nchanges = 0;
  if ((events & kEventRead) != 0) {
    EV_SET(&changes[nchanges++], static_cast<std::uintptr_t>(fd), EVFILT_READ,
           EV_ADD | EV_ENABLE, 0, 0, nullptr);
  }
  if ((events & kEventWrite) != 0) {
    EV_SET(&changes[nchanges++], static_cast<std::uintptr_t>(fd), EVFILT_WRITE,
           EV_ADD | EV_ENABLE, 0, 0, nullptr);
  }

  if (nchanges > 0 &&
      ::kevent(impl_->kq_fd, changes, nchanges, nullptr, 0, nullptr) < 0) {
    if (err) {
      *err = format_errno("kevent(add_fd)", errno);
    }
    return false;
  }

  impl_->watched.emplace(fd, events & (kEventRead | kEventWrite));
  return true;
}

bool Poller::mod_fd(int fd, std::uint32_t events, std::string* err) {
  auto it = impl_->watched.find(fd);
  if (it == impl_->watched.end()) {
    if (err) {
      *err = "Poller::mod_fd: fd not registered";
    }
    return false;
  }

  const std::uint32_t old_mask = it->second;
  const std::uint32_t new_mask = events & (kEventRead | kEventWrite);
  if (old_mask == new_mask) {
    return true;
  }

  struct kevent changes[2]{};
  int nchanges = 0;

  const bool old_r = (old_mask & kEventRead) != 0;
  const bool new_r = (new_mask & kEventRead) != 0;
  if (old_r != new_r) {
    EV_SET(&changes[nchanges++], static_cast<std::uintptr_t>(fd), EVFILT_READ,
           new_r ? (EV_ADD | EV_ENABLE) : EV_DELETE, 0, 0, nullptr);
  }

  const bool old_w = (old_mask & kEventWrite) != 0;
  const bool new_w = (new_mask & kEventWrite) != 0;
  if (old_w != new_w) {
    EV_SET(&changes[nchanges++], static_cast<std::uintptr_t>(fd), EVFILT_WRITE,
           new_w ? (EV_ADD | EV_ENABLE) : EV_DELETE, 0, 0, nullptr);
  }

  if (nchanges > 0 &&
      ::kevent(impl_->kq_fd, changes, nchanges, nullptr, 0, nullptr) < 0) {
    if (err) {
      *err = format_errno("kevent(mod_fd)", errno);
    }
    return false;
  }

  it->second = new_mask;
  return true;
}

bool Poller::del_fd(int fd, std::string* err) {
  auto it = impl_->watched.find(fd);
  if (it == impl_->watched.end()) {
    if (err) {
      *err = "Poller::del_fd: fd not registered";
    }
    return false;
  }

  const std::uint32_t mask = it->second;
  impl_->watched.erase(it);

  bool ok = true;
  auto delete_filter = [&](std::int16_t filter) {
    struct kevent kev {};
    EV_SET(&kev, static_cast<std::uintptr_t>(fd), filter, EV_DELETE, 0, 0,
           nullptr);
    if (::kevent(impl_->kq_fd, &kev, 1, nullptr, 0, nullptr) < 0) {
      if (errno != ENOENT && errno != EBADF) {
        ok = false;
        if (err) {
          *err = format_errno("kevent(del_fd)", errno);
        }
      }
    }
  };

  if ((mask & kEventRead) != 0) {
    delete_filter(EVFILT_READ);
  }
  if ((mask & kEventWrite) != 0) {
    delete_filter(EVFILT_WRITE);
  }
  return ok;
}

int Poller::poll(std::vector<PollReadyEvent>& out_events, int timeout_ms) {
  out_events.clear();

  struct timespec ts {};
  struct timespec* ts_ptr = nullptr;
  if (timeout_ms >= 0) {
    ts.tv_sec = timeout_ms / 1000;
    ts.tv_nsec = static_cast<long>(timeout_ms % 1000) * 1'000'000L;
    ts_ptr = &ts;
  }

  const int n = ::kevent(impl_->kq_fd, nullptr, 0, impl_->raw_events.data(),
                         static_cast<int>(impl_->raw_events.size()), ts_ptr);
  if (n < 0) {
    if (errno == EINTR) {
      return 0;
    }
    return -1;
  }

  constexpr int kMaxDirectIndexFd = 1048576;

  for (int i = 0; i < n; ++i) {
    const struct kevent& kev = impl_->raw_events[static_cast<std::size_t>(i)];
    const int fd = static_cast<int>(kev.ident);

    if (fd == impl_->wake_pipe[0]) {
      impl_->drain_wakeup();
      continue;
    }

    std::uint32_t ev_mask = kEventNone;
    if (kev.filter == EVFILT_READ) {
      ev_mask |= kEventRead;
    } else if (kev.filter == EVFILT_WRITE) {
      ev_mask |= kEventWrite;
    }
    if ((kev.flags & EV_ERROR) != 0) {
      ev_mask |= kEventError;
    }
    if ((kev.flags & EV_EOF) != 0) {
      ev_mask |= kEventHangup;
      if (kev.fflags != 0) {
        ev_mask |= kEventError;
      }
    }

    if (ev_mask == kEventNone) {
      continue;
    }

    if (fd >= 0 && fd < kMaxDirectIndexFd) {
      if (static_cast<std::size_t>(fd) >= impl_->fd_index.size()) {
        impl_->fd_index.resize(static_cast<std::size_t>(fd) + 1, -1);
      }
      int& idx = impl_->fd_index[static_cast<std::size_t>(fd)];
      if (idx >= 0) {
        out_events[static_cast<std::size_t>(idx)].events |= ev_mask;
      } else {
        idx = static_cast<int>(out_events.size());
        out_events.push_back(PollReadyEvent{fd, ev_mask});
      }
    } else {
      bool merged = false;
      for (auto& existing : out_events) {
        if (existing.fd == fd) {
          existing.events |= ev_mask;
          merged = true;
          break;
        }
      }
      if (!merged) {
        out_events.push_back(PollReadyEvent{fd, ev_mask});
      }
    }
  }

  for (const auto& ev : out_events) {
    if (ev.fd >= 0 &&
        static_cast<std::size_t>(ev.fd) < impl_->fd_index.size()) {
      impl_->fd_index[static_cast<std::size_t>(ev.fd)] = -1;
    }
  }

  if (n == static_cast<int>(impl_->raw_events.size()) &&
      impl_->raw_events.size() < 4096) {
    impl_->raw_events.resize(impl_->raw_events.size() * 2);
  }

  return static_cast<int>(out_events.size());
}

void Poller::wakeup() noexcept {
  const std::uint8_t byte = 1;
  for (;;) {
    const ssize_t n = ::write(impl_->wake_pipe[1], &byte, 1);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
}

}  // namespace abex::net

#endif  // defined(__APPLE__)
