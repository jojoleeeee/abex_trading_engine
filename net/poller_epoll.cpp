#include "net/poller.h"

#if defined(__linux__)

#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

#include "common/containers/set.h"

namespace abex::net {

namespace {

std::uint32_t to_epoll_events(std::uint32_t events) noexcept {
  std::uint32_t mask = 0;
  if ((events & kEventRead) != 0) {
    mask |= EPOLLIN | EPOLLRDHUP;
  }
  if ((events & kEventWrite) != 0) {
    mask |= EPOLLOUT;
  }
  return mask;
}

std::uint32_t from_epoll_events(std::uint32_t ev) noexcept {
  std::uint32_t mask = kEventNone;
  if ((ev & EPOLLIN) != 0) {
    mask |= kEventRead;
  }
  if ((ev & EPOLLOUT) != 0) {
    mask |= kEventWrite;
  }
  if ((ev & EPOLLERR) != 0) {
    mask |= kEventError;
  }
  if ((ev & (EPOLLHUP | EPOLLRDHUP)) != 0) {
    mask |= kEventHangup;
    if ((ev & EPOLLRDHUP) != 0) {
      mask |= kEventRead;
    }
  }
  return mask;
}

std::string format_errno(const char* op, int err_no) {
  return std::string(op) + ": " + std::strerror(err_no);
}

}  // namespace

struct Poller::Impl {
  int epfd = -1;
  int wake_fd = -1;
  abex::Set<std::uint64_t> watched;
  std::vector<struct epoll_event> raw_events;

  Impl() : raw_events(128) {
    epfd = ::epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
      throw std::runtime_error(format_errno("epoll_create1", errno));
    }

    wake_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wake_fd < 0) {
      const int e = errno;
      ::close(epfd);
      throw std::runtime_error(format_errno("eventfd", e));
    }

    struct epoll_event ev {};
    ev.events = EPOLLIN;
    ev.data.fd = wake_fd;
    if (::epoll_ctl(epfd, EPOLL_CTL_ADD, wake_fd, &ev) < 0) {
      const int e = errno;
      ::close(wake_fd);
      ::close(epfd);
      throw std::runtime_error(format_errno("epoll_ctl(wake_fd)", e));
    }
  }

  ~Impl() {
    if (wake_fd >= 0) {
      ::close(wake_fd);
    }
    if (epfd >= 0) {
      ::close(epfd);
    }
  }

  void drain_wakeup() const noexcept {
    std::uint64_t val = 0;
    for (;;) {
      const ssize_t n = ::read(wake_fd, &val, sizeof(val));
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
  if (fd < 0 || fd == impl_->wake_fd) {
    if (err) {
      *err = "Poller::add_fd: invalid fd";
    }
    return false;
  }
  const auto key = static_cast<std::uint64_t>(fd);
  if (impl_->watched.contains(key)) {
    if (err) {
      *err = "Poller::add_fd: fd already registered";
    }
    return false;
  }

  struct epoll_event ev {};
  ev.events = to_epoll_events(events);
  ev.data.fd = fd;
  if (::epoll_ctl(impl_->epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
    if (err) {
      *err = format_errno("epoll_ctl(ADD)", errno);
    }
    return false;
  }

  impl_->watched.insert(key);
  return true;
}

bool Poller::mod_fd(int fd, std::uint32_t events, std::string* err) {
  if (fd < 0 || !impl_->watched.contains(static_cast<std::uint64_t>(fd))) {
    if (err) {
      *err = "Poller::mod_fd: fd not registered";
    }
    return false;
  }

  struct epoll_event ev {};
  ev.events = to_epoll_events(events);
  ev.data.fd = fd;
  if (::epoll_ctl(impl_->epfd, EPOLL_CTL_MOD, fd, &ev) < 0) {
    if (err) {
      *err = format_errno("epoll_ctl(MOD)", errno);
    }
    return false;
  }
  return true;
}

bool Poller::del_fd(int fd, std::string* err) {
  if (fd < 0) {
    if (err) {
      *err = "Poller::del_fd: invalid fd";
    }
    return false;
  }
  const auto key = static_cast<std::uint64_t>(fd);
  if (!impl_->watched.contains(key)) {
    if (err) {
      *err = "Poller::del_fd: fd not registered";
    }
    return false;
  }
  impl_->watched.erase(key);

  if (::epoll_ctl(impl_->epfd, EPOLL_CTL_DEL, fd, nullptr) < 0) {
    if (errno != ENOENT && errno != EBADF) {
      if (err) {
        *err = format_errno("epoll_ctl(DEL)", errno);
      }
      return false;
    }
  }
  return true;
}

int Poller::poll(std::vector<PollReadyEvent>& out_events, int timeout_ms) {
  out_events.clear();

  const int n = ::epoll_wait(impl_->epfd, impl_->raw_events.data(),
                             static_cast<int>(impl_->raw_events.size()),
                             timeout_ms);
  if (n < 0) {
    if (errno == EINTR) {
      return 0;
    }
    return -1;
  }

  for (int i = 0; i < n; ++i) {
    const struct epoll_event& ev =
        impl_->raw_events[static_cast<std::size_t>(i)];
    if (ev.data.fd == impl_->wake_fd) {
      impl_->drain_wakeup();
      continue;
    }
    const std::uint32_t mask = from_epoll_events(ev.events);
    if (mask != kEventNone) {
      out_events.push_back(PollReadyEvent{ev.data.fd, mask});
    }
  }

  if (n == static_cast<int>(impl_->raw_events.size()) &&
      impl_->raw_events.size() < 4096) {
    impl_->raw_events.resize(impl_->raw_events.size() * 2);
  }

  return static_cast<int>(out_events.size());
}

void Poller::wakeup() noexcept {
  const std::uint64_t val = 1;
  for (;;) {
    const ssize_t n = ::write(impl_->wake_fd, &val, sizeof(val));
    if (n < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
}

}  // namespace abex::net

#endif  // defined(__linux__)
