#include "net/tcp_connection.h"

#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string>
#include <utility>

namespace abex::net {

namespace {

int send_flags() noexcept {
#if defined(MSG_NOSIGNAL)
  return MSG_NOSIGNAL;
#else
  return 0;
#endif
}

}  // namespace

std::shared_ptr<TcpConnection> TcpConnection::create(
    Reactor& reactor, int fd, std::optional<TlsSession> tls) {
  return std::shared_ptr<TcpConnection>(
      new TcpConnection(reactor, fd, std::move(tls)));
}

TcpConnection::TcpConnection(Reactor& reactor, int fd,
                             std::optional<TlsSession> tls)
    : reactor_(reactor), fd_(fd), tls_(std::move(tls)) {}

TcpConnection::~TcpConnection() {
  if (fd_ >= 0) {
    if (started_) {
      reactor_.unwatch_fd(fd_);
    }
    tls_.reset();
    ::close(fd_);
    fd_ = -1;
  }
  open_ = false;
}

bool TcpConnection::is_tls_handshake_done() const noexcept {
  return tls_.has_value() && tls_->is_handshake_done();
}

void TcpConnection::start() {
  if (!open_ || started_ || fd_ < 0) {
    return;
  }
  started_ = true;

  std::weak_ptr<TcpConnection> weak = weak_from_this();
  watched_events_ = kEventRead;
  if (!reactor_.watch_fd(
          fd_, watched_events_,
          [weak](int fd, std::uint32_t events) {
            if (auto self = weak.lock()) {
              self->on_io_event(fd, events);
            }
          })) {
    close_internal(errno, "Reactor::watch_fd failed");
    return;
  }

  if (tls_.has_value()) {
    drive_handshake();
  } else {
    connected_ = true;
    auto self = shared_from_this();
    if (on_connected_) {
      on_connected_(self);
    }
    if (open_ && write_buf_.readable() > 0) {
      flush_write();
    }
  }
}

void TcpConnection::send(std::span<const std::byte> data) {
  if (data.empty()) {
    return;
  }
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::string copy(reinterpret_cast<const char*>(data.data()), data.size());
    std::weak_ptr<TcpConnection> weak = weak_from_this();
    reactor_.post([weak, payload = std::move(copy)]() {
      if (auto self = weak.lock()) {
        self->send(std::string_view(payload));
      }
    });
    return;
  }

  if (!open_) {
    return;
  }
  write_buf_.append(data);
  if (connected_) {
    flush_write();
  }
}

void TcpConnection::send(std::string_view data) {
  send(std::as_bytes(std::span{data.data(), data.size()}));
}

void TcpConnection::close() {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<TcpConnection> weak = weak_from_this();
    reactor_.post([weak]() {
      if (auto self = weak.lock()) {
        self->close();
      }
    });
    return;
  }
  close_internal(0, "closed");
}

void TcpConnection::on_io_event(int, std::uint32_t events) {
  auto self = shared_from_this();
  if (!open_) {
    return;
  }

  if (tls_.has_value() && !tls_->is_handshake_done()) {
    drive_handshake();
    return;
  }

  if ((events & (kEventRead | kEventHangup)) != 0) {
    handle_read();
    if (!open_) {
      return;
    }
  }

  if ((events & kEventWrite) != 0) {
    flush_write();
    if (!open_) {
      return;
    }
  }

  if ((events & kEventError) != 0) {
    int so_err = 0;
    socklen_t len = sizeof(so_err);
    ::getsockopt(fd_, SOL_SOCKET, SO_ERROR, &so_err, &len);
    close_internal(so_err,
                   so_err != 0 ? std::strerror(so_err) : "socket error");
  }
}

void TcpConnection::update_interest(std::uint32_t events) {
  if (!open_ || !started_ || fd_ < 0 || watched_events_ == events) {
    return;
  }
  watched_events_ = events;
  reactor_.update_fd(fd_, events);
}

void TcpConnection::drive_handshake() {
  auto self = shared_from_this();
  const TlsIoStatus st = tls_->handshake();
  switch (st) {
    case TlsIoStatus::kOk: {
      connected_ = true;
      const std::uint32_t next_mask =
          kEventRead | (write_buf_.readable() > 0 ? kEventWrite : kEventNone);
      update_interest(next_mask);
      if (on_connected_) {
        on_connected_(self);
      }
      if (!open_) {
        return;
      }
      if (write_buf_.readable() > 0) {
        flush_write();
      }
      if (open_ && tls_->has_pending()) {
        handle_read();
      }
      break;
    }
    case TlsIoStatus::kWantRead:
      update_interest(kEventRead);
      break;
    case TlsIoStatus::kWantWrite:
      update_interest(kEventRead | kEventWrite);
      break;
    case TlsIoStatus::kClosed:
      close_internal(0, "TLS handshake closed by peer");
      break;
    case TlsIoStatus::kError:
      close_internal(0, tls_->last_error());
      break;
  }
}

void TcpConnection::handle_read() {
  auto self = shared_from_this();
  constexpr std::size_t kReadChunkSize = 16384;
  constexpr int kMaxReadsPerTick = 32;

  for (int iter = 0; iter < kMaxReadsPerTick && open_; ++iter) {
    read_buf_.reserve(kReadChunkSize);

    if (tls_.has_value()) {
      std::size_t bytes_read = 0;
      const TlsIoStatus st = tls_->read(read_buf_.writable_span(), bytes_read);
      if (st == TlsIoStatus::kOk) {
        if (bytes_read > 0) {
          read_buf_.commit(bytes_read);
          if (on_data_) {
            on_data_(self, read_buf_);
          }
        }
        if (!open_) {
          return;
        }
        if (!tls_->has_pending() && bytes_read == 0) {
          break;
        }
        continue;
      }
      if (st == TlsIoStatus::kWantRead) {
        update_interest(kEventRead |
                        (write_buf_.readable() > 0 ? kEventWrite : kEventNone));
        break;
      }
      if (st == TlsIoStatus::kWantWrite) {
        update_interest(kEventRead | kEventWrite);
        break;
      }
      if (st == TlsIoStatus::kClosed) {
        close_internal(0, "EOF");
        return;
      }
      close_internal(0, tls_->last_error());
      return;
    }

    const ssize_t n =
        ::recv(fd_, read_buf_.write_ptr(), read_buf_.write_avail(), 0);
    if (n > 0) {
      read_buf_.commit(static_cast<std::size_t>(n));
      if (on_data_) {
        on_data_(self, read_buf_);
      }
      continue;
    }
    if (n == 0) {
      close_internal(0, "EOF");
      return;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      break;
    }
    close_internal(errno, std::strerror(errno));
    return;
  }
}

void TcpConnection::flush_write() {
  auto self = shared_from_this();
  while (open_ && write_buf_.readable() > 0) {
    if (tls_.has_value()) {
      std::size_t written = 0;
      const TlsIoStatus st = tls_->write(write_buf_.readable_span(), written);
      if (st == TlsIoStatus::kOk) {
        write_buf_.consume(written);
        continue;
      }
      if (st == TlsIoStatus::kWantWrite) {
        update_interest(kEventRead | kEventWrite);
        return;
      }
      if (st == TlsIoStatus::kWantRead) {
        update_interest(kEventRead);
        return;
      }
      if (st == TlsIoStatus::kClosed) {
        close_internal(0, "TLS write closed by peer");
        return;
      }
      close_internal(0, tls_->last_error());
      return;
    }

    const ssize_t n = ::send(fd_, write_buf_.read_ptr(), write_buf_.readable(),
                             send_flags());
    if (n > 0) {
      write_buf_.consume(static_cast<std::size_t>(n));
      continue;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      update_interest(kEventRead | kEventWrite);
      return;
    }
    close_internal(errno, std::strerror(errno));
    return;
  }

  if (open_ && write_buf_.readable() == 0) {
    update_interest(kEventRead);
    if (on_write_complete_) {
      on_write_complete_(self);
    }
  }
}

void TcpConnection::close_internal(int err_no, std::string_view reason) {
  if (!open_) {
    return;
  }
  const std::string reason_copy(reason);
  open_ = false;
  connected_ = false;

  auto self = shared_from_this();
  if (fd_ >= 0) {
    if (started_) {
      reactor_.unwatch_fd(fd_);
    }
    tls_.reset();
    ::close(fd_);
    fd_ = -1;
  }

  if (owner_close_hook_) {
    auto hook = std::move(owner_close_hook_);
    hook(self, err_no, reason_copy);
  }
  if (on_close_) {
    auto cb = std::move(on_close_);
    cb(self, err_no, reason_copy);
  }
}

}  // namespace abex::net
