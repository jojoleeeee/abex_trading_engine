#include "net/tcp_client.h"

#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <future>
#include <utility>

namespace abex::net {

namespace {

bool configure_client_socket(int fd, bool tcp_nodelay) noexcept {
  const int fl = ::fcntl(fd, F_GETFL, 0);
  if (fl < 0 || ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
    return false;
  }
  const int fd_fl = ::fcntl(fd, F_GETFD, 0);
  if (fd_fl < 0 || ::fcntl(fd, F_SETFD, fd_fl | FD_CLOEXEC) < 0) {
    return false;
  }
#if defined(SO_NOSIGPIPE)
  int nosig = 1;
  ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
#endif
  if (tcp_nodelay) {
    int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  }
  return true;
}

}  // namespace

TcpClient::TcpClient(Reactor& reactor, TcpClientConfig config)
    : reactor_(reactor),
      config_(std::move(config)),
      current_backoff_ms_(std::max<std::int64_t>(1, config_.initial_backoff_ms)) {}

TcpClient::~TcpClient() {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    auto done = std::make_shared<std::promise<void>>();
    auto fut = done->get_future();
    reactor_.post([this, weak_alive, done]() {
      if (auto guard = weak_alive.lock()) {
        teardown_on_reactor();
      }
      done->set_value();
    });
    while (fut.wait_for(std::chrono::milliseconds(5)) !=
           std::future_status::ready) {
      if (!reactor_.is_running()) {
        break;
      }
    }
    if (fut.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
      teardown_on_reactor();
    }
    return;
  }
  teardown_on_reactor();
}

void TcpClient::teardown_on_reactor() {
  alive_token_.reset();
  manual_disconnect_ = true;
  cancel_timers();
  cleanup_connecting_fd();
  pending_write_buf_.clear();
  if (conn_) {
    conn_->set_owner_close_hook(nullptr);
    conn_->close();
    conn_.reset();
  }
  state_.store(State::kDisconnected, std::memory_order_release);
}

void TcpClient::connect() {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post([this, weak_alive]() {
      if (auto guard = weak_alive.lock()) {
        connect();
      }
    });
    return;
  }

  if (state() != State::kDisconnected) {
    return;
  }
  manual_disconnect_ = false;
  current_backoff_ms_ = std::max<std::int64_t>(1, config_.initial_backoff_ms);
  reconnect_attempts_.store(0, std::memory_order_release);
  begin_connect();
}

void TcpClient::disconnect() {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post([this, weak_alive]() {
      if (auto guard = weak_alive.lock()) {
        disconnect();
      }
    });
    return;
  }

  manual_disconnect_ = true;
  cancel_timers();
  cleanup_connecting_fd();
  pending_write_buf_.clear();

  if (conn_) {
    auto c = std::move(conn_);
    c->set_owner_close_hook(nullptr);
    c->close();
  }
  state_.store(State::kDisconnected, std::memory_order_release);
}

bool TcpClient::send(std::span<const std::byte> data) {
  if (data.empty()) {
    return state() != State::kDisconnected;
  }

  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    if (state() == State::kDisconnected) {
      return false;
    }
    std::string copy(reinterpret_cast<const char*>(data.data()), data.size());
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post([this, weak_alive, payload = std::move(copy)]() {
      if (auto guard = weak_alive.lock()) {
        send(std::string_view(payload));
      }
    });
    return true;
  }

  const State st = state();
  if (st == State::kDisconnected) {
    return false;
  }
  if (st == State::kConnecting) {
    pending_write_buf_.append(data);
    return true;
  }
  if (conn_) {
    conn_->send(data);
    return true;
  }
  return false;
}

bool TcpClient::send(std::string_view data) {
  return send(std::as_bytes(std::span{data.data(), data.size()}));
}

void TcpClient::begin_connect() {
  if (manual_disconnect_ || state() != State::kDisconnected) {
    return;
  }

  cancel_timers();
  state_.store(State::kConnecting, std::memory_order_release);

  struct addrinfo hints {};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;

  const std::string port_str = std::to_string(config_.port);
  struct addrinfo* result = nullptr;
  const int gai_rc =
      ::getaddrinfo(config_.host.c_str(), port_str.c_str(), &hints, &result);
  if (gai_rc != 0) {
    handle_connect_failure(
        0, std::string("getaddrinfo: ") + ::gai_strerror(gai_rc));
    return;
  }

  int fd = -1;
  int connect_rc = -1;
  int last_errno = 0;

  for (struct addrinfo* rp = result; rp != nullptr; rp = rp->ai_next) {
    fd = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (fd < 0) {
      last_errno = errno;
      continue;
    }
    if (!configure_client_socket(fd, config_.tcp_nodelay)) {
      last_errno = errno;
      ::close(fd);
      fd = -1;
      continue;
    }

    connect_rc = ::connect(fd, rp->ai_addr, rp->ai_addrlen);
    if (connect_rc == 0 || errno == EINPROGRESS) {
      break;
    }

    last_errno = errno;
    ::close(fd);
    fd = -1;
  }
  ::freeaddrinfo(result);

  if (fd < 0) {
    handle_connect_failure(last_errno, std::strerror(last_errno));
    return;
  }

  if (connect_rc == 0) {
    on_tcp_connected(fd);
    return;
  }

  connecting_fd_ = fd;
  std::weak_ptr<bool> weak_alive = alive_token_;
  if (!reactor_.watch_fd(
          connecting_fd_, kEventWrite,
          [this, weak_alive](int cfd, std::uint32_t events) {
            if (auto guard = weak_alive.lock()) {
              on_connect_io(cfd, events);
            }
          })) {
    const int e = errno;
    ::close(connecting_fd_);
    connecting_fd_ = -1;
    handle_connect_failure(e, "Reactor::watch_fd failed");
    return;
  }

  if (config_.connect_timeout_ms > 0) {
    connect_timer_id_ =
        reactor_.add_timer(config_.connect_timeout_ms, [this, weak_alive]() {
          auto guard = weak_alive.lock();
          if (!guard) {
            return;
          }
          connect_timer_id_ = 0;
          cleanup_connecting_fd();
          handle_connect_failure(ETIMEDOUT, "connect timeout");
        });
  }
}

void TcpClient::on_connect_io(int fd, std::uint32_t) {
  if (fd != connecting_fd_) {
    return;
  }

  int so_err = 0;
  socklen_t len = sizeof(so_err);
  if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) < 0) {
    so_err = errno;
  }

  if (connect_timer_id_ != 0) {
    reactor_.cancel_timer(connect_timer_id_);
    connect_timer_id_ = 0;
  }
  reactor_.unwatch_fd(fd);
  connecting_fd_ = -1;

  if (so_err != 0) {
    ::close(fd);
    handle_connect_failure(so_err, std::strerror(so_err));
    return;
  }

  on_tcp_connected(fd);
}

void TcpClient::on_tcp_connected(int fd) {
  std::optional<TlsSession> tls;
  if (config_.tls_ctx.has_value()) {
    const std::string_view sni = config_.tls_server_name.empty()
                                     ? std::string_view(config_.host)
                                     : std::string_view(config_.tls_server_name);
    std::string tls_err;
    tls = TlsSession::create(*config_.tls_ctx, fd, sni, &tls_err);
    if (!tls.has_value()) {
      ::close(fd);
      handle_connect_failure(0, tls_err);
      return;
    }
  }

  conn_ = TcpConnection::create(reactor_, fd, std::move(tls));
  std::weak_ptr<bool> weak_alive = alive_token_;

  conn_->set_on_connected(
      [this, weak_alive](const std::shared_ptr<TcpConnection>& c) {
        auto guard = weak_alive.lock();
        if (!guard) {
          return;
        }
        state_.store(State::kConnected, std::memory_order_release);
        current_backoff_ms_ =
            std::max<std::int64_t>(1, config_.initial_backoff_ms);
        if (pending_write_buf_.readable() > 0) {
          c->send(pending_write_buf_.readable_span());
          pending_write_buf_.consume(pending_write_buf_.readable());
        }
        if (on_connected_) {
          on_connected_();
        }
      });

  conn_->set_on_data([this, weak_alive](const std::shared_ptr<TcpConnection>&,
                                        abex::ByteBuffer& buf) {
    if (auto guard = weak_alive.lock()) {
      if (on_data_) {
        on_data_(buf);
      }
    }
  });

  conn_->set_owner_close_hook(
      [this, weak_alive](const std::shared_ptr<TcpConnection>&, int err_no,
                         std::string_view reason) {
        auto guard = weak_alive.lock();
        if (!guard) {
          return;
        }
        conn_.reset();
        pending_write_buf_.clear();
        state_.store(State::kDisconnected, std::memory_order_release);
        if (on_disconnected_) {
          on_disconnected_(err_no, reason);
        }
        if (config_.auto_reconnect && !manual_disconnect_) {
          schedule_reconnect();
        }
      });

  conn_->start();
}

void TcpClient::handle_connect_failure(int err_no, std::string_view reason) {
  pending_write_buf_.clear();
  state_.store(State::kDisconnected, std::memory_order_release);
  if (on_disconnected_) {
    on_disconnected_(err_no, reason);
  }
  if (config_.auto_reconnect && !manual_disconnect_) {
    schedule_reconnect();
  }
}

void TcpClient::schedule_reconnect() {
  if (reconnect_timer_id_ != 0) {
    return;
  }
  const std::int64_t delay_ms = current_backoff_ms_;
  const std::int64_t max_ms =
      std::max<std::int64_t>(1, config_.max_backoff_ms);
  const auto next = static_cast<std::int64_t>(
      static_cast<double>(current_backoff_ms_) * config_.backoff_multiplier);
  current_backoff_ms_ = std::clamp<std::int64_t>(next, 1, max_ms);
  reconnect_attempts_.fetch_add(1, std::memory_order_release);

  std::weak_ptr<bool> weak_alive = alive_token_;
  reconnect_timer_id_ = reactor_.add_timer(delay_ms, [this, weak_alive]() {
    auto guard = weak_alive.lock();
    if (!guard) {
      return;
    }
    reconnect_timer_id_ = 0;
    begin_connect();
  });
}

void TcpClient::cancel_timers() {
  if (connect_timer_id_ != 0) {
    reactor_.cancel_timer(connect_timer_id_);
    connect_timer_id_ = 0;
  }
  if (reconnect_timer_id_ != 0) {
    reactor_.cancel_timer(reconnect_timer_id_);
    reconnect_timer_id_ = 0;
  }
}

void TcpClient::cleanup_connecting_fd() {
  if (connecting_fd_ >= 0) {
    reactor_.unwatch_fd(connecting_fd_);
    ::close(connecting_fd_);
    connecting_fd_ = -1;
  }
}

}  // namespace abex::net
