#include "net/tcp_server.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <future>
#include <string>
#include <utility>
#include <vector>

namespace abex::net {

namespace {

bool configure_socket_flags(int fd, bool tcp_nodelay) noexcept {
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

TcpServer::TcpServer(Reactor& reactor, TcpServerConfig config)
    : reactor_(reactor), config_(std::move(config)) {}

TcpServer::~TcpServer() { stop_impl(true); }

bool TcpServer::start(std::string* err) {
  if (running_) {
    return true;
  }

  struct addrinfo hints {};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;

  const std::string port_str = std::to_string(config_.port);
  const char* node =
      config_.bind_host.empty() ? nullptr : config_.bind_host.c_str();

  struct addrinfo* result = nullptr;
  const int gai_rc = ::getaddrinfo(node, port_str.c_str(), &hints, &result);
  if (gai_rc != 0) {
    if (err) {
      *err = std::string("getaddrinfo: ") + ::gai_strerror(gai_rc);
    }
    return false;
  }

  int fd = -1;
  int last_errno = 0;
  for (struct addrinfo* rp = result; rp != nullptr; rp = rp->ai_next) {
    fd = ::socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (fd < 0) {
      last_errno = errno;
      continue;
    }

    if (!configure_socket_flags(fd, false)) {
      last_errno = errno;
      ::close(fd);
      fd = -1;
      continue;
    }

    if (config_.reuse_addr) {
      int one = 1;
      ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    }

    if (::bind(fd, rp->ai_addr, rp->ai_addrlen) == 0 &&
        ::listen(fd, config_.backlog) == 0) {
      break;
    }

    last_errno = errno;
    ::close(fd);
    fd = -1;
  }
  ::freeaddrinfo(result);

  if (fd < 0) {
    if (err) {
      *err = std::string("TcpServer::start: ") + std::strerror(last_errno);
    }
    return false;
  }

  struct sockaddr_storage ss {};
  socklen_t ss_len = sizeof(ss);
  if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&ss), &ss_len) ==
      0) {
    if (ss.ss_family == AF_INET) {
      const auto* sin = reinterpret_cast<const struct sockaddr_in*>(&ss);
      bound_port_ = ntohs(sin->sin_port);
    } else if (ss.ss_family == AF_INET6) {
      const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(&ss);
      bound_port_ = ntohs(sin6->sin6_port);
    }
  } else {
    bound_port_ = config_.port;
  }

  std::weak_ptr<bool> weak_alive = alive_token_;
  if (!reactor_.watch_fd(
          fd, kEventRead,
          [this, weak_alive](int lfd, std::uint32_t events) {
            if (auto guard = weak_alive.lock()) {
              handle_accept(lfd, events);
            }
          },
          err)) {
    ::close(fd);
    bound_port_ = 0;
    return false;
  }

  listen_fd_ = fd;
  running_.store(true, std::memory_order_release);
  return true;
}

void TcpServer::stop() { stop_impl(false); }

void TcpServer::stop_impl(bool destroying) {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    auto done = std::make_shared<std::promise<void>>();
    auto fut = done->get_future();
    reactor_.post([this, weak_alive, destroying, done]() {
      if (auto guard = weak_alive.lock()) {
        stop_on_reactor(destroying);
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
      stop_on_reactor(destroying);
    }
    return;
  }
  stop_on_reactor(destroying);
}

void TcpServer::stop_on_reactor(bool destroying) {
  if (!running_.load(std::memory_order_acquire) && listen_fd_ < 0 &&
      connections_.empty()) {
    if (destroying) {
      alive_token_.reset();
    }
    return;
  }
  running_.store(false, std::memory_order_release);
  bound_port_ = 0;

  if (listen_fd_ >= 0) {
    reactor_.unwatch_fd(listen_fd_);
    ::close(listen_fd_);
    listen_fd_ = -1;
  }

  std::vector<std::shared_ptr<TcpConnection>> conns;
  conns.reserve(connections_.size());
  for (auto& [fd, conn] : connections_) {
    conns.push_back(std::move(conn));
  }
  connections_.clear();
  active_connections_.store(0, std::memory_order_release);
  for (auto& conn : conns) {
    if (conn) {
      conn->set_owner_close_hook(nullptr);
      conn->close();
    }
  }
  if (destroying) {
    alive_token_.reset();
  }
}

void TcpServer::handle_accept(int, std::uint32_t) {
  std::weak_ptr<bool> weak_alive = alive_token_;
  while (running_.load(std::memory_order_acquire) && listen_fd_ >= 0) {
    struct sockaddr_storage peer {};
    socklen_t peer_len = sizeof(peer);
    const int client_fd = ::accept(
        listen_fd_, reinterpret_cast<struct sockaddr*>(&peer), &peer_len);
    if (client_fd < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        break;
      }
      break;
    }

    if (!configure_socket_flags(client_fd, config_.tcp_nodelay)) {
      ::close(client_fd);
      continue;
    }

    std::optional<TlsSession> tls;
    if (config_.tls_ctx.has_value()) {
      tls = TlsSession::create(*config_.tls_ctx, client_fd);
      if (!tls.has_value()) {
        ::close(client_fd);
        continue;
      }
    }

    auto conn = TcpConnection::create(reactor_, client_fd, std::move(tls));
    connections_.emplace(client_fd, conn);
    active_connections_.store(connections_.size(), std::memory_order_release);
    conn->set_owner_close_hook(
        [this, weak_alive, client_fd](const std::shared_ptr<TcpConnection>&,
                                      int, std::string_view) {
          if (auto guard = weak_alive.lock()) {
            connections_.erase(client_fd);
            active_connections_.store(connections_.size(),
                                      std::memory_order_release);
          }
        });

    if (on_accept_) {
      on_accept_(conn);
    }
    if (conn->is_open()) {
      conn->start();
    }
  }
}

}  // namespace abex::net
