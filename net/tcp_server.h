#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>

#include "common/containers/hash_map.h"
#include "net/reactor.h"
#include "net/tcp_connection.h"
#include "net/tls.h"

namespace abex::net {

/// Configuration for `TcpServer`.
struct TcpServerConfig {
  std::string bind_host = "127.0.0.1";
  std::uint16_t port = 0;  // 0 requests an ephemeral OS-assigned port
  int backlog = 128;
  bool reuse_addr = true;
  bool tcp_nodelay = true;
  std::optional<TlsContext> tls_ctx;
};

/// Non-blocking TCP (or TLS) listener driven by `Reactor`.
///
/// Contracts & Invariants:
/// - `start()` binds and listens non-blockingly (`O_NONBLOCK`, `FD_CLOEXEC`,
///   `SO_REUSEADDR` when configured, `SO_NOSIGPIPE` on macOS) and resolves the
///   actual bound `port()` via `getsockname()`.
/// - Accepted client sockets are configured with `O_NONBLOCK`, `FD_CLOEXEC`,
///   `TCP_NODELAY` (when configured), and wrapped in `TcpConnection` (with
///   server-mode `TlsSession` when `config_.tls_ctx` is provided).
/// - `on_accept` is invoked BEFORE `conn->start()` so callers can attach
///   `on_data` / `on_connected` / `on_close` callbacks without missing early
///   events.
/// - `TcpServer` tracks active accepted connections and closes them cleanly
///   when `stop()` is called or the server is destroyed.
/// - Thread-safety: Owned and driven by `Reactor`'s thread (or configured
///   before `Reactor::run()`).
class TcpServer {
 public:
  using AcceptCallback = std::function<void(std::shared_ptr<TcpConnection>)>;

  TcpServer(Reactor& reactor, TcpServerConfig config);
  ~TcpServer();

  TcpServer(const TcpServer&) = delete;
  TcpServer& operator=(const TcpServer&) = delete;
  TcpServer(TcpServer&&) = delete;
  TcpServer& operator=(TcpServer&&) = delete;

  /// Sets the callback invoked for each newly accepted `TcpConnection`.
  void set_on_accept(AcceptCallback cb) { on_accept_ = std::move(cb); }

  /// Binds, listens, and registers the listening socket with `Reactor`.
  /// Returns `false` and populates `err` on socket/bind/listen failure.
  bool start(std::string* err = nullptr);

  /// Stops accepting connections and closes the listening socket and all
  /// currently tracked client connections. Idempotent.
  void stop();

  [[nodiscard]] bool is_running() const noexcept { return running_; }
  [[nodiscard]] std::uint16_t port() const noexcept { return bound_port_; }
  [[nodiscard]] std::size_t active_connection_count() const noexcept {
    return active_connections_.load(std::memory_order_acquire);
  }

 private:
  void stop_impl(bool destroying);
  void stop_on_reactor(bool destroying);
  void handle_accept(int fd, std::uint32_t events);

  Reactor& reactor_;
  TcpServerConfig config_;
  int listen_fd_ = -1;
  std::uint16_t bound_port_ = 0;
  std::atomic<bool> running_{false};
  std::atomic<std::size_t> active_connections_{0};
  AcceptCallback on_accept_;
  abex::HashMap<int, std::shared_ptr<TcpConnection>> connections_;
  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::net
