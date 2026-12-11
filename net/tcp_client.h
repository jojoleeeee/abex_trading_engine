#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "common/buffer/byte_buffer.h"
#include "net/reactor.h"
#include "net/tcp_connection.h"
#include "net/tls.h"

namespace abex::net {

/// Configuration for `TcpClient`.
struct TcpClientConfig {
  std::string host;
  std::uint16_t port = 0;
  bool tcp_nodelay = true;
  std::optional<TlsContext> tls_ctx;
  std::string tls_server_name;  // Defaults to `host` when empty
  bool auto_reconnect = false;
  std::int64_t initial_backoff_ms = 100;
  std::int64_t max_backoff_ms = 5000;
  double backoff_multiplier = 2.0;
  std::int64_t connect_timeout_ms = 10000;  // 0 disables connect timeout
};

/// Non-blocking TCP (or TLS) client with async `EINPROGRESS` connect,
/// `abex::ByteBuffer` write queuing, and configurable exponential backoff
/// auto-reconnect.
///
/// Contracts & Invariants:
/// - `connect()` initiates a non-blocking TCP connection (`EINPROGRESS`
///   monitored via `kEventWrite` + `getsockopt(SO_ERROR)`), optionally followed
///   by a non-blocking TLS handshake.
/// - `on_connected` fires only after TCP (and optional TLS handshake) succeeds.
/// - `send()` while `State::kConnected` transmits immediately via the underlying
///   `TcpConnection`; `send()` while `State::kConnecting` queues bytes into
///   `pending_write_buf_` (`abex::ByteBuffer`) and flushes automatically upon
///   connection establishment. Calling `send()` while `State::kDisconnected`
///   returns `false` without buffering.
/// - Explicit `disconnect()` cancels pending connect-timeout and reconnect
///   timers and suppresses further auto-reconnect attempts until `connect()` is
///   called again.
/// - Thread-safety: Driven on `Reactor`'s thread. `connect()`, `disconnect()`,
///   and `send()` marshal via `Reactor::post()` if called from another thread;
///   `state()` and `is_connected()` are atomic and safe to read from any thread.
class TcpClient {
 public:
  enum class State {
    kDisconnected,
    kConnecting,
    kConnected,
  };

  using ConnectedCallback = std::function<void()>;
  using DataCallback = std::function<void(abex::ByteBuffer& read_buf)>;
  using DisconnectedCallback =
      std::function<void(int err_no, std::string_view reason)>;

  TcpClient(Reactor& reactor, TcpClientConfig config);
  ~TcpClient();

  TcpClient(const TcpClient&) = delete;
  TcpClient& operator=(const TcpClient&) = delete;
  TcpClient(TcpClient&&) = delete;
  TcpClient& operator=(TcpClient&&) = delete;

  void set_on_connected(ConnectedCallback cb) { on_connected_ = std::move(cb); }
  void set_on_data(DataCallback cb) { on_data_ = std::move(cb); }
  void set_on_disconnected(DisconnectedCallback cb) {
    on_disconnected_ = std::move(cb);
  }

  /// Initiates an asynchronous connection (no-op if already connecting or
  /// connected). Enables auto-reconnect when configured.
  void connect();

  /// Explicitly closes any active or pending connection and cancels reconnect
  /// timers. Idempotent.
  void disconnect();

  /// Queues `data` for transmission. Returns `false` if currently
  /// `State::kDisconnected`.
  bool send(std::span<const std::byte> data);
  bool send(std::string_view data);

  [[nodiscard]] State state() const noexcept {
    return state_.load(std::memory_order_acquire);
  }
  [[nodiscard]] bool is_connected() const noexcept {
    return state() == State::kConnected;
  }
  [[nodiscard]] std::uint64_t reconnect_attempts() const noexcept {
    return reconnect_attempts_.load(std::memory_order_acquire);
  }
  [[nodiscard]] std::size_t pending_write_bytes() const noexcept {
    return pending_write_buf_.readable();
  }
  /// Returns the active underlying `TcpConnection` when connected, or nullptr.
  /// Must be accessed on the reactor thread.
  [[nodiscard]] const std::shared_ptr<TcpConnection>& connection() const noexcept {
    return conn_;
  }

 private:
  void teardown_on_reactor();
  void begin_connect();
  void on_connect_io(int fd, std::uint32_t events);
  void on_tcp_connected(int fd);
  void handle_connect_failure(int err_no, std::string_view reason);
  void schedule_reconnect();
  void cancel_timers();
  void cleanup_connecting_fd();

  Reactor& reactor_;
  TcpClientConfig config_;

  std::atomic<State> state_{State::kDisconnected};
  std::atomic<std::uint64_t> reconnect_attempts_{0};
  bool manual_disconnect_ = false;
  std::int64_t current_backoff_ms_ = 100;

  int connecting_fd_ = -1;
  Reactor::TimerId connect_timer_id_ = 0;
  Reactor::TimerId reconnect_timer_id_ = 0;

  std::shared_ptr<TcpConnection> conn_;
  abex::ByteBuffer pending_write_buf_;

  ConnectedCallback on_connected_;
  DataCallback on_data_;
  DisconnectedCallback on_disconnected_;

  /// Guard token allowing async callbacks/timers to detect destruction.
  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::net
