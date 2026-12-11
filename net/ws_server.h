#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/buffer/bounded_ring.h"
#include "common/containers/hash_map.h"
#include "net/http_types.h"
#include "net/reactor.h"
#include "net/tcp_server.h"
#include "net/tls.h"
#include "net/ws_assembler.h"
#include "net/ws_peer.h"

namespace abex::net {

/// Parsed HTTP Upgrade request details delivered when a WebSocket client
/// completes handshake validation.
struct WsUpgradeRequest {
  std::string target;
  std::string path;
  std::string query;
  std::vector<std::pair<std::string, std::string>> query_params;
  std::vector<HttpHeader> headers;

  [[nodiscard]] std::optional<std::string_view> header(
      std::string_view name) const noexcept {
    return find_header_ci(headers, name);
  }

  [[nodiscard]] std::optional<std::string_view> query_param(
      std::string_view key) const noexcept {
    for (const auto& [k, v] : query_params) {
      if (k == key) {
        return std::string_view(v);
      }
    }
    return std::nullopt;
  }
};

/// Configuration for `WsServer`.
struct WsServerConfig {
  std::string bind_host = "127.0.0.1";
  std::uint16_t port = 0;  // 0 requests an ephemeral OS-assigned port
  int backlog = 128;
  bool reuse_addr = true;
  bool tcp_nodelay = true;
  std::optional<TlsContext> tls_ctx;
  std::string allowed_path;  // Empty accepts any path; non-empty returns 404 on mismatch
  std::size_t max_head_bytes = 32 * 1024;
  std::size_t max_message_bytes = WsAssembler::kDefaultMaxMessageBytes;
  /// Per-session bounded outbound ring capacity (`OverflowPolicy::Reject`).
  /// When full, oldest messages are NEVER dropped; the slow client is closed
  /// immediately with WebSocket close code 1013 ("Try Again Later").
  std::size_t max_outbound_queue = 1024;
  /// TCP write buffer high-water mark in bytes. While `TcpConnection` write
  /// buffer >= this limit, draining from `BoundedRing` pauses until
  /// `on_write_complete` so slow consumers backpressure cleanly into the ring.
  std::size_t tcp_write_high_water_bytes = 64 * 1024;
  std::int64_t ping_interval_ms = 0;
  std::int64_t idle_timeout_ms = 0;
  std::size_t max_conns = 1024;
};

class WsServer;

/// Connected WebSocket client session owned/tracked by `WsServer` with no-drop
/// bounded outbound backpressure (`abex::BoundedRing<std::string>`).
///
/// Contracts & Invariants:
/// - Outbound text frames pass through `outbound_ring_` (`BoundedRing<std::string>`
///   with `OverflowPolicy::Reject`).
/// - If `outbound_ring_.try_push()` fails because the queue is full:
///   - NEVER drops the oldest queued message.
///   - Increments `overflow_count_` (and server `total_overflow_count()`).
///   - Immediately closes the slow client with WS close code `1013`
///     ("Try Again Later").
/// - Thread-safety: `send_text()`, `send_ping()`, and `close()` safely marshal
///   via `Reactor::post()` when called from a non-reactor thread.
class WsServerSession : public std::enable_shared_from_this<WsServerSession> {
 public:
  using SessionId = std::uint64_t;

  ~WsServerSession();

  WsServerSession(const WsServerSession&) = delete;
  WsServerSession& operator=(const WsServerSession&) = delete;
  WsServerSession(WsServerSession&&) = delete;
  WsServerSession& operator=(WsServerSession&&) = delete;

  /// Enqueues `msg` into the session's `BoundedRing<std::string>`.
  /// Returns `false` if the session is closed/closing or if the ring overflowed
  /// (which immediately closes the session with WS code `1013`).
  bool send_text(std::string msg);

  /// Sends a `PING` frame to the client.
  bool send_ping(std::string payload = {});

  /// Initiates WebSocket close handshake with `code` and `reason`.
  void close(std::uint16_t code = 1000, std::string reason = {});

  [[nodiscard]] SessionId id() const noexcept { return id_; }
  [[nodiscard]] const WsUpgradeRequest& upgrade_request() const noexcept {
    return upgrade_req_;
  }
  [[nodiscard]] std::size_t outbound_queue_size() const noexcept {
    return outbound_ring_.size();
  }
  [[nodiscard]] std::size_t outbound_queue_capacity() const noexcept {
    return outbound_ring_.capacity();
  }
  [[nodiscard]] std::uint64_t overflow_count() const noexcept {
    return overflow_count_.load(std::memory_order_acquire);
  }
  [[nodiscard]] bool is_open() const noexcept {
    return open_.load(std::memory_order_acquire);
  }

 private:
  friend class WsServer;

  WsServerSession(Reactor& reactor, SessionId id,
                  std::shared_ptr<WsPeer> peer, WsUpgradeRequest upgrade_req,
                  std::size_t max_outbound_queue,
                  std::size_t tcp_write_high_water_bytes,
                  std::function<void()> on_overflow_cb);

  void enqueue_text_on_reactor(std::string msg);
  void schedule_drain();
  void drain_outbound();
  void trigger_backpressure_close();

  Reactor& reactor_;
  SessionId id_ = 0;
  std::shared_ptr<WsPeer> peer_;
  WsUpgradeRequest upgrade_req_;
  abex::BoundedRing<std::string> outbound_ring_;
  std::size_t tcp_write_high_water_bytes_ = 64 * 1024;
  std::function<void()> on_overflow_cb_;

  std::atomic<bool> open_{true};
  bool closing_ = false;
  bool drain_scheduled_ = false;
  std::atomic<std::uint64_t> overflow_count_{0};
};

/// Non-blocking `ws://` / `wss://` WebSocket server built on `TcpServer`,
/// `llhttp` Upgrade validation, and `WsPeer` with per-client `BoundedRing`
/// backpressure (`1013` slow-consumer eviction).
///
/// Contracts & Invariants:
/// - Validates RFC 6455 §4.2.1 Upgrade requests via `llhttp`:
///   - Must be `GET`, HTTP >= 1.1, `Upgrade: websocket`, `Connection: Upgrade`,
///     `Sec-WebSocket-Version: 13`, and valid 16-byte Base64 `Sec-WebSocket-Key`.
///   - Wrong `Sec-WebSocket-Version` responds `426 Upgrade Required` with
///     `Sec-WebSocket-Version: 13`.
///   - Other malformed upgrade requests respond `400 Bad Request`.
///   - Path mismatch (when `allowed_path` is non-empty) responds `404 Not Found`.
///   - Over `max_conns` responds `503 Service Unavailable`.
/// - Thread-safety: `start()`, `stop()`, and callback setters must be used
///   before `Reactor::run()` or on the reactor thread. `send_text()` and
///   `broadcast_text()` are safe from any thread.
class WsServer {
 public:
  using ConnectCallback =
      std::function<void(const std::shared_ptr<WsServerSession>&,
                         const WsUpgradeRequest&)>;
  using MessageCallback =
      std::function<void(const std::shared_ptr<WsServerSession>&,
                         std::uint8_t opcode, std::string_view payload)>;
  using DisconnectCallback =
      std::function<void(const std::shared_ptr<WsServerSession>&,
                         std::uint16_t code, std::string_view reason)>;
  using BackpressureCallback =
      std::function<void(const std::shared_ptr<WsServerSession>&)>;

  WsServer(Reactor& reactor, WsServerConfig config);
  ~WsServer();

  WsServer(const WsServer&) = delete;
  WsServer& operator=(const WsServer&) = delete;
  WsServer(WsServer&&) = delete;
  WsServer& operator=(WsServer&&) = delete;

  void set_on_connect(ConnectCallback cb) { on_connect_ = std::move(cb); }
  void set_on_message(MessageCallback cb) { on_message_ = std::move(cb); }
  void set_on_disconnect(DisconnectCallback cb) {
    on_disconnect_ = std::move(cb);
  }
  void set_on_backpressure_close(BackpressureCallback cb) {
    on_backpressure_close_ = std::move(cb);
  }

  bool start(std::string* err = nullptr);
  void stop();

  /// Sends `msg` to the session identified by `id`. Safe from any thread.
  bool send_text(WsServerSession::SessionId id, std::string msg);

  /// Broadcasts `msg` to all currently open sessions. Safe from any thread.
  void broadcast_text(std::string msg);

  [[nodiscard]] bool is_running() const noexcept {
    return tcp_server_.is_running();
  }
  [[nodiscard]] std::uint16_t port() const noexcept { return tcp_server_.port(); }
  [[nodiscard]] std::size_t session_count() const noexcept {
    return sessions_.size();
  }
  [[nodiscard]] std::uint64_t total_overflow_count() const noexcept {
    return total_overflow_count_.load(std::memory_order_acquire);
  }

 private:
  class HandshakeState;

  void stop_impl(bool destroying);
  void stop_on_reactor(bool destroying);
  void on_accept(std::shared_ptr<TcpConnection> conn);
  void promote_to_ws(const std::shared_ptr<TcpConnection>& conn,
                     WsUpgradeRequest upgrade_req);

  Reactor& reactor_;
  WsServerConfig config_;
  TcpServer tcp_server_;

  abex::HashMap<int, std::shared_ptr<HandshakeState>> handshakes_;
  abex::HashMap<WsServerSession::SessionId, std::shared_ptr<WsServerSession>>
      sessions_;
  WsServerSession::SessionId next_session_id_ = 1;
  std::atomic<std::uint64_t> total_overflow_count_{0};

  ConnectCallback on_connect_;
  MessageCallback on_message_;
  DisconnectCallback on_disconnect_;
  BackpressureCallback on_backpressure_close_;

  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::net
