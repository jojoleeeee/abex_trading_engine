#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <llhttp.h>

#include "net/http_types.h"
#include "net/reactor.h"
#include "net/tcp_client.h"
#include "net/tls.h"
#include "net/ws_assembler.h"
#include "net/ws_peer.h"

namespace abex::net {

/// Configuration for `WsClient`.
struct WsClientConfig {
  /// Target WebSocket URL (`ws://...` or `wss://...`).
  std::string url;
  /// Optional explicit TLS context (auto-created for `wss://` if omitted).
  std::optional<TlsContext> tls_ctx;
  std::string tls_server_name;
  std::vector<HttpHeader> headers;
  std::size_t max_message_bytes = WsAssembler::kDefaultMaxMessageBytes;
  std::size_t max_handshake_bytes = 32 * 1024;
  std::int64_t connect_timeout_ms = 10000;
  std::int64_t ping_interval_ms = 15000;
  std::int64_t idle_timeout_ms = 45000;
  bool auto_reconnect = true;
  std::int64_t initial_backoff_ms = 100;
  std::int64_t max_backoff_ms = 5000;
  double backoff_multiplier = 2.0;
};

/// Non-blocking `ws://` / `wss://` WebSocket client built on `TcpClient`,
/// `llhttp` 101 Upgrade validation, OpenSSL `Sec-WebSocket-Accept` verification,
/// and `WsPeer`.
///
/// Contracts & Invariants:
/// - `on_open` fires only after TCP connect, optional TLS handshake, and HTTP
///   `101 Switching Protocols` + `Sec-WebSocket-Accept` validation succeed.
/// - Any trailing WebSocket bytes arriving in the same TCP segment as the HTTP
///   `101` response are immediately dispatched through `WsPeer`.
/// - When `auto_reconnect` is true and the connection closes due to peer close
///   (including `1013` Try Again Later), idle timeout, or transport failure,
///   `TcpClient` reconnects with exponential backoff and re-performs the WS
///   Upgrade handshake.
/// - Explicit `disconnect()` or `close()` suppresses further auto-reconnect
///   until `connect()` is invoked again.
/// - Thread-safety: Driven on `Reactor`'s thread. `connect()`, `disconnect()`,
///   `close()`, `send_text()`, `send_binary()`, and `send_ping()` safely
///   marshal via `Reactor::post()` when invoked from another thread.
class WsClient {
 public:
  enum class State {
    kDisconnected,
    kConnecting,
    kHandshaking,
    kOpen,
  };

  using OpenCallback = std::function<void()>;
  using MessageCallback =
      std::function<void(std::uint8_t opcode, std::string_view payload)>;
  using PongCallback = std::function<void(std::string_view payload)>;
  using CloseCallback =
      std::function<void(std::uint16_t code, std::string_view reason)>;
  using ErrorCallback = std::function<void(std::string_view error)>;

  WsClient(Reactor& reactor, WsClientConfig config);
  ~WsClient();

  WsClient(const WsClient&) = delete;
  WsClient& operator=(const WsClient&) = delete;
  WsClient(WsClient&&) = delete;
  WsClient& operator=(WsClient&&) = delete;

  void set_on_open(OpenCallback cb) { on_open_ = std::move(cb); }
  void set_on_message(MessageCallback cb) { on_message_ = std::move(cb); }
  void set_on_pong(PongCallback cb) { on_pong_ = std::move(cb); }
  void set_on_close(CloseCallback cb) { on_close_ = std::move(cb); }
  void set_on_error(ErrorCallback cb) { on_error_ = std::move(cb); }

  /// Initiates connection and WebSocket Upgrade handshake.
  void connect();

  /// Immediately tears down the connection and cancels auto-reconnect.
  void disconnect();

  /// Sends a WebSocket close frame (`code`, `reason`), suppresses reconnect,
  /// and tears down once flushed.
  void close(std::uint16_t code = 1000, std::string reason = {});

  /// Sends a text message when `State::kOpen`. Returns `false` if not open.
  bool send_text(std::string payload);
  bool send_binary(std::vector<std::byte> payload);
  bool send_ping(std::string payload = {});

  [[nodiscard]] State state() const noexcept {
    return state_.load(std::memory_order_acquire);
  }
  [[nodiscard]] bool is_open() const noexcept { return state() == State::kOpen; }
  [[nodiscard]] std::uint64_t reconnect_attempts() const noexcept {
    return tcp_client_ ? tcp_client_->reconnect_attempts() : 0;
  }

 private:
  void teardown_on_reactor();
  void on_tcp_connected();
  void on_handshake_data(abex::ByteBuffer& buf);
  void on_tcp_disconnected(int err_no, std::string_view reason);
  void fail_handshake(std::string_view reason);
  void init_handshake_parser();
  [[nodiscard]] bool validate_upgrade_response(std::string& err) const;

  static int cb_on_header_field(llhttp_t* p, const char* at, size_t len);
  static int cb_on_header_value(llhttp_t* p, const char* at, size_t len);
  static int cb_on_headers_complete(llhttp_t* p);

  Reactor& reactor_;
  WsClientConfig config_;
  std::string host_;
  std::uint16_t port_ = 0;
  std::string target_ = "/";
  bool use_tls_ = false;
  std::string config_error_;

  std::unique_ptr<TcpClient> tcp_client_;
  std::shared_ptr<WsPeer> peer_;
  std::atomic<State> state_{State::kDisconnected};
  bool manual_close_ = false;

  // Per-handshake state
  llhttp_t parser_{};
  llhttp_settings_t settings_{};
  std::string ws_key_;
  std::string expected_accept_;
  std::vector<HttpHeader> resp_headers_;
  std::string cur_header_field_;
  std::string cur_header_value_;
  bool cur_in_header_value_ = false;
  bool upgrade_headers_done_ = false;
  std::size_t handshake_bytes_seen_ = 0;
  bool peer_close_notified_ = false;

  OpenCallback on_open_;
  MessageCallback on_message_;
  PongCallback on_pong_;
  CloseCallback on_close_;
  ErrorCallback on_error_;

  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::net
