#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>

#include <wslay/wslay.h>

#include "common/buffer/byte_buffer.h"
#include "net/reactor.h"
#include "net/tcp_connection.h"
#include "net/ws_assembler.h"

namespace abex::net {

/// Generates a random 16-byte Base64-encoded `Sec-WebSocket-Key` (24 chars).
[[nodiscard]] std::string generate_websocket_key();

/// Computes RFC 6455 `Sec-WebSocket-Accept` = Base64(SHA-1(key + GUID)).
[[nodiscard]] std::string compute_websocket_accept(std::string_view key);

/// Validates that `key` is valid Base64 decoding to exactly 16 bytes.
[[nodiscard]] bool is_valid_websocket_key(std::string_view key);

/// Role of a `WsPeer` session (determines client-side masking via `wslay`).
enum class WsRole {
  kClient,
  kServer,
};

/// Configuration for `WsPeer`.
struct WsPeerConfig {
  WsRole role = WsRole::kServer;
  std::size_t max_message_bytes = WsAssembler::kDefaultMaxMessageBytes;
  std::int64_t ping_interval_ms = 0;  // 0 disables periodic ping
  std::int64_t idle_timeout_ms = 0;   // 0 disables idle watchdog
};

/// Shared `wslay` (`no_buffering`) WebSocket data-plane session over a
/// `TcpConnection`.
///
/// Contracts & Invariants:
/// - Always managed via `std::shared_ptr<WsPeer>` created via `WsPeer::create()`.
/// - Configures `wslay_event_config_set_no_buffering(ctx_, 1)` and uses
///   `WsAssembler` to reassemble fragmented data messages with zero steady-state
///   allocations and cumulative `max_message_bytes` enforcement (`1009` close).
/// - Automatically replies to `PING` frames with `PONG` (handled by `wslay`)
///   and records inbound activity timestamps for `idle_timeout_ms`.
/// - Captures raw close frame status codes directly from frame callbacks so
///   modern RFC 6455 / IANA codes such as `1012` and `1013` are reported
///   accurately even if `wslay`'s built-in close-code check rejects >1011.
/// - Thread-safety: Single-threaded on `Reactor`'s thread. `close()` should be
///   invoked on `Reactor`'s thread (callers like `WsClient`/`WsServerSession`
///   marshal cross-thread calls via `Reactor::post()`).
class WsPeer : public std::enable_shared_from_this<WsPeer> {
 public:
  using MessageCallback =
      std::function<void(std::uint8_t opcode, std::string_view payload)>;
  using PongCallback = std::function<void(std::string_view payload)>;
  using CloseCallback =
      std::function<void(std::uint16_t code, std::string_view reason)>;
  using WriteCompleteCallback = std::function<void()>;

  [[nodiscard]] static std::shared_ptr<WsPeer> create(
      Reactor& reactor, std::shared_ptr<TcpConnection> conn,
      WsPeerConfig config);

  ~WsPeer();

  WsPeer(const WsPeer&) = delete;
  WsPeer& operator=(const WsPeer&) = delete;
  WsPeer(WsPeer&&) = delete;
  WsPeer& operator=(WsPeer&&) = delete;

  /// Attaches callbacks to the underlying `TcpConnection`, starts watchdog
  /// timers, and processes any trailing WebSocket bytes already buffered in
  /// `conn->read_buffer()`.
  void start();

  /// Queues and flushes a UTF-8 text WebSocket frame (`WSLAY_TEXT_FRAME`).
  bool send_text(std::string_view payload);

  /// Queues and flushes a binary WebSocket frame (`WSLAY_BINARY_FRAME`).
  bool send_binary(std::span<const std::byte> payload);

  /// Queues and flushes a `PING` control frame.
  bool send_ping(std::string_view payload = {});

  /// Initiates a WebSocket close handshake with `code` and optional UTF-8
  /// `reason` (truncated to RFC 6455 max 123 bytes if longer). Idempotent.
  void close(std::uint16_t code = 1000, std::string_view reason = {});

  /// Immediately aborts the underlying connection without waiting for close
  /// handshake flush.
  void abort();

  void set_on_message(MessageCallback cb) { on_message_ = std::move(cb); }
  void set_on_pong(PongCallback cb) { on_pong_ = std::move(cb); }
  void set_on_close(CloseCallback cb) { on_close_ = std::move(cb); }
  void set_on_tcp_write_complete(WriteCompleteCallback cb) {
    on_tcp_write_complete_ = std::move(cb);
  }

  [[nodiscard]] bool is_open() const noexcept {
    return open_ && conn_ && conn_->is_open();
  }
  [[nodiscard]] std::size_t tcp_write_buffer_size() const noexcept {
    return conn_ ? conn_->write_buffer_size() : 0;
  }

 private:
  WsPeer(Reactor& reactor, std::shared_ptr<TcpConnection> conn,
         WsPeerConfig config);

  void on_tcp_data(abex::ByteBuffer& buf);
  void on_tcp_close(int err_no, std::string_view reason);
  void flush_outbound();
  void schedule_ping_timer();
  void schedule_idle_timer();
  void cancel_timers();
  void finish_close(std::uint16_t code, std::string_view reason);

  static ssize_t cb_recv(wslay_event_context_ptr ctx, uint8_t* buf, size_t len,
                         int flags, void* user_data);
  static ssize_t cb_send(wslay_event_context_ptr ctx, const uint8_t* data,
                         size_t len, int flags, void* user_data);
  static int cb_genmask(wslay_event_context_ptr ctx, uint8_t* buf, size_t len,
                        void* user_data);
  static void cb_on_frame_recv_start(
      wslay_event_context_ptr ctx,
      const struct wslay_event_on_frame_recv_start_arg* arg, void* user_data);
  static void cb_on_frame_recv_chunk(
      wslay_event_context_ptr ctx,
      const struct wslay_event_on_frame_recv_chunk_arg* arg, void* user_data);
  static void cb_on_frame_recv_end(wslay_event_context_ptr ctx,
                                   void* user_data);
  static void cb_on_msg_recv(wslay_event_context_ptr ctx,
                             const struct wslay_event_on_msg_recv_arg* arg,
                             void* user_data);

  Reactor& reactor_;
  std::shared_ptr<TcpConnection> conn_;
  WsPeerConfig config_;
  wslay_event_context_ptr ctx_ = nullptr;
  WsAssembler assembler_;

  abex::ByteBuffer* active_rx_buf_ = nullptr;
  abex::ByteBuffer staging_tx_buf_{4096};

  bool started_ = false;
  bool open_ = true;
  bool close_initiated_ = false;
  bool close_notified_ = false;
  bool overflow_triggered_ = false;

  // Capture raw close code/reason from frame callbacks so 1012/1013/1014 are
  // preserved accurately.
  bool in_rx_close_frame_ = false;
  std::string rx_close_buf_;
  bool has_rx_close_ = false;
  std::uint16_t rx_close_code_ = 1006;
  std::string rx_close_reason_;

  std::uint16_t local_close_code_ = 1000;
  std::string local_close_reason_;

  std::int64_t last_rx_ns_ = 0;
  Reactor::TimerId ping_timer_id_ = 0;
  Reactor::TimerId idle_timer_id_ = 0;
  Reactor::TimerId close_drain_timer_id_ = 0;

  MessageCallback on_message_;
  PongCallback on_pong_;
  CloseCallback on_close_;
  WriteCompleteCallback on_tcp_write_complete_;
};

}  // namespace abex::net
