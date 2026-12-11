#pragma once

#include "common/containers/hash_map.h"
#include "common/errors/error_codes.h"
#include "common/logging/log.h"
#include "common/models/events.h"
#include "common/models/order.h"
#include "common/protocol/codec_registry.h"
#include "common/protocol/soupbintcp.h"
#include "net/reactor.h"
#include "net/tcp_connection.h"
#include "net/tcp_server.h"
#include "net/tls.h"
#include "order_entry/common/rate_limiter.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace abex::oe {

/// Canonical `WireEnvelope::msg_kind` tags exchanged between `abex_gw` and
/// Order Entry processes over 5-byte SoupBinTCP.
namespace msg_kind {

inline constexpr std::string_view kSendOrder = "send_order";
inline constexpr std::string_view kModifyOrder = "modify_order";
inline constexpr std::string_view kCancelOrder = "cancel_order";
inline constexpr std::string_view kQueryOpenOrders = "query_open_orders";
inline constexpr std::string_view kQueryOrderStatus = "query_order_status";

inline constexpr std::string_view kNormalizedEvent = "normalized_event";
inline constexpr std::string_view kTradeEvent = "trade_event";
inline constexpr std::string_view kVenueHealth = "venue_health";
inline constexpr std::string_view kErrorAck = "error_ack";

}  // namespace msg_kind

/// Glaze-serializable typed error acknowledgement emitted by OE processes.
/// Declared in named namespace `abex::oe` for glaze reflection.
struct OeErrorAck {
  std::string req_id;
  std::string client_order_id;
  abex::Venue venue{abex::Venue::BINANCE};
  abex::ErrorCode code{abex::ErrorCode::OK};
  std::string message;
  std::optional<std::string> venue_error_code;
  std::optional<std::int64_t> retry_after_ms;
};

/// Decoded inbound OE wire message bound to its originating session ID.
struct OeWireMessage {
  std::uint64_t session_id{0};
  std::string msg_kind;
  std::string req_id;
  std::string payload_json;
};

/// Configuration for `OeServer` and its underlying `OeSession` protocol handler.
///
/// Lifetime & Ownership:
/// - `shm_log` is an optional non-owning pointer; if provided, the caller must
///   ensure `*shm_log` outlives `OeServer` (and is used from the reactor thread
///   or targets a dedicated `shm_log_ring_index`).
struct OeServerConfig {
  std::string bind_host = "127.0.0.1";
  std::uint16_t port = 0;  // 0 binds an ephemeral port
  int backlog = 128;
  bool reuse_addr = true;
  bool tcp_nodelay = true;
  std::optional<abex::net::TlsContext> tls_ctx;

  /// When set, `LoginRequest::venue` must parse to `*expected_venue`, or `'L'`
  /// is rejected with `'J'` (`LoginReject`).
  std::optional<abex::Venue> expected_venue;
  std::string server_instance_id = "oe-1";

  /// Periodic server heartbeat interval (ms); 0 disables periodic `'H'` emission.
  std::int64_t heartbeat_interval_ms = 1000;
  /// Inactivity timeout (ms) after which sessions with no inbound bytes/frames
  /// are closed; 0 disables timeout eviction.
  std::int64_t heartbeat_timeout_ms = 3000;
  /// If true, an immediate `'H'` (`ServerHeartbeat`) is sent upon `'R'`.
  bool reply_to_client_heartbeat = true;

  std::size_t max_frame_payload_bytes = abex::protocol::kDefaultMaxPayloadBytes;

  abex::logging::ShmLogProducer* shm_log = nullptr;
  std::size_t shm_log_ring_index = 0;
};

/// Transport-agnostic SoupBinTCP session state machine used by `OeServer`.
///
/// Contracts & Invariants:
/// - Enforces strict login ordering: `'L'` (`LoginReq`) must succeed with `'A'`
///   (`LoginAccept`) before `'U'` (`UnsequencedData`) or `'S'` (`SequencedData`)
///   frames are accepted; unauthenticated data frames trigger protocol close.
/// - Validates `LoginRequest::proto_ver` via `CodecRegistry::get()` and optional
///   `expected_venue`; invalid requests emit `'J'` (`LoginReject`) and close.
/// - `'R'` (`ClientHeartbeat`) refreshes `last_rx_ms` and optionally emits `'H'`.
/// - `'O'` (`LogoutReq`) emits `'Z'` (`EndOfSession`) and closes cleanly.
/// - Outbound `'S'` (`SequencedData`) frames increment `outbound_seq` implicitly
///   by +1 per frame starting from `max(1, LoginRequest::next_expected_seq)`.
///
/// Thread-safety:
/// - Not thread-safe; confined to the owning `Reactor` loop (or deterministic
///   single-threaded unit test harness).
class OeSession {
 public:
  using SendBytesFn = std::function<void(std::span<const std::byte>)>;
  using CloseFn = std::function<void(std::string_view reason)>;
  using AuthenticatedCallback =
      std::function<void(std::uint64_t session_id,
                         const abex::protocol::LoginRequest& req)>;
  using CommandHandler =
      std::function<void(std::uint64_t session_id,
                         const abex::protocol::WireEnvelope& env)>;

  struct Hooks {
    SendBytesFn send_bytes;
    CloseFn close;
    AuthenticatedCallback on_authenticated;
    CommandHandler on_command;
    abex::logging::ShmLogProducer* shm_log = nullptr;
    std::size_t shm_log_ring_index = 0;
  };

  OeSession(std::uint64_t session_id,
            const abex::protocol::CodecRegistry& codecs,
            std::optional<abex::Venue> expected_venue,
            std::string server_instance_id,
            std::size_t max_frame_payload_bytes,
            bool reply_to_client_heartbeat,
            std::int64_t created_at_ms,
            Hooks hooks);

  /// Feeds raw inbound TCP bytes into `FrameDecoder` and dispatches complete
  /// SoupBinTCP frames. Updates `last_rx_ms` on every valid frame.
  void on_bytes(std::span<const std::uint8_t> data, std::int64_t now_ms);

  /// Periodic timer hook sending `'H'` when idle for `heartbeat_interval_ms`
  /// and closing the session when `heartbeat_timeout_ms` is exceeded.
  /// Returns `false` if the session was closed due to timeout.
  bool on_timer_tick(std::int64_t now_ms,
                     std::int64_t heartbeat_interval_ms,
                     std::int64_t heartbeat_timeout_ms);

  /// Encodes `WireEnvelope{msg_kind, req_id, payload_json}` using the
  /// negotiated `IProtocolCodec`, wraps it in SoupBinTCP `'S'`, and sends it.
  /// Returns `false` if unauthenticated, closed, or encoding fails.
  bool send_sequenced(std::string_view msg_kind,
                      std::string_view req_id,
                      std::string_view payload_json,
                      std::int64_t now_ms);

  /// Sends an empty `'H'` (`ServerHeartbeat`) frame if session is open.
  bool send_heartbeat(std::int64_t now_ms);

  /// Sends `'Z'` (`EndOfSession`) and closes the session cleanly.
  void close_gracefully(std::string_view reason);

  /// Marks the session closed without sending additional frames.
  void mark_closed() noexcept { closed_ = true; }

  [[nodiscard]] std::uint64_t session_id() const noexcept { return session_id_; }
  [[nodiscard]] bool is_authenticated() const noexcept { return authenticated_; }
  [[nodiscard]] bool is_closed() const noexcept { return closed_; }
  [[nodiscard]] std::uint16_t proto_ver() const noexcept { return proto_ver_; }
  [[nodiscard]] const abex::protocol::IProtocolCodec* codec() const noexcept {
    return codec_;
  }
  [[nodiscard]] const std::string& remote_venue() const noexcept {
    return remote_venue_;
  }
  [[nodiscard]] const std::string& remote_instance_id() const noexcept {
    return remote_instance_id_;
  }
  [[nodiscard]] std::uint64_t next_outbound_seq() const noexcept {
    return next_outbound_seq_;
  }
  [[nodiscard]] std::int64_t last_rx_ms() const noexcept { return last_rx_ms_; }
  [[nodiscard]] std::int64_t last_tx_ms() const noexcept { return last_tx_ms_; }

 private:
  void handle_frame(const abex::protocol::DecodedFrame& frame,
                    std::int64_t now_ms);
  void handle_login(std::string_view payload, std::int64_t now_ms);
  void handle_data_frame(const abex::protocol::DecodedFrame& frame);
  void send_login_reject(std::uint16_t proto_ver,
                         std::string_view venue,
                         std::string_view reason,
                         std::int64_t now_ms);
  void send_frame(abex::protocol::PacketType type,
                  std::string_view payload,
                  std::int64_t now_ms);
  void abort_protocol(std::string_view reason);
  void audit_log(abex::logging::LogLevel level, std::string_view msg) const noexcept;

  std::uint64_t session_id_{0};
  const abex::protocol::CodecRegistry& codecs_;
  std::optional<abex::Venue> expected_venue_;
  std::string server_instance_id_;
  bool reply_to_client_heartbeat_{true};
  Hooks hooks_;

  abex::protocol::FrameDecoder decoder_;
  bool authenticated_{false};
  bool closed_{false};
  std::uint16_t proto_ver_{0};
  const abex::protocol::IProtocolCodec* codec_{nullptr};
  std::string remote_venue_;
  std::string remote_instance_id_;
  std::uint64_t next_outbound_seq_{1};
  std::int64_t last_rx_ms_{0};
  std::int64_t last_tx_ms_{0};

  std::vector<std::uint8_t> tx_scratch_;
};

/// Minimalist 5-byte SoupBinTCP server for Order Entry processes (`abex_oe_*`)
/// built on `abex::net::TcpServer` and `abex::protocol::CodecRegistry`.
///
/// Contracts & Invariants:
/// - Runs on a single `abex::net::Reactor` thread (`DESIGN_API.md` Section 2.2).
///   `start()`, `stop()`, `send_*()`, and `broadcast_*()` must be invoked on the
///   reactor thread (or `start()` before `Reactor::run()`).
/// - Registers default codecs (`JsonCodecV1`) automatically in its
///   `CodecRegistry`; additional protocol versions may be registered via
///   `codec_registry()` before `start()`.
/// - Maintains periodic reactor timers to emit `'H'` (`ServerHeartbeat`) and
///   evict dead/unresponsive gateway clients exceeding `heartbeat_timeout_ms`.
/// - Automatically cleans up session entries when underlying TCP connections close.
/// - Destructor calls `stop()` and cancels any active reactor timer.
class OeServer {
 public:
  using AuthenticatedCallback = OeSession::AuthenticatedCallback;
  using CommandHandler = OeSession::CommandHandler;
  using SessionClosedCallback =
      std::function<void(std::uint64_t session_id, std::string_view reason)>;

  OeServer(abex::net::Reactor& reactor,
           OeServerConfig config,
           ClockFn clock = {});
  ~OeServer();

  OeServer(const OeServer&) = delete;
  OeServer& operator=(const OeServer&) = delete;
  OeServer(OeServer&&) = delete;
  OeServer& operator=(OeServer&&) = delete;

  void set_on_session_authenticated(AuthenticatedCallback cb) {
    on_authenticated_ = std::move(cb);
  }
  void set_command_handler(CommandHandler cb) {
    on_command_ = std::move(cb);
  }
  void set_on_session_closed(SessionClosedCallback cb) {
    on_session_closed_ = std::move(cb);
  }

  /// Accesses the internal `CodecRegistry` (pre-populated with `JsonCodecV1`)
  /// so callers can register custom codecs prior to `start()`.
  [[nodiscard]] abex::protocol::CodecRegistry& codec_registry() noexcept {
    return codecs_;
  }
  [[nodiscard]] const abex::protocol::CodecRegistry& codec_registry() const noexcept {
    return codecs_;
  }

  /// Starts the underlying `TcpServer` and periodic heartbeat/timeout timer.
  bool start(std::string* err = nullptr);

  /// Stops accepting new connections, closes active sessions, and cancels the
  /// heartbeat timer. Idempotent.
  void stop();

  /// Sends a sequenced `'S'` (`WireEnvelope`) message to `session_id`.
  /// Returns `false` if `session_id` is unknown, unauthenticated, or encoding fails.
  bool send_sequenced(std::uint64_t session_id,
                      std::string_view msg_kind,
                      std::string_view req_id,
                      std::string_view payload_json);

  /// Broadcasts a sequenced `'S'` (`WireEnvelope`) message to all authenticated
  /// sessions. Returns the number of sessions successfully written to.
  std::size_t broadcast_sequenced(std::string_view msg_kind,
                                  std::string_view req_id,
                                  std::string_view payload_json);

  // Typed glaze-serialized outbound helpers.
  bool send_event(std::uint64_t session_id,
                  std::string_view req_id,
                  const abex::NormalizedEvent& ev);
  std::size_t broadcast_event(std::string_view req_id,
                              const abex::NormalizedEvent& ev);

  bool send_trade(std::uint64_t session_id,
                  std::string_view req_id,
                  const abex::TradeEvent& trade);
  std::size_t broadcast_trade(std::string_view req_id,
                              const abex::TradeEvent& trade);

  bool send_health(std::uint64_t session_id,
                   std::string_view req_id,
                   const abex::VenueHealthSnapshot& health);
  std::size_t broadcast_health(std::string_view req_id,
                               const abex::VenueHealthSnapshot& health);

  bool send_error_ack(std::uint64_t session_id,
                      std::string_view req_id,
                      const OeErrorAck& ack);

  [[nodiscard]] bool is_running() const noexcept { return running_; }
  [[nodiscard]] std::uint16_t port() const noexcept { return tcp_server_.port(); }
  [[nodiscard]] std::size_t active_session_count() const noexcept {
    return sessions_.size();
  }
  [[nodiscard]] std::size_t authenticated_session_count() const noexcept;
  [[nodiscard]] const OeSession* find_session(std::uint64_t session_id) const noexcept;

 private:
  struct SessionEntry {
    std::shared_ptr<abex::net::TcpConnection> conn;
    std::shared_ptr<OeSession> session;
  };

  void stop_impl(bool destroying);
  void stop_on_reactor(bool destroying);
  void on_accept(const std::shared_ptr<abex::net::TcpConnection>& conn);
  void schedule_heartbeat_timer();
  void on_heartbeat_timer();
  void remove_session(std::uint64_t session_id, std::string_view reason);
  std::int64_t now_ms() const;

  abex::net::Reactor& reactor_;
  OeServerConfig config_;
  ClockFn clock_;
  abex::protocol::CodecRegistry codecs_;
  abex::net::TcpServer tcp_server_;

  AuthenticatedCallback on_authenticated_;
  CommandHandler on_command_;
  SessionClosedCallback on_session_closed_;

  bool running_{false};
  std::uint64_t next_session_id_{1};
  abex::net::Reactor::TimerId hb_timer_id_{0};
  abex::HashMap<std::uint64_t, SessionEntry> sessions_;
  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::oe
