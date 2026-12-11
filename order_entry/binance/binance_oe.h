#pragma once

// Stateless Binance Spot Demo Order Entry adapter (DESIGN_API.md Sections 4.3,
// 5.2, 7.2, 8.2, 12.1).
//
// Architecture & Wire Contracts:
// - Runs on a single `abex::net::Reactor` thread (`DESIGN_API.md` Section 2.2).
// - Single Authenticated WebSocket Socket (`wss://demo-ws-api.binance.com/ws-api/v3`):
//   - Never targets `testnet.binance.vision`.
//   - On WS open, executes a strict 3-step initialization handshake on the same
//     socket (no `listenKey` or separate user-data WS connection):
//     1. `time`: computes `ClockOffset` (`serverTime - local_mid_ms`), also
//        refreshed periodically every `clock_sync_interval_ms` and immediately
//        upon `-1021` (`INVALID_TIMESTAMP`).
//     2. `session.logon`: authenticates using Ed25519 signature over the
//        alphabetically sorted query string `apiKey=...&timestamp=...` via
//        `abex::crypto::sign_binance_ws_params`, expecting `status == 200` and
//        `authorizedSince > 0`.
//     3. `userDataStream.subscribe`: subscribes to real-time `executionReport`
//        pushes on the exact same authenticated socket, then marks
//        `exchange_ws_connected = true`, `authenticated = true`, `ready = true`
//        and emits `VenueHealthSnapshot`.
// - Rate Limiting (`BinanceRateLimiter`):
//   - Parses `rateLimits` from EVERY WS API response (both `200` and errors)
//     and synchronizes into `BinanceRateLimiter::sync_from_entries()`.
//   - Acquires quota prior to sending `order.place` (`NEW_ORDER`),
//     `order.amend.keepPriority` (`MODIFY_ORDER`, weight 4), `order.cancel`
//     (`CANCEL_ORDER`, retaining emergency cancel headroom up to 98% while
//     `NEW_ORDER`/`MODIFY_ORDER`/`QUERY` pace at 85%), and
//     `openOrders.status` / `order.status` (`QUERY`).
//   - On HTTP/WS `429`, `418`, or `-1015`, triggers
//     `rate_limiter_.on_exchange_rate_limit()` and emits `RATE_LIMIT_EXCEEDED`.
// - Order Operations over WS API v3 (NO `order.cancelReplace`):
//   - `send_order` (`order.place`): validates `symbol`, positive `quantity`,
//     positive `price` (for `LIMIT`), enforces Binance's 36-char client ID
//     regex `^[a-zA-Z0-9-_]{1,36}$` (`make_binance_client_order_id()`), sends
//     fixed-point decimal strings (`newOrderRespType = "FULL"`), emits
//     `NormalizedEvent` (`EXCHANGE_ACK`) and any immediate `TradeEvent`s in
//     `result.fills`.
//   - `modify_order` (`DG-1` atomic `order.amend.keepPriority` ONLY):
//     - Enforces Binance-specific invariants strictly inside `BinanceOe` prior
//       to wire transmission: rejects price changes (`new_price` present and
//       differs from `current_price`, or `current_price` unknown) and
//       non-decreasing quantities (`!new_quantity.has_value()` or
//       `new_quantity >= current_quantity`) immediately with
//       `ErrorCode::VALIDATION_ERROR`.
//     - Sends `order.amend.keepPriority` with `orderId` (or `origClientOrderId`
//       fallback), `newQty`, and optional `newClientOrderId`.
//     - Normalizes both `result.amendedOrder.{...}` and direct `result.{...}`
//       response schemas, keeping `exchange_order_id` invariant and
//       `replaced_exchange_order_id` empty, with `ModifyOutcome::FULL_SUCCESS`.
//   - `cancel_order` (`order.cancel`): uses `orderId` when `exchange_order_id`
//     is numeric/non-empty, or `origClientOrderId` fallback for `NEW` orders.
//   - `query_open_orders` (`openOrders.status`): normalizes returned orders
//     (`EventSource::RECONCILE`) and emits ONE `WireEnvelope` with
//     `msg_kind = abex::oe::msg_kind::kQueryOpenOrders` and payload
//     `{"orders": [...]}` (`OpenOrdersPayload`) matching `OeRouter` contracts.
//   - `query_order_status` (`order.status`): normalizes single order with
//     `EventSource::RECONCILE`, or emits `ORDER_NOT_FOUND` on `-2013`/`-2011`.
// - User Data Stream (`executionReport`) & `C` vs `c` Rule:
//   - Supports both `{"subscriptionId": ..., "event": {"e": "executionReport", ...}}`
//     and raw `{"e": "executionReport", ...}`.
//   - On `x == "CANCELED"` / `"REPLACED"` or `X == "CANCELED"` / `"EXPIRED"`,
//     Binance places the cancel/amend request ID in `c` and the original
//     order ID in `C`. `BinanceOe` resolves `venue_cid = !C.empty() ? C : c` so
//     OMS lookup matches both `exchange_order_id` and original `venue_cid`.
//   - Emits `TradeEvent` (`msg_kind::kTradeEvent`) when `x == "TRADE"` and `t >= 0`.
// - Authoritative `exec_key` (`DESIGN_API.md` Section 5.2):
//   - Constructed strictly from exchange-authoritative fields:
//     `"binance:exec:" + orderId + ":" + execType + ":" + orderStatus + ":" +
//      tradeId + ":" + cumFilledQty + ":" + orderQty + ":" + transactTimeMs`
//     and hashed to a guaranteed-nonzero 64-bit FNV-1a integer (`exec_key`).
//   - Never depends on local wall clocks or transport envelope IDs.
//
// Thread-safety & Lifetime:
// - `BinanceOe` is not thread-safe and must be driven on the owning `Reactor`
//   thread (`start()`, `stop()`, `handle_command()`).
// - If `oe_server` or `shm_log` pointers are supplied, they must outlive
//   `BinanceOe`.

#include "common/crypto/ed25519.h"
#include "common/decimal/fixed_decimal.h"
#include "common/errors/error_codes.h"
#include "common/logging/log.h"
#include "common/models/commands.h"
#include "common/models/events.h"
#include "common/models/order.h"
#include "common/time/clock.h"
#include "net/reactor.h"
#include "net/tls.h"
#include "net/ws_client.h"
#include "order_entry/common/oe_server.h"
#include "order_entry/common/rate_limiter.h"

#include <glaze/glaze.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace abex::oe::binance {

/// Canonical Binance Spot Demo WS API v3 endpoint (never testnet.binance.vision).
inline constexpr std::string_view kDefaultBinanceDemoWsUrl =
    "wss://demo-ws-api.binance.com/ws-api/v3";

/// Canonical Binance Spot Demo REST base URL.
inline constexpr std::string_view kDefaultBinanceDemoRestUrl =
    "https://demo-api.binance.com";

/// Maximum clientOrderId length accepted by Binance Spot (`^[a-zA-Z0-9-_]{1,36}$`).
inline constexpr std::size_t kMaxBinanceClientOrderIdLen = 36;

/// Glaze-serializable `openOrders.status` snapshot wrapper matching
/// `abex::router::OpenOrdersPayload` (`{"orders": [...]}`).
/// Declared in named namespace `abex::oe::binance` for external linkage.
struct OpenOrdersPayload {
  std::vector<abex::NormalizedEvent> orders;
};

/// Glaze-deserializable Binance WS API error object.
struct BinanceRpcError {
  int code{0};
  std::string msg;
  std::optional<glz::raw_json> data;
};

/// Configuration for `BinanceOe`.
struct BinanceOeConfig {
  std::string rest_url{kDefaultBinanceDemoRestUrl};
  std::string ws_url{kDefaultBinanceDemoWsUrl};
  std::string api_key;
  std::string private_key;
  std::uint64_t instance_id = 1;

  /// Optional explicit TLS context (system CAs are auto-created for `wss://`
  /// when omitted).
  std::optional<abex::net::TlsContext> tls_ctx;

  BinanceRateLimiterConfig rate_limiter_config{};
  std::int64_t request_timeout_ms = 10000;
  std::int64_t recv_window_ms = 5000;
  std::int64_t clock_sync_interval_ms = 60000;

  /// When false (default), `session.logon` signs `apiKey`+`timestamp` and
  /// subsequent `TRADE`/`USER_DATA` requests on the authenticated session send
  /// `timestamp` + optional `recvWindow`. When true, every request also
  /// attaches `apiKey` and Ed25519 `signature`.
  bool sign_every_request = false;

  abex::logging::ShmLogProducer* shm_log = nullptr;
  std::size_t shm_log_ring_index = 0;

  /// Optional monotonic steady-clock override (ms) for deterministic testing.
  ClockFn clock;
  /// Optional wall-clock override (ms) for deterministic testing.
  std::function<std::int64_t()> wall_clock_ms;
};

// =============================================================================
// Pure Codec, Normalization & Error-Mapping Functions (Socket-Free)
// =============================================================================

/// Loads an Ed25519 signing key from a PEM string, PEM file path, 64-char hex
/// 32-byte seed, or Base64/Base64url-encoded 32-byte seed / 64-byte secret key /
/// PKCS#8 DER payload. Returns `std::nullopt` and populates `err` on failure.
[[nodiscard]] std::optional<abex::crypto::Ed25519Key> load_binance_signing_key(
    std::string_view private_key_spec, std::string* err = nullptr);

/// Returns true iff `cid` is non-empty, `<= 36` bytes, and matches
/// `^[a-zA-Z0-9-_]{1,36}$`.
[[nodiscard]] bool is_valid_binance_client_order_id(
    std::string_view cid) noexcept;

/// Returns `candidate` unchanged if it already satisfies
/// `is_valid_binance_client_order_id(candidate)` (and `revision == 0`);
/// otherwise generates a deterministic `<= 36` char identifier matching
/// `^[a-zA-Z0-9-_]{1,36}$`.
[[nodiscard]] std::string make_binance_client_order_id(
    std::string_view candidate, std::uint64_t revision = 0);

/// Maps Binance HTTP/WS status and native error code to unified `abex::ErrorCode`:
/// - HTTP `429`, `418`, or `-1015` -> `RATE_LIMIT_EXCEEDED`
/// - `-1002`, `-2014`, `-2015` -> `VENUE_NOT_READY`
/// - `-2011`, `-2013` -> `ORDER_NOT_FOUND`
/// - `-1100`, `-1102` -> `VALIDATION_ERROR`
/// - `-2010`, `-1013`, `-1121`, `-1021`, `-1022`, and others -> `EXCHANGE_REJECTED`
[[nodiscard]] abex::ErrorCode map_binance_error(int ws_status,
                                                int native_code,
                                                std::string_view message = {});

/// Maps Binance `orderStatus` (`NEW`, `PARTIALLY_FILLED`, `FILLED`, `CANCELED`,
/// `CANCELLED`, `PENDING_CANCEL`, `REJECTED`, `EXPIRED`, `EXPIRED_IN_MATCH`)
/// plus cumulative filled quantity into `abex::OrderStatus`.
[[nodiscard]] std::optional<abex::OrderStatus> map_binance_order_status(
    std::string_view binance_status, abex::Decimal cum_filled_qty);

/// Parses a Binance JSON numeric or string decimal token into canonical
/// `abex::Decimal` (normalizing scientific notation if encountered).
[[nodiscard]] std::optional<abex::Decimal> parse_binance_decimal_token(
    std::string_view raw_json_token);

/// Constructs the deterministic canonical `exec_key_str` from authoritative
/// Binance fields:
/// `"binance:exec:{order_id}:{exec_type}:{order_status}:{trade_id}:{cum_filled_qty}:{order_qty}:{transact_time_ms}"`.
[[nodiscard]] std::string compute_binance_exec_key_str(
    std::int64_t order_id,
    std::string_view exec_type,
    std::string_view order_status,
    std::int64_t trade_id,
    std::string_view cum_filled_qty,
    std::string_view order_qty,
    std::int64_t transact_time_ms);

/// Computes a deterministic, guaranteed-nonzero 64-bit FNV-1a hash of `key_str`.
[[nodiscard]] std::uint64_t hash_exec_key_64(std::string_view key_str) noexcept;

/// Builds Binance WS API v3 `time` JSON request.
[[nodiscard]] std::string build_binance_time_request_json(
    std::string_view rpc_id);

/// Builds Binance WS API v3 `session.logon` JSON request signed with Ed25519
/// over sorted `apiKey` and `timestamp` parameters.
[[nodiscard]] std::string build_binance_session_logon_json(
    std::string_view rpc_id,
    std::string_view api_key,
    const abex::crypto::Ed25519Key& key,
    std::int64_t timestamp_ms);

/// Builds Binance WS API v3 `userDataStream.subscribe` JSON request.
[[nodiscard]] std::string build_binance_user_data_subscribe_json(
    std::string_view rpc_id);

/// Encodes `SendOrderCmd` into a Binance WS API v3 `order.place` JSON request.
[[nodiscard]] bool encode_send_order_ws(
    std::string_view rpc_id,
    const abex::SendOrderCmd& cmd,
    std::int64_t timestamp_ms,
    std::int64_t recv_window_ms,
    std::string& json_out,
    std::string& effective_venue_cid_out,
    std::string* err = nullptr,
    const abex::crypto::Ed25519Key* sign_key = nullptr,
    std::string_view api_key = {});

/// Encodes `ModifyOrderCmd` into a Binance WS API v3
/// `order.amend.keepPriority` JSON request (`DG-1`).
/// Validates Binance-specific constraints:
/// - Rejects any price edit (`new_price` present and differs from `current_price`,
///   or `current_price` absent).
/// - Requires `new_quantity.has_value()`, positive `new_quantity`, and
///   `*new_quantity < *current_quantity` when `current_quantity` is present.
/// - Requires non-empty `symbol` and either numeric `exchange_order_id` or
///   `active_venue_cid`/`client_order_id`.
[[nodiscard]] bool encode_amend_order_ws(
    std::string_view rpc_id,
    const abex::ModifyOrderCmd& cmd,
    std::int64_t timestamp_ms,
    std::int64_t recv_window_ms,
    std::string& json_out,
    std::string& effective_new_cid_out,
    std::string* err = nullptr,
    const abex::crypto::Ed25519Key* sign_key = nullptr,
    std::string_view api_key = {});

/// Encodes `CancelOrderCmd` into a Binance WS API v3 `order.cancel` JSON request.
/// Uses `orderId` if `cmd.exchange_order_id` is a valid unsigned integer,
/// otherwise falls back to `origClientOrderId` (`NEW` cancel fallback).
[[nodiscard]] bool encode_cancel_order_ws(
    std::string_view rpc_id,
    const abex::CancelOrderCmd& cmd,
    std::int64_t timestamp_ms,
    std::int64_t recv_window_ms,
    std::string& json_out,
    std::string* err = nullptr,
    const abex::crypto::Ed25519Key* sign_key = nullptr,
    std::string_view api_key = {});

/// Encodes `QueryOpenOrdersCmd` into a Binance WS API v3 `openOrders.status`
/// JSON request.
[[nodiscard]] std::string encode_query_open_orders_ws(
    std::string_view rpc_id,
    const abex::QueryOpenOrdersCmd& cmd,
    std::int64_t timestamp_ms,
    std::int64_t recv_window_ms,
    const abex::crypto::Ed25519Key* sign_key = nullptr,
    std::string_view api_key = {});

/// Encodes `QueryOrderStatusCmd` into a Binance WS API v3 `order.status`
/// JSON request.
[[nodiscard]] bool encode_query_order_status_ws(
    std::string_view rpc_id,
    const abex::QueryOrderStatusCmd& cmd,
    std::int64_t timestamp_ms,
    std::int64_t recv_window_ms,
    std::string& json_out,
    std::string* err = nullptr,
    const abex::crypto::Ed25519Key* sign_key = nullptr,
    std::string_view api_key = {});

/// Normalizes a Binance `order.place` / `order.cancel` / `order.status` /
/// `openOrders.status` order JSON object into `NormalizedEvent` (and extracts
/// any `fills` into `trades_out` when non-null).
[[nodiscard]] bool normalize_binance_order_json(
    std::string_view order_json,
    abex::EventSource source,
    std::int64_t recv_ts_ms,
    abex::NormalizedEvent& out,
    std::vector<abex::TradeEvent>* trades_out = nullptr,
    std::string_view fallback_client_order_id = {},
    std::string_view fallback_venue_cid = {},
    std::string* err = nullptr);

/// Normalizes a Binance `order.amend.keepPriority` `result` JSON object
/// (supporting both `{"amendedOrder": {...}, "transactTime": ...}` and direct
/// `{"symbol": ..., "orderId": ..., ...}` layouts) into `NormalizedEvent`.
[[nodiscard]] bool normalize_binance_amend_result_json(
    std::string_view result_json,
    std::int64_t recv_ts_ms,
    abex::NormalizedEvent& out,
    std::string_view fallback_client_order_id = {},
    std::string_view fallback_venue_cid = {},
    std::optional<abex::Decimal> fallback_price = std::nullopt,
    std::optional<abex::Decimal> fallback_qty = std::nullopt,
    std::string* err = nullptr);

/// Normalizes a Binance `executionReport` JSON object into `NormalizedEvent`
/// (applying the `C` vs `c` original client ID rule) and optionally emits a
/// `TradeEvent` when `x == "TRADE"` and `t >= 0`.
[[nodiscard]] bool normalize_binance_execution_report_json(
    std::string_view exec_report_json,
    std::int64_t recv_ts_ms,
    abex::NormalizedEvent& out,
    std::optional<abex::TradeEvent>& trade_out,
    std::string* err = nullptr);

/// Classification of an inbound Binance WS API v3 text frame.
enum class BinanceWsMsgKind : std::uint8_t {
  INVALID = 0,
  RPC_RESPONSE = 1,
  EXECUTION_REPORT = 2,
  OTHER_USER_EVENT = 3,
};

/// Decoded Binance WS API v3 inbound message.
struct ParsedBinanceWsMessage {
  BinanceWsMsgKind kind{BinanceWsMsgKind::INVALID};
  std::string rpc_id;
  int status{0};
  std::optional<BinanceRpcError> rpc_error;
  std::string result_json;
  std::vector<abex::oe::BinanceRateLimitEntry> rate_limits;
  std::optional<std::int64_t> retry_after_ms;
  std::optional<std::int64_t> subscription_id;
  std::string event_type;
  std::optional<abex::NormalizedEvent> order_event;
  std::optional<abex::TradeEvent> trade_event;
  std::string error;
};

/// Parses and normalizes an inbound Binance WS API v3 text frame without
/// network side effects.
[[nodiscard]] ParsedBinanceWsMessage parse_binance_ws_message(
    std::string_view payload, std::int64_t recv_ts_ms);

// =============================================================================
// Async Binance Order Entry Adapter
// =============================================================================

/// Stateless Binance Spot Demo Order Entry adapter bridging `abex::oe::OeServer`
/// and Binance Spot WS API v3 (`wss://demo-ws-api.binance.com/ws-api/v3`) on
/// a single `abex::net::Reactor`.
class BinanceOe {
 public:
  using EventCallback =
      std::function<void(std::uint64_t session_id,
                         std::string_view req_id,
                         const abex::NormalizedEvent& ev)>;
  using TradeCallback =
      std::function<void(std::uint64_t session_id,
                         std::string_view req_id,
                         const abex::TradeEvent& trade)>;
  using HealthCallback =
      std::function<void(const abex::VenueHealthSnapshot& health)>;
  using ErrorAckCallback =
      std::function<void(std::uint64_t session_id,
                         std::string_view req_id,
                         const abex::oe::OeErrorAck& ack)>;

  BinanceOe(abex::net::Reactor& reactor,
            BinanceOeConfig config,
            abex::oe::OeServer* oe_server = nullptr);
  ~BinanceOe();

  BinanceOe(const BinanceOe&) = delete;
  BinanceOe& operator=(const BinanceOe&) = delete;
  BinanceOe(BinanceOe&&) = delete;
  BinanceOe& operator=(BinanceOe&&) = delete;

  void set_on_event(EventCallback cb) { on_event_ = std::move(cb); }
  void set_on_trade(TradeCallback cb) { on_trade_ = std::move(cb); }
  void set_on_health(HealthCallback cb) { on_health_ = std::move(cb); }
  void set_on_error_ack(ErrorAckCallback cb) { on_error_ack_ = std::move(cb); }

  /// Validates key/credentials and initiates WS connection and handshake on
  /// the reactor thread.
  bool start(std::string* err = nullptr);

  /// Cancels all timers, fails any pending WS RPCs, closes the WS client, and
  /// marks the adapter stopped.
  void stop();

  /// Dispatches an inbound `OeServer` `WireEnvelope` command.
  void handle_command(std::uint64_t session_id,
                      const abex::protocol::WireEnvelope& env);

  /// Triggers an immediate `time` clock synchronization over the active WS socket.
  void sync_clock_now();

  /// Returns a current `VenueHealthSnapshot` for `Venue::BINANCE`.
  [[nodiscard]] abex::VenueHealthSnapshot health_snapshot() const;

  [[nodiscard]] bool is_running() const noexcept { return running_; }
  [[nodiscard]] bool is_ready() const noexcept { return ready_; }
  [[nodiscard]] bool is_authenticated() const noexcept {
    return authenticated_;
  }
  [[nodiscard]] bool is_ws_connected() const noexcept {
    return exchange_ws_connected_;
  }
  [[nodiscard]] std::int64_t clock_offset_ms() const noexcept {
    return clock_offset_.offset_ms();
  }
  [[nodiscard]] const BinanceRateLimiter& rate_limiter() const noexcept {
    return rate_limiter_;
  }

 private:
  enum class PendingRpcKind : std::uint8_t {
    TIME = 0,
    SESSION_LOGON = 1,
    USER_DATA_SUBSCRIBE = 2,
    ORDER_PLACE = 3,
    ORDER_AMEND = 4,
    ORDER_CANCEL = 5,
    OPEN_ORDERS_STATUS = 6,
    ORDER_STATUS = 7,
  };

  struct PendingRpc {
    PendingRpcKind kind{PendingRpcKind::TIME};
    std::uint64_t session_id{0};
    std::string req_id;
    std::string client_order_id;
    std::string venue_cid;
    std::string symbol;
    std::string exchange_order_id;
    std::optional<abex::Decimal> price;
    std::optional<abex::Decimal> quantity;
    std::int64_t t0_ms{0};
    bool initial_handshake{false};
    abex::net::Reactor::TimerId timeout_timer_id{0};
  };

  void on_ws_open();
  void on_ws_message(std::uint8_t opcode, std::string_view payload);
  void on_ws_pong(std::string_view payload);
  void on_ws_close(std::uint16_t code, std::string_view reason);
  void on_ws_error(std::string_view err);

  void send_time_sync(bool initial_handshake);
  void send_session_logon();
  void send_user_data_subscribe();
  void schedule_clock_sync_timer();
  void schedule_handshake_retry();

  void handle_system_rpc_response(const PendingRpc& pending,
                                  const ParsedBinanceWsMessage& msg);
  void handle_order_rpc_response(const PendingRpc& pending,
                                 const ParsedBinanceWsMessage& msg);

  void handle_send_order(std::uint64_t session_id,
                         const std::string& req_id,
                         const abex::SendOrderCmd& cmd);
  void handle_modify_order(std::uint64_t session_id,
                           const std::string& req_id,
                           const abex::ModifyOrderCmd& cmd);
  void handle_cancel_order(std::uint64_t session_id,
                           const std::string& req_id,
                           const abex::CancelOrderCmd& cmd);
  void handle_query_open_orders(std::uint64_t session_id,
                                const std::string& req_id,
                                const abex::QueryOpenOrdersCmd& cmd);
  void handle_query_order_status(std::uint64_t session_id,
                                 const std::string& req_id,
                                 const abex::QueryOrderStatusCmd& cmd);

  std::string next_rpc_id();
  void register_pending_rpc(const std::string& rpc_id, PendingRpc pending);
  void fail_all_pending_rpcs(abex::ErrorCode code, std::string_view reason);

  void update_ready_state(std::string_view detail = {});
  void publish_health();

  void emit_event(std::uint64_t session_id,
                  std::string_view req_id,
                  const abex::NormalizedEvent& ev);
  void emit_trade(std::uint64_t session_id,
                  std::string_view req_id,
                  const abex::TradeEvent& trade);
  void emit_error_ack(std::uint64_t session_id,
                      std::string_view req_id,
                      const abex::oe::OeErrorAck& ack);

  std::int64_t steady_now_ms() const;
  std::int64_t wall_now_ms() const;
  std::int64_t adjusted_wall_now_ms() const;
  void audit_log(abex::logging::LogLevel level,
                 std::string_view msg) const noexcept;

  abex::net::Reactor& reactor_;
  BinanceOeConfig config_;
  abex::oe::OeServer* oe_server_{nullptr};
  abex::crypto::Ed25519Key signing_key_;
  abex::ClockOffset clock_offset_;
  BinanceRateLimiter rate_limiter_;
  abex::net::WsClient ws_client_;

  EventCallback on_event_;
  TradeCallback on_trade_;
  HealthCallback on_health_;
  ErrorAckCallback on_error_ack_;

  bool running_{false};
  bool exchange_ws_connected_{false};
  bool authenticated_{false};
  bool subscribed_{false};
  bool ready_{false};

  std::int64_t last_heartbeat_ms_{0};
  std::uint64_t next_rpc_seq_{1};
  std::optional<std::int64_t> subscription_id_;
  std::string health_detail_{"initializing"};

  abex::StringHashMap<PendingRpc> pending_rpcs_;

  abex::net::Reactor::TimerId clock_sync_timer_id_{0};
  abex::net::Reactor::TimerId handshake_retry_timer_id_{0};

  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::oe::binance
