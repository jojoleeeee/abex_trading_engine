#pragma once

// Stateless Deribit Testnet Order Entry adapter (DESIGN_API.md Sections 4.3,
// 5.2, 7.1, 8.2).
//
// Architecture & Wire Contracts:
// - Runs on a single `abex::net::Reactor` thread (`DESIGN_API.md` Section 2.2).
// - Clock Sync & Auth:
//   - Queries `GET /api/v2/public/get_time` to maintain `ClockOffset`
//     (`server_ts_ms - local_realtime_ms`).
//   - Authenticates both REST (`POST /api/v2/public/auth`) and WS (`public/auth`)
//     using `grant_type: "client_signature"`, signing canonical payload
//     `"{timestamp_ms}\n{nonce}\n{data}"` via `abex::crypto::sign_deribit_auth`.
//   - Proactively refreshes the REST Bearer token at ~80% of `expires_in` and
//     automatically triggers re-authentication on `10002`/`13009` responses.
// - WebSocket Stream (`wss://test.deribit.com/ws/api/v2`):
//   - On WS open: sends `public/auth`, then `public/set_heartbeat`, then
//     `private/subscribe` for `user.orders.any.any.raw` and
//     `user.trades.any.any.raw`. Marks `ready = true` once subscribed and REST
//     authenticated.
//   - Replies automatically to `heartbeat` (`params.type == "test_request"`)
//     with JSON-RPC `public/test`.
// - REST Order Operations (`https://test.deribit.com`, JSON-RPC v2 POST with
//   `Authorization: Bearer <access_token>`):
//   - `send_order`: `private/buy` / `private/sell` (`label = client_order_id`,
//     <= 64 chars). Emits `NormalizedEvent` (`EXCHANGE_ACK`) and any immediate
//     `TradeEvent`s in `result.trades`.
//   - `modify_order`: `private/edit` (in-place amend preserving `order_id`).
//     Sets `ModifyOutcome::FULL_SUCCESS` on success and `ModifyOutcome::REJECTED`
//     on exchange rejection.
//   - `cancel_order`: `private/cancel` when `exchange_order_id` is non-empty,
//     or `private/cancel_by_label` (`label = client_order_id`) for `NEW` fallback.
//   - `query_open_orders`: `private/get_open_orders` or
//     `private/get_open_orders_by_instrument` (`EventSource::RECONCILE`),
//     emitting each order as `NormalizedEvent` plus an `open_orders_snapshot`.
//   - `query_order_status`: `private/get_order_state` or
//     `private/get_order_state_by_label` (`EventSource::RECONCILE`).
// - Rate Limiting (`DeribitRateLimiter`):
//   - Matching bucket for `buy|sell|edit|cancel|cancel_by_label`.
//   - Non-matching bucket for `get_open_orders*|get_order_state*`.
//   - Calls `on_too_many_requests()` on error `10028`, `on_success()` otherwise.
// - Authoritative `exec_key`:
//   - Derived solely from Deribit order fields:
//     `"deribit:order:" + order_id + ":" + order_state + ":" + filled_amount +
//      ":" + last_update_timestamp + ":" + price + ":" + amount`
//     and hashed to a guaranteed-nonzero 64-bit FNV-1a integer (`exec_key`).
//   - Never depends on local clocks or transport sequence numbers.
//
// Thread-safety & Lifetime:
// - `DeribitOe` is not thread-safe and must be driven on the owning `Reactor`
//   thread (`start()`, `stop()`, `handle_command()`).
// - If `oe_server` or `shm_log` pointers are provided, they must outlive
//   `DeribitOe`.

#include "common/crypto/ed25519.h"
#include "common/decimal/fixed_decimal.h"
#include "common/errors/error_codes.h"
#include "common/logging/log.h"
#include "common/models/commands.h"
#include "common/models/events.h"
#include "common/models/order.h"
#include "common/protocol/codec_registry.h"
#include "common/time/clock.h"
#include "net/http_client.h"
#include "net/reactor.h"
#include "net/tls.h"
#include "net/ws_client.h"
#include "order_entry/common/oe_server.h"
#include "order_entry/common/rate_limiter.h"

#include <glaze/glaze.hpp>

#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace abex::oe::deribit {

/// Canonical SoupBinTCP `WireEnvelope::msg_kind` emitted at the completion of
/// `query_open_orders`. Declared in named namespace for glaze reflection.
inline constexpr std::string_view kMsgKindOpenOrdersSnapshot =
    "open_orders_snapshot";

/// Deribit WS subscription channels for private order and trade updates.
inline constexpr std::string_view kChannelUserOrders = "user.orders.any.any.raw";
inline constexpr std::string_view kChannelUserTrades = "user.trades.any.any.raw";

/// Glaze-serializable snapshot frame emitted for `query_open_orders`.
/// Declared in named namespace `abex::oe::deribit` for external linkage.
struct OpenOrdersSnapshot {
  std::string req_id;
  abex::Venue venue{abex::Venue::DERIBIT};
  std::optional<std::string> symbol;
  std::size_t count{0};
  std::vector<abex::NormalizedEvent> orders;
};

/// Glaze-deserializable Deribit JSON-RPC `error` object.
struct DeribitRpcError {
  int code{0};
  std::string message;
};

/// Glaze-deserializable Deribit `public/auth` `result` object.
struct DeribitAuthResult {
  std::string access_token;
  std::int64_t expires_in{0};
  std::string refresh_token;
  std::string token_type;
};

/// Configuration for `DeribitOe`.
struct DeribitOeConfig {
  std::string rest_url = "https://test.deribit.com";
  std::string ws_url = "wss://test.deribit.com/ws/api/v2";
  std::string client_id;
  std::string private_key;
  std::uint64_t instance_id = 1;

  /// Optional explicit TLS context (system CAs are used automatically for
  /// `https://` and `wss://` when omitted).
  std::optional<abex::net::TlsContext> tls_ctx;

  DeribitRateLimiterConfig rate_limiter_config{};
  std::int64_t request_timeout_ms = 10000;
  std::int64_t ws_heartbeat_interval_sec = 10;
  std::int64_t clock_sync_interval_ms = 60000;
  std::int64_t retry_backoff_ms = 1000;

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
[[nodiscard]] std::optional<abex::crypto::Ed25519Key> load_deribit_signing_key(
    std::string_view private_key_spec, std::string* err = nullptr);

/// Generates a random lowercase hex nonce (32 chars) suitable for `public/auth`.
[[nodiscard]] std::string generate_deribit_nonce();

/// Parses a Deribit raw JSON numeric or string token (including scientific
/// notation such as `"1e-5"` or `1e-5`, and ignoring `"\"market_price\""` /
/// `"null"`) into an exact `abex::Decimal`.
[[nodiscard]] std::optional<abex::Decimal> parse_deribit_decimal_token(
    std::string_view raw_json_token);

/// Maps Deribit native JSON-RPC error codes to unified `abex::ErrorCode`:
/// - `10028` (`too_many_requests`) -> `RATE_LIMIT_EXCEEDED`
/// - `10002` / `13004` / `13009` (auth errors) -> `VENUE_NOT_READY`
/// - `10004` (`order_not_found`) / `11044` -> `ORDER_NOT_FOUND`
/// - `10040` (`retry_invalid` / `order_already_closed`) -> `INVALID_ORDER_STATE`
/// - `10009` (`not_enough_funds`) -> `EXCHANGE_REJECTED`
/// - `11050` / `10020` (`bad_request` / `invalid_params` when message indicates
///   parameter/schema error) -> `VALIDATION_ERROR`, otherwise `EXCHANGE_REJECTED`
/// - All other native codes -> `EXCHANGE_REJECTED`
[[nodiscard]] abex::ErrorCode map_deribit_error(int code,
                                                std::string_view message);

/// Maps Deribit `order_state` plus `(amount, filled_amount)` to `OrderStatus`:
/// - `"open"` with `filled_amount == 0` -> `OrderStatus::LIVE`
/// - `"open"` with `0 < filled_amount < amount` -> `OrderStatus::PARTIALLY_FILLED`
/// - `"open"` with `amount > 0 && filled_amount >= amount` -> `OrderStatus::FILLED`
/// - `"filled"` -> `OrderStatus::FILLED`
/// - `"cancelled"` / `"canceled"` -> `OrderStatus::CANCELED`
/// - `"rejected"` -> `OrderStatus::REJECTED`
/// - `"untriggered"` -> `OrderStatus::LIVE`
[[nodiscard]] std::optional<abex::OrderStatus> map_deribit_order_status(
    std::string_view order_state,
    abex::Decimal amount,
    abex::Decimal filled_amount);

/// Maps ABEX `(TimeInForce, OrderType)` to Deribit's `time_in_force` string.
/// Note: Deribit `market` orders only accept `immediate_or_cancel` or
/// `fill_or_kill`, so `OrderType::MARKET` with `TimeInForce::GTC` maps to
/// `"immediate_or_cancel"`.
[[nodiscard]] std::string_view map_deribit_tif(abex::TimeInForce tif,
                                               abex::OrderType type) noexcept;

/// Constructs the deterministic canonical `exec_key_str` from authoritative
/// Deribit order fields:
/// `"deribit:order:{order_id}:{order_state}:{filled_amount}:{last_update_ts_ms}:{price}:{amount}"`.
[[nodiscard]] std::string compute_deribit_order_exec_key_str(
    std::string_view order_id,
    std::string_view order_state,
    std::string_view filled_amount,
    std::int64_t last_update_ts_ms,
    std::string_view price,
    std::string_view amount);

/// Computes a deterministic, guaranteed-nonzero 64-bit FNV-1a hash of `key_str`.
[[nodiscard]] std::uint64_t hash_exec_key_64(std::string_view key_str) noexcept;

/// Builds a Deribit JSON-RPC v2 `public/auth` (`client_signature`) payload.
[[nodiscard]] std::string build_deribit_auth_request_json(
    std::int64_t rpc_id,
    std::string_view client_id,
    const abex::crypto::Ed25519Key& key,
    std::int64_t timestamp_ms,
    std::string_view nonce,
    std::string_view data = "");

/// Builds a Deribit JSON-RPC v2 `public/set_heartbeat` payload.
[[nodiscard]] std::string build_deribit_set_heartbeat_json(
    std::int64_t rpc_id, std::int64_t interval_sec);

/// Builds a Deribit JSON-RPC v2 `private/subscribe` payload.
[[nodiscard]] std::string build_deribit_subscribe_json(
    std::int64_t rpc_id, std::span<const std::string_view> channels);

/// Builds a Deribit JSON-RPC v2 `public/test` payload.
[[nodiscard]] std::string build_deribit_test_json(std::int64_t rpc_id);

/// Encodes `SendOrderCmd` into Deribit `private/buy` or `private/sell` REST
/// JSON-RPC v2 path and body. Validates `client_order_id` (<= 64 chars),
/// non-empty `symbol`, positive `quantity`, and positive `price` for `LIMIT`.
[[nodiscard]] bool encode_send_order_rpc(std::int64_t rpc_id,
                                         const abex::SendOrderCmd& cmd,
                                         std::string& method_out,
                                         std::string& path_out,
                                         std::string& body_out,
                                         std::string* err = nullptr);

/// Encodes `ModifyOrderCmd` into Deribit `private/edit` REST JSON-RPC v2 path
/// and body. Requires non-empty `exchange_order_id` and at least one positive
/// `new_price` or `new_quantity`.
[[nodiscard]] bool encode_modify_order_rpc(std::int64_t rpc_id,
                                           const abex::ModifyOrderCmd& cmd,
                                           std::string& path_out,
                                           std::string& body_out,
                                           std::string* err = nullptr);

/// Encodes `CancelOrderCmd` into Deribit `private/cancel` (when
/// `exchange_order_id` is non-empty) or `private/cancel_by_label` (`NEW`
/// fallback using `client_order_id`).
[[nodiscard]] bool encode_cancel_order_rpc(std::int64_t rpc_id,
                                           const abex::CancelOrderCmd& cmd,
                                           std::string& method_out,
                                           std::string& path_out,
                                           std::string& body_out,
                                           bool& is_by_label_out,
                                           std::string* err = nullptr);

/// Encodes `QueryOpenOrdersCmd` into Deribit `private/get_open_orders` or
/// `private/get_open_orders_by_instrument`.
void encode_query_open_orders_rpc(std::int64_t rpc_id,
                                  const abex::QueryOpenOrdersCmd& cmd,
                                  std::string& path_out,
                                  std::string& body_out);

/// Encodes `QueryOrderStatusCmd` into Deribit `private/get_order_state` or
/// `private/get_order_state_by_label`.
[[nodiscard]] bool encode_query_order_status_rpc(
    std::int64_t rpc_id,
    const abex::QueryOrderStatusCmd& cmd,
    std::string& path_out,
    std::string& body_out,
    bool& is_by_label_out,
    std::string* err = nullptr);

/// Normalizes a single Deribit order JSON object into `NormalizedEvent`.
[[nodiscard]] bool normalize_deribit_order_json(
    std::string_view order_json,
    abex::EventSource source,
    std::int64_t recv_ts_ms,
    abex::NormalizedEvent& out,
    std::string_view fallback_client_order_id = {},
    std::span<const abex::TradeEvent> associated_trades = {},
    std::string* err = nullptr);

/// Normalizes a single Deribit trade JSON object into `TradeEvent`.
[[nodiscard]] bool normalize_deribit_trade_json(std::string_view trade_json,
                                                std::int64_t recv_ts_ms,
                                                abex::TradeEvent& out,
                                                std::string* err = nullptr);

/// Classification of an inbound Deribit WebSocket JSON-RPC message.
enum class DeribitWsMsgKind : std::uint8_t {
  INVALID = 0,
  RPC_RESPONSE = 1,
  HEARTBEAT_TEST_REQUEST = 2,
  HEARTBEAT_KEEPALIVE = 3,
  SUBSCRIPTION_ORDERS = 4,
  SUBSCRIPTION_TRADES = 5,
  OTHER_NOTIFICATION = 6,
};

/// Decoded Deribit WebSocket frame produced by `parse_deribit_ws_message()`.
struct ParsedDeribitWsMessage {
  DeribitWsMsgKind kind{DeribitWsMsgKind::INVALID};
  std::optional<std::int64_t> rpc_id;
  std::optional<DeribitRpcError> rpc_error;
  std::string result_json;
  std::string channel;
  std::vector<abex::NormalizedEvent> orders;
  std::vector<abex::TradeEvent> trades;
  std::string error;
};

/// Parses and normalizes an inbound Deribit WebSocket text frame without network
/// side effects. Handles RPC responses, `heartbeat` (`test_request` and
/// keepalive), `user.orders.*`, and `user.trades.*` (object or array).
[[nodiscard]] ParsedDeribitWsMessage parse_deribit_ws_message(
    std::string_view payload, std::int64_t recv_ts_ms);

/// Decoded Deribit REST JSON-RPC response wrapper.
struct ParsedDeribitRestResponse {
  bool ok{false};
  std::optional<DeribitRpcError> rpc_error;
  std::string result_json;
  std::string error;
};

/// Parses a Deribit HTTP JSON-RPC response body into `result_json` or `rpc_error`.
[[nodiscard]] ParsedDeribitRestResponse parse_deribit_rest_response(
    std::string_view body);

// =============================================================================
// Async Deribit Order Entry Adapter
// =============================================================================

/// Stateless Deribit Testnet Order Entry adapter bridging `abex::oe::OeServer`
/// and Deribit REST + WebSocket v2 APIs on a single `abex::net::Reactor`.
class DeribitOe {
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

  DeribitOe(abex::net::Reactor& reactor,
            DeribitOeConfig config,
            abex::oe::OeServer* oe_server = nullptr);
  ~DeribitOe();

  DeribitOe(const DeribitOe&) = delete;
  DeribitOe& operator=(const DeribitOe&) = delete;
  DeribitOe(DeribitOe&&) = delete;
  DeribitOe& operator=(DeribitOe&&) = delete;

  void set_on_event(EventCallback cb) { on_event_ = std::move(cb); }
  void set_on_trade(TradeCallback cb) { on_trade_ = std::move(cb); }
  void set_on_health(HealthCallback cb) { on_health_ = std::move(cb); }
  void set_on_error_ack(ErrorAckCallback cb) { on_error_ack_ = std::move(cb); }

  /// Validates key/credentials and begins clock sync, REST authentication, and
  /// WS connection on the reactor thread.
  bool start(std::string* err = nullptr);

  /// Cancels all timers, closes HTTP/WS clients, and marks the adapter stopped.
  void stop();

  /// Dispatches an inbound `OeServer` `WireEnvelope` command.
  void handle_command(std::uint64_t session_id,
                      const abex::protocol::WireEnvelope& env);

  /// Triggers an immediate clock sync (`GET /api/v2/public/get_time`).
  void sync_clock_now();

  /// Returns a current `VenueHealthSnapshot` for `Venue::DERIBIT`.
  [[nodiscard]] abex::VenueHealthSnapshot health_snapshot() const;

  [[nodiscard]] bool is_running() const noexcept { return running_; }
  [[nodiscard]] bool is_ready() const noexcept { return ready_; }
  [[nodiscard]] bool is_authenticated() const noexcept {
    return ws_authenticated_ && rest_authenticated_;
  }
  [[nodiscard]] bool is_ws_connected() const noexcept {
    return exchange_ws_connected_;
  }
  [[nodiscard]] std::int64_t clock_offset_ms() const noexcept {
    return clock_offset_.offset_ms();
  }
  [[nodiscard]] const DeribitRateLimiter& rate_limiter() const noexcept {
    return rate_limiter_;
  }

 private:
  enum class WsRpcKind : std::uint8_t {
    AUTH = 0,
    SET_HEARTBEAT = 1,
    SUBSCRIBE = 2,
    TEST = 3,
  };

  struct QueuedAuthWaiter {
    std::function<void(bool ok, const std::optional<DeribitRpcError>& err)> cb;
  };

  void start_clock_sync(bool initial_connect);
  void schedule_clock_sync_timer();
  void authenticate_rest(bool connect_ws_after);
  void schedule_token_refresh(std::int64_t expires_in_sec);
  void schedule_startup_retry();

  void on_ws_open();
  void on_ws_message(std::uint8_t opcode, std::string_view payload);
  void on_ws_close(std::uint16_t code, std::string_view reason);
  void on_ws_error(std::string_view err);

  void send_ws_rpc(WsRpcKind kind, std::string json_payload);
  void update_ready_state(std::string_view detail = {});
  void publish_health();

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

  using RestRpcCallback = std::function<void(
      bool transport_ok,
      int http_status,
      std::string_view transport_err,
      const ParsedDeribitRestResponse& parsed)>;

  void invoke_private_rest(std::string path,
                           std::string body,
                           abex::oe::RateLimitOp rate_op,
                           bool allow_auth_retry,
                           RestRpcCallback cb);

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
  void audit_log(abex::logging::LogLevel level, std::string_view msg) const noexcept;

  abex::net::Reactor& reactor_;
  DeribitOeConfig config_;
  abex::oe::OeServer* oe_server_{nullptr};
  abex::crypto::Ed25519Key signing_key_;
  abex::ClockOffset clock_offset_;
  DeribitRateLimiter rate_limiter_;
  abex::net::HttpClient http_client_;
  abex::net::WsClient ws_client_;

  EventCallback on_event_;
  TradeCallback on_trade_;
  HealthCallback on_health_;
  ErrorAckCallback on_error_ack_;

  bool running_{false};
  bool exchange_ws_connected_{false};
  bool ws_authenticated_{false};
  bool ws_subscribed_{false};
  bool rest_authenticated_{false};
  bool rest_auth_in_flight_{false};
  bool ready_{false};
  bool ws_connect_initiated_{false};

  std::string access_token_;
  std::string refresh_token_;
  std::int64_t token_expires_at_ms_{0};
  std::int64_t last_heartbeat_ms_{0};
  std::int64_t next_rpc_id_{1};
  std::string health_detail_{"initializing"};

  abex::HashMap<std::int64_t, WsRpcKind> pending_ws_rpcs_;
  std::vector<QueuedAuthWaiter> auth_waiters_;

  abex::net::Reactor::TimerId clock_sync_timer_id_{0};
  abex::net::Reactor::TimerId token_refresh_timer_id_{0};
  abex::net::Reactor::TimerId retry_timer_id_{0};

  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::oe::deribit
