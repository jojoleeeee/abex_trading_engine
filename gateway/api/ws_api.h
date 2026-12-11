#pragma once

#include "common/containers/hash_map.h"
#include "common/errors/error_codes.h"
#include "common/models/commands.h"
#include "common/models/order.h"
#include "gateway/api/rest_api.h"
#include "gateway/oms/order_manager.h"
#include "net/reactor.h"
#include "net/ws_server.h"

#include <glaze/glaze.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace abex::api {

// =============================================================================
// Glaze-serializable WebSocket DTOs (named namespace `abex::api`)
// =============================================================================

/// Inbound client WebSocket command envelope supporting both:
/// - Nested `op` + `params` schema (`DESIGN_API.md` Section 3.4):
///   `{"reqId":"r-1","op":"send_order","params":{...}}`
/// - Flat `type` / `op` schema:
///   `{"reqId":"r-1","type":"ping"}` or `{"reqId":"r-1","type":"cancel_order","clientOrderId":"..."}`
struct WsCommandEnvelope {
  std::optional<std::string> reqId;
  std::optional<std::string> op;
  std::optional<std::string> type;
  std::optional<glz::raw_json> params;
  std::optional<std::string> orderType;
};

/// Outbound `PONG` reply to a client `"ping"` command.
struct WsPongMessage {
  std::string type{"PONG"};
  std::optional<std::string> reqId;
};

/// Outbound `CMD_ACK` reply to `send_order`, `modify_order`, `cancel_order`,
/// `get_order`, or `get_live_orders` commands.
struct WsCmdAckMessage {
  std::string type{"CMD_ACK"};
  std::optional<std::string> reqId;
  bool ok{false};
  int status{200};
  abex::ErrorCode code{abex::ErrorCode::OK};
  bool idempotentReplay{false};
  std::optional<abex::OrderView> order;
  std::optional<std::vector<abex::OrderView>> orders;
  std::optional<abex::GatewayError> error;
};

/// Outbound `SNAPSHOT` sent upon WebSocket connection when `snapshot=true`.
struct WsSnapshotMessage {
  std::string type{"SNAPSHOT"};
  std::uint64_t seq{0};
  std::string ts;
  std::vector<abex::OrderView> orders;
};

/// Outbound `ORDER_UPDATE` broadcast on every `OrderManager` state change.
struct WsOrderUpdateMessage {
  std::string type{"ORDER_UPDATE"};
  std::uint64_t seq{0};
  std::string ts;
  abex::OrderView order;
};

// =============================================================================
// Pure WS Command Parsing & Formatting Helpers (Sandbox-Safe)
// =============================================================================

/// Normalized operation name extracted from an inbound WS JSON frame.
enum class WsOpKind : std::uint8_t {
  Unknown = 0,
  Ping,
  SendOrder,
  ModifyOrder,
  CancelOrder,
  GetOrder,
  GetLiveOrders,
};

struct ParsedWsCommand {
  bool ok{false};
  WsOpKind op{WsOpKind::Unknown};
  std::optional<std::string> req_id;
  std::string error_message;

  abex::SendOrderCmd send_cmd;
  abex::ModifyOrderCmd modify_cmd;
  abex::CancelOrderCmd cancel_cmd;
  std::string get_order_cid;
  std::optional<abex::Venue> filter_venue;
  std::optional<std::string> filter_symbol;
};

/// Parses a client WebSocket JSON command frame supporting both `op`+`params`
/// (`DESIGN_API.md` §3.4) and flat `type`/`op` command schemas.
[[nodiscard]] ParsedWsCommand parse_ws_command_json(std::string_view json_text);

/// Builds a `WsCmdAckMessage` from a `CommandResult`.
[[nodiscard]] WsCmdAckMessage command_result_to_ws_ack(
    const abex::oms::CommandResult& res,
    std::optional<std::string> req_id,
    std::optional<abex::Venue> fallback_venue = std::nullopt);

// =============================================================================
// Bidirectional WsApi Server
// =============================================================================

/// Configuration for `WsApi`.
struct WsApiConfig {
  std::string bind_host = "127.0.0.1";
  std::uint16_t port = 8081;
  int backlog = 128;
  bool reuse_addr = true;
  bool tcp_nodelay = true;
  std::optional<abex::net::TlsContext> tls_ctx;
  std::string path = "/ws";
  std::size_t max_head_bytes = 32 * 1024;
  std::size_t max_message_bytes = 1024 * 1024;
  /// Per-session bounded outbound ring (`OverflowPolicy::Reject`, never drops).
  /// Slow consumers exceeding capacity are closed immediately with WS code `1013`.
  std::size_t max_outbound_queue = 1024;
  std::size_t tcp_write_high_water_bytes = 64 * 1024;
  std::int64_t ping_interval_ms = 0;
  std::int64_t idle_timeout_ms = 0;
  std::size_t max_conns = 1024;
};

/// Dependency bridge connecting Control-thread `WsApi` to Core single-writer OMS.
///
/// Threading & Lifetime Contracts:
/// - `dispatch_to_core` posts work onto the Core single-writer thread; `oms` is
///   accessed ONLY inside `dispatch_to_core` callbacks.
/// - `broadcast_order_update()` may be invoked from ANY thread (typically Core);
///   it safely marshals outbound framing onto the Control `Reactor` thread and
///   enforces no-drop `BoundedRing` backpressure per session (`1013` close).
struct WsApiDeps {
  using DispatchFn = std::function<void(std::function<void()>)>;

  DispatchFn dispatch_to_core;
  abex::oms::OrderManager* oms{nullptr};
  std::function<std::int64_t()> clock_ms{};
};

/// Bidirectional WebSocket `/ws` server (`DESIGN_API.md` Section 3.4):
/// - Pushes initial `SNAPSHOT` on connect (unless `?snapshot=false`), honoring
///   optional `?venue=` and `?symbol=` stream filters.
/// - Streams real-time `ORDER_UPDATE` frames on every OMS state transition.
/// - Accepts inbound `ping`, `send_order`, `modify_order`, `cancel_order`,
///   `get_order`, and `get_live_orders` commands over the shared Core OMS.
/// - Never drops order/fill updates (`BoundedRing` `OverflowPolicy::Reject` ->
///   WS close code `1013`).
class WsApi {
 public:
  WsApi(abex::net::Reactor& control_reactor,
        WsApiConfig config,
        WsApiDeps deps);
  ~WsApi();

  WsApi(const WsApi&) = delete;
  WsApi& operator=(const WsApi&) = delete;
  WsApi(WsApi&&) = delete;
  WsApi& operator=(WsApi&&) = delete;

  bool start(std::string* err = nullptr);
  void stop();

  /// Thread-safe broadcast of an `ORDER_UPDATE` to all matching open sessions.
  void broadcast_order_update(const abex::OrderView& order);

  [[nodiscard]] bool is_running() const noexcept { return server_.is_running(); }
  [[nodiscard]] std::uint16_t port() const noexcept { return server_.port(); }
  [[nodiscard]] std::size_t session_count() const noexcept {
    return server_.session_count();
  }
  [[nodiscard]] std::uint64_t total_overflow_count() const noexcept {
    return server_.total_overflow_count();
  }

 private:
  struct SessionEntry {
    std::shared_ptr<abex::net::WsServerSession> session;
    std::optional<abex::Venue> filter_venue;
    std::optional<std::string> filter_symbol;
    bool send_snapshot{true};
  };

  void on_connect(const std::shared_ptr<abex::net::WsServerSession>& session,
                  const abex::net::WsUpgradeRequest& req);
  void on_message(const std::shared_ptr<abex::net::WsServerSession>& session,
                  std::uint8_t opcode,
                  std::string_view payload);
  void on_disconnect(const std::shared_ptr<abex::net::WsServerSession>& session,
                     std::uint16_t code,
                     std::string_view reason);

  void dispatch_core(std::function<void()> fn);
  [[nodiscard]] std::int64_t now_ms() const;

  abex::net::Reactor& control_reactor_;
  WsApiDeps deps_;
  std::function<std::int64_t()> clock_ms_;
  abex::net::WsServer server_;

  // Accessed solely on `control_reactor_` thread.
  abex::HashMap<abex::net::WsServerSession::SessionId, SessionEntry> sessions_;
  std::atomic<std::uint64_t> outbound_seq_{0};
  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::api
