#pragma once

#include "common/config/config_loader.h"
#include "common/errors/error_codes.h"
#include "common/models/commands.h"
#include "common/models/events.h"
#include "common/models/order.h"
#include "gateway/oms/order_manager.h"
#include "net/http_server.h"
#include "net/reactor.h"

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
// Glaze-serializable REST DTOs (external linkage in named namespace `abex::api`)
// =============================================================================

/// Request payload for `POST /send_order` (DESIGN_API.md Section 3.3).
struct SendOrderRequest {
  std::string clientOrderId;
  std::string venue;
  std::string symbol;
  std::string side;
  std::string type;
  std::optional<std::string> price;
  std::string quantity;
  std::optional<std::string> timeInForce;
};

/// Request payload for `POST /modify_order` (routed by `clientOrderId` only).
struct ModifyOrderRequest {
  std::string clientOrderId;
  std::optional<std::string> price;
  std::optional<std::string> quantity;
};

/// Request payload for `POST /cancel_order` (routed by `clientOrderId` only).
struct CancelOrderRequest {
  std::string clientOrderId;
};

/// Optional JSON body fallback for `GET /order` when query parameter is omitted.
struct GetOrderBodyRequest {
  std::string clientOrderId;
};

/// Optional JSON body filter fallback for `GET /live_orders`.
struct LiveOrdersFilterBody {
  std::optional<std::string> venue;
  std::optional<std::string> symbol;
};

/// Success response payload for `/send_order`, `/modify_order`, `/cancel_order`.
struct OrderCommandResponse {
  abex::OrderView order;
  bool idempotentReplay{false};
};

/// Success response payload for `GET /order`.
struct GetOrderResponse {
  abex::OrderView order;
};

/// Success response payload for `GET /live_orders`.
struct LiveOrdersResponse {
  std::vector<abex::OrderView> orders;
};

/// Unified error response payload matching DESIGN_API.md Section 4.1.
struct ErrorResponse {
  abex::GatewayError error;
  std::optional<abex::OrderView> order;
};

/// Per-venue health summary returned inside `GET /health`.
struct VenueHealthView {
  abex::Venue venue{abex::Venue::BINANCE};
  bool oeConnected{false};
  bool exchangeWsConnected{false};
  bool authenticated{false};
  bool ready{false};
  std::int64_t clockOffsetMs{0};
  std::int64_t lastHeartbeatMs{0};
  std::uint64_t activeOeInstanceId{0};
  std::uint64_t rateLimitUsedPct{0};
  std::int64_t rateLimitCooldownUntilMs{0};
  std::string detail;
};

/// Top-level response payload for `GET /health`.
struct HealthResponse {
  bool ready{false};
  std::string status;
  std::uint64_t riskConfigVersion{0};
  std::vector<VenueHealthView> venues;
};

/// Success response payload for `POST /admin/reload_risk`.
struct ReloadRiskResponse {
  std::string status;
  std::uint64_t riskConfigVersion{0};
};

/// Error response payload for `POST /admin/reload_risk` on validation rollback.
struct ReloadRiskErrorResponse {
  abex::GatewayError error;
  std::uint64_t riskConfigVersion{0};
};

// =============================================================================
// Pure Schema Parsing & Response Mapping Helpers (Zero I/O / Sandbox-Safe)
// =============================================================================

/// Result of parsing a JSON payload into an internal OMS command or query.
template <typename CmdT>
struct ParseCommandOutcome {
  bool ok{false};
  abex::ErrorCode code{abex::ErrorCode::VALIDATION_ERROR};
  std::string error_message;
  CmdT value{};
};

/// Parses and validates `SendOrderRequest` JSON into `abex::SendOrderCmd`.
[[nodiscard]] ParseCommandOutcome<abex::SendOrderCmd> parse_send_order_json(
    std::string_view json_body);

/// Parses and validates `ModifyOrderRequest` JSON into `abex::ModifyOrderCmd`.
[[nodiscard]] ParseCommandOutcome<abex::ModifyOrderCmd> parse_modify_order_json(
    std::string_view json_body);

/// Parses and validates `CancelOrderRequest` JSON into `abex::CancelOrderCmd`.
[[nodiscard]] ParseCommandOutcome<abex::CancelOrderCmd> parse_cancel_order_json(
    std::string_view json_body);

/// Converts an `OrderManager::CommandResult` into a serialized `HttpResponse`
/// using `abex::http_status(res.code)` and unified error/order JSON schemas.
[[nodiscard]] abex::net::HttpResponse command_result_to_http_response(
    const abex::oms::CommandResult& res,
    std::optional<abex::Venue> fallback_venue = std::nullopt);

/// Builds a standardized `ErrorResponse` JSON payload for any HTTP status.
[[nodiscard]] abex::net::HttpResponse make_http_error_response(
    abex::ErrorCode code,
    std::string message,
    std::optional<abex::Venue> venue = std::nullopt,
    std::optional<std::string> venue_error_code = std::nullopt,
    std::optional<std::int64_t> retry_after_ms = std::nullopt,
    std::optional<abex::OrderView> order = std::nullopt);

/// Converts a `VenueHealthSnapshot` to external JSON `VenueHealthView`.
[[nodiscard]] VenueHealthView to_venue_health_view(
    const abex::VenueHealthSnapshot& snap);

// =============================================================================
// RestApi Server
// =============================================================================

/// Configuration for `RestApi`.
struct RestApiConfig {
  std::string bind_host = "127.0.0.1";
  std::uint16_t port = 8080;
  int backlog = 128;
  bool reuse_addr = true;
  bool tcp_nodelay = true;
  std::optional<abex::net::TlsContext> tls_ctx;
  std::size_t max_head_bytes = 32 * 1024;
  std::size_t max_body_bytes = 1024 * 1024;
  std::int64_t head_timeout_ms = 5000;
  std::size_t max_conns = 1024;
};

/// Dependency bridge connecting Control-thread `RestApi` to Core single-writer OMS.
///
/// Threading & Lifetime Contracts:
/// - `dispatch_to_core` posts work onto the Core single-writer thread (e.g., via
///   `core_reactor.post(...)`). When omitted (null), work executes inline (for
///   single-threaded tests).
/// - `oms` is accessed ONLY inside `dispatch_to_core` callbacks.
/// - `reload_risk` and `risk_config_version` must be thread-safe (as provided by
///   `abex::risk::RiskEngine`).
/// - All non-owning pointers/callbacks MUST remain valid while `RestApi` is running.
struct RestApiDeps {
  using DispatchFn = std::function<void(std::function<void()>)>;

  DispatchFn dispatch_to_core;
  abex::oms::OrderManager* oms{nullptr};
  std::function<abex::VenueHealthSnapshot(abex::Venue)> venue_health;
  std::vector<abex::Venue> configured_venues{
      abex::Venue::BINANCE, abex::Venue::DERIBIT};
  std::function<abex::config::ReloadResult()> reload_risk;
  std::function<std::uint64_t()> risk_config_version;
};

/// Non-blocking `llhttp` REST API exposing the gateway's exchange-agnostic
/// HTTP/1.1 endpoints (`DESIGN_API.md` Section 3.1):
/// - `POST /send_order`
/// - `POST /modify_order`
/// - `POST /cancel_order`
/// - `GET /order`
/// - `GET /live_orders`
/// - `GET /health`
/// - `POST /admin/reload_risk`
///
/// Explicitly omits `batch_*`, `/cancel_all_orders`, `DELETE`, and `PATCH`.
class RestApi {
 public:
  RestApi(abex::net::Reactor& control_reactor,
          RestApiConfig config,
          RestApiDeps deps);
  ~RestApi();

  RestApi(const RestApi&) = delete;
  RestApi& operator=(const RestApi&) = delete;
  RestApi(RestApi&&) = delete;
  RestApi& operator=(RestApi&&) = delete;

  bool start(std::string* err = nullptr);
  void stop();

  [[nodiscard]] bool is_running() const noexcept { return server_.is_running(); }
  [[nodiscard]] std::uint16_t port() const noexcept { return server_.port(); }

 private:
  void register_routes();
  void dispatch_core(std::function<void()> fn);

  void handle_send_order(abex::net::HttpRequest req,
                         abex::net::HttpRespondFn respond);
  void handle_modify_order(abex::net::HttpRequest req,
                           abex::net::HttpRespondFn respond);
  void handle_cancel_order(abex::net::HttpRequest req,
                           abex::net::HttpRespondFn respond);
  void handle_get_order(abex::net::HttpRequest req,
                        abex::net::HttpRespondFn respond);
  void handle_get_live_orders(abex::net::HttpRequest req,
                              abex::net::HttpRespondFn respond);
  void handle_get_health(abex::net::HttpRequest req,
                         abex::net::HttpRespondFn respond);
  void handle_reload_risk(abex::net::HttpRequest req,
                          abex::net::HttpRespondFn respond);

  RestApiDeps deps_;
  abex::net::HttpServer server_;
  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::api
