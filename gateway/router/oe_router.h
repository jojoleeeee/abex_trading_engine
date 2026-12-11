#pragma once

#include "common/config/config_loader.h"
#include "common/containers/hash_map.h"
#include "common/errors/error_codes.h"
#include "common/logging/log.h"
#include "common/models/commands.h"
#include "common/models/events.h"
#include "common/models/order.h"
#include "common/protocol/codec_registry.h"
#include "common/protocol/soupbintcp.h"
#include "gateway/oms/order_manager.h"
#include "net/reactor.h"
#include "net/tcp_client.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace abex::router {

/// Glaze-serializable container payload supported for `query_open_orders`
/// responses wrapped as `{"orders": [...]}`.
/// Declared in named namespace `abex::router` for external linkage.
struct OpenOrdersPayload {
  std::vector<abex::NormalizedEvent> orders;
};

/// Configuration for `OeRouter` managing Primary + Standby Order Entry
/// SoupBinTCP connections per `abex::Venue`.
///
/// Lifetime & Invariants:
/// - `shm_log` is an optional non-owning pointer; when non-null it MUST outlive
///   `OeRouter` and target a ring reserved for the Core reactor thread.
/// - `heartbeat_interval_ms > 0` sends SoupBinTCP `'R'` (`ClientHeartbeat`)
///   periodically; `heartbeat_timeout_ms > 0` evicts silent/stalled OE peers
///   and triggers immediate failover to healthy Standby.
struct OeRouterConfig {
  std::string gateway_id = "abex-gw-1";
  std::vector<abex::config::OeEndpointConfig> binance_oes;
  std::vector<abex::config::OeEndpointConfig> deribit_oes;

  std::int64_t heartbeat_interval_ms = 1000;
  std::int64_t heartbeat_timeout_ms = 3000;
  std::int64_t ack_timeout_ms = 5000;
  std::int64_t query_timeout_ms = 5000;
  std::int64_t reconnect_initial_backoff_ms = 100;
  std::int64_t reconnect_max_backoff_ms = 5000;

  /// When `false` (default), once a Standby is active and healthy it remains
  /// active until it disconnects or becomes unhealthy (preventing flapping).
  /// When `true`, recovering a `PRIMARY` endpoint fails back cleanly while
  /// keeping in-flight `PendingRequest` correlation intact across sessions.
  bool failback_to_primary = false;

  std::size_t max_frame_payload_bytes = abex::protocol::kDefaultMaxPayloadBytes;
  abex::logging::ShmLogProducer* shm_log = nullptr;
  std::size_t shm_log_ring_index = 0;

  /// Optional monotonic millisecond clock override (defaults to `monotonic_ns() / 1e6`).
  std::function<std::int64_t()> clock_ms{};
};

/// Gateway SoupBinTCP Order Entry Router implementing `abex::oms::IOrderEntryRouter`.
///
/// Architecture & Threading Contracts:
/// - Driven on the Core `abex::net::Reactor` passed to the constructor
///   (`DESIGN_API.md` Section 2.2).
/// - `start()`, `stop()`, `send_order()`, `modify_order()`, and `cancel_order()`
///   execute on the Core `Reactor` thread (or before `Reactor::run()` begins).
/// - `is_venue_connected()`, `is_venue_ready()`, and `venue_health()` maintain
///   synchronized snapshots so Control-thread `/health` reads are safe.
///
/// Failover & HA Rules (`DESIGN_API.md` Section 2.3):
/// - Connects to up to N `OeEndpointConfig` entries per `Venue` (`PRIMARY` +
///   `STANDBY`s) via `abex::net::TcpClient` + `FrameDecoder` + `CodecRegistry`.
/// - On TCP connect, transmits `'L'` (`LoginRequest{proto_ver=1, venue, instance_id}`).
///   On `'A'` (`LoginAccept`), marks the endpoint authenticated/healthy and elects
///   an active endpoint if none is active (or according to `failback_to_primary`).
///   On `'J'` (`LoginReject`), logs the reason, disconnects, and schedules backoff retry.
/// - Heartbeat watchdog periodically emits `'R'` (`ClientHeartbeat`) and monitors
///   `'H'` (`ServerHeartbeat`) / inbound activity. If an active OE disconnects,
///   closes via `'Z'`, or exceeds `heartbeat_timeout_ms`, it is marked unhealthy and
///   traffic fails over instantaneously to a healthy Standby without restarting
///   `abex_gw`.
///
/// Command Routing, Correlation & Synchronous Reconciliation Queries:
/// - `send_order`, `modify_order`, `cancel_order` transmit `'U'` (`WireEnvelope`)
///   over the active venue session and register `req_id -> PendingRequest` with
///   an `ack_timeout_ms` Reactor timer (`EXCHANGE_ACK_TIMEOUT` on expiry).
/// - Inbound `'S'` `NormalizedEvent` frames matching a pending `req_id` complete
///   that request's `AckCallback` and cancel its timeout timer; unsolicited
///   pushes (`EXCHANGE_WS`, `RECONCILE`, `TradeEvent`, `VenueHealthSnapshot`)
///   always forward to the registered Core callbacks (`on_event`, `on_trade`,
///   `on_health`).
/// - Inbound `'S'` `OeErrorAck` frames map into synthetic `NormalizedEvent`s
///   (setting `OrderStatus::REJECTED` for non-transient `send_order` rejects,
///   `ModifyOutcome::REJECTED` for `modify_order` errors, or preserving
///   non-terminal state for transient/cancel failures) and invoke `AckCallback`.
/// - `query_open_orders` and `query_order_status` never deadlock regardless of
///   calling thread: if invoked on the `Reactor` thread (or while `Reactor` is
///   not running in a loop), they pump `reactor_.poll_once()` until completion or
///   timeout; if invoked from another thread while `Reactor::run()` is active,
///   they marshal via `reactor_.post()` and block boundedly on a `std::future`.
class OeRouter final : public abex::oms::IOrderEntryRouter {
 public:
  using NormalizedEventCallback = std::function<void(const abex::NormalizedEvent&)>;
  using TradeEventCallback = std::function<void(const abex::TradeEvent&)>;
  using VenueHealthCallback =
      std::function<void(const abex::VenueHealthSnapshot&)>;

  OeRouter(abex::net::Reactor& reactor, OeRouterConfig config);
  ~OeRouter() override;

  OeRouter(const OeRouter&) = delete;
  OeRouter& operator=(const OeRouter&) = delete;
  OeRouter(OeRouter&&) = delete;
  OeRouter& operator=(OeRouter&&) = delete;

  /// Registers callbacks invoked on the Core `Reactor` thread for unsolicited
  /// execution updates, trade audits, and venue health snapshots.
  void set_on_event(NormalizedEventCallback cb) { on_event_ = std::move(cb); }
  void set_on_trade(TradeEventCallback cb) { on_trade_ = std::move(cb); }
  void set_on_health(VenueHealthCallback cb) { on_health_ = std::move(cb); }

  /// Accesses the internal `CodecRegistry` (pre-populated with `JsonCodecV1`).
  [[nodiscard]] abex::protocol::CodecRegistry& codec_registry() noexcept {
    return codecs_;
  }
  [[nodiscard]] const abex::protocol::CodecRegistry& codec_registry()
      const noexcept {
    return codecs_;
  }

  /// Connects all configured OE endpoints and starts the heartbeat watchdog.
  /// Idempotent.
  void start();

  /// Disconnects all OE endpoints, cancels timers, and fails any in-flight
  /// synchronous queries. Idempotent.
  void stop();

  // `abex::oms::IOrderEntryRouter` implementation:
  [[nodiscard]] bool is_venue_connected(abex::Venue venue) const override;
  [[nodiscard]] bool is_venue_ready(abex::Venue venue) const override;

  [[nodiscard]] abex::oms::RouterSendResult send_order(
      const abex::SendOrderCmd& cmd,
      abex::oms::AckCallback on_ack) override;

  [[nodiscard]] abex::oms::RouterSendResult modify_order(
      const abex::ModifyOrderCmd& cmd,
      abex::oms::AckCallback on_ack) override;

  [[nodiscard]] abex::oms::RouterSendResult cancel_order(
      const abex::CancelOrderCmd& cmd,
      abex::oms::AckCallback on_ack) override;

  [[nodiscard]] bool query_open_orders(
      abex::Venue venue,
      std::optional<std::string_view> symbol,
      std::vector<abex::NormalizedEvent>& out,
      std::string* err = nullptr) override;

  [[nodiscard]] abex::oms::OrderStatusQueryResult query_order_status(
      const abex::QueryOrderStatusCmd& cmd,
      abex::NormalizedEvent& out,
      std::string* err = nullptr) override;

  /// Returns a thread-safe snapshot of the current health state for `venue`.
  [[nodiscard]] abex::VenueHealthSnapshot venue_health(abex::Venue venue) const;

  /// Returns the currently active `instance_id` for `venue`, or empty if none.
  [[nodiscard]] std::string active_instance_id(abex::Venue venue) const;

  /// Diagnostic counters for tests and observability.
  [[nodiscard]] std::size_t pending_request_count() const noexcept {
    return pending_requests_.size();
  }
  [[nodiscard]] std::uint64_t failover_count(abex::Venue venue) const noexcept;
  [[nodiscard]] bool is_running() const noexcept { return running_; }

 private:
  enum class PendingKind : std::uint8_t {
    SendOrder = 0,
    ModifyOrder = 1,
    CancelOrder = 2,
    QueryOpenOrders = 3,
    QueryOrderStatus = 4,
  };

  struct QueryOpenState {
    bool done{false};
    bool ok{false};
    std::vector<abex::NormalizedEvent> orders;
    std::string error;
    std::function<void()> notify_done;
  };

  struct QueryStatusState {
    bool done{false};
    abex::oms::OrderStatusQueryResult result{
        abex::oms::OrderStatusQueryResult::ERROR};
    abex::NormalizedEvent event;
    std::string error;
    std::function<void()> notify_done;
  };

  struct PendingRequest {
    PendingKind kind{PendingKind::SendOrder};
    abex::Venue venue{abex::Venue::BINANCE};
    std::string symbol;
    std::string client_order_id;
    std::string active_venue_cid;
    std::string exchange_order_id;
    abex::net::Reactor::TimerId timer_id{0};
    abex::oms::AckCallback on_ack;
    std::shared_ptr<QueryOpenState> query_open_state;
    std::shared_ptr<QueryStatusState> query_status_state;
  };

  struct EndpointSession {
    abex::Venue venue{abex::Venue::BINANCE};
    abex::config::OeEndpointConfig config;
    std::unique_ptr<abex::net::TcpClient> client;
    abex::protocol::FrameDecoder decoder;
    abex::net::Reactor::TimerId reconnect_timer_id{0};

    bool tcp_connected{false};
    bool authenticated{false};
    bool has_health_snapshot{false};
    std::uint16_t proto_ver{1};
    const abex::protocol::IProtocolCodec* codec{nullptr};
    std::uint64_t next_expected_seq{1};
    std::int64_t last_rx_ms{0};
    std::int64_t last_tx_ms{0};
    std::string server_instance_id;
    abex::VenueHealthSnapshot health;

    explicit EndpointSession(std::size_t max_frame_bytes)
        : decoder(max_frame_bytes) {}
  };

  static constexpr std::size_t venue_index(abex::Venue v) noexcept {
    return v == abex::Venue::DERIBIT ? 0U : 1U;
  }

  void init_endpoints(abex::Venue venue,
                      const std::vector<abex::config::OeEndpointConfig>& cfgs);
  void wire_endpoint_callbacks(EndpointSession& ep);
  void on_endpoint_connected(EndpointSession& ep);
  void on_endpoint_data(EndpointSession& ep, abex::ByteBuffer& read_buf);
  void on_endpoint_disconnected(EndpointSession& ep,
                                int err_no,
                                std::string_view reason);
  void handle_frame(EndpointSession& ep,
                    const abex::protocol::DecodedFrame& frame);
  void handle_login_accept(EndpointSession& ep, std::string_view payload);
  void handle_login_reject(EndpointSession& ep, std::string_view payload);
  void handle_data_envelope(EndpointSession& ep,
                            const abex::protocol::WireEnvelope& env);

  void schedule_endpoint_reconnect(EndpointSession& ep);
  void mark_endpoint_unhealthy(EndpointSession& ep, std::string_view reason);
  void elect_active_endpoint(abex::Venue venue);
  void refresh_venue_health_snapshot(abex::Venue venue);

  [[nodiscard]] static bool is_endpoint_healthy(
      const EndpointSession& ep) noexcept;
  [[nodiscard]] static bool is_endpoint_ready(
      const EndpointSession& ep) noexcept;

  void schedule_watchdog_timer();
  void on_watchdog_tick();

  bool send_wire_frame(EndpointSession& ep,
                       abex::protocol::PacketType type,
                       std::string_view payload);
  bool send_unsequenced_command(EndpointSession& ep,
                                std::string_view msg_kind,
                                std::string_view req_id,
                                std::string_view payload_json);

  template <typename CmdT>
  abex::oms::RouterSendResult dispatch_order_command(
      abex::Venue venue,
      std::string_view symbol,
      std::string_view client_order_id,
      std::string_view active_venue_cid,
      std::string_view exchange_order_id,
      PendingKind kind,
      std::string_view msg_kind,
      const CmdT& cmd,
      abex::oms::AckCallback on_ack);

  void on_pending_timeout(const std::string& req_id);
  void complete_query_open_error(PendingRequest& req, std::string_view err_msg);
  void complete_query_status_result(PendingRequest& req,
                                    abex::oms::OrderStatusQueryResult result,
                                    const abex::NormalizedEvent* ev,
                                    std::string_view err_msg);

  [[nodiscard]] std::string next_req_id();
  [[nodiscard]] std::int64_t now_steady_ms() const;
  void audit_log(abex::logging::LogLevel level,
                 std::string_view msg) const noexcept;

  abex::net::Reactor& reactor_;
  OeRouterConfig config_;
  std::function<std::int64_t()> clock_ms_;
  abex::protocol::CodecRegistry codecs_;

  std::vector<std::unique_ptr<EndpointSession>> endpoints_[2];
  EndpointSession* active_endpoint_[2]{nullptr, nullptr};
  std::atomic<std::uint64_t> failover_counts_[2]{0, 0};

  mutable std::mutex health_mutex_;
  abex::VenueHealthSnapshot cached_health_[2]{};
  std::string cached_active_id_[2];

  abex::HashMap<std::string, PendingRequest> pending_requests_;
  std::uint64_t next_req_seq_{1};
  abex::net::Reactor::TimerId watchdog_timer_id_{0};

  NormalizedEventCallback on_event_;
  TradeEventCallback on_trade_;
  VenueHealthCallback on_health_;

  bool running_{false};
  std::vector<std::uint8_t> tx_scratch_;
  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::router
