#pragma once

#include "common/containers/hash_map.h"
#include "common/containers/object_pool.h"
#include "common/containers/set.h"
#include "common/decimal/fixed_decimal.h"
#include "common/errors/error_codes.h"
#include "common/models/commands.h"
#include "common/models/events.h"
#include "common/models/order.h"
#include "gateway/oms/state_machine.h"
#include "gateway/persistence/wal.h"
#include "gateway/risk/risk_engine.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace abex::oms {

/// Asynchronous or synchronous acknowledgement callback invoked by an
/// `IOrderEntryRouter` implementation when an exchange RPC response arrives.
///
/// Lifetime & Concurrency:
/// - Invoked exclusively on `abex_gw`'s single-writer Core thread.
/// - May be invoked synchronously inside `send_order` / `modify_order` /
///   `cancel_order`, or asynchronously at a later event-loop turn.
using AckCallback = std::function<void(const NormalizedEvent&)>;

/// Immediate transport dispatch outcome returned by `IOrderEntryRouter`.
///
/// Invariants:
/// - `dispatched == true` means the command was accepted for transmission (or
///   already completed synchronously via `AckCallback`).
/// - `dispatched == false` means the command failed pre-dispatch (e.g.,
///   `ErrorCode::VENUE_DISCONNECTED`, `ErrorCode::VENUE_NOT_READY`, or local
///   `ErrorCode::RATE_LIMIT_EXCEEDED`); `AckCallback` MUST NOT be invoked.
/// - `dispatched == true` with `error_code == ErrorCode::EXCHANGE_ACK_TIMEOUT`
///   indicates the order was transmitted and remains `NEW` awaiting WS/reconcile
///   convergence.
struct RouterSendResult {
  bool dispatched{false};
  ErrorCode error_code{ErrorCode::OK};
  std::string error_message;
  std::optional<std::int64_t> retry_after_ms;
};

/// Result classification for `IOrderEntryRouter::query_order_status()`.
enum class OrderStatusQueryResult : std::uint8_t {
  /// Authoritative exchange record was found and written to `out`.
  FOUND = 0,
  /// Exchange definitively reported that the order does not exist
  /// (e.g., Binance `-2013` / Deribit `10004`).
  NOT_FOUND = 1,
  /// Transient transport, auth, or rate-limit failure prevented status lookup.
  ERROR = 2,
};

/// Abstract Order Entry router interface decoupling `OrderManager` and
/// `Reconciler` from live SoupBinTCP `OeRouter` transport.
///
/// Contracts:
/// - Enables 100% deterministic in-process testing with `MockOrderEntry` as well
///   as live routing to `abex_oe_binance` / `abex_oe_deribit`.
/// - All methods are called from `abex_gw`'s single-writer Core thread.
/// - Implementations MUST NOT mutate `OrderManager` internals directly except by
///   delivering `NormalizedEvent`s through `AckCallback` or
///   `OrderManager::on_normalized_event()`.
class IOrderEntryRouter {
 public:
  virtual ~IOrderEntryRouter() = default;

  /// Returns `true` if the venue OE session and exchange connection are up.
  [[nodiscard]] virtual bool is_venue_connected(Venue venue) const = 0;

  /// Returns `true` if the venue OE has finished auth, clock sync, and stream
  /// subscription and is ready to accept order commands.
  [[nodiscard]] virtual bool is_venue_ready(Venue venue) const = 0;

  /// Dispatches a new order command to the venue OE.
  [[nodiscard]] virtual RouterSendResult send_order(
      const SendOrderCmd& cmd, AckCallback on_ack) = 0;

  /// Dispatches a modify/amend command to the venue OE.
  [[nodiscard]] virtual RouterSendResult modify_order(
      const ModifyOrderCmd& cmd, AckCallback on_ack) = 0;

  /// Dispatches a cancel command to the venue OE (must support empty
  /// `cmd.exchange_order_id` fallback via `cmd.client_order_id` /
  /// `cmd.active_venue_cid`).
  [[nodiscard]] virtual RouterSendResult cancel_order(
      const CancelOrderCmd& cmd, AckCallback on_ack) = 0;

  /// Queries all currently active open orders for `venue` (optionally filtered
  /// by `symbol`). Returns `false` and populates `err` on transport/RPC error.
  [[nodiscard]] virtual bool query_open_orders(
      Venue venue,
      std::optional<std::string_view> symbol,
      std::vector<NormalizedEvent>& out,
      std::string* err = nullptr) = 0;

  /// Queries authoritative exchange status for a single order.
  [[nodiscard]] virtual OrderStatusQueryResult query_order_status(
      const QueryOrderStatusCmd& cmd,
      NormalizedEvent& out,
      std::string* err = nullptr) = 0;
};

/// Unified result returned by `OrderManager::handle_*` command handlers for
/// REST (`llhttp`) and bidirectional `WS /ws` `CMD_ACK` responses.
///
/// Invariants:
/// - `ok == true` implies `code == ErrorCode::OK` (HTTP 200) and `order` is
///   populated with the authoritative `OrderView`.
/// - `idempotent_replay == true` indicates a safe client retry resolved from
///   local OMS state without re-routing to the exchange.
/// - On `ErrorCode::EXCHANGE_ACK_TIMEOUT` (HTTP 202), `ok == false` and
///   `order` is populated in `OrderStatus::NEW`.
/// - On `RISK_*` or `EXCHANGE_REJECTED` (HTTP 422), `order` is populated when
///   an underlying `ManagedOrder` record exists.
struct CommandResult {
  bool ok{false};
  ErrorCode code{ErrorCode::OK};
  std::string message;
  std::optional<std::string> venue_error_code;
  std::optional<std::int64_t> retry_after_ms;
  bool idempotent_replay{false};
  std::optional<OrderView> order;
};

/// Callback invoked whenever `apply_event` mutates a `ManagedOrder` (used to
/// push `ORDER_UPDATE` frames to connected `WS /ws` clients).
using OrderUpdateCallback = std::function<void(const OrderView&)>;

/// Construction options for `OrderManager`.
struct OrderManagerConfig {
  std::size_t order_pool_slab_capacity{1024};
  std::function<std::int64_t()> clock_ms{};
};

/// Single-writer Gateway Order Management System (OMS) coordinating Slab-pooled
/// `ManagedOrder` storage, multi-index lookups, deterministic event reduction,
/// pre-trade `RiskEngine` accounting, `WalWriter` durability, and OE routing.
///
/// Ownership & Lifetime:
/// - Owns an `abex::ObjectPool<ManagedOrder>` providing O(1) slot allocation
///   and guaranteed `ManagedOrder*` pointer stability across all index maps.
/// - Non-owning collaborators (`risk_engine_`, `router_`, `wal_`) MUST outlive
///   `OrderManager` (or be detached via `set_router` / `set_wal` prior to
///   destruction).
/// - Holds an internal liveness guard so deferred `AckCallback` invocations
///   after `OrderManager` destruction safely become no-ops.
///
/// Concurrency & Thread-Safety:
/// - Designed strictly for single-writer ownership on `abex_gw`'s Core trading
///   thread (zero internal mutexes on hot-path maps, pool, or risk accounting).
/// - External synchronization is required if inspected from another thread.
///
/// Key Contracts & Edge Cases:
/// 1. Client Retry Idempotency (`handle_send_order`):
///    - Computes SHA-256 fingerprint via `compute_send_fingerprint(cmd)`.
///    - Matching existing `client_order_id` + matching fingerprint returns
///      `idempotent_replay = true` (`ok = true`, `ErrorCode::OK`) without
///      re-checking risk or re-sending to the exchange.
///    - Matching existing `client_order_id` + mismatched fingerprint returns
///      `ErrorCode::CLIENT_ORDER_ID_CONFLICT` (HTTP 409) leaving the existing
///      order untouched.
/// 2. Pre-Trade Validation, Venue Readiness & Risk Rejection:
///    - Rejects invalid fields (`VALIDATION_ERROR`, 400) and disconnected /
///      unready venues (`VENUE_DISCONNECTED` / `VENUE_NOT_READY`, 503) BEFORE
///      allocating a `ManagedOrder` or persisting to WAL so the ID remains
///      reusable.
///    - On `RISK_*` rejection from `RiskEngine::check_and_reserve_new`,
///      allocates and persists a terminal `REJECTED` `ManagedOrder` (queryable
///      via `get_order` and locked for idempotency) and returns 422 without
///      invoking `router_`.
///    - On risk approval, persists `WalRecordType::ORDER_CREATED` BEFORE
///      calling `router_->send_order(...)` so early WS updates arriving before
///      the REST/OE ACK converge deterministically.
/// 3. Multi-Leg `cancelReplace` & `RiskEngine` Conservation:
///    - `orders_by_exch_id_` retains both the active `exchange_order_id` and
///      superseded leg IDs so late fills or cancels on prior legs route to the
///      same `ManagedOrder*`.
///    - Pending modify quantity deltas (`new_quantity - old_quantity`) are
///      tracked until `FULL_SUCCESS`, `PARTIAL_CANCEL_ONLY`, `REJECTED`, or
///      intervening terminal fill/cancel so `RiskEngine` open exposure remains
///      100% conserved across all orders on the instrument.
/// 4. Trade Event Deduplication:
///    - `on_trade_event` deduplicates `(venue, trade_id)` via
///      `abex::Set<std::string>` for audit tracking without double-counting into
///      `OrderRecord::filled_quantity()`.
class OrderManager {
 public:
  OrderManager(abex::risk::RiskEngine& risk_engine,
               IOrderEntryRouter* router,
               abex::persistence::WalWriter* wal = nullptr,
               OrderUpdateCallback on_order_update = {},
               OrderManagerConfig config = {});

  OrderManager(const OrderManager&) = delete;
  OrderManager& operator=(const OrderManager&) = delete;
  OrderManager(OrderManager&&) = delete;
  OrderManager& operator=(OrderManager&&) = delete;
  ~OrderManager();

  /// Replaces the non-owning router pointer.
  void set_router(IOrderEntryRouter* router) noexcept { router_ = router; }

  /// Replaces the non-owning WAL writer pointer (nullable for pure in-memory
  /// tests; required for crash durability).
  void set_wal(abex::persistence::WalWriter* wal) noexcept { wal_ = wal; }

  /// Replaces the `OrderUpdateCallback` invoked whenever `apply_event` mutates
  /// an order.
  void set_order_update_callback(OrderUpdateCallback cb) {
    on_order_update_ = std::move(cb);
  }

  /// Controls local OMS venue readiness (used by `Reconciler` to gate new
  /// submissions with `VENUE_NOT_READY` until reconciliation finishes).
  /// Defaults to `true` for both venues until `Reconciler::begin_reconcile` is
  /// invoked.
  void set_venue_ready(Venue venue, bool ready) noexcept;

  /// Returns `true` iff local OMS readiness for `venue` is enabled.
  [[nodiscard]] bool is_venue_ready(Venue venue) const noexcept;

  /// Handles `POST /send_order` / WS `send_order`.
  [[nodiscard]] CommandResult handle_send_order(const SendOrderCmd& cmd);

  /// Handles `POST /modify_order` / WS `modify_order`.
  [[nodiscard]] CommandResult handle_modify_order(const ModifyOrderCmd& cmd);

  /// Handles `POST /cancel_order` / WS `cancel_order` (including `NEW` fallback
  /// when `exchange_order_id` is still empty).
  [[nodiscard]] CommandResult handle_cancel_order(const CancelOrderCmd& cmd);

  /// Applies an incoming `NormalizedEvent` from OE ACK, exchange WS, or
  /// reconciliation, updating indices, `RiskEngine`, WAL, and WS broadcast.
  ApplyResult on_normalized_event(const NormalizedEvent& ev);

  /// Records a per-fill `TradeEvent` deduplicated by `(venue, trade_id)`.
  /// Returns `true` if newly seen, `false` if empty `trade_id` or duplicate.
  /// Never double-counts into `OrderRecord::filled_quantity()`.
  bool on_trade_event(const TradeEvent& trade);

  /// Queries a single order by `client_order_id`.
  [[nodiscard]] std::optional<OrderView> get_order(
      std::string_view client_order_id) const;

  /// Returns all non-terminal orders (`NEW`, `LIVE`, `PARTIALLY_FILLED`),
  /// optionally filtered by `venue` and/or `symbol`.
  [[nodiscard]] std::vector<OrderView> get_live_orders(
      std::optional<Venue> venue = std::nullopt,
      std::optional<std::string_view> symbol = std::nullopt) const;

  /// Read-only accessors for diagnostics, reconciler, and tests.
  [[nodiscard]] const ManagedOrder* find_managed_order(
      std::string_view client_order_id) const noexcept;
  [[nodiscard]] const ManagedOrder* find_managed_order_by_exchange_id(
      std::string_view exchange_order_id) const noexcept;
  [[nodiscard]] const ManagedOrder* find_managed_order_by_venue_cid(
      std::string_view venue_cid) const noexcept;

  [[nodiscard]] bool has_seen_trade(Venue venue,
                                    std::string_view trade_id) const;
  [[nodiscard]] std::size_t seen_trade_count() const noexcept {
    return seen_trade_ids_.size();
  }
  [[nodiscard]] std::size_t order_count() const noexcept {
    return orders_by_cid_.size();
  }
  [[nodiscard]] std::size_t live_order_count(
      std::optional<Venue> venue = std::nullopt) const noexcept;

  /// Iterates all live non-terminal `OrderRecord`s (used by `Reconciler`).
  void for_each_live_order(
      const std::function<void(const OrderRecord&)>& fn) const;

  /// Clears all in-memory orders, indices, pending modifies, and seen trades
  /// prior to startup WAL replay.
  void clear_for_replay();

  /// Replays a WAL `ORDER_CREATED` record into OMS without re-writing WAL or
  /// emitting WS updates. Call `sync_risk_from_orders()` once replay completes.
  [[nodiscard]] bool replay_order_created(
      const abex::persistence::WalOrderCreatedPayload& payload,
      std::string* err = nullptr);

  /// Replays a WAL `ORDER_EVENT` record into OMS without re-writing WAL or
  /// emitting WS updates. Call `sync_risk_from_orders()` once replay completes.
  ApplyResult replay_order_event(const NormalizedEvent& ev);

  /// Recomputes `(net_filled_qty, open_buy_qty, open_sell_qty)` across all
  /// tracked orders per `(venue, symbol)` and seeds `RiskEngine`.
  void sync_risk_from_orders();

  /// Adopts an unknown exchange open order discovered during reconciliation
  /// (`OrphanPolicy::ADOPT`), persisting `ORDER_CREATED` + `ORDER_EVENT` to WAL
  /// and synchronizing `RiskEngine`.
  [[nodiscard]] ManagedOrder* adopt_orphan_order(
      const NormalizedEvent& ev, std::string* err = nullptr);

  /// Transitions a stuck-`NEW` order not found on the exchange during
  /// reconciliation into `OrderStatus::REJECTED` with reason
  /// `"LOST_BEFORE_SUBMISSION"`, releasing its open risk reservation and
  /// persisting to WAL.
  void mark_lost_before_submission(std::string_view client_order_id,
                                   std::int64_t now_ms = 0);

  /// Generates a deterministic exchange-safe venue client order ID matching
  /// `^[a-zA-Z0-9-_]{1,36}$` for initial submission (`revision == 0`) or
  /// amends (`revision >= 1`).
  [[nodiscard]] static std::string make_venue_cid(
      std::string_view client_order_id, std::uint64_t revision);

 private:
  struct PendingModify {
    Decimal delta_qty;
    Decimal old_price;
    Decimal old_qty;
    std::string new_venue_cid;
  };

  struct SyncAckState {
    bool in_sync_call{true};
    bool ack_invoked{false};
    NormalizedEvent ack_event;
  };

  [[nodiscard]] ManagedOrder* lookup_order_mutable(
      std::string_view client_order_id,
      std::string_view exchange_order_id,
      std::string_view venue_cid,
      std::string_view replaced_exchange_order_id = {}) noexcept;

  ApplyResult apply_event_internal(ManagedOrder& order,
                                   const NormalizedEvent& ev,
                                   bool replay_mode);

  void settle_pending_modify_on_apply(ManagedOrder& order,
                                      const NormalizedEvent& ev,
                                      const ApplyResult& res);

  void rollback_pending_modify(ManagedOrder& order);

  void index_order_identifiers(ManagedOrder* order,
                               const ApplyResult& res);

  [[nodiscard]] std::int64_t now_ms() const;
  [[nodiscard]] std::size_t venue_index(Venue v) const noexcept;

  abex::risk::RiskEngine& risk_engine_;
  IOrderEntryRouter* router_{nullptr};
  abex::persistence::WalWriter* wal_{nullptr};
  OrderUpdateCallback on_order_update_;
  std::function<std::int64_t()> clock_ms_;

  abex::ObjectPool<ManagedOrder> pool_;
  abex::StringHashMap<ManagedOrder*> orders_by_cid_;
  abex::StringHashMap<ManagedOrder*> orders_by_exch_id_;
  abex::StringHashMap<ManagedOrder*> orders_by_venue_cid_;
  abex::StringHashMap<PendingModify> pending_modifies_;
  abex::Set<std::string> seen_trade_ids_;
  abex::StringHashMap<TradeEvent> trades_by_id_;

  bool venue_ready_[2]{true, true};
  std::shared_ptr<bool> alive_;
};

}  // namespace abex::oms
