#pragma once

#include "common/models/events.h"
#include "common/models/order.h"
#include "gateway/oms/order_manager.h"
#include "gateway/persistence/wal.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace abex::reconciler {

/// Policy governing unknown exchange open orders discovered during Step 3
/// reconciliation that are absent from local WAL/OMS state.
enum class OrphanPolicy : std::uint8_t {
  /// Adopt unknown open orders matching `ReconcilerConfig::adopt_prefix` into
  /// OMS, WAL, and RiskEngine (recovering from power-loss WAL tail gaps).
  ADOPT = 0,

  /// Record a warning diagnostic and leave unknown open orders unmanaged.
  LOG_AND_IGNORE = 1,
};

/// Configuration options for `Reconciler`.
struct ReconcilerConfig {
  /// Prefix matched against `client_order_id` or `venue_cid` when deciding
  /// whether an unknown exchange open order belongs to this gateway.
  /// When empty, any unknown exchange open order matches under `ADOPT`.
  std::string adopt_prefix;

  OrphanPolicy orphan_policy{OrphanPolicy::ADOPT};

  std::function<std::int64_t()> clock_ms{};
};

/// Summary counters and diagnostics produced by `Reconciler`.
struct ReconcileStats {
  std::size_t wal_entries_replayed{0};
  bool wal_truncated_trailing_torn_line{false};
  std::uint64_t max_wal_seq{0};

  std::size_t snapshot_open_orders{0};
  std::size_t matched_local_orders{0};
  std::size_t missing_queried_orders{0};
  std::size_t lost_before_submission_orders{0};
  std::size_t unresolved_orders{0};
  std::size_t adopted_orders{0};
  std::size_t ignored_orphans{0};
  std::size_t drained_ws_events{0};

  std::vector<std::string> warnings;
};

/// Implements the 4-step startup and reconnect recovery protocol defined in
/// `DESIGN_API.md` Section 9.3:
///
/// 1. WAL Replay (`replay_startup_wal`):
///    - Reconstructs `ManagedOrder`s (`ORDER_CREATED` -> `NEW`, `ORDER_EVENT` ->
///      `apply_event`), idempotency fingerprints, and `RiskEngine` open/filled
///      exposure (`net_filled_qty`, `open_buy_qty`, `open_sell_qty`).
///    - Safely ignores/truncates a trailing torn JSON line while failing fast
///      on mid-file corruption via `abex::persistence::replay_wal`.
/// 2. Buffering Mode (`begin_reconcile` / `buffer_event` / `on_ws_event`):
///    - Marks the venue unready (`VENUE_NOT_READY`) and queues live WS
///      `NormalizedEvent`s arriving during snapshot queries so no fill or cancel
///      is dropped or misordered.
/// 3. Bidirectional Exchange Reconcile (`reconcile_venue`):
///    - Queries `open_orders` via `IOrderEntryRouter::query_open_orders`.
///    - Matches local non-terminal orders against exchange open orders and
///      applies snapshot updates.
///    - For each local non-terminal order absent from `open_orders`, calls
///      `IOrderEntryRouter::query_order_status`:
///      - `FOUND`: applies terminal/updated status (`FILLED`, `CANCELED`, etc.).
///      - `NOT_FOUND` on a stuck-`NEW` order: marks `OrderStatus::REJECTED`
///        with reason `"LOST_BEFORE_SUBMISSION"` and releases its risk
///        reservation.
///    - For unknown exchange open orders matching `adopt_prefix`, obeys
///      `OrphanPolicy::ADOPT` vs `OrphanPolicy::LOG_AND_IGNORE`.
/// 4. Drain & Ready:
///    - Drains buffered WS events FIFO through
///      `OrderManager::on_normalized_event` (idempotent dedup & monotonic
///      reducer converge overlapping snapshot/WS reports cleanly).
///    - Appends `WalRecordType::RECONCILE_MARK` to WAL (if open) and marks the
///      venue reconciled and ready.
///
/// Ownership & Thread-Safety:
/// - Single-writer Core thread ownership; NOT thread-safe.
/// - Non-owning references `oms_`, `router_`, and `wal_` MUST outlive
///   `Reconciler`.
class Reconciler {
 public:
  Reconciler(abex::oms::OrderManager& oms,
             abex::oms::IOrderEntryRouter& router,
             abex::persistence::WalWriter* wal = nullptr,
             ReconcilerConfig config = {});

  Reconciler(const Reconciler&) = delete;
  Reconciler& operator=(const Reconciler&) = delete;
  Reconciler(Reconciler&&) = delete;
  Reconciler& operator=(Reconciler&&) = delete;

  /// Step 1: Replays `wal_path` into `OrderManager` and seeds `RiskEngine`
  /// exposures. Missing WAL files succeed cleanly with zero entries replayed.
  [[nodiscard]] bool replay_startup_wal(
      const std::filesystem::path& wal_path,
      abex::persistence::WalReplayStats* stats = nullptr,
      std::string* err = nullptr,
      abex::persistence::WalReplayOptions options = {});

  /// Step 2: Enters buffering mode for `venue` and marks `oms_.set_venue_ready(venue, false)`.
  void begin_reconcile(Venue venue);

  /// Queues a WS `NormalizedEvent` while `venue` is reconciling.
  void buffer_event(NormalizedEvent ev);

  /// Routes an incoming live WS event: buffers it if `ev.venue` is currently
  /// reconciling, otherwise applies it immediately via
  /// `OrderManager::on_normalized_event`.
  void on_ws_event(const NormalizedEvent& ev);

  /// Steps 3 & 4: Reconciles `venue` against `router_`, handles missing orders
  /// and orphans, drains buffered WS events, writes `RECONCILE_MARK` to WAL,
  /// and marks `venue` ready on success.
  [[nodiscard]] bool reconcile_venue(Venue venue,
                                     ReconcileStats* stats = nullptr,
                                     std::string* err = nullptr);

  /// Convenience orchestration running Step 1 (`replay_startup_wal`) followed
  /// by `begin_reconcile` + `reconcile_venue` for every venue in `venues`.
  [[nodiscard]] bool run_startup_recovery(
      const std::filesystem::path& wal_path,
      const std::vector<Venue>& venues,
      ReconcileStats* stats = nullptr,
      std::string* err = nullptr);

  [[nodiscard]] bool is_reconciling(Venue venue) const noexcept;
  [[nodiscard]] bool is_venue_reconciled(Venue venue) const noexcept;
  [[nodiscard]] std::size_t buffered_event_count(Venue venue) const noexcept;

  [[nodiscard]] const ReconcilerConfig& config() const noexcept {
    return config_;
  }
  void set_orphan_policy(OrphanPolicy policy) noexcept {
    config_.orphan_policy = policy;
  }
  void set_adopt_prefix(std::string prefix) {
    config_.adopt_prefix = std::move(prefix);
  }
  void set_wal(abex::persistence::WalWriter* wal) noexcept { wal_ = wal; }

 private:
  [[nodiscard]] static std::size_t venue_index(Venue v) noexcept;
  [[nodiscard]] bool matches_adopt_prefix(
      const NormalizedEvent& ev) const noexcept;
  [[nodiscard]] std::int64_t now_ms() const;

  abex::oms::OrderManager& oms_;
  abex::oms::IOrderEntryRouter& router_;
  abex::persistence::WalWriter* wal_{nullptr};
  ReconcilerConfig config_;
  std::function<std::int64_t()> clock_ms_;

  bool reconciling_[2]{false, false};
  bool reconciled_[2]{false, false};
  std::vector<NormalizedEvent> buffered_events_[2];
};

}  // namespace abex::reconciler
