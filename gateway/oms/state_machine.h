#pragma once

#include "common/containers/hash_map.h"
#include "common/containers/set.h"
#include "common/decimal/fixed_decimal.h"
#include "common/models/events.h"
#include "common/models/order.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace abex::oms {

/// Per-leg cumulative fill totals retained across multi-leg amends
/// (e.g., Binance `cancelReplace`) so late execution/cancel reports for
/// superseded legs neither regress nor double-count fills.
struct LegFillTotals {
  Decimal filled_qty;
  Decimal filled_quote;
};

/// Runtime OMS order wrapper separating serializable `OrderRecord` state
/// from per-order deduplication and leg-accounting metadata.
///
/// Thread-safety & Lifetime:
/// - Owned exclusively by `abex_gw`'s single-writer Core thread.
/// - Not thread-safe; external synchronization is required if shared.
/// - Keeping `seen_event_keys`, `seen_event_strs`, and `per_leg_fills` outside
///   `OrderRecord` keeps `OrderRecord` clean and trivially projectable to
///   `OrderView`.
struct ManagedOrder {
  OrderRecord record;
  abex::Set<std::uint64_t> seen_event_keys;
  abex::Set<std::string> seen_event_strs;
  abex::StringHashMap<LegFillTotals> per_leg_fills;
};

/// Deterministic outcome returned by `apply_event()`.
///
/// Invariants:
/// - `applied` is true iff `order.record` mutated in state, fills, price/qty,
///   `exchange_order_id`, or active leg (in which case `record.version` was
///   incremented by exactly 1).
/// - `delta_filled_qty` is always >= 0 and represents the exact incremental
///   filled base quantity newly recognized by this event (used by RiskEngine
///   to transfer open exposure to net filled position).
/// - `delta_open_qty_released` is always >= 0 and represents the remaining open
///   quantity released when transitioning from a non-terminal state into
///   `CANCELED` or `REJECTED`.
/// - Conservation invariant (for fixed-quantity lifecycles without external
///   quantity edits): across all applied events from `NEW` to `FILLED`,
///   `CANCELED`, or `REJECTED`, `sum(delta_filled_qty) + sum(delta_open_qty_released)`
///   equals `record.quantity`.
struct ApplyResult {
  bool applied{false};
  bool ignored_duplicate{false};
  bool ignored_stale{false};
  bool ignored_superseded_leg{false};

  Decimal delta_filled_qty;
  Decimal delta_open_qty_released;

  std::optional<std::string> newly_bound_exchange_order_id;
  std::optional<std::string> newly_superseded_exchange_order_id;
  std::string diagnostic_note;
};

/// Returns true iff `exchange_order_id` is recorded in
/// `record.superseded_exchange_order_ids`.
[[nodiscard]] bool is_superseded_leg(
    const OrderRecord& record, std::string_view exchange_order_id) noexcept;

/// Deterministically reduces a `NormalizedEvent` into `order`.
///
/// Contracts & Ordering Rules:
/// 1. Duplicate Suppression:
///    - Non-empty `ev.exec_key_str` is checked against `order.seen_event_strs`.
///    - Otherwise, non-zero `ev.exec_key` is checked against `order.seen_event_keys`.
///    - Zero `exec_key` with empty `exec_key_str` is treated as unkeyed (not
///      deduplicated).
///    - Duplicate events return immediately with `ignored_duplicate = true`,
///      `applied = false`, and zero state/version mutation.
/// 2. Superseded Leg Isolation (Binance `cancelReplace`):
///    - Events targeting an `exchange_order_id` already in
///      `record.superseded_exchange_order_ids` never transition the logical
///      order to `CANCELED` (`ignored_superseded_leg = true`).
///    - If such an event carries an uncounted higher `leg_cum_filled_qty` for
///      that superseded leg, the positive fill delta is absorbed into
///      `prior_legs_filled_qty` / `prior_legs_filled_quote` (and `delta_filled_qty`
///      is reported) without regressing total fills.
/// 3. ModifyOutcome Handling:
///    - `ModifyOutcome::REJECTED`: leaves the existing active order completely
///      untouched (`applied = false`).
///    - `ModifyOutcome::PARTIAL_CANCEL_ONLY`: does NOT mark the active leg
///      superseded; absorbs any new fill delta, transitions non-terminal order
///      to `OrderStatus::CANCELED`, sets `reject_code` / `reject_reason`,
///      reports `delta_open_qty_released`, and increments `version`.
///    - `ModifyOutcome::FULL_SUCCESS` with non-empty `ev.exchange_order_id`
///      and non-empty `ev.replaced_exchange_order_id` differing from
///      `ev.exchange_order_id`: marks `replaced_exchange_order_id` superseded,
///      snapshots its fills into `per_leg_fills`, rolls `active_leg_filled_*`
///      into `prior_legs_filled_*`, resets `active_leg_filled_*` to zero,
///      binds `exchange_order_id`, updates `active_venue_cid`, `price`, and
///      `quantity`, increments `revision`, and applies any initial fill on the
///      new leg.
///    - In-place `ModifyOutcome::FULL_SUCCESS` (same leg): updates `price` /
///      `quantity` (when `ev.exchange_ts_ms == 0` or `>= last_exchange_ts`),
///      increments `revision`, and applies fills/status.
/// 4. Terminal Immutability & Monotonic Rank:
///    - Once `is_terminal(record.status)` (`FILLED`, `CANCELED`, `REJECTED`),
///      non-terminal and cross-terminal events are ignored (`ignored_stale = true`).
///    - `LIVE` and `PARTIALLY_FILLED` orders cannot transition to `REJECTED`
///      (`REJECTED` is reachable only from `NEW`).
///    - Non-terminal status rank (`NEW < LIVE < PARTIALLY_FILLED`) never
///      regresses.
/// 5. Per-Leg Monotonic Cumulative Fill Quantity:
///    - On the active leg (`ev.exchange_order_id == record.exchange_order_id`,
///      empty `ev.exchange_order_id`, or binding from empty), events with
///      `ev.leg_cum_filled_qty < record.active_leg_filled_qty` are ignored
///      (`ignored_stale = true`).
///    - Positive fill deltas advance `active_leg_filled_qty` and
///      `active_leg_filled_quote` (using `ev.leg_cum_filled_quote` delta when
///      provided, otherwise `delta_qty * fill_price`).
///    - When `record.quantity.is_positive()` and `record.filled_quantity() >=
///      record.quantity` (on non-cancel/non-reject events), status converges
///      to `FILLED`; when `record.filled_quantity().is_positive()` and active,
///      status is at least `PARTIALLY_FILLED`.
/// 6. Same-Leg Amend Timestamp Ordering:
///    - For non-`FULL_SUCCESS` `LIVE` / `PARTIALLY_FILLED` events on the active
///      leg, `price` (and `quantity` on single-leg orders) only updates when
///      `ev.exchange_ts_ms >= record.last_exchange_ts`.
/// 7. REST vs WS Race Convergence:
///    - Orders starting in `NEW` with empty `exchange_order_id` bind
///      `ev.exchange_order_id` from whichever authoritative report arrives first
///      (WS or REST ACK) and converge identically.
ApplyResult apply_event(ManagedOrder& order, const NormalizedEvent& ev);

}  // namespace abex::oms
