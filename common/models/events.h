#pragma once

#include "common/decimal/fixed_decimal.h"
#include "common/errors/error_codes.h"
#include "common/models/order.h"

#include <glaze/glaze.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace abex {

/// Origin of a normalized order lifecycle event.
enum class EventSource : std::uint8_t {
  GATEWAY_NEW = 0,
  RISK_REJECT = 1,
  EXCHANGE_ACK = 2,
  EXCHANGE_WS = 3,
  RECONCILE = 4,
};

[[nodiscard]] constexpr std::string_view to_string(EventSource src) noexcept {
  switch (src) {
    case EventSource::GATEWAY_NEW:
      return "GATEWAY_NEW";
    case EventSource::RISK_REJECT:
      return "RISK_REJECT";
    case EventSource::EXCHANGE_ACK:
      return "EXCHANGE_ACK";
    case EventSource::EXCHANGE_WS:
      return "EXCHANGE_WS";
    case EventSource::RECONCILE:
      return "RECONCILE";
  }
  return "UNKNOWN";
}

[[nodiscard]] constexpr std::optional<EventSource> parse_event_source(
    std::string_view s) noexcept {
  if (s == "GATEWAY_NEW") return EventSource::GATEWAY_NEW;
  if (s == "RISK_REJECT") return EventSource::RISK_REJECT;
  if (s == "EXCHANGE_ACK") return EventSource::EXCHANGE_ACK;
  if (s == "EXCHANGE_WS") return EventSource::EXCHANGE_WS;
  if (s == "RECONCILE") return EventSource::RECONCILE;
  return std::nullopt;
}

/// Outcome classification for amend/modify responses (notably Binance `cancelReplace`).
enum class ModifyOutcome : std::uint8_t {
  NONE = 0,
  FULL_SUCCESS = 1,
  PARTIAL_CANCEL_ONLY = 2,
  REJECTED = 3,
};

[[nodiscard]] constexpr std::string_view to_string(ModifyOutcome m) noexcept {
  switch (m) {
    case ModifyOutcome::NONE:
      return "NONE";
    case ModifyOutcome::FULL_SUCCESS:
      return "FULL_SUCCESS";
    case ModifyOutcome::PARTIAL_CANCEL_ONLY:
      return "PARTIAL_CANCEL_ONLY";
    case ModifyOutcome::REJECTED:
      return "REJECTED";
  }
  return "UNKNOWN";
}

[[nodiscard]] constexpr std::optional<ModifyOutcome> parse_modify_outcome(
    std::string_view s) noexcept {
  if (s == "NONE") return ModifyOutcome::NONE;
  if (s == "FULL_SUCCESS") return ModifyOutcome::FULL_SUCCESS;
  if (s == "PARTIAL_CANCEL_ONLY") return ModifyOutcome::PARTIAL_CANCEL_ONLY;
  if (s == "REJECTED") return ModifyOutcome::REJECTED;
  return std::nullopt;
}

/// Normalized exchange-agnostic order update event consumed by `abex_gw` OMS.
///
/// Invariants:
/// - `exec_key` is derived solely from exchange-authoritative payload fields
///   (DESIGN_API.md Section 5.2), never local timestamps or transport envelopes.
/// - `leg_cum_filled_qty` and `leg_cum_filled_quote` are scoped to the specific
///   `exchange_order_id` leg so multi-leg amends preserve monotonic totals.
struct NormalizedEvent {
  std::uint64_t exec_key{0};
  std::string exec_key_str;
  EventSource source{EventSource::EXCHANGE_WS};
  Venue venue{Venue::BINANCE};
  std::string symbol;
  std::string client_order_id;
  std::string venue_cid;
  std::string exchange_order_id;
  std::string replaced_exchange_order_id;

  OrderStatus status{OrderStatus::NEW};
  ModifyOutcome modify_outcome{ModifyOutcome::NONE};

  Decimal price;
  Decimal quantity;
  Decimal leg_cum_filled_qty;
  Decimal leg_cum_filled_quote;

  std::optional<Decimal> last_fill_qty;
  std::optional<Decimal> last_fill_price;
  std::optional<std::string> trade_id;

  std::optional<ErrorCode> error_code;
  std::optional<std::string> venue_error_code;
  std::optional<std::string> error_message;
  std::optional<std::int64_t> retry_after_ms;

  std::int64_t exchange_ts_ms{0};
  std::int64_t recv_ts_ms{0};
};

/// Per-fill audit & fee event (e.g., Deribit `user.trades` or Binance fill details).
/// Stored by `trade_id` in OMS for auditability without double-counting into
/// `OrderRecord::filled_quantity()`.
struct TradeEvent {
  Venue venue{Venue::DERIBIT};
  std::string symbol;
  std::string trade_id;
  std::string exchange_order_id;
  std::string client_order_id;
  Side side{Side::BUY};
  Decimal price;
  Decimal quantity;
  Decimal fee;
  std::string fee_currency;
  std::int64_t exchange_ts_ms{0};
  std::int64_t recv_ts_ms{0};
};

/// Operational health & rate-limit snapshot reported by each Order Entry process
/// and exposed via Gateway `/health`.
struct VenueHealthSnapshot {
  Venue venue{Venue::BINANCE};
  bool oe_connected{false};
  bool exchange_ws_connected{false};
  bool authenticated{false};
  bool ready{false};
  std::int64_t clock_offset_ms{0};
  std::int64_t last_heartbeat_ms{0};
  std::uint64_t active_oe_instance_id{0};
  std::uint64_t rate_limit_used_pct{0};
  std::int64_t rate_limit_cooldown_until_ms{0};
  std::string detail;
};

}  // namespace abex

template <>
struct glz::meta<abex::EventSource> {
  static constexpr std::string_view name = "abex::EventSource";
  using enum abex::EventSource;
  static constexpr auto value = enumerate(
      "GATEWAY_NEW", GATEWAY_NEW,
      "RISK_REJECT", RISK_REJECT,
      "EXCHANGE_ACK", EXCHANGE_ACK,
      "EXCHANGE_WS", EXCHANGE_WS,
      "RECONCILE", RECONCILE);
};

template <>
struct glz::meta<abex::ModifyOutcome> {
  static constexpr std::string_view name = "abex::ModifyOutcome";
  using enum abex::ModifyOutcome;
  static constexpr auto value = enumerate(
      "NONE", NONE,
      "FULL_SUCCESS", FULL_SUCCESS,
      "PARTIAL_CANCEL_ONLY", PARTIAL_CANCEL_ONLY,
      "REJECTED", REJECTED);
};
