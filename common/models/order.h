#pragma once

#include "common/decimal/fixed_decimal.h"
#include "common/errors/error_codes.h"
#include "common/time/clock.h"

#include <glaze/glaze.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace abex {

/// Supported execution venues.
enum class Venue : std::uint8_t {
  DERIBIT = 0,
  BINANCE = 1,
};

[[nodiscard]] constexpr std::string_view to_string(Venue v) noexcept {
  switch (v) {
    case Venue::DERIBIT:
      return "DERIBIT";
    case Venue::BINANCE:
      return "BINANCE";
  }
  return "UNKNOWN";
}

[[nodiscard]] constexpr std::optional<Venue> parse_venue(std::string_view s) noexcept {
  if (s == "DERIBIT") return Venue::DERIBIT;
  if (s == "BINANCE") return Venue::BINANCE;
  return std::nullopt;
}

/// Order side.
enum class Side : std::uint8_t {
  BUY = 0,
  SELL = 1,
};

[[nodiscard]] constexpr std::string_view to_string(Side s) noexcept {
  switch (s) {
    case Side::BUY:
      return "BUY";
    case Side::SELL:
      return "SELL";
  }
  return "UNKNOWN";
}

[[nodiscard]] constexpr std::optional<Side> parse_side(std::string_view s) noexcept {
  if (s == "BUY") return Side::BUY;
  if (s == "SELL") return Side::SELL;
  return std::nullopt;
}

/// Order execution type.
enum class OrderType : std::uint8_t {
  LIMIT = 0,
  MARKET = 1,
};

[[nodiscard]] constexpr std::string_view to_string(OrderType t) noexcept {
  switch (t) {
    case OrderType::LIMIT:
      return "LIMIT";
    case OrderType::MARKET:
      return "MARKET";
  }
  return "UNKNOWN";
}

[[nodiscard]] constexpr std::optional<OrderType> parse_order_type(std::string_view s) noexcept {
  if (s == "LIMIT") return OrderType::LIMIT;
  if (s == "MARKET") return OrderType::MARKET;
  return std::nullopt;
}

/// Time-in-force policy.
enum class TimeInForce : std::uint8_t {
  GTC = 0,
  IOC = 1,
  FOK = 2,
};

[[nodiscard]] constexpr std::string_view to_string(TimeInForce tif) noexcept {
  switch (tif) {
    case TimeInForce::GTC:
      return "GTC";
    case TimeInForce::IOC:
      return "IOC";
    case TimeInForce::FOK:
      return "FOK";
  }
  return "UNKNOWN";
}

[[nodiscard]] constexpr std::optional<TimeInForce> parse_time_in_force(
    std::string_view s) noexcept {
  if (s == "GTC") return TimeInForce::GTC;
  if (s == "IOC") return TimeInForce::IOC;
  if (s == "FOK") return TimeInForce::FOK;
  return std::nullopt;
}

/// Normalized deterministic order lifecycle states (DESIGN_API.md Section 5.1).
enum class OrderStatus : std::uint8_t {
  NEW = 0,
  LIVE = 1,
  PARTIALLY_FILLED = 2,
  FILLED = 3,
  CANCELED = 4,
  REJECTED = 5,
};

[[nodiscard]] constexpr std::string_view to_string(OrderStatus st) noexcept {
  switch (st) {
    case OrderStatus::NEW:
      return "NEW";
    case OrderStatus::LIVE:
      return "LIVE";
    case OrderStatus::PARTIALLY_FILLED:
      return "PARTIALLY_FILLED";
    case OrderStatus::FILLED:
      return "FILLED";
    case OrderStatus::CANCELED:
      return "CANCELED";
    case OrderStatus::REJECTED:
      return "REJECTED";
  }
  return "UNKNOWN";
}

[[nodiscard]] constexpr std::optional<OrderStatus> parse_order_status(
    std::string_view s) noexcept {
  if (s == "NEW") return OrderStatus::NEW;
  if (s == "LIVE") return OrderStatus::LIVE;
  if (s == "PARTIALLY_FILLED") return OrderStatus::PARTIALLY_FILLED;
  if (s == "FILLED") return OrderStatus::FILLED;
  if (s == "CANCELED") return OrderStatus::CANCELED;
  if (s == "REJECTED") return OrderStatus::REJECTED;
  return std::nullopt;
}

/// Returns true iff `st` is an immutable terminal state (`FILLED`, `CANCELED`, `REJECTED`).
[[nodiscard]] constexpr bool is_terminal(OrderStatus st) noexcept {
  return st == OrderStatus::FILLED || st == OrderStatus::CANCELED ||
         st == OrderStatus::REJECTED;
}

/// Returns monotonic rank for state-machine progression:
/// `NEW = 0, LIVE = 1, PARTIALLY_FILLED = 2, terminal = 3`.
[[nodiscard]] constexpr int status_rank(OrderStatus st) noexcept {
  switch (st) {
    case OrderStatus::NEW:
      return 0;
    case OrderStatus::LIVE:
      return 1;
    case OrderStatus::PARTIALLY_FILLED:
      return 2;
    case OrderStatus::FILLED:
    case OrderStatus::CANCELED:
    case OrderStatus::REJECTED:
      return 3;
  }
  return 3;
}

/// Internal OMS authoritative order record supporting multi-leg amends
/// (e.g., Binance `cancelReplace`) and monotonic fill accounting.
///
/// Invariants:
/// - Owned exclusively by `abex_gw`'s single-writer Core thread (no internal mutex).
/// - `filled_quantity() == prior_legs_filled_qty + active_leg_filled_qty`.
/// - `filled_quote() == prior_legs_filled_quote + active_leg_filled_quote`.
/// - `remaining_quantity()` is `0` whenever `is_terminal(status)` is true, and
///   `max(0, quantity - filled_quantity())` while active.
/// - `avg_fill_price()` returns `std::nullopt` when `filled_quantity()` is zero;
///   otherwise `filled_quote() / filled_quantity()`.
struct OrderRecord {
  std::string client_order_id;
  std::string exchange_order_id;
  Venue venue{Venue::BINANCE};
  std::string symbol;
  Side side{Side::BUY};
  OrderType type{OrderType::LIMIT};
  Decimal price;
  Decimal quantity;
  TimeInForce tif{TimeInForce::GTC};
  OrderStatus status{OrderStatus::NEW};

  std::string active_venue_cid;
  std::vector<std::string> superseded_exchange_order_ids;

  Decimal prior_legs_filled_qty;
  Decimal prior_legs_filled_quote;
  Decimal active_leg_filled_qty;
  Decimal active_leg_filled_quote;

  std::uint64_t revision{0};
  std::uint64_t version{1};

  std::optional<ErrorCode> reject_code;
  std::optional<std::string> reject_reason;

  std::int64_t created_at_ms{0};
  std::int64_t updated_at_ms{0};
  std::int64_t last_exchange_ts{0};

  std::string request_fingerprint;

  /// Cumulative filled quantity across all legs.
  [[nodiscard]] Decimal filled_quantity() const {
    return prior_legs_filled_qty + active_leg_filled_qty;
  }

  /// Cumulative filled quote notional across all legs (`sum(fill_qty * fill_price)`).
  [[nodiscard]] Decimal filled_quote() const {
    return prior_legs_filled_quote + active_leg_filled_quote;
  }

  /// Remaining open quantity while active; `"0"` in terminal states.
  [[nodiscard]] Decimal remaining_quantity() const {
    if (is_terminal(status)) {
      return Decimal::zero();
    }
    const Decimal rem = quantity - filled_quantity();
    return rem.is_negative() ? Decimal::zero() : rem;
  }

  /// Weighted average fill price across all legs, or `std::nullopt` if unfilled.
  [[nodiscard]] std::optional<Decimal> avg_fill_price() const {
    const Decimal fq = filled_quantity();
    if (fq.is_zero()) {
      return std::nullopt;
    }
    return filled_quote().checked_div(fq);
  }
};

/// Unified client-facing JSON view matching DESIGN_API.md Section 3.2.
/// Declared in named namespace `abex` for glaze reflection.
struct OrderView {
  std::string clientOrderId;
  std::optional<std::string> exchangeOrderId;
  Venue venue{Venue::BINANCE};
  std::string symbol;
  Side side{Side::BUY};
  OrderType type{OrderType::LIMIT};
  std::optional<std::string> price;
  std::string quantity;
  TimeInForce timeInForce{TimeInForce::GTC};
  OrderStatus status{OrderStatus::NEW};
  std::string filledQuantity;
  std::string remainingQuantity;
  std::optional<std::string> avgFillPrice;
  std::optional<std::string> rejectCode;
  std::optional<std::string> rejectReason;
  std::uint64_t version{0};
  std::string createdAt;
  std::string updatedAt;
};

/// Projects an internal `OrderRecord` into its external `OrderView`.
[[nodiscard]] inline OrderView to_order_view(const OrderRecord& rec) {
  OrderView view;
  view.clientOrderId = rec.client_order_id;
  if (!rec.exchange_order_id.empty()) {
    view.exchangeOrderId = rec.exchange_order_id;
  }
  view.venue = rec.venue;
  view.symbol = rec.symbol;
  view.side = rec.side;
  view.type = rec.type;
  if (!(rec.type == OrderType::MARKET && rec.price.is_zero())) {
    view.price = rec.price.to_string();
  }
  view.quantity = rec.quantity.to_string();
  view.timeInForce = rec.tif;
  view.status = rec.status;
  view.filledQuantity = rec.filled_quantity().to_string();
  view.remainingQuantity = rec.remaining_quantity().to_string();
  if (const auto avg = rec.avg_fill_price(); avg.has_value()) {
    view.avgFillPrice = avg->to_string();
  }
  if (rec.reject_code.has_value()) {
    view.rejectCode = std::string(to_string(*rec.reject_code));
  }
  view.rejectReason = rec.reject_reason;
  view.version = rec.version;
  view.createdAt = format_iso8601_utc(rec.created_at_ms);
  view.updatedAt = format_iso8601_utc(rec.updated_at_ms);
  return view;
}

}  // namespace abex

template <>
struct glz::meta<abex::Venue> {
  static constexpr std::string_view name = "abex::Venue";
  using enum abex::Venue;
  static constexpr auto value = enumerate("DERIBIT", DERIBIT, "BINANCE", BINANCE);
};

template <>
struct glz::meta<abex::Side> {
  static constexpr std::string_view name = "abex::Side";
  using enum abex::Side;
  static constexpr auto value = enumerate("BUY", BUY, "SELL", SELL);
};

template <>
struct glz::meta<abex::OrderType> {
  static constexpr std::string_view name = "abex::OrderType";
  using enum abex::OrderType;
  static constexpr auto value = enumerate("LIMIT", LIMIT, "MARKET", MARKET);
};

template <>
struct glz::meta<abex::TimeInForce> {
  static constexpr std::string_view name = "abex::TimeInForce";
  using enum abex::TimeInForce;
  static constexpr auto value = enumerate("GTC", GTC, "IOC", IOC, "FOK", FOK);
};

template <>
struct glz::meta<abex::OrderStatus> {
  static constexpr std::string_view name = "abex::OrderStatus";
  using enum abex::OrderStatus;
  static constexpr auto value = enumerate(
      "NEW", NEW,
      "LIVE", LIVE,
      "PARTIALLY_FILLED", PARTIALLY_FILLED,
      "FILLED", FILLED,
      "CANCELED", CANCELED,
      "REJECTED", REJECTED);
};
