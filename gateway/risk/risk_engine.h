#pragma once

#include "common/config/config_loader.h"
#include "common/containers/hash_map.h"
#include "common/decimal/fixed_decimal.h"
#include "common/errors/error_codes.h"
#include "common/models/commands.h"
#include "common/models/order.h"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace abex::risk {

/// Cached reference-price quote used to estimate notional value for Binance
/// Spot `MARKET` orders.
///
/// Invariants:
/// - `price` is strictly positive when stored in the cache.
/// - `ts_ms` is the clock timestamp (milliseconds) when the quote was recorded.
struct ReferencePriceQuote {
  Decimal price;
  std::int64_t ts_ms{0};
};

/// Callback invoked on cache miss/expiration to fetch a current reference price
/// for `(venue, symbol)`. Returning `std::nullopt` or a non-positive price
/// signals unavailability and causes `MARKET` order checks to reject with
/// `ErrorCode::RISK_MAX_NOTIONAL`.
using ReferencePriceProvider =
    std::function<std::optional<Decimal>(Venue, std::string_view symbol)>;

/// Result of a pre-trade risk check (`check_and_reserve_new` or
/// `check_and_apply_modify`).
///
/// Invariants:
/// - When `allowed` is `true`, `code == ErrorCode::OK` and `reason` is empty.
/// - When `allowed` is `false`, `code != ErrorCode::OK`, `reason` is non-empty,
///   and instrument exposure remains completely unchanged (atomic rollback).
struct RiskCheckResult {
  bool allowed{false};
  ErrorCode code{ErrorCode::OK};
  std::string reason;

  [[nodiscard]] explicit operator bool() const noexcept { return allowed; }
};

/// Per-instrument worst-case position and open-order exposure state.
///
/// Invariants:
/// - `open_buy_qty >= 0` and `open_sell_qty >= 0` at all times.
/// - `net_filled_qty` is signed (`> 0` net long, `< 0` net short).
/// - Worst-case long exposure = `|net_filled_qty + open_buy_qty|`.
/// - Worst-case short exposure = `|net_filled_qty - open_sell_qty|`.
struct InstrumentExposure {
  Decimal net_filled_qty;
  Decimal open_buy_qty;
  Decimal open_sell_qty;
};

/// Non-owning lookup view for `(Venue, symbol)` hash-map queries.
struct InstrumentKeyView {
  Venue venue{Venue::BINANCE};
  std::string_view symbol;
};

/// Owning key for per-instrument risk limits, exposures, and reference prices.
struct InstrumentKey {
  Venue venue{Venue::BINANCE};
  std::string symbol;

  InstrumentKey() = default;
  InstrumentKey(Venue v, std::string s) : venue(v), symbol(std::move(s)) {}
  explicit InstrumentKey(InstrumentKeyView view)
      : venue(view.venue), symbol(view.symbol) {}
};

/// Transparent hash functor enabling zero-allocation `InstrumentKeyView`
/// lookups in `abex::HashMap`.
struct InstrumentKeyHash {
  using is_transparent = void;

  [[nodiscard]] std::size_t operator()(const InstrumentKey& key) const noexcept {
    return hash_parts(key.venue, key.symbol);
  }

  [[nodiscard]] std::size_t operator()(
      const InstrumentKeyView& key) const noexcept {
    return hash_parts(key.venue, key.symbol);
  }

 private:
  [[nodiscard]] static std::size_t hash_parts(Venue venue,
                                              std::string_view symbol) noexcept {
    const std::size_t h1 =
        std::hash<std::uint8_t>{}(static_cast<std::uint8_t>(venue));
    const std::size_t h2 = std::hash<std::string_view>{}(symbol);
    return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
  }
};

/// Transparent equality functor for `InstrumentKey` / `InstrumentKeyView`.
struct InstrumentKeyEqual {
  using is_transparent = void;

  [[nodiscard]] bool operator()(const InstrumentKey& lhs,
                                const InstrumentKey& rhs) const noexcept {
    return lhs.venue == rhs.venue && lhs.symbol == rhs.symbol;
  }

  [[nodiscard]] bool operator()(const InstrumentKey& lhs,
                                const InstrumentKeyView& rhs) const noexcept {
    return lhs.venue == rhs.venue && lhs.symbol == rhs.symbol;
  }

  [[nodiscard]] bool operator()(const InstrumentKeyView& lhs,
                                const InstrumentKey& rhs) const noexcept {
    return lhs.venue == rhs.venue && lhs.symbol == rhs.symbol;
  }

  [[nodiscard]] bool operator()(const InstrumentKeyView& lhs,
                                const InstrumentKeyView& rhs) const noexcept {
    return lhs.venue == rhs.venue && lhs.symbol == rhs.symbol;
  }
};

/// Parsed per-instrument decimal thresholds derived from a validated
/// `abex::config::InstrumentRiskLimit`.
struct ParsedInstrumentLimit {
  Decimal max_order_size;
  Decimal min_order_size;
  Decimal max_notional;
  Decimal min_notional;
  Decimal max_position;
};

/// Immutable parsed snapshot of `RiskLimitsConfig` used by hot-path risk
/// checks without re-parsing decimal strings.
struct ParsedLimitsSnapshot {
  std::shared_ptr<const abex::config::RiskLimitsConfig> raw_config;
  abex::HashMap<InstrumentKey, ParsedInstrumentLimit, InstrumentKeyHash,
                InstrumentKeyEqual>
      limits;
  std::uint64_t version{0};
};

/// Gateway pre-trade risk engine with hot-reloadable configuration and
/// worst-case per-instrument exposure tracking.
///
/// Functional Contracts:
/// 1. Order Size (`ErrorCode::RISK_MAX_ORDER_SIZE`):
///    - Rejects `quantity > max_order_size`.
///    - When `min_order_size > 0`, rejects `quantity < min_order_size`; when
///      `min_order_size == 0`, small positive quantities are permitted.
/// 2. Order Notional (`ErrorCode::RISK_MAX_NOTIONAL`):
///    - `Venue::BINANCE` (spot):
///      - `LIMIT`: `notional = price * quantity`.
///      - `MARKET`: queries 5s TTL reference-price cache (or invokes
///        `ReferencePriceProvider` on miss/expiry) and computes
///        `notional = ref_price * quantity`; rejects if reference price is
///        unavailable or non-positive.
///    - `Venue::DERIBIT` (inverse perpetual): `notional = quantity` (USD face
///      value) for both `LIMIT` and `MARKET`.
///    - Rejects `notional > max_notional`, `notional < min_notional` (when
///      `min_notional > 0`), or `Decimal` multiplication overflow.
/// 3. Worst-Case Position Limit (`ErrorCode::RISK_POSITION_LIMIT`):
///    - `Side::BUY`: `|(net_filled_qty + open_buy_qty + delta)| <= max_position`.
///    - `Side::SELL`: `|(net_filled_qty - open_sell_qty - delta)| <= max_position`.
///    - Rejected checks leave `InstrumentExposure` untouched.
/// 4. Modify Validation (`check_and_apply_modify`):
///    - Always re-validates size and notional using updated `(new_price,
///      new_quantity)`, preventing price-only increases on Binance `LIMIT` orders
///      from bypassing `max_notional`.
///    - Computes `delta_qty = new_quantity - existing.quantity`: if positive,
///      checks worst-case position limit for `delta_qty` and reserves it; if
///      negative (and all size/notional checks succeed), releases `-delta_qty`
///      from open exposure.
/// 5. Hot-Reload & Rollback:
///    - `load_from_file()` and `reload_from_file()` delegate to
///      `HotReloadableConfig<RiskLimitsConfig>` with `validate_risk_limits`.
///    - Failed reloads (missing file, malformed JSON, invalid thresholds such
///      as `max_notional <= 0`) return `ReloadStatus::Failed` and preserve the
///      previously active limits intact.
///
/// Thread-Safety & Lifetime:
/// - Order-state methods (`check_and_reserve_new`, `check_and_apply_modify`,
///   `on_fill`, `on_release`, `seed_position`, `exposure`,
///   `update_reference_price`, `clear_reference_price_cache`) are designed for
///   single-writer Core trading thread ownership and are NOT mutex-locked for
///   exposure/cache mutations.
/// - `reload_from_file()`, `load_from_file()`, `apply_config()`,
///   `config_snapshot()`, and `config_version()` are thread-safe with respect
///   to concurrent Core risk checks: file I/O, JSON parsing, and validation
///   execute outside `limits_mutex_`, and only the immutable
///   `ParsedLimitsSnapshot` pointer swap acquires `limits_mutex_`.
/// - External callers must ensure injected `clock_ms` and `ReferencePriceProvider`
///   callbacks remain valid for the lifetime of `RiskEngine`.
class RiskEngine {
 public:
  static constexpr std::int64_t kDefaultRefPriceTtlMs = 5000;

  using ClockFn = std::function<std::int64_t()>;

  /// Dependency injection options for testing and runtime wiring.
  struct Options {
    ReferencePriceProvider ref_price_provider{};
    ClockFn clock_ms{};
    std::int64_t ref_price_ttl_ms{kDefaultRefPriceTtlMs};
  };

  /// Constructs a `RiskEngine` using wall-clock `realtime_ms()`, 5s reference
  /// price TTL, and no initial limits or `ReferencePriceProvider`.
  RiskEngine();

  /// Constructs a `RiskEngine` with explicit options (e.g., mock clock,
  /// custom TTL, and `ReferencePriceProvider`).
  explicit RiskEngine(Options options);

  RiskEngine(const RiskEngine&) = delete;
  RiskEngine& operator=(const RiskEngine&) = delete;
  RiskEngine(RiskEngine&&) = delete;
  RiskEngine& operator=(RiskEngine&&) = delete;

  /// Loads, parses, and validates risk limits from `path`.
  /// On failure, preserves any previously active limits and populates `err`.
  [[nodiscard]] bool load_from_file(const std::filesystem::path& path,
                                    std::string* err = nullptr);

  /// Checks the tracked file for changes, parsing and validating if modified.
  /// On `ReloadStatus::Reloaded`, atomically swaps the active parsed snapshot.
  /// On `ReloadStatus::Failed` or `ReloadStatus::Unchanged`, preserves the
  /// previous valid limits untouched.
  [[nodiscard]] abex::config::ReloadResult reload_from_file();

  /// Validates and installs an explicit in-memory `RiskLimitsConfig` snapshot.
  /// Useful for tests or programmatic overrides without touching disk.
  [[nodiscard]] bool apply_config(const abex::config::RiskLimitsConfig& cfg,
                                  std::string* err = nullptr);

  /// Validates a new order against size, notional, and worst-case position
  /// limits; atomically reserves `cmd.quantity` in open exposure iff allowed.
  [[nodiscard]] RiskCheckResult check_and_reserve_new(const SendOrderCmd& cmd);

  /// Re-validates size and notional for `existing` using `new_price` and
  /// `new_quantity`, checks worst-case position limit when quantity increases,
  /// and adjusts open exposure by `new_quantity - existing.quantity` iff allowed.
  [[nodiscard]] RiskCheckResult check_and_apply_modify(
      const OrderRecord& existing, Decimal new_price, Decimal new_quantity);

  /// Transfers `delta_filled_qty` (> 0) from open exposure (clamped at 0) into
  /// signed `net_filled_qty` (`+delta` for `BUY`, `-delta` for `SELL`).
  void on_fill(Venue venue, std::string_view symbol, Side side,
               Decimal delta_filled_qty);

  /// Releases `released_open_qty` (> 0) from `open_buy_qty` or `open_sell_qty`
  /// (clamped at 0) on cancel or exchange rejection.
  void on_release(Venue venue, std::string_view symbol, Side side,
                  Decimal released_open_qty);

  /// Sets the signed `net_filled_qty` baseline for `(venue, symbol)` during
  /// WAL replay or optional exchange position seeding, preserving any open
  /// quantities already tracked.
  void seed_position(Venue venue, std::string_view symbol,
                     Decimal net_filled_qty);

  /// Atomically sets `net_filled_qty`, `open_buy_qty`, and `open_sell_qty` for
  /// `(venue, symbol)` during WAL replay reconstruction. Negative `open_*_qty`
  /// inputs are clamped to zero.
  void seed_exposure(Venue venue, std::string_view symbol,
                     Decimal net_filled_qty, Decimal open_buy_qty,
                     Decimal open_sell_qty);

  /// Adds `restored_open_qty` (> 0) to `open_buy_qty` or `open_sell_qty`
  /// without re-checking limits. Used as the symmetric counterpart to
  /// `on_release` when rolling back a pre-applied quantity decrease on modify
  /// rejection/race or when reserving an adopted orphan order.
  void restore_open(Venue venue, std::string_view symbol, Side side,
                    Decimal restored_open_qty);

  /// Returns a value copy of the current exposure for `(venue, symbol)` (all
  /// zeros if unseen).
  [[nodiscard]] InstrumentExposure exposure(Venue venue,
                                            std::string_view symbol) const;

  /// Replaces the `ReferencePriceProvider` callback used on `MARKET` orders.
  void set_reference_price_provider(ReferencePriceProvider provider);

  /// Inserts or refreshes a positive cached reference price quote stamped with
  /// the current `clock_ms()`. Non-positive prices are ignored.
  void update_reference_price(Venue venue, std::string_view symbol,
                              Decimal price);

  /// Clears all cached reference price quotes.
  void clear_reference_price_cache();

  /// Returns the active raw configuration snapshot (null if never loaded).
  [[nodiscard]] std::shared_ptr<const abex::config::RiskLimitsConfig>
  config_snapshot() const noexcept;

  /// Returns the monotonically incremented configuration snapshot version.
  [[nodiscard]] std::uint64_t config_version() const noexcept;

  /// Returns `seed_positions_from_exchange` from the active config snapshot
  /// (false if no config is loaded).
  [[nodiscard]] bool seed_positions_from_exchange() const noexcept;

 private:
  [[nodiscard]] std::shared_ptr<const ParsedLimitsSnapshot> current_limits()
      const noexcept;

  [[nodiscard]] std::optional<Decimal> resolve_reference_price(
      Venue venue, std::string_view symbol);

  [[nodiscard]] static std::shared_ptr<const ParsedLimitsSnapshot>
  build_parsed_snapshot(
      std::shared_ptr<const abex::config::RiskLimitsConfig> cfg,
      std::uint64_t version);

  ReferencePriceProvider ref_price_provider_;
  ClockFn clock_ms_;
  std::int64_t ref_price_ttl_ms_{kDefaultRefPriceTtlMs};

  abex::config::HotReloadableConfig<abex::config::RiskLimitsConfig> hot_config_;
  mutable std::mutex reload_mutex_;
  mutable std::mutex limits_mutex_;
  std::shared_ptr<const ParsedLimitsSnapshot> limits_snapshot_;
  std::uint64_t snapshot_version_{0};

  abex::HashMap<InstrumentKey, InstrumentExposure, InstrumentKeyHash,
                InstrumentKeyEqual>
      exposures_;
  abex::HashMap<InstrumentKey, ReferencePriceQuote, InstrumentKeyHash,
                InstrumentKeyEqual>
      ref_price_cache_;
};

}  // namespace abex::risk
