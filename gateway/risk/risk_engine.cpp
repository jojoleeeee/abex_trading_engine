#include "gateway/risk/risk_engine.h"

#include "common/time/clock.h"

#include <utility>

namespace abex::risk {
namespace {

[[nodiscard]] std::string instrument_label(Venue venue, std::string_view symbol) {
  std::string out(to_string(venue));
  out.push_back(':');
  out.append(symbol);
  return out;
}

[[nodiscard]] RiskCheckResult allow() {
  return RiskCheckResult{true, ErrorCode::OK, {}};
}

[[nodiscard]] RiskCheckResult reject(ErrorCode code, std::string reason) {
  return RiskCheckResult{false, code, std::move(reason)};
}

[[nodiscard]] Decimal clamp_sub(Decimal lhs, Decimal rhs) noexcept {
  if (lhs <= rhs) {
    return Decimal::zero();
  }
  const auto diff = lhs.checked_sub(rhs);
  return diff.value_or(Decimal::zero());
}

[[nodiscard]] RiskCheckResult check_order_size(const ParsedInstrumentLimit& limit,
                                             Venue venue,
                                             std::string_view symbol,
                                             Decimal qty) {
  if (qty > limit.max_order_size) {
    return reject(ErrorCode::RISK_MAX_ORDER_SIZE,
                  "Order quantity " + qty.to_string() +
                      " exceeds max_order_size " +
                      limit.max_order_size.to_string() + " for " +
                      instrument_label(venue, symbol));
  }
  if (limit.min_order_size.is_positive() && qty < limit.min_order_size) {
    return reject(ErrorCode::RISK_MAX_ORDER_SIZE,
                  "Order quantity " + qty.to_string() +
                      " is below min_order_size " +
                      limit.min_order_size.to_string() + " for " +
                      instrument_label(venue, symbol));
  }
  return allow();
}

[[nodiscard]] RiskCheckResult check_notional(const ParsedInstrumentLimit& limit,
                                           Venue venue,
                                           std::string_view symbol,
                                           Decimal notional) {
  if (notional > limit.max_notional) {
    return reject(ErrorCode::RISK_MAX_NOTIONAL,
                  "Order notional " + notional.to_string() +
                      " exceeds max_notional " +
                      limit.max_notional.to_string() + " for " +
                      instrument_label(venue, symbol));
  }
  if (limit.min_notional.is_positive() && notional < limit.min_notional) {
    return reject(ErrorCode::RISK_MAX_NOTIONAL,
                  "Order notional " + notional.to_string() +
                      " is below min_notional " +
                      limit.min_notional.to_string() + " for " +
                      instrument_label(venue, symbol));
  }
  return allow();
}

[[nodiscard]] bool compute_limit_notional(Venue venue,
                                          std::string_view symbol,
                                          Decimal price,
                                          Decimal qty,
                                          Decimal& notional_out,
                                          RiskCheckResult& reject_out) {
  if (venue == Venue::DERIBIT) {
    notional_out = qty;
    return true;
  }

  const auto prod = price.checked_mul(qty);
  if (!prod.has_value()) {
    reject_out =
        reject(ErrorCode::RISK_MAX_NOTIONAL,
               "Order notional overflows fixed-point Decimal for " +
                   instrument_label(venue, symbol));
    return false;
  }
  notional_out = *prod;
  return true;
}

[[nodiscard]] RiskCheckResult check_position_limit(
    const ParsedInstrumentLimit& limit,
    const InstrumentExposure& exp,
    Venue venue,
    std::string_view symbol,
    Side side,
    Decimal delta_qty) {
  std::optional<Decimal> worst_case;
  std::optional<Decimal> updated_open;

  if (side == Side::BUY) {
    updated_open = exp.open_buy_qty.checked_add(delta_qty);
    if (const auto s1 = exp.net_filled_qty.checked_add(exp.open_buy_qty);
        s1.has_value()) {
      worst_case = s1->checked_add(delta_qty);
    }
  } else {
    updated_open = exp.open_sell_qty.checked_add(delta_qty);
    if (const auto d1 = exp.net_filled_qty.checked_sub(exp.open_sell_qty);
        d1.has_value()) {
      worst_case = d1->checked_sub(delta_qty);
    }
  }

  const std::optional<Decimal> worst_abs =
      worst_case.has_value() ? worst_case->checked_abs() : std::nullopt;
  if (!updated_open.has_value() || !worst_abs.has_value() ||
      *worst_abs > limit.max_position) {
    const std::string worst_str =
        worst_abs.has_value() ? worst_abs->to_string() : "<overflow>";
    return reject(ErrorCode::RISK_POSITION_LIMIT,
                  "Worst-case position exposure " + worst_str +
                      " exceeds max_position " +
                      limit.max_position.to_string() + " for " +
                      instrument_label(venue, symbol));
  }
  return allow();
}

}  // namespace

RiskEngine::RiskEngine() : RiskEngine(Options{}) {}

RiskEngine::RiskEngine(Options options)
    : ref_price_provider_(std::move(options.ref_price_provider)),
      clock_ms_(options.clock_ms ? std::move(options.clock_ms)
                                 : ClockFn(&abex::realtime_ms)),
      ref_price_ttl_ms_(options.ref_price_ttl_ms) {}

bool RiskEngine::load_from_file(const std::filesystem::path& path,
                                std::string* err) {
  std::lock_guard<std::mutex> reload_lock(reload_mutex_);

  if (!hot_config_.load_initial(path, abex::config::validate_risk_limits, err)) {
    return false;
  }

  auto cfg_snap = hot_config_.snapshot();
  const std::uint64_t next_version = ++snapshot_version_;
  auto parsed = build_parsed_snapshot(std::move(cfg_snap), next_version);

  {
    std::lock_guard<std::mutex> limits_lock(limits_mutex_);
    limits_snapshot_ = std::move(parsed);
  }
  return true;
}

abex::config::ReloadResult RiskEngine::reload_from_file() {
  std::lock_guard<std::mutex> reload_lock(reload_mutex_);

  const auto res =
      hot_config_.reload_if_changed(abex::config::validate_risk_limits);
  if (res.status == abex::config::ReloadStatus::Reloaded) {
    auto cfg_snap = hot_config_.snapshot();
    const std::uint64_t next_version = ++snapshot_version_;
    auto parsed = build_parsed_snapshot(std::move(cfg_snap), next_version);

    std::lock_guard<std::mutex> limits_lock(limits_mutex_);
    limits_snapshot_ = std::move(parsed);
  }
  return res;
}

bool RiskEngine::apply_config(const abex::config::RiskLimitsConfig& cfg,
                              std::string* err) {
  if (!abex::config::validate_risk_limits(cfg, err)) {
    return false;
  }

  std::lock_guard<std::mutex> reload_lock(reload_mutex_);
  auto cfg_snap = std::make_shared<const abex::config::RiskLimitsConfig>(cfg);
  const std::uint64_t next_version = ++snapshot_version_;
  auto parsed = build_parsed_snapshot(std::move(cfg_snap), next_version);

  {
    std::lock_guard<std::mutex> limits_lock(limits_mutex_);
    limits_snapshot_ = std::move(parsed);
  }
  return true;
}

RiskCheckResult RiskEngine::check_and_reserve_new(const SendOrderCmd& cmd) {
  if (!cmd.quantity.is_positive()) {
    return reject(ErrorCode::VALIDATION_ERROR,
                  "Order quantity must be positive");
  }
  if (cmd.venue == Venue::BINANCE && cmd.type == OrderType::LIMIT) {
    if (!cmd.price.has_value() || !cmd.price->is_positive()) {
      return reject(ErrorCode::VALIDATION_ERROR,
                    "LIMIT order on BINANCE requires a positive price");
    }
  } else if (cmd.price.has_value() && !cmd.price->is_positive()) {
    return reject(ErrorCode::VALIDATION_ERROR, "Order price must be positive");
  }

  const auto limits_snap = current_limits();
  if (!limits_snap) {
    return reject(ErrorCode::VALIDATION_ERROR,
                  "Risk limits have not been loaded");
  }

  const auto lim_it =
      limits_snap->limits.find(InstrumentKeyView{cmd.venue, cmd.symbol});
  if (lim_it == limits_snap->limits.end()) {
    return reject(ErrorCode::VALIDATION_ERROR,
                  "No risk limits configured for " +
                      instrument_label(cmd.venue, cmd.symbol));
  }
  const ParsedInstrumentLimit& limit = lim_it->second;

  if (auto size_res =
          check_order_size(limit, cmd.venue, cmd.symbol, cmd.quantity);
      !size_res.allowed) {
    return size_res;
  }

  Decimal notional;
  if (cmd.venue == Venue::DERIBIT) {
    notional = cmd.quantity;
  } else if (cmd.type == OrderType::LIMIT) {
    RiskCheckResult notional_err;
    if (!compute_limit_notional(cmd.venue, cmd.symbol, *cmd.price, cmd.quantity,
                                notional, notional_err)) {
      return notional_err;
    }
  } else {
    const std::optional<Decimal> ref_price =
        resolve_reference_price(cmd.venue, cmd.symbol);
    if (!ref_price.has_value()) {
      return reject(ErrorCode::RISK_MAX_NOTIONAL,
                    "Reference price unavailable for MARKET order on " +
                        instrument_label(cmd.venue, cmd.symbol));
    }
    RiskCheckResult notional_err;
    if (!compute_limit_notional(cmd.venue, cmd.symbol, *ref_price, cmd.quantity,
                                notional, notional_err)) {
      return notional_err;
    }
  }

  if (auto notional_res =
          check_notional(limit, cmd.venue, cmd.symbol, notional);
      !notional_res.allowed) {
    return notional_res;
  }

  const InstrumentExposure current_exp = exposure(cmd.venue, cmd.symbol);
  if (auto pos_res = check_position_limit(limit, current_exp, cmd.venue,
                                          cmd.symbol, cmd.side, cmd.quantity);
      !pos_res.allowed) {
    return pos_res;
  }

  auto [exp_it, inserted] =
      exposures_.try_emplace(InstrumentKeyView{cmd.venue, cmd.symbol});
  (void)inserted;
  if (cmd.side == Side::BUY) {
    exp_it->second.open_buy_qty += cmd.quantity;
  } else {
    exp_it->second.open_sell_qty += cmd.quantity;
  }
  return allow();
}

RiskCheckResult RiskEngine::check_and_apply_modify(const OrderRecord& existing,
                                                   Decimal new_price,
                                                   Decimal new_quantity) {
  if (!new_quantity.is_positive()) {
    return reject(ErrorCode::VALIDATION_ERROR,
                  "Modified quantity must be positive");
  }
  if (new_quantity <= existing.filled_quantity()) {
    return reject(ErrorCode::VALIDATION_ERROR,
                  "Modified quantity " + new_quantity.to_string() +
                      " must exceed filledQuantity " +
                      existing.filled_quantity().to_string());
  }
  if (existing.venue == Venue::BINANCE) {
    if (!new_price.is_positive()) {
      return reject(ErrorCode::VALIDATION_ERROR,
                    "Modified price on BINANCE must be positive");
    }
  } else if (new_price.is_negative()) {
    return reject(ErrorCode::VALIDATION_ERROR,
                  "Modified price must not be negative");
  }

  const auto limits_snap = current_limits();
  if (!limits_snap) {
    return reject(ErrorCode::VALIDATION_ERROR,
                  "Risk limits have not been loaded");
  }

  const auto lim_it = limits_snap->limits.find(
      InstrumentKeyView{existing.venue, existing.symbol});
  if (lim_it == limits_snap->limits.end()) {
    return reject(ErrorCode::VALIDATION_ERROR,
                  "No risk limits configured for " +
                      instrument_label(existing.venue, existing.symbol));
  }
  const ParsedInstrumentLimit& limit = lim_it->second;

  if (auto size_res =
          check_order_size(limit, existing.venue, existing.symbol, new_quantity);
      !size_res.allowed) {
    return size_res;
  }

  Decimal notional;
  RiskCheckResult notional_err;
  if (!compute_limit_notional(existing.venue, existing.symbol, new_price,
                              new_quantity, notional, notional_err)) {
    return notional_err;
  }
  if (auto notional_res =
          check_notional(limit, existing.venue, existing.symbol, notional);
      !notional_res.allowed) {
    return notional_res;
  }

  const auto delta_opt = new_quantity.checked_sub(existing.quantity);
  if (!delta_opt.has_value()) {
    return reject(ErrorCode::VALIDATION_ERROR,
                  "Order quantity delta overflow");
  }
  const Decimal delta_qty = *delta_opt;

  if (delta_qty.is_positive()) {
    const InstrumentExposure current_exp =
        exposure(existing.venue, existing.symbol);
    if (auto pos_res =
            check_position_limit(limit, current_exp, existing.venue,
                                 existing.symbol, existing.side, delta_qty);
        !pos_res.allowed) {
      return pos_res;
    }

    auto [exp_it, inserted] = exposures_.try_emplace(
        InstrumentKeyView{existing.venue, existing.symbol});
    (void)inserted;
    if (existing.side == Side::BUY) {
      exp_it->second.open_buy_qty += delta_qty;
    } else {
      exp_it->second.open_sell_qty += delta_qty;
    }
  } else if (delta_qty.is_negative()) {
    const auto release_opt = delta_qty.checked_abs();
    if (!release_opt.has_value()) {
      return reject(ErrorCode::VALIDATION_ERROR,
                    "Order quantity release overflow");
    }
    const Decimal released_qty = *release_opt;
    if (auto exp_it = exposures_.find(
            InstrumentKeyView{existing.venue, existing.symbol});
        exp_it != exposures_.end()) {
      if (existing.side == Side::BUY) {
        exp_it->second.open_buy_qty =
            clamp_sub(exp_it->second.open_buy_qty, released_qty);
      } else {
        exp_it->second.open_sell_qty =
            clamp_sub(exp_it->second.open_sell_qty, released_qty);
      }
    }
  }

  return allow();
}

void RiskEngine::on_fill(Venue venue,
                         std::string_view symbol,
                         Side side,
                         Decimal delta_filled_qty) {
  if (!delta_filled_qty.is_positive()) {
    return;
  }

  auto [exp_it, inserted] =
      exposures_.try_emplace(InstrumentKeyView{venue, symbol});
  (void)inserted;

  if (side == Side::BUY) {
    exp_it->second.open_buy_qty =
        clamp_sub(exp_it->second.open_buy_qty, delta_filled_qty);
    exp_it->second.net_filled_qty += delta_filled_qty;
  } else {
    exp_it->second.open_sell_qty =
        clamp_sub(exp_it->second.open_sell_qty, delta_filled_qty);
    exp_it->second.net_filled_qty -= delta_filled_qty;
  }
}

void RiskEngine::on_release(Venue venue,
                            std::string_view symbol,
                            Side side,
                            Decimal released_open_qty) {
  if (!released_open_qty.is_positive()) {
    return;
  }

  auto exp_it = exposures_.find(InstrumentKeyView{venue, symbol});
  if (exp_it == exposures_.end()) {
    return;
  }

  if (side == Side::BUY) {
    exp_it->second.open_buy_qty =
        clamp_sub(exp_it->second.open_buy_qty, released_open_qty);
  } else {
    exp_it->second.open_sell_qty =
        clamp_sub(exp_it->second.open_sell_qty, released_open_qty);
  }
}

void RiskEngine::seed_position(Venue venue,
                               std::string_view symbol,
                               Decimal net_filled_qty) {
  auto [exp_it, inserted] =
      exposures_.try_emplace(InstrumentKeyView{venue, symbol});
  (void)inserted;
  exp_it->second.net_filled_qty = net_filled_qty;
}

void RiskEngine::seed_exposure(Venue venue,
                               std::string_view symbol,
                               Decimal net_filled_qty,
                               Decimal open_buy_qty,
                               Decimal open_sell_qty) {
  auto [exp_it, inserted] =
      exposures_.try_emplace(InstrumentKeyView{venue, symbol});
  (void)inserted;
  exp_it->second.net_filled_qty = net_filled_qty;
  exp_it->second.open_buy_qty =
      open_buy_qty.is_negative() ? Decimal::zero() : open_buy_qty;
  exp_it->second.open_sell_qty =
      open_sell_qty.is_negative() ? Decimal::zero() : open_sell_qty;
}

void RiskEngine::restore_open(Venue venue,
                              std::string_view symbol,
                              Side side,
                              Decimal restored_open_qty) {
  if (!restored_open_qty.is_positive()) {
    return;
  }
  auto [exp_it, inserted] =
      exposures_.try_emplace(InstrumentKeyView{venue, symbol});
  (void)inserted;
  if (side == Side::BUY) {
    exp_it->second.open_buy_qty += restored_open_qty;
  } else {
    exp_it->second.open_sell_qty += restored_open_qty;
  }
}

InstrumentExposure RiskEngine::exposure(Venue venue,
                                        std::string_view symbol) const {
  const auto it = exposures_.find(InstrumentKeyView{venue, symbol});
  if (it == exposures_.end()) {
    return InstrumentExposure{};
  }
  return it->second;
}

void RiskEngine::set_reference_price_provider(ReferencePriceProvider provider) {
  ref_price_provider_ = std::move(provider);
}

void RiskEngine::update_reference_price(Venue venue,
                                        std::string_view symbol,
                                        Decimal price) {
  if (!price.is_positive()) {
    return;
  }
  const std::int64_t now_ms = clock_ms_();
  auto [it, inserted] =
      ref_price_cache_.try_emplace(InstrumentKeyView{venue, symbol});
  (void)inserted;
  it->second = ReferencePriceQuote{price, now_ms};
}

void RiskEngine::clear_reference_price_cache() {
  ref_price_cache_.clear();
}

std::shared_ptr<const abex::config::RiskLimitsConfig>
RiskEngine::config_snapshot() const noexcept {
  const auto snap = current_limits();
  return snap ? snap->raw_config : nullptr;
}

std::uint64_t RiskEngine::config_version() const noexcept {
  const auto snap = current_limits();
  return snap ? snap->version : 0;
}

bool RiskEngine::seed_positions_from_exchange() const noexcept {
  const auto snap = current_limits();
  return (snap && snap->raw_config)
             ? snap->raw_config->seed_positions_from_exchange
             : false;
}

std::shared_ptr<const ParsedLimitsSnapshot> RiskEngine::current_limits()
    const noexcept {
  std::lock_guard<std::mutex> limits_lock(limits_mutex_);
  return limits_snapshot_;
}

std::optional<Decimal> RiskEngine::resolve_reference_price(
    Venue venue, std::string_view symbol) {
  const std::int64_t now_ms = clock_ms_();
  const InstrumentKeyView key{venue, symbol};

  if (auto it = ref_price_cache_.find(key); it != ref_price_cache_.end()) {
    const ReferencePriceQuote& quote = it->second;
    if (quote.price.is_positive() && ref_price_ttl_ms_ > 0 &&
        now_ms >= quote.ts_ms && (now_ms - quote.ts_ms) < ref_price_ttl_ms_) {
      return quote.price;
    }
    ref_price_cache_.erase(it);
  }

  if (!ref_price_provider_) {
    return std::nullopt;
  }

  const std::optional<Decimal> fetched = ref_price_provider_(venue, symbol);
  if (!fetched.has_value() || !fetched->is_positive()) {
    return std::nullopt;
  }

  auto [it, inserted] = ref_price_cache_.try_emplace(key);
  (void)inserted;
  it->second = ReferencePriceQuote{*fetched, now_ms};
  return *fetched;
}

std::shared_ptr<const ParsedLimitsSnapshot> RiskEngine::build_parsed_snapshot(
    std::shared_ptr<const abex::config::RiskLimitsConfig> cfg,
    std::uint64_t version) {
  auto parsed = std::make_shared<ParsedLimitsSnapshot>();
  parsed->raw_config = std::move(cfg);
  parsed->version = version;

  if (!parsed->raw_config) {
    return parsed;
  }

  parsed->limits.reserve(parsed->raw_config->limits.size());
  for (const auto& entry : parsed->raw_config->limits) {
    const std::optional<Venue> venue = abex::parse_venue(entry.venue);
    if (!venue.has_value()) {
      continue;
    }
    ParsedInstrumentLimit lim;
    lim.max_order_size =
        Decimal::parse(entry.max_order_size).value_or(Decimal::zero());
    lim.min_order_size =
        Decimal::parse(entry.min_order_size).value_or(Decimal::zero());
    lim.max_notional =
        Decimal::parse(entry.max_notional).value_or(Decimal::zero());
    lim.min_notional =
        Decimal::parse(entry.min_notional).value_or(Decimal::zero());
    lim.max_position =
        Decimal::parse(entry.max_position).value_or(Decimal::zero());

    parsed->limits.insert_or_assign(InstrumentKey{*venue, entry.symbol}, lim);
  }
  return parsed;
}

}  // namespace abex::risk
