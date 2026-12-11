#include "gateway/oms/order_manager.h"

#include "common/time/clock.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <stdexcept>
#include <utility>

namespace abex::oms {
namespace {

constexpr bool is_venue_cid_char(char ch) noexcept {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
         (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
}

[[nodiscard]] bool is_valid_venue_cid_chars(std::string_view sv) noexcept {
  if (sv.empty()) {
    return false;
  }
  for (const char ch : sv) {
    if (!is_venue_cid_char(ch)) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] std::string sha256_hex_prefix16(std::string_view input) {
  std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
  unsigned int digest_len = 0;
  if (EVP_Digest(input.data(), input.size(), digest.data(), &digest_len,
                 EVP_sha256(), nullptr) != 1 ||
      digest_len != 32) {
    throw std::runtime_error("OpenSSL EVP_Digest(SHA256) failed");
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.resize(16);
  for (std::size_t i = 0; i < 8; ++i) {
    out[i * 2] = kHex[(digest[i] >> 4) & 0x0F];
    out[i * 2 + 1] = kHex[digest[i] & 0x0F];
  }
  return out;
}

[[nodiscard]] std::string make_trade_dedup_key(Venue venue,
                                               std::string_view trade_id) {
  std::string key(to_string(venue));
  key.push_back(':');
  key.append(trade_id);
  return key;
}

struct ScopeExit {
  std::function<void()> fn;
  ~ScopeExit() {
    if (fn) {
      fn();
    }
  }
};

struct AggregatedExposure {
  Decimal net_filled;
  Decimal open_buy;
  Decimal open_sell;
};

}  // namespace

OrderManager::OrderManager(abex::risk::RiskEngine& risk_engine,
                           IOrderEntryRouter* router,
                           abex::persistence::WalWriter* wal,
                           OrderUpdateCallback on_order_update,
                           OrderManagerConfig config)
    : risk_engine_(risk_engine),
      router_(router),
      wal_(wal),
      on_order_update_(std::move(on_order_update)),
      clock_ms_(config.clock_ms ? std::move(config.clock_ms)
                                : std::function<std::int64_t()>(&abex::realtime_ms)),
      pool_(config.order_pool_slab_capacity > 0
                ? config.order_pool_slab_capacity
                : abex::ObjectPool<ManagedOrder>::kDefaultSlabCapacity),
      alive_(std::make_shared<bool>(true)) {}

OrderManager::~OrderManager() {
  if (alive_) {
    *alive_ = false;
  }
}

std::size_t OrderManager::venue_index(Venue v) const noexcept {
  return v == Venue::DERIBIT ? 0U : 1U;
}

void OrderManager::set_venue_ready(Venue venue, bool ready) noexcept {
  venue_ready_[venue_index(venue)] = ready;
}

bool OrderManager::is_venue_ready(Venue venue) const noexcept {
  return venue_ready_[venue_index(venue)];
}

std::int64_t OrderManager::now_ms() const { return clock_ms_(); }

std::string OrderManager::make_venue_cid(std::string_view client_order_id,
                                         std::uint64_t revision) {
  static constexpr std::size_t kMaxBinanceCidLen = 36;
  if (revision == 0) {
    if (client_order_id.size() <= kMaxBinanceCidLen &&
        is_valid_venue_cid_chars(client_order_id)) {
      return std::string(client_order_id);
    }
    return "abx_" + sha256_hex_prefix16(client_order_id) + "_r0";
  }

  const std::string suffix = "_r" + std::to_string(revision);
  if (client_order_id.size() + suffix.size() <= kMaxBinanceCidLen &&
      is_valid_venue_cid_chars(client_order_id)) {
    std::string out(client_order_id);
    out.append(suffix);
    return out;
  }
  return "abx_" + sha256_hex_prefix16(client_order_id) + suffix;
}

CommandResult OrderManager::handle_send_order(const SendOrderCmd& raw_cmd) {
  if (raw_cmd.client_order_id.empty()) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VALIDATION_ERROR,
        .message = "clientOrderId must not be empty",
    };
  }
  if (raw_cmd.symbol.empty()) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VALIDATION_ERROR,
        .message = "symbol must not be empty",
    };
  }
  if (!raw_cmd.quantity.is_positive()) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VALIDATION_ERROR,
        .message = "quantity must be positive",
    };
  }
  if (raw_cmd.type == OrderType::LIMIT) {
    if (!raw_cmd.price.has_value() || !raw_cmd.price->is_positive()) {
      return CommandResult{
          .ok = false,
          .code = ErrorCode::VALIDATION_ERROR,
          .message = "LIMIT order requires a positive price",
      };
    }
  } else if (raw_cmd.price.has_value() && !raw_cmd.price->is_positive()) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VALIDATION_ERROR,
        .message = "order price must be positive when provided",
    };
  }

  SendOrderCmd cmd = raw_cmd;
  if (cmd.created_at_ms == 0) {
    cmd.created_at_ms = now_ms();
  }
  const std::string fingerprint = compute_send_fingerprint(cmd);
  if (cmd.active_venue_cid.empty()) {
    cmd.active_venue_cid = make_venue_cid(cmd.client_order_id, 0);
  }

  // Client retry idempotency check
  if (const auto it = orders_by_cid_.find(cmd.client_order_id);
      it != orders_by_cid_.end() && it->second != nullptr) {
    const ManagedOrder* existing = it->second;
    if (existing->record.request_fingerprint == fingerprint) {
      return CommandResult{
          .ok = true,
          .code = ErrorCode::OK,
          .idempotent_replay = true,
          .order = to_order_view(existing->record),
      };
    }
    return CommandResult{
        .ok = false,
        .code = ErrorCode::CLIENT_ORDER_ID_CONFLICT,
        .message = "clientOrderId '" + cmd.client_order_id +
                   "' already exists with different parameters",
    };
  }

  // Venue connectivity & readiness checks
  if (router_ == nullptr || !router_->is_venue_connected(cmd.venue)) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VENUE_DISCONNECTED,
        .message = "Venue " + std::string(to_string(cmd.venue)) +
                   " OE is disconnected",
    };
  }
  if (!is_venue_ready(cmd.venue) || !router_->is_venue_ready(cmd.venue)) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VENUE_NOT_READY,
        .message = "Venue " + std::string(to_string(cmd.venue)) +
                   " is not ready",
    };
  }

  // Pre-trade risk check & atomic exposure reservation
  const abex::risk::RiskCheckResult risk_res =
      risk_engine_.check_and_reserve_new(cmd);
  if (!risk_res.allowed) {
    if (risk_res.code == ErrorCode::VALIDATION_ERROR) {
      return CommandResult{
          .ok = false,
          .code = ErrorCode::VALIDATION_ERROR,
          .message = risk_res.reason,
      };
    }

    // Store REJECTED order record for RISK_* rejections (DESIGN_API.md 3.1/4.2)
    ManagedOrder* rej = pool_.acquire();
    rej->record.client_order_id = cmd.client_order_id;
    rej->record.venue = cmd.venue;
    rej->record.symbol = cmd.symbol;
    rej->record.side = cmd.side;
    rej->record.type = cmd.type;
    rej->record.price = cmd.price.value_or(Decimal::zero());
    rej->record.quantity = cmd.quantity;
    rej->record.tif = cmd.tif;
    rej->record.status = OrderStatus::NEW;
    rej->record.active_venue_cid = cmd.active_venue_cid;
    rej->record.version = 1;
    rej->record.created_at_ms = cmd.created_at_ms;
    rej->record.updated_at_ms = cmd.created_at_ms;
    rej->record.request_fingerprint = fingerprint;

    orders_by_cid_[rej->record.client_order_id] = rej;
    if (!rej->record.active_venue_cid.empty()) {
      orders_by_venue_cid_[rej->record.active_venue_cid] = rej;
    }

    if (wal_ != nullptr && wal_->is_open()) {
      std::string wal_err;
      (void)wal_->append_order_created(cmd, fingerprint, cmd.created_at_ms,
                                       &wal_err);
    }

    NormalizedEvent rej_ev;
    rej_ev.source = EventSource::RISK_REJECT;
    rej_ev.venue = cmd.venue;
    rej_ev.symbol = cmd.symbol;
    rej_ev.client_order_id = cmd.client_order_id;
    rej_ev.venue_cid = cmd.active_venue_cid;
    rej_ev.status = OrderStatus::REJECTED;
    rej_ev.price = rej->record.price;
    rej_ev.quantity = rej->record.quantity;
    rej_ev.error_code = risk_res.code;
    rej_ev.error_message = risk_res.reason;
    rej_ev.recv_ts_ms = cmd.created_at_ms;
    (void)apply_event_internal(*rej, rej_ev, /*replay_mode=*/false);

    return CommandResult{
        .ok = false,
        .code = risk_res.code,
        .message = risk_res.reason,
        .order = to_order_view(rej->record),
    };
  }

  // Risk accepted: allocate NEW ManagedOrder and persist ORDER_CREATED before routing
  ManagedOrder* order = pool_.acquire();
  order->record.client_order_id = cmd.client_order_id;
  order->record.venue = cmd.venue;
  order->record.symbol = cmd.symbol;
  order->record.side = cmd.side;
  order->record.type = cmd.type;
  order->record.price = cmd.price.value_or(Decimal::zero());
  order->record.quantity = cmd.quantity;
  order->record.tif = cmd.tif;
  order->record.status = OrderStatus::NEW;
  order->record.active_venue_cid = cmd.active_venue_cid;
  order->record.revision = 0;
  order->record.version = 1;
  order->record.created_at_ms = cmd.created_at_ms;
  order->record.updated_at_ms = cmd.created_at_ms;
  order->record.request_fingerprint = fingerprint;

  orders_by_cid_[order->record.client_order_id] = order;
  if (!order->record.active_venue_cid.empty()) {
    orders_by_venue_cid_[order->record.active_venue_cid] = order;
  }

  if (wal_ != nullptr && wal_->is_open()) {
    std::string wal_err;
    if (!wal_->append_order_created(cmd, fingerprint, cmd.created_at_ms,
                                    &wal_err)) {
      risk_engine_.on_release(cmd.venue, cmd.symbol, cmd.side, cmd.quantity);
      orders_by_cid_.erase(order->record.client_order_id);
      if (!order->record.active_venue_cid.empty()) {
        orders_by_venue_cid_.erase(order->record.active_venue_cid);
      }
      pool_.release(order);
      return CommandResult{
          .ok = false,
          .code = ErrorCode::VALIDATION_ERROR,
          .message = "Failed to persist ORDER_CREATED to WAL: " + wal_err,
      };
    }
  }

  auto ack_state = std::make_shared<SyncAckState>();
  ScopeExit guard{[ack_state]() { ack_state->in_sync_call = false; }};
  auto alive = alive_;

  const RouterSendResult dispatch = router_->send_order(
      cmd, [this, alive, ack_state](const NormalizedEvent& ev) {
        if (!*alive) {
          return;
        }
        (void)on_normalized_event(ev);
        if (ack_state->in_sync_call) {
          ack_state->ack_invoked = true;
          ack_state->ack_event = ev;
        }
      });

  if (!dispatch.dispatched) {
    risk_engine_.on_release(cmd.venue, cmd.symbol, cmd.side, cmd.quantity);
    orders_by_cid_.erase(order->record.client_order_id);
    if (!order->record.active_venue_cid.empty()) {
      orders_by_venue_cid_.erase(order->record.active_venue_cid);
    }
    if (!order->record.exchange_order_id.empty()) {
      orders_by_exch_id_.erase(order->record.exchange_order_id);
    }
    pool_.release(order);
    return CommandResult{
        .ok = false,
        .code = dispatch.error_code != ErrorCode::OK
                    ? dispatch.error_code
                    : ErrorCode::VENUE_DISCONNECTED,
        .message = dispatch.error_message,
        .retry_after_ms = dispatch.retry_after_ms,
    };
  }

  if (order->record.status == OrderStatus::REJECTED) {
    return CommandResult{
        .ok = false,
        .code = order->record.reject_code.value_or(ErrorCode::EXCHANGE_REJECTED),
        .message = order->record.reject_reason.value_or(
            "Exchange rejected order"),
        .venue_error_code = ack_state->ack_invoked
                                ? ack_state->ack_event.venue_error_code
                                : std::nullopt,
        .retry_after_ms = ack_state->ack_invoked
                              ? ack_state->ack_event.retry_after_ms
                              : std::nullopt,
        .order = to_order_view(order->record),
    };
  }

  if (dispatch.error_code == ErrorCode::EXCHANGE_ACK_TIMEOUT &&
      order->record.status == OrderStatus::NEW) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::EXCHANGE_ACK_TIMEOUT,
        .message = dispatch.error_message.empty()
                       ? "Timed out waiting for exchange acknowledgement"
                       : dispatch.error_message,
        .order = to_order_view(order->record),
    };
  }

  return CommandResult{
      .ok = true,
      .code = ErrorCode::OK,
      .order = to_order_view(order->record),
  };
}

CommandResult OrderManager::handle_modify_order(const ModifyOrderCmd& raw_cmd) {
  if (raw_cmd.client_order_id.empty()) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VALIDATION_ERROR,
        .message = "clientOrderId must not be empty",
    };
  }

  const auto it = orders_by_cid_.find(raw_cmd.client_order_id);
  if (it == orders_by_cid_.end() || it->second == nullptr) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::ORDER_NOT_FOUND,
        .message = "Order '" + raw_cmd.client_order_id + "' not found",
    };
  }

  ManagedOrder* order = it->second;
  if (order->record.type != OrderType::LIMIT) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::INVALID_ORDER_STATE,
        .message = "Only LIMIT orders can be modified",
    };
  }
  if (order->record.status != OrderStatus::LIVE &&
      order->record.status != OrderStatus::PARTIALLY_FILLED) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::INVALID_ORDER_STATE,
        .message = "Order in status " +
                   std::string(to_string(order->record.status)) +
                   " cannot be modified",
    };
  }

  if (!raw_cmd.new_price.has_value() && !raw_cmd.new_quantity.has_value()) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VALIDATION_ERROR,
        .message = "modify_order requires at least new_price or new_quantity",
    };
  }

  const Decimal target_price =
      raw_cmd.new_price.value_or(order->record.price);
  const Decimal target_qty =
      raw_cmd.new_quantity.value_or(order->record.quantity);

  if (!target_price.is_positive()) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VALIDATION_ERROR,
        .message = "Modified price must be positive",
    };
  }
  if (!target_qty.is_positive()) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VALIDATION_ERROR,
        .message = "Modified quantity must be positive",
    };
  }
  if (target_qty <= order->record.filled_quantity()) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VALIDATION_ERROR,
        .message = "Modified quantity " + target_qty.to_string() +
                   " must exceed filledQuantity " +
                   order->record.filled_quantity().to_string(),
    };
  }

  // Idempotent modify if target (price, quantity) matches active values
  if (target_price == order->record.price &&
      target_qty == order->record.quantity) {
    return CommandResult{
        .ok = true,
        .code = ErrorCode::OK,
        .idempotent_replay = true,
        .order = to_order_view(order->record),
    };
  }

  if (pending_modifies_.contains(order->record.client_order_id)) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::INVALID_ORDER_STATE,
        .message = "A modify request is already in flight for this order",
    };
  }

  if (router_ == nullptr || !router_->is_venue_connected(order->record.venue)) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VENUE_DISCONNECTED,
        .message = "Venue " + std::string(to_string(order->record.venue)) +
                   " OE is disconnected",
    };
  }
  if (!is_venue_ready(order->record.venue) ||
      !router_->is_venue_ready(order->record.venue)) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VENUE_NOT_READY,
        .message = "Venue " + std::string(to_string(order->record.venue)) +
                   " is not ready",
    };
  }

  const abex::risk::RiskCheckResult risk_res =
      risk_engine_.check_and_apply_modify(order->record, target_price,
                                          target_qty);
  if (!risk_res.allowed) {
    return CommandResult{
        .ok = false,
        .code = risk_res.code,
        .message = risk_res.reason,
    };
  }

  ModifyOrderCmd cmd;
  cmd.client_order_id = order->record.client_order_id;
  cmd.venue = order->record.venue;
  cmd.symbol = order->record.symbol;
  cmd.exchange_order_id = order->record.exchange_order_id;
  cmd.new_price = target_price;
  cmd.new_quantity = target_qty;
  cmd.current_price = order->record.price;
  cmd.current_quantity = order->record.quantity;
  cmd.remaining_quantity = target_qty - order->record.filled_quantity();
  cmd.active_venue_cid = order->record.active_venue_cid;
  cmd.revision = order->record.revision + 1;
  cmd.new_venue_cid = raw_cmd.new_venue_cid.empty()
                          ? make_venue_cid(order->record.client_order_id,
                                           cmd.revision)
                          : raw_cmd.new_venue_cid;

  orders_by_venue_cid_[cmd.new_venue_cid] = order;
  pending_modifies_[order->record.client_order_id] = PendingModify{
      .delta_qty = target_qty - order->record.quantity,
      .old_price = order->record.price,
      .old_qty = order->record.quantity,
      .new_venue_cid = cmd.new_venue_cid,
  };

  auto ack_state = std::make_shared<SyncAckState>();
  ScopeExit guard{[ack_state]() { ack_state->in_sync_call = false; }};
  auto alive = alive_;

  const RouterSendResult dispatch = router_->modify_order(
      cmd, [this, alive, ack_state](const NormalizedEvent& ev) {
        if (!*alive) {
          return;
        }
        (void)on_normalized_event(ev);
        if (ack_state->in_sync_call) {
          ack_state->ack_invoked = true;
          ack_state->ack_event = ev;
        }
      });

  if (!dispatch.dispatched) {
    rollback_pending_modify(*order);
    return CommandResult{
        .ok = false,
        .code = dispatch.error_code != ErrorCode::OK
                    ? dispatch.error_code
                    : ErrorCode::VENUE_DISCONNECTED,
        .message = dispatch.error_message,
        .retry_after_ms = dispatch.retry_after_ms,
    };
  }

  if (ack_state->ack_invoked) {
    if (ack_state->ack_event.modify_outcome ==
        ModifyOutcome::PARTIAL_CANCEL_ONLY) {
      return CommandResult{
          .ok = false,
          .code = ack_state->ack_event.error_code.value_or(
              ErrorCode::EXCHANGE_REJECTED),
          .message = ack_state->ack_event.error_message.value_or(
              "Modify partially failed: original order canceled"),
          .venue_error_code = ack_state->ack_event.venue_error_code,
          .retry_after_ms = ack_state->ack_event.retry_after_ms,
          .order = to_order_view(order->record),
      };
    }
    if (ack_state->ack_event.modify_outcome == ModifyOutcome::REJECTED) {
      return CommandResult{
          .ok = false,
          .code = ack_state->ack_event.error_code.value_or(
              ErrorCode::EXCHANGE_REJECTED),
          .message = ack_state->ack_event.error_message.value_or(
              "Exchange rejected order modify"),
          .venue_error_code = ack_state->ack_event.venue_error_code,
          .retry_after_ms = ack_state->ack_event.retry_after_ms,
          .order = to_order_view(order->record),
      };
    }
  }

  if (dispatch.error_code == ErrorCode::EXCHANGE_ACK_TIMEOUT) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::EXCHANGE_ACK_TIMEOUT,
        .message = dispatch.error_message.empty()
                       ? "Timed out waiting for modify acknowledgement"
                       : dispatch.error_message,
        .order = to_order_view(order->record),
    };
  }

  return CommandResult{
      .ok = true,
      .code = ErrorCode::OK,
      .order = to_order_view(order->record),
  };
}

CommandResult OrderManager::handle_cancel_order(const CancelOrderCmd& raw_cmd) {
  if (raw_cmd.client_order_id.empty()) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VALIDATION_ERROR,
        .message = "clientOrderId must not be empty",
    };
  }

  const auto it = orders_by_cid_.find(raw_cmd.client_order_id);
  if (it == orders_by_cid_.end() || it->second == nullptr) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::ORDER_NOT_FOUND,
        .message = "Order '" + raw_cmd.client_order_id + "' not found",
    };
  }

  ManagedOrder* order = it->second;
  if (order->record.status == OrderStatus::CANCELED) {
    return CommandResult{
        .ok = true,
        .code = ErrorCode::OK,
        .idempotent_replay = true,
        .order = to_order_view(order->record),
    };
  }
  if (is_terminal(order->record.status)) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::INVALID_ORDER_STATE,
        .message = "Order in terminal status " +
                   std::string(to_string(order->record.status)) +
                   " cannot be canceled",
    };
  }

  if (router_ == nullptr || !router_->is_venue_connected(order->record.venue)) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VENUE_DISCONNECTED,
        .message = "Venue " + std::string(to_string(order->record.venue)) +
                   " OE is disconnected",
    };
  }
  if (!is_venue_ready(order->record.venue) ||
      !router_->is_venue_ready(order->record.venue)) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::VENUE_NOT_READY,
        .message = "Venue " + std::string(to_string(order->record.venue)) +
                   " is not ready",
    };
  }

  CancelOrderCmd cmd;
  cmd.client_order_id = order->record.client_order_id;
  cmd.venue = order->record.venue;
  cmd.symbol = order->record.symbol;
  cmd.exchange_order_id = order->record.exchange_order_id;
  cmd.active_venue_cid = order->record.active_venue_cid;

  auto ack_state = std::make_shared<SyncAckState>();
  ScopeExit guard{[ack_state]() { ack_state->in_sync_call = false; }};
  auto alive = alive_;

  const RouterSendResult dispatch = router_->cancel_order(
      cmd, [this, alive, ack_state](const NormalizedEvent& ev) {
        if (!*alive) {
          return;
        }
        (void)on_normalized_event(ev);
        if (ack_state->in_sync_call) {
          ack_state->ack_invoked = true;
          ack_state->ack_event = ev;
        }
      });

  if (!dispatch.dispatched) {
    return CommandResult{
        .ok = false,
        .code = dispatch.error_code != ErrorCode::OK
                    ? dispatch.error_code
                    : ErrorCode::VENUE_DISCONNECTED,
        .message = dispatch.error_message,
        .retry_after_ms = dispatch.retry_after_ms,
    };
  }

  if (ack_state->ack_invoked &&
      ack_state->ack_event.error_code.has_value() &&
      order->record.status != OrderStatus::CANCELED) {
    return CommandResult{
        .ok = false,
        .code = *ack_state->ack_event.error_code,
        .message = ack_state->ack_event.error_message.value_or(
            "Exchange rejected cancel"),
        .venue_error_code = ack_state->ack_event.venue_error_code,
        .retry_after_ms = ack_state->ack_event.retry_after_ms,
        .order = to_order_view(order->record),
    };
  }

  if (dispatch.error_code == ErrorCode::EXCHANGE_ACK_TIMEOUT &&
      order->record.status != OrderStatus::CANCELED) {
    return CommandResult{
        .ok = false,
        .code = ErrorCode::EXCHANGE_ACK_TIMEOUT,
        .message = dispatch.error_message.empty()
                       ? "Timed out waiting for cancel acknowledgement"
                       : dispatch.error_message,
        .order = to_order_view(order->record),
    };
  }

  return CommandResult{
      .ok = true,
      .code = ErrorCode::OK,
      .order = to_order_view(order->record),
  };
}

ManagedOrder* OrderManager::lookup_order_mutable(
    std::string_view client_order_id,
    std::string_view exchange_order_id,
    std::string_view venue_cid,
    std::string_view replaced_exchange_order_id) noexcept {
  if (!client_order_id.empty()) {
    if (const auto it = orders_by_cid_.find(client_order_id);
        it != orders_by_cid_.end() && it->second != nullptr) {
      return it->second;
    }
  }
  if (!exchange_order_id.empty()) {
    if (const auto it = orders_by_exch_id_.find(exchange_order_id);
        it != orders_by_exch_id_.end() && it->second != nullptr) {
      return it->second;
    }
  }
  if (!venue_cid.empty()) {
    if (const auto it = orders_by_venue_cid_.find(venue_cid);
        it != orders_by_venue_cid_.end() && it->second != nullptr) {
      return it->second;
    }
  }
  if (!replaced_exchange_order_id.empty()) {
    if (const auto it = orders_by_exch_id_.find(replaced_exchange_order_id);
        it != orders_by_exch_id_.end() && it->second != nullptr) {
      return it->second;
    }
  }
  return nullptr;
}

void OrderManager::index_order_identifiers(ManagedOrder* order,
                                           const ApplyResult& res) {
  if (order == nullptr) {
    return;
  }
  if (res.newly_bound_exchange_order_id.has_value() &&
      !res.newly_bound_exchange_order_id->empty()) {
    orders_by_exch_id_[*res.newly_bound_exchange_order_id] = order;
  }
  if (res.newly_superseded_exchange_order_id.has_value() &&
      !res.newly_superseded_exchange_order_id->empty()) {
    // Preserve superseded leg reverse index so late fills/cancels route here
    orders_by_exch_id_[*res.newly_superseded_exchange_order_id] = order;
  }
  if (!order->record.exchange_order_id.empty()) {
    orders_by_exch_id_.try_emplace(order->record.exchange_order_id, order);
  }
  if (!order->record.active_venue_cid.empty()) {
    orders_by_venue_cid_.try_emplace(order->record.active_venue_cid, order);
  }
}

void OrderManager::rollback_pending_modify(ManagedOrder& order) {
  const auto pm_it = pending_modifies_.find(order.record.client_order_id);
  if (pm_it == pending_modifies_.end()) {
    return;
  }
  const PendingModify pm = pm_it->second;
  pending_modifies_.erase(pm_it);

  if (pm.delta_qty.is_positive()) {
    risk_engine_.on_release(order.record.venue, order.record.symbol,
                            order.record.side, pm.delta_qty);
  } else if (pm.delta_qty.is_negative()) {
    risk_engine_.restore_open(order.record.venue, order.record.symbol,
                              order.record.side, -pm.delta_qty);
  }
}

void OrderManager::settle_pending_modify_on_apply(ManagedOrder& order,
                                                  const NormalizedEvent& ev,
                                                  const ApplyResult& res) {
  const auto pm_it = pending_modifies_.find(order.record.client_order_id);
  if (pm_it == pending_modifies_.end()) {
    if (res.delta_filled_qty.is_positive()) {
      risk_engine_.on_fill(order.record.venue, order.record.symbol,
                           order.record.side, res.delta_filled_qty);
    }
    if (res.delta_open_qty_released.is_positive()) {
      risk_engine_.on_release(order.record.venue, order.record.symbol,
                              order.record.side, res.delta_open_qty_released);
    }
    return;
  }

  const PendingModify pm = pm_it->second;
  if (ev.modify_outcome == ModifyOutcome::FULL_SUCCESS) {
    pending_modifies_.erase(pm_it);
    if (res.delta_filled_qty.is_positive()) {
      risk_engine_.on_fill(order.record.venue, order.record.symbol,
                           order.record.side, res.delta_filled_qty);
    }
    if (res.delta_open_qty_released.is_positive()) {
      risk_engine_.on_release(order.record.venue, order.record.symbol,
                              order.record.side, res.delta_open_qty_released);
    }
    return;
  }

  if (is_terminal(order.record.status)) {
    pending_modifies_.erase(pm_it);
    if (order.record.status == OrderStatus::FILLED) {
      if (pm.delta_qty.is_negative()) {
        risk_engine_.restore_open(order.record.venue, order.record.symbol,
                                  order.record.side, -pm.delta_qty);
      }
      if (res.delta_filled_qty.is_positive()) {
        risk_engine_.on_fill(order.record.venue, order.record.symbol,
                             order.record.side, res.delta_filled_qty);
      }
      if (pm.delta_qty.is_positive()) {
        risk_engine_.on_release(order.record.venue, order.record.symbol,
                                order.record.side, pm.delta_qty);
      }
    } else {
      if (res.delta_filled_qty.is_positive()) {
        risk_engine_.on_fill(order.record.venue, order.record.symbol,
                             order.record.side, res.delta_filled_qty);
      }
      const Decimal total_release = res.delta_open_qty_released + pm.delta_qty;
      if (total_release.is_positive()) {
        risk_engine_.on_release(order.record.venue, order.record.symbol,
                                order.record.side, total_release);
      } else if (total_release.is_negative()) {
        risk_engine_.restore_open(order.record.venue, order.record.symbol,
                                  order.record.side, -total_release);
      }
    }
    return;
  }

  if (res.delta_filled_qty.is_positive()) {
    risk_engine_.on_fill(order.record.venue, order.record.symbol,
                         order.record.side, res.delta_filled_qty);
  }
}

ApplyResult OrderManager::apply_event_internal(ManagedOrder& order,
                                               const NormalizedEvent& ev,
                                               bool replay_mode) {
  ApplyResult res = apply_event(order, ev);
  if (res.ignored_duplicate || res.ignored_stale) {
    return res;
  }

  if (ev.modify_outcome == ModifyOutcome::REJECTED) {
    if (!replay_mode) {
      rollback_pending_modify(order);
    }
    return res;
  }

  if (!res.applied) {
    return res;
  }

  index_order_identifiers(&order, res);

  if (!replay_mode) {
    if (ev.source != EventSource::RISK_REJECT) {
      settle_pending_modify_on_apply(order, ev, res);
    }
    if (wal_ != nullptr && wal_->is_open()) {
      std::string wal_err;
      (void)wal_->append_order_event(ev, &wal_err);
    }
    if (on_order_update_) {
      on_order_update_(to_order_view(order.record));
    }
  }

  return res;
}

ApplyResult OrderManager::on_normalized_event(const NormalizedEvent& ev) {
  ManagedOrder* order = lookup_order_mutable(
      ev.client_order_id, ev.exchange_order_id, ev.venue_cid,
      ev.replaced_exchange_order_id);
  if (order == nullptr) {
    ApplyResult res;
    res.diagnostic_note = "Order not found for NormalizedEvent";
    return res;
  }
  return apply_event_internal(*order, ev, /*replay_mode=*/false);
}

bool OrderManager::on_trade_event(const TradeEvent& trade) {
  if (trade.trade_id.empty()) {
    return false;
  }
  const std::string key = make_trade_dedup_key(trade.venue, trade.trade_id);
  if (!seen_trade_ids_.insert(key).second) {
    return false;
  }
  trades_by_id_.insert_or_assign(key, trade);
  return true;
}

std::optional<OrderView> OrderManager::get_order(
    std::string_view client_order_id) const {
  const auto it = orders_by_cid_.find(client_order_id);
  if (it == orders_by_cid_.end() || it->second == nullptr) {
    return std::nullopt;
  }
  return to_order_view(it->second->record);
}

std::vector<OrderView> OrderManager::get_live_orders(
    std::optional<Venue> venue, std::optional<std::string_view> symbol) const {
  std::vector<OrderView> out;
  for (const auto& [cid, order] : orders_by_cid_) {
    (void)cid;
    if (order == nullptr || is_terminal(order->record.status)) {
      continue;
    }
    if (venue.has_value() && order->record.venue != *venue) {
      continue;
    }
    if (symbol.has_value() && order->record.symbol != *symbol) {
      continue;
    }
    out.push_back(to_order_view(order->record));
  }
  return out;
}

const ManagedOrder* OrderManager::find_managed_order(
    std::string_view client_order_id) const noexcept {
  const auto it = orders_by_cid_.find(client_order_id);
  return (it != orders_by_cid_.end()) ? it->second : nullptr;
}

const ManagedOrder* OrderManager::find_managed_order_by_exchange_id(
    std::string_view exchange_order_id) const noexcept {
  const auto it = orders_by_exch_id_.find(exchange_order_id);
  return (it != orders_by_exch_id_.end()) ? it->second : nullptr;
}

const ManagedOrder* OrderManager::find_managed_order_by_venue_cid(
    std::string_view venue_cid) const noexcept {
  const auto it = orders_by_venue_cid_.find(venue_cid);
  return (it != orders_by_venue_cid_.end()) ? it->second : nullptr;
}

bool OrderManager::has_seen_trade(Venue venue,
                                  std::string_view trade_id) const {
  if (trade_id.empty()) {
    return false;
  }
  return seen_trade_ids_.contains(make_trade_dedup_key(venue, trade_id));
}

std::size_t OrderManager::live_order_count(
    std::optional<Venue> venue) const noexcept {
  std::size_t count = 0;
  for (const auto& [cid, order] : orders_by_cid_) {
    (void)cid;
    if (order != nullptr && !is_terminal(order->record.status) &&
        (!venue.has_value() || order->record.venue == *venue)) {
      ++count;
    }
  }
  return count;
}

void OrderManager::for_each_live_order(
    const std::function<void(const OrderRecord&)>& fn) const {
  for (const auto& [cid, order] : orders_by_cid_) {
    (void)cid;
    if (order != nullptr && !is_terminal(order->record.status)) {
      fn(order->record);
    }
  }
}

void OrderManager::clear_for_replay() {
  std::vector<ManagedOrder*> ptrs;
  ptrs.reserve(orders_by_cid_.size());
  for (const auto& [cid, ptr] : orders_by_cid_) {
    (void)cid;
    if (ptr != nullptr) {
      ptrs.push_back(ptr);
    }
  }
  orders_by_cid_.clear();
  orders_by_exch_id_.clear();
  orders_by_venue_cid_.clear();
  pending_modifies_.clear();
  seen_trade_ids_.clear();
  trades_by_id_.clear();
  for (ManagedOrder* ptr : ptrs) {
    pool_.release(ptr);
  }
}

bool OrderManager::replay_order_created(
    const abex::persistence::WalOrderCreatedPayload& payload,
    std::string* err) {
  if (payload.cmd.client_order_id.empty()) {
    if (err != nullptr) {
      *err = "WAL ORDER_CREATED has empty client_order_id";
    }
    return false;
  }

  const std::string fp = payload.fingerprint.empty()
                             ? compute_send_fingerprint(payload.cmd)
                             : payload.fingerprint;
  const std::string venue_cid =
      payload.cmd.active_venue_cid.empty()
          ? make_venue_cid(payload.cmd.client_order_id, 0)
          : payload.cmd.active_venue_cid;

  if (const auto it = orders_by_cid_.find(payload.cmd.client_order_id);
      it != orders_by_cid_.end() && it->second != nullptr) {
    // Idempotent duplicate ORDER_CREATED in WAL
    return true;
  }

  ManagedOrder* order = pool_.acquire();
  order->record.client_order_id = payload.cmd.client_order_id;
  order->record.venue = payload.cmd.venue;
  order->record.symbol = payload.cmd.symbol;
  order->record.side = payload.cmd.side;
  order->record.type = payload.cmd.type;
  order->record.price = payload.cmd.price.value_or(Decimal::zero());
  order->record.quantity = payload.cmd.quantity;
  order->record.tif = payload.cmd.tif;
  order->record.status = OrderStatus::NEW;
  order->record.active_venue_cid = venue_cid;
  order->record.revision = 0;
  order->record.version = 1;
  order->record.created_at_ms = payload.created_at_ms != 0
                                    ? payload.created_at_ms
                                    : payload.cmd.created_at_ms;
  order->record.updated_at_ms = order->record.created_at_ms;
  order->record.request_fingerprint = fp;

  orders_by_cid_[order->record.client_order_id] = order;
  if (!order->record.active_venue_cid.empty()) {
    orders_by_venue_cid_[order->record.active_venue_cid] = order;
  }
  return true;
}

ApplyResult OrderManager::replay_order_event(const NormalizedEvent& ev) {
  ManagedOrder* order = lookup_order_mutable(
      ev.client_order_id, ev.exchange_order_id, ev.venue_cid,
      ev.replaced_exchange_order_id);
  if (order == nullptr) {
    ApplyResult res;
    res.diagnostic_note = "Order not found during WAL replay";
    return res;
  }
  return apply_event_internal(*order, ev, /*replay_mode=*/true);
}

void OrderManager::sync_risk_from_orders() {
  abex::HashMap<abex::risk::InstrumentKey, AggregatedExposure,
                abex::risk::InstrumentKeyHash, abex::risk::InstrumentKeyEqual>
      totals;

  for (const auto& [cid, order] : orders_by_cid_) {
    (void)cid;
    if (order == nullptr) {
      continue;
    }
    const OrderRecord& rec = order->record;
    auto [it, inserted] =
        totals.try_emplace(abex::risk::InstrumentKeyView{rec.venue, rec.symbol});
    (void)inserted;

    const Decimal filled = rec.filled_quantity();
    if (filled.is_positive()) {
      if (rec.side == Side::BUY) {
        it->second.net_filled += filled;
      } else {
        it->second.net_filled -= filled;
      }
    }
    if (!is_terminal(rec.status)) {
      const Decimal rem = rec.remaining_quantity();
      if (rem.is_positive()) {
        if (rec.side == Side::BUY) {
          it->second.open_buy += rem;
        } else {
          it->second.open_sell += rem;
        }
      }
    }
  }

  for (const auto& [key, agg] : totals) {
    risk_engine_.seed_exposure(key.venue, key.symbol, agg.net_filled,
                               agg.open_buy, agg.open_sell);
  }
}

ManagedOrder* OrderManager::adopt_orphan_order(const NormalizedEvent& ev,
                                                 std::string* err) {
  std::string cid = ev.client_order_id;
  if (cid.empty()) {
    cid = ev.venue_cid;
  }
  if (cid.empty() && !ev.exchange_order_id.empty()) {
    cid = "adopted_" + ev.exchange_order_id;
  }
  if (cid.empty() || ev.symbol.empty() || !ev.quantity.is_positive()) {
    if (err != nullptr) {
      *err = "Cannot adopt orphan order missing client_order_id, symbol, or "
             "positive quantity";
    }
    return nullptr;
  }

  if (ManagedOrder* existing = lookup_order_mutable(
          cid, ev.exchange_order_id, ev.venue_cid, ev.replaced_exchange_order_id);
      existing != nullptr) {
    (void)apply_event_internal(*existing, ev, /*replay_mode=*/false);
    return existing;
  }

  const std::int64_t created_ms =
      ev.exchange_ts_ms != 0
          ? ev.exchange_ts_ms
          : (ev.recv_ts_ms != 0 ? ev.recv_ts_ms : now_ms());

  SendOrderCmd cmd;
  cmd.client_order_id = cid;
  cmd.venue = ev.venue;
  cmd.symbol = ev.symbol;
  cmd.side = Side::BUY;
  cmd.type = ev.price.is_positive() ? OrderType::LIMIT : OrderType::MARKET;
  if (ev.price.is_positive()) {
    cmd.price = ev.price;
  }
  cmd.quantity = ev.quantity;
  cmd.tif = TimeInForce::GTC;
  cmd.active_venue_cid =
      ev.venue_cid.empty() ? make_venue_cid(cid, 0) : ev.venue_cid;
  cmd.created_at_ms = created_ms;

  const std::string fp = compute_send_fingerprint(cmd);

  ManagedOrder* order = pool_.acquire();
  order->record.client_order_id = cmd.client_order_id;
  order->record.venue = cmd.venue;
  order->record.symbol = cmd.symbol;
  order->record.side = cmd.side;
  order->record.type = cmd.type;
  order->record.price = cmd.price.value_or(Decimal::zero());
  order->record.quantity = cmd.quantity;
  order->record.tif = cmd.tif;
  order->record.status = OrderStatus::NEW;
  order->record.active_venue_cid = cmd.active_venue_cid;
  order->record.version = 1;
  order->record.created_at_ms = created_ms;
  order->record.updated_at_ms = created_ms;
  order->record.request_fingerprint = fp;

  orders_by_cid_[order->record.client_order_id] = order;
  if (!order->record.active_venue_cid.empty()) {
    orders_by_venue_cid_[order->record.active_venue_cid] = order;
  }

  if (wal_ != nullptr && wal_->is_open()) {
    std::string wal_err;
    (void)wal_->append_order_created(cmd, fp, created_ms, &wal_err);
  }

  // Reserve total order quantity upfront; apply_event_internal below converts
  // any already-filled delta into net_filled_qty via RiskEngine::on_fill().
  risk_engine_.restore_open(cmd.venue, cmd.symbol, cmd.side, cmd.quantity);

  NormalizedEvent normalized = ev;
  if (normalized.client_order_id.empty()) {
    normalized.client_order_id = cid;
  }
  (void)apply_event_internal(*order, normalized, /*replay_mode=*/false);
  return order;
}

void OrderManager::mark_lost_before_submission(std::string_view client_order_id,
                                               std::int64_t ts_ms) {
  ManagedOrder* order =
      lookup_order_mutable(client_order_id, {}, {}, {});
  if (order == nullptr || order->record.status != OrderStatus::NEW) {
    return;
  }

  const std::int64_t effective_ts = ts_ms != 0 ? ts_ms : now_ms();
  NormalizedEvent ev;
  ev.exec_key_str = "RECONCILE:LOST_BEFORE_SUBMISSION:" +
                    order->record.client_order_id;
  ev.source = EventSource::RECONCILE;
  ev.venue = order->record.venue;
  ev.symbol = order->record.symbol;
  ev.client_order_id = order->record.client_order_id;
  ev.venue_cid = order->record.active_venue_cid;
  ev.status = OrderStatus::REJECTED;
  ev.price = order->record.price;
  ev.quantity = order->record.quantity;
  ev.error_code = ErrorCode::EXCHANGE_REJECTED;
  ev.error_message = "LOST_BEFORE_SUBMISSION";
  ev.recv_ts_ms = effective_ts;

  (void)apply_event_internal(*order, ev, /*replay_mode=*/false);
}

}  // namespace abex::oms
