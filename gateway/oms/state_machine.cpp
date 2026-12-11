#include "gateway/oms/state_machine.h"

#include <algorithm>
#include <utility>

namespace abex::oms {

namespace {

[[nodiscard]] bool is_duplicate_and_record(ManagedOrder& order,
                                           const NormalizedEvent& ev) {
  if (!ev.exec_key_str.empty()) {
    if (order.seen_event_strs.contains(ev.exec_key_str)) {
      return true;
    }
  } else if (ev.exec_key != 0) {
    if (order.seen_event_keys.contains(ev.exec_key)) {
      return true;
    }
  }

  if (ev.exec_key != 0) {
    order.seen_event_keys.insert(ev.exec_key);
  }
  if (!ev.exec_key_str.empty()) {
    order.seen_event_strs.insert(ev.exec_key_str);
  }
  return false;
}

[[nodiscard]] Decimal compute_delta_quote(Decimal delta_qty,
                                          Decimal cum_quote,
                                          Decimal prev_quote,
                                          const NormalizedEvent& ev,
                                          const OrderRecord& rec) {
  if (cum_quote > prev_quote) {
    return cum_quote - prev_quote;
  }
  if (ev.last_fill_price.has_value() && ev.last_fill_price->is_positive()) {
    return delta_qty.checked_mul(*ev.last_fill_price).value_or(Decimal::zero());
  }
  if (ev.price.is_positive()) {
    return delta_qty.checked_mul(ev.price).value_or(Decimal::zero());
  }
  if (rec.price.is_positive()) {
    return delta_qty.checked_mul(rec.price).value_or(Decimal::zero());
  }
  return Decimal::zero();
}

void advance_timestamps(OrderRecord& rec, const NormalizedEvent& ev) noexcept {
  if (ev.exchange_ts_ms > rec.last_exchange_ts) {
    rec.last_exchange_ts = ev.exchange_ts_ms;
  }
  if (ev.recv_ts_ms > rec.updated_at_ms) {
    rec.updated_at_ms = ev.recv_ts_ms;
  } else if (ev.exchange_ts_ms > rec.updated_at_ms) {
    rec.updated_at_ms = ev.exchange_ts_ms;
  }
}

[[nodiscard]] ApplyResult handle_superseded_leg(ManagedOrder& order,
                                                const NormalizedEvent& ev) {
  ApplyResult res;
  res.ignored_superseded_leg = true;

  LegFillTotals prev{};
  if (const auto it = order.per_leg_fills.find(ev.exchange_order_id);
      it != order.per_leg_fills.end()) {
    prev = it->second;
  } else if (order.record.superseded_exchange_order_ids.size() == 1) {
    prev.filled_qty = order.record.prior_legs_filled_qty;
    prev.filled_quote = order.record.prior_legs_filled_quote;
  }

  if (ev.leg_cum_filled_qty > prev.filled_qty) {
    const Decimal delta_qty = ev.leg_cum_filled_qty - prev.filled_qty;
    const Decimal delta_quote =
        compute_delta_quote(delta_qty, ev.leg_cum_filled_quote,
                            prev.filled_quote, ev, order.record);
    order.per_leg_fills[ev.exchange_order_id] = LegFillTotals{
        .filled_qty = ev.leg_cum_filled_qty,
        .filled_quote = prev.filled_quote + delta_quote,
    };
    order.record.prior_legs_filled_qty += delta_qty;
    order.record.prior_legs_filled_quote += delta_quote;

    if (!is_terminal(order.record.status)) {
      if (order.record.quantity.is_positive() &&
          order.record.filled_quantity() >= order.record.quantity) {
        order.record.status = OrderStatus::FILLED;
      } else if (order.record.filled_quantity().is_positive() &&
                 status_rank(order.record.status) <
                     status_rank(OrderStatus::PARTIALLY_FILLED)) {
        order.record.status = OrderStatus::PARTIALLY_FILLED;
      }
    }

    ++order.record.version;
    advance_timestamps(order.record, ev);
    res.delta_filled_qty = delta_qty;
    res.applied = true;
    res.diagnostic_note =
        "Absorbed late pre-cancel fill on superseded leg; ignored cancel";
    return res;
  }

  if (ev.leg_cum_filled_qty < prev.filled_qty) {
    res.ignored_stale = true;
  }
  res.diagnostic_note = "Ignored event for superseded leg";
  return res;
}

}  // namespace

bool is_superseded_leg(const OrderRecord& record,
                       std::string_view exchange_order_id) noexcept {
  if (exchange_order_id.empty()) {
    return false;
  }
  return std::ranges::find(record.superseded_exchange_order_ids,
                           exchange_order_id) !=
         record.superseded_exchange_order_ids.end();
}

ApplyResult apply_event(ManagedOrder& order, const NormalizedEvent& ev) {
  ApplyResult res;

  // 1. Duplicate suppression via exchange-authoritative keys
  if (is_duplicate_and_record(order, ev)) {
    res.ignored_duplicate = true;
    res.diagnostic_note = "Duplicate execution event suppressed";
    return res;
  }

  // 2. Terminal immutability (takes precedence over superseded/active leg updates)
  if (is_terminal(order.record.status)) {
    res.ignored_stale = true;
    if (is_superseded_leg(order.record, ev.exchange_order_id)) {
      res.ignored_superseded_leg = true;
    }
    res.diagnostic_note = "Ignored event on terminal order";
    return res;
  }

  // 3. Superseded leg isolation (Binance cancelReplace)
  if (is_superseded_leg(order.record, ev.exchange_order_id)) {
    return handle_superseded_leg(order, ev);
  }

  // 4a. Rejected modify leaves existing active order completely untouched
  if (ev.modify_outcome == ModifyOutcome::REJECTED) {
    res.diagnostic_note = "Modify rejected; active order unchanged";
    return res;
  }

  bool changed = false;

  // 3b. FULL_SUCCESS modify handling (multi-leg replace or in-place edit)
  if (ev.modify_outcome == ModifyOutcome::FULL_SUCCESS) {
    if (!ev.replaced_exchange_order_id.empty() &&
        !ev.exchange_order_id.empty() &&
        ev.replaced_exchange_order_id != ev.exchange_order_id) {
      if (is_superseded_leg(order.record, ev.replaced_exchange_order_id)) {
        res.ignored_stale = true;
        res.diagnostic_note = "Replaced leg already superseded";
        return res;
      }
      if (!order.record.exchange_order_id.empty() &&
          order.record.exchange_order_id != ev.replaced_exchange_order_id) {
        res.ignored_stale = true;
        res.diagnostic_note =
            "Replaced exchange_order_id does not match active leg";
        return res;
      }

      order.record.superseded_exchange_order_ids.push_back(
          ev.replaced_exchange_order_id);
      res.newly_superseded_exchange_order_id = ev.replaced_exchange_order_id;
      order.per_leg_fills[ev.replaced_exchange_order_id] = LegFillTotals{
          .filled_qty = order.record.active_leg_filled_qty,
          .filled_quote = order.record.active_leg_filled_quote,
      };

      order.record.prior_legs_filled_qty += order.record.active_leg_filled_qty;
      order.record.prior_legs_filled_quote +=
          order.record.active_leg_filled_quote;
      order.record.active_leg_filled_qty = Decimal::zero();
      order.record.active_leg_filled_quote = Decimal::zero();

      order.record.exchange_order_id = ev.exchange_order_id;
      res.newly_bound_exchange_order_id = ev.exchange_order_id;
      if (!ev.venue_cid.empty()) {
        order.record.active_venue_cid = ev.venue_cid;
      }
      if (ev.price.is_positive()) {
        order.record.price = ev.price;
      }
      if (ev.quantity.is_positive()) {
        order.record.quantity = ev.quantity;
      }
      ++order.record.revision;
      changed = true;
    } else {
      // In-place FULL_SUCCESS edit (e.g. Deribit private/edit)
      if (!ev.exchange_order_id.empty() &&
          !order.record.exchange_order_id.empty() &&
          ev.exchange_order_id != order.record.exchange_order_id) {
        res.ignored_stale = true;
        res.diagnostic_note = "In-place edit exchange_order_id mismatch";
        return res;
      }
      if (ev.exchange_ts_ms != 0 &&
          ev.exchange_ts_ms < order.record.last_exchange_ts) {
        res.ignored_stale = true;
        res.diagnostic_note = "Ignored stale in-place amend";
        return res;
      }
      if (!ev.exchange_order_id.empty() &&
          order.record.exchange_order_id.empty()) {
        order.record.exchange_order_id = ev.exchange_order_id;
        res.newly_bound_exchange_order_id = ev.exchange_order_id;
      }
      if (!ev.venue_cid.empty()) {
        order.record.active_venue_cid = ev.venue_cid;
      }
      if (ev.price.is_positive()) {
        order.record.price = ev.price;
      }
      if (order.record.superseded_exchange_order_ids.empty() &&
          ev.quantity.is_positive()) {
        order.record.quantity = ev.quantity;
      }
      ++order.record.revision;
      changed = true;
    }
  } else {
    // Normal / PARTIAL_CANCEL_ONLY event on active leg
    if (!ev.exchange_order_id.empty() &&
        !order.record.exchange_order_id.empty() &&
        ev.exchange_order_id != order.record.exchange_order_id) {
      res.ignored_stale = true;
      res.diagnostic_note = "Ignored event for non-active exchange_order_id";
      return res;
    }

    // 5. Per-leg monotonic cumulative fill quantity
    if (ev.leg_cum_filled_qty < order.record.active_leg_filled_qty) {
      res.ignored_stale = true;
      res.diagnostic_note =
          "Ignored stale event with regressed leg_cum_filled_qty";
      return res;
    }

    // Reject illegal transitions to REJECTED from non-NEW active orders
    if (ev.status == OrderStatus::REJECTED &&
        order.record.status != OrderStatus::NEW &&
        ev.modify_outcome != ModifyOutcome::PARTIAL_CANCEL_ONLY) {
      res.ignored_stale = true;
      res.diagnostic_note = "Ignored REJECTED on non-NEW active order";
      return res;
    }

    // Ignore stale NEW reports on already-acknowledged orders without new fills
    if (ev.status == OrderStatus::NEW &&
        order.record.status != OrderStatus::NEW &&
        ev.leg_cum_filled_qty == order.record.active_leg_filled_qty) {
      res.ignored_stale = true;
      res.diagnostic_note = "Ignored stale NEW status";
      return res;
    }

    // 7. Bind exchange_order_id from whichever report arrives first (REST or WS)
    if (!ev.exchange_order_id.empty() &&
        order.record.exchange_order_id.empty()) {
      order.record.exchange_order_id = ev.exchange_order_id;
      res.newly_bound_exchange_order_id = ev.exchange_order_id;
      changed = true;
    }
    if (order.record.active_venue_cid.empty() && !ev.venue_cid.empty()) {
      order.record.active_venue_cid = ev.venue_cid;
    }

    // 6. Same-leg amend timestamp ordering for LIVE / PARTIALLY_FILLED
    if ((ev.status == OrderStatus::LIVE ||
         ev.status == OrderStatus::PARTIALLY_FILLED) &&
        ev.exchange_ts_ms >= order.record.last_exchange_ts) {
      if (ev.price.is_positive() && ev.price != order.record.price) {
        order.record.price = ev.price;
        changed = true;
      }
      if (order.record.superseded_exchange_order_ids.empty() &&
          ev.quantity.is_positive() && ev.quantity != order.record.quantity) {
        order.record.quantity = ev.quantity;
        changed = true;
      }
    }
  }

  // Advance active-leg fills monotonically
  if (ev.leg_cum_filled_qty > order.record.active_leg_filled_qty) {
    const Decimal delta_qty =
        ev.leg_cum_filled_qty - order.record.active_leg_filled_qty;
    const Decimal delta_quote = compute_delta_quote(
        delta_qty, ev.leg_cum_filled_quote,
        order.record.active_leg_filled_quote, ev, order.record);
    order.record.active_leg_filled_qty = ev.leg_cum_filled_qty;
    order.record.active_leg_filled_quote += delta_quote;
    if (!order.record.exchange_order_id.empty()) {
      order.per_leg_fills[order.record.exchange_order_id] = LegFillTotals{
          .filled_qty = order.record.active_leg_filled_qty,
          .filled_quote = order.record.active_leg_filled_quote,
      };
    }
    res.delta_filled_qty = delta_qty;
    changed = true;
  }

  // Compute target status and release open exposure if entering terminal CANCELED/REJECTED
  OrderStatus target_status = order.record.status;
  if (ev.modify_outcome == ModifyOutcome::PARTIAL_CANCEL_ONLY ||
      ev.status == OrderStatus::CANCELED) {
    target_status = OrderStatus::CANCELED;
    res.delta_open_qty_released = order.record.remaining_quantity();
    if (ev.modify_outcome == ModifyOutcome::PARTIAL_CANCEL_ONLY) {
      order.record.reject_code =
          ev.error_code.value_or(ErrorCode::EXCHANGE_REJECTED);
      if (ev.error_message.has_value()) {
        order.record.reject_reason = ev.error_message;
      }
    } else {
      if (ev.error_code.has_value()) {
        order.record.reject_code = ev.error_code;
      }
      if (ev.error_message.has_value()) {
        order.record.reject_reason = ev.error_message;
      }
    }
  } else if (ev.status == OrderStatus::REJECTED) {
    target_status = OrderStatus::REJECTED;
    res.delta_open_qty_released = order.record.remaining_quantity();
    if (ev.error_code.has_value()) {
      order.record.reject_code = ev.error_code;
    } else if (ev.source != EventSource::GATEWAY_NEW) {
      order.record.reject_code = ErrorCode::EXCHANGE_REJECTED;
    }
    if (ev.error_message.has_value()) {
      order.record.reject_reason = ev.error_message;
    }
  } else if (ev.status == OrderStatus::FILLED ||
             (order.record.quantity.is_positive() &&
              order.record.filled_quantity() >= order.record.quantity)) {
    target_status = OrderStatus::FILLED;
  } else if (order.record.filled_quantity().is_positive()) {
    target_status = OrderStatus::PARTIALLY_FILLED;
  } else if (status_rank(ev.status) > status_rank(order.record.status)) {
    target_status = ev.status;
  }

  if (target_status != order.record.status &&
      status_rank(target_status) >= status_rank(order.record.status)) {
    order.record.status = target_status;
    changed = true;
  }

  if (ev.exchange_ts_ms > order.record.last_exchange_ts) {
    order.record.last_exchange_ts = ev.exchange_ts_ms;
  }

  if (changed) {
    ++order.record.version;
    advance_timestamps(order.record, ev);
    res.applied = true;
  } else {
    res.ignored_stale = true;
    res.applied = false;
    if (res.diagnostic_note.empty()) {
      res.diagnostic_note = "Ignored redundant/stale event with no state change";
    }
  }

  return res;
}

}  // namespace abex::oms
