#include "gateway/reconciler/reconciler.h"

#include "common/containers/set.h"
#include "common/time/clock.h"

#include <utility>

namespace abex::reconciler {

Reconciler::Reconciler(abex::oms::OrderManager& oms,
                       abex::oms::IOrderEntryRouter& router,
                       abex::persistence::WalWriter* wal,
                       ReconcilerConfig config)
    : oms_(oms),
      router_(router),
      wal_(wal),
      config_(std::move(config)),
      clock_ms_(config_.clock_ms ? std::move(config_.clock_ms)
                                 : std::function<std::int64_t()>(&abex::realtime_ms)) {}

std::size_t Reconciler::venue_index(Venue v) noexcept {
  return v == Venue::DERIBIT ? 0U : 1U;
}

std::int64_t Reconciler::now_ms() const { return clock_ms_(); }

bool Reconciler::is_reconciling(Venue venue) const noexcept {
  return reconciling_[venue_index(venue)];
}

bool Reconciler::is_venue_reconciled(Venue venue) const noexcept {
  return reconciled_[venue_index(venue)];
}

std::size_t Reconciler::buffered_event_count(Venue venue) const noexcept {
  return buffered_events_[venue_index(venue)].size();
}

bool Reconciler::matches_adopt_prefix(
    const NormalizedEvent& ev) const noexcept {
  if (config_.adopt_prefix.empty()) {
    return true;
  }
  return ev.client_order_id.starts_with(config_.adopt_prefix) ||
         ev.venue_cid.starts_with(config_.adopt_prefix);
}

bool Reconciler::replay_startup_wal(
    const std::filesystem::path& wal_path,
    abex::persistence::WalReplayStats* stats,
    std::string* err,
    abex::persistence::WalReplayOptions options) {
  oms_.clear_for_replay();

  std::string replay_err;
  bool handler_failed = false;

  const bool ok = abex::persistence::replay_wal(
      wal_path,
      [&](const abex::persistence::WalEntry& entry) {
        if (handler_failed) {
          return;
        }
        const auto rtype =
            abex::persistence::parse_wal_record_type(entry.record_type);
        if (!rtype.has_value()) {
          handler_failed = true;
          replay_err = "Unknown WAL record_type '" + entry.record_type + "'";
          return;
        }
        switch (*rtype) {
          case abex::persistence::WalRecordType::ORDER_CREATED: {
            abex::persistence::WalOrderCreatedPayload payload;
            if (!abex::persistence::decode_order_created_payload(
                    entry, payload, &replay_err) ||
                !oms_.replay_order_created(payload, &replay_err)) {
              handler_failed = true;
            }
            break;
          }
          case abex::persistence::WalRecordType::ORDER_EVENT: {
            abex::persistence::WalOrderEventPayload payload;
            if (!abex::persistence::decode_order_event_payload(
                    entry, payload, &replay_err)) {
              handler_failed = true;
              return;
            }
            (void)oms_.replay_order_event(payload.event);
            break;
          }
          case abex::persistence::WalRecordType::RECONCILE_MARK: {
            abex::persistence::WalReconcileMarkPayload payload;
            if (!abex::persistence::decode_reconcile_mark_payload(
                    entry, payload, &replay_err)) {
              handler_failed = true;
            }
            break;
          }
        }
      },
      stats, err, options);

  if (!ok) {
    return false;
  }
  if (handler_failed) {
    if (err != nullptr) {
      *err = replay_err;
    }
    return false;
  }

  oms_.sync_risk_from_orders();
  return true;
}

void Reconciler::begin_reconcile(Venue venue) {
  const std::size_t idx = venue_index(venue);
  reconciling_[idx] = true;
  reconciled_[idx] = false;
  oms_.set_venue_ready(venue, false);
}

void Reconciler::buffer_event(NormalizedEvent ev) {
  buffered_events_[venue_index(ev.venue)].push_back(std::move(ev));
}

void Reconciler::on_ws_event(const NormalizedEvent& ev) {
  if (is_reconciling(ev.venue)) {
    buffer_event(ev);
    return;
  }
  (void)oms_.on_normalized_event(ev);
}

bool Reconciler::reconcile_venue(Venue venue,
                                 ReconcileStats* stats,
                                 std::string* err) {
  const std::size_t idx = venue_index(venue);
  if (!reconciling_[idx]) {
    begin_reconcile(venue);
  }

  ReconcileStats local_stats;
  if (!router_.is_venue_connected(venue) || !router_.is_venue_ready(venue)) {
    if (err != nullptr) {
      *err = "Venue " + std::string(to_string(venue)) +
             " OE is not connected/ready for reconciliation";
    }
    return false;
  }

  // Snapshot local non-terminal orders before applying exchange open orders
  std::vector<OrderRecord> local_live;
  oms_.for_each_live_order([&](const OrderRecord& rec) {
    if (rec.venue == venue) {
      local_live.push_back(rec);
    }
  });

  std::vector<NormalizedEvent> open_orders;
  if (!router_.query_open_orders(venue, std::nullopt, open_orders, err)) {
    return false;
  }
  local_stats.snapshot_open_orders = open_orders.size();

  abex::Set<std::string> matched_cids;

  for (NormalizedEvent ev : open_orders) {
    ev.venue = venue;
    if (ev.source != EventSource::RECONCILE) {
      ev.source = EventSource::RECONCILE;
    }

    const abex::oms::ManagedOrder* matched = nullptr;
    if (!ev.client_order_id.empty()) {
      matched = oms_.find_managed_order(ev.client_order_id);
    }
    if (matched == nullptr && !ev.exchange_order_id.empty()) {
      matched = oms_.find_managed_order_by_exchange_id(ev.exchange_order_id);
    }
    if (matched == nullptr && !ev.venue_cid.empty()) {
      matched = oms_.find_managed_order_by_venue_cid(ev.venue_cid);
    }

    if (matched != nullptr) {
      matched_cids.insert(matched->record.client_order_id);
      ++local_stats.matched_local_orders;
      (void)oms_.on_normalized_event(ev);
      continue;
    }

    // Unknown exchange open order -> apply OrphanPolicy
    if (config_.orphan_policy == OrphanPolicy::ADOPT &&
        matches_adopt_prefix(ev)) {
      std::string adopt_err;
      if (oms_.adopt_orphan_order(ev, &adopt_err) != nullptr) {
        ++local_stats.adopted_orders;
      } else {
        ++local_stats.ignored_orphans;
        local_stats.warnings.push_back("Failed to adopt orphan order: " +
                                       adopt_err);
      }
    } else {
      ++local_stats.ignored_orphans;
      local_stats.warnings.push_back(
          "Ignored unknown exchange open order clientOrderId='" +
          ev.client_order_id + "' exchangeOrderId='" + ev.exchange_order_id +
          "'");
    }
  }

  // Reconcile local non-terminal orders absent from exchange openOrders
  for (const OrderRecord& rec : local_live) {
    if (matched_cids.contains(rec.client_order_id)) {
      continue;
    }

    // Re-check in case an earlier event already finalized it
    if (const auto current = oms_.get_order(rec.client_order_id);
        current.has_value() && is_terminal(current->status)) {
      continue;
    }

    ++local_stats.missing_queried_orders;

    abex::QueryOrderStatusCmd qcmd;
    qcmd.client_order_id = rec.client_order_id;
    qcmd.venue = rec.venue;
    qcmd.symbol = rec.symbol;
    qcmd.exchange_order_id = rec.exchange_order_id;
    qcmd.active_venue_cid = rec.active_venue_cid;

    NormalizedEvent status_ev;
    std::string qerr;
    const abex::oms::OrderStatusQueryResult qres =
        router_.query_order_status(qcmd, status_ev, &qerr);

    if (qres == abex::oms::OrderStatusQueryResult::FOUND) {
      status_ev.venue = venue;
      if (status_ev.client_order_id.empty()) {
        status_ev.client_order_id = rec.client_order_id;
      }
      if (status_ev.source != EventSource::RECONCILE) {
        status_ev.source = EventSource::RECONCILE;
      }
      (void)oms_.on_normalized_event(status_ev);
    } else if (qres == abex::oms::OrderStatusQueryResult::NOT_FOUND) {
      if (rec.status == OrderStatus::NEW) {
        oms_.mark_lost_before_submission(rec.client_order_id, now_ms());
        ++local_stats.lost_before_submission_orders;
      } else {
        ++local_stats.unresolved_orders;
        local_stats.warnings.push_back(
            "Local live order '" + rec.client_order_id +
            "' not found on exchange during reconciliation");
      }
    } else {
      if (err != nullptr) {
        *err = "query_order_status failed for '" + rec.client_order_id +
               "': " + qerr;
      }
      return false;
    }
  }

  // Step 4: Drain buffered live WS events FIFO
  auto buffered = std::move(buffered_events_[idx]);
  buffered_events_[idx].clear();
  for (const NormalizedEvent& bev : buffered) {
    (void)oms_.on_normalized_event(bev);
    ++local_stats.drained_ws_events;
  }

  if (wal_ != nullptr && wal_->is_open()) {
    std::string wal_err;
    if (!wal_->append_reconcile_mark(
            venue, now_ms(), oms_.live_order_count(venue),
            "reconciled", &wal_err)) {
      if (err != nullptr) {
        *err = "Failed to append RECONCILE_MARK to WAL: " + wal_err;
      }
      return false;
    }
  }

  reconciling_[idx] = false;
  reconciled_[idx] = true;
  oms_.set_venue_ready(venue, true);

  if (stats != nullptr) {
    stats->snapshot_open_orders += local_stats.snapshot_open_orders;
    stats->matched_local_orders += local_stats.matched_local_orders;
    stats->missing_queried_orders += local_stats.missing_queried_orders;
    stats->lost_before_submission_orders +=
        local_stats.lost_before_submission_orders;
    stats->unresolved_orders += local_stats.unresolved_orders;
    stats->adopted_orders += local_stats.adopted_orders;
    stats->ignored_orphans += local_stats.ignored_orphans;
    stats->drained_ws_events += local_stats.drained_ws_events;
    stats->warnings.insert(stats->warnings.end(),
                           local_stats.warnings.begin(),
                           local_stats.warnings.end());
  }
  return true;
}

bool Reconciler::run_startup_recovery(const std::filesystem::path& wal_path,
                                      const std::vector<Venue>& venues,
                                      ReconcileStats* stats,
                                      std::string* err) {
  abex::persistence::WalReplayStats wstats;
  if (!replay_startup_wal(wal_path, &wstats, err)) {
    return false;
  }

  ReconcileStats aggregate;
  aggregate.wal_entries_replayed = wstats.entries_replayed;
  aggregate.wal_truncated_trailing_torn_line =
      wstats.truncated_trailing_torn_line;
  aggregate.max_wal_seq = wstats.max_wal_seq;
  if (!wstats.warning.empty()) {
    aggregate.warnings.push_back(wstats.warning);
  }

  for (const Venue v : venues) {
    begin_reconcile(v);
  }
  for (const Venue v : venues) {
    if (!reconcile_venue(v, &aggregate, err)) {
      if (stats != nullptr) {
        *stats = std::move(aggregate);
      }
      return false;
    }
  }

  if (stats != nullptr) {
    *stats = std::move(aggregate);
  }
  return true;
}

}  // namespace abex::reconciler
