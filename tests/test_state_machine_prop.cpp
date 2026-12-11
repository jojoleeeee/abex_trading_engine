#include "gateway/oms/state_machine.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <random>
#include <sstream>
#include <string>
#include <vector>

namespace {

using abex::Decimal;
using abex::ErrorCode;
using abex::EventSource;
using abex::ModifyOutcome;
using abex::NormalizedEvent;
using abex::OrderStatus;
using abex::OrderType;
using abex::Side;
using abex::TimeInForce;
using abex::Venue;
using abex::is_terminal;
using abex::status_rank;
using abex::oms::ApplyResult;
using abex::oms::ManagedOrder;
using abex::oms::apply_event;

constexpr std::uint64_t kFixedSeed = 0xABEC20261211ULL;

Decimal from_units(std::int64_t tenths) {
  // 1 unit = 0.1 (10'000'000 raw units)
  return Decimal::from_raw(tenths * 10'000'000LL);
}

ManagedOrder make_base_order(Decimal qty, Decimal price) {
  ManagedOrder mo;
  mo.record.client_order_id = "prop-cid";
  mo.record.venue = Venue::BINANCE;
  mo.record.symbol = "BTCUSDT";
  mo.record.side = Side::BUY;
  mo.record.type = OrderType::LIMIT;
  mo.record.price = price;
  mo.record.quantity = qty;
  mo.record.tif = TimeInForce::GTC;
  mo.record.status = OrderStatus::NEW;
  mo.record.active_venue_cid = "prop-cid";
  mo.record.version = 1;
  mo.record.created_at_ms = 1000;
  mo.record.updated_at_ms = 1000;
  return mo;
}

/// Automatic minimal counterexample shrinker using greedy block/element
/// delta-debugging. Returns the smallest subsequence of `events` that still
/// causes `pred(subsequence)` to return true (indicating property violation).
template <typename FailPred>
std::vector<NormalizedEvent> shrink_counterexample(
    const std::vector<NormalizedEvent>& events, FailPred&& pred) {
  std::vector<NormalizedEvent> current = events;
  if (!pred(current)) {
    return current;
  }

  // First try coarse block removal (halving chunks)
  std::size_t chunk = current.size() / 2;
  while (chunk >= 1 && current.size() > 1) {
    bool reduced = false;
    for (std::size_t i = 0; i < current.size(); i += chunk) {
      std::vector<NormalizedEvent> candidate;
      candidate.reserve(current.size() - std::min(chunk, current.size() - i));
      for (std::size_t j = 0; j < current.size(); ++j) {
        if (j < i || j >= i + chunk) {
          candidate.push_back(current[j]);
        }
      }
      if (!candidate.empty() && pred(candidate)) {
        current = std::move(candidate);
        reduced = true;
        break;
      }
    }
    if (!reduced) {
      chunk /= 2;
    }
  }

  // Final single-element pass to guarantee 1-minimality
  bool changed = true;
  while (changed && current.size() > 1) {
    changed = false;
    for (std::size_t i = 0; i < current.size(); ++i) {
      std::vector<NormalizedEvent> candidate;
      candidate.reserve(current.size() - 1);
      for (std::size_t j = 0; j < current.size(); ++j) {
        if (j != i) {
          candidate.push_back(current[j]);
        }
      }
      if (pred(candidate)) {
        current = std::move(candidate);
        changed = true;
        break;
      }
    }
  }
  return current;
}

std::string format_events(const std::vector<NormalizedEvent>& events) {
  std::ostringstream oss;
  for (std::size_t i = 0; i < events.size(); ++i) {
    const auto& e = events[i];
    oss << "[" << i << "] key=" << e.exec_key
        << " leg=" << e.exchange_order_id
        << " replaced=" << e.replaced_exchange_order_id
        << " status=" << abex::to_string(e.status)
        << " mod=" << abex::to_string(e.modify_outcome)
        << " cum=" << e.leg_cum_filled_qty.to_string()
        << " qty=" << e.quantity.to_string()
        << " ts=" << e.exchange_ts_ms << "\n";
  }
  return oss.str();
}

/// Generates an adversarial event stream with out-of-order fills, duplicates,
/// multi-leg cancelReplace, partial cancel failures, and terminal races.
std::vector<NormalizedEvent> generate_adversarial_stream(
    std::mt19937_64& rng, Decimal initial_qty, Decimal price,
    std::size_t length) {
  std::uniform_int_distribution<int> leg_dist(1, 3);
  std::uniform_int_distribution<int> kind_dist(0, 9);
  std::uniform_int_distribution<std::int64_t> fill_dist(0, initial_qty.raw() / 10'000'000LL);
  std::uniform_int_distribution<std::int64_t> ts_dist(500, 5000);

  std::vector<NormalizedEvent> events;
  events.reserve(length);
  std::string current_leg = "E1";
  std::uint64_t next_key = 1;
  int next_leg_num = 2;

  for (std::size_t i = 0; i < length; ++i) {
    NormalizedEvent ev;
    ev.venue = Venue::BINANCE;
    ev.symbol = "BTCUSDT";
    ev.client_order_id = "prop-cid";
    ev.price = price;
    ev.quantity = initial_qty;
    ev.exchange_ts_ms = ts_dist(rng);
    ev.recv_ts_ms = ev.exchange_ts_ms + 5;

    // 20% chance of replaying an earlier event as duplicate
    if (!events.empty() && kind_dist(rng) < 2) {
      std::uniform_int_distribution<std::size_t> pick(0, events.size() - 1);
      events.push_back(events[pick(rng)]);
      continue;
    }

    ev.exec_key = next_key++;
    const int k = kind_dist(rng);
    if (k <= 1) {
      ev.source = EventSource::EXCHANGE_ACK;
      ev.exchange_order_id = current_leg;
      ev.status = OrderStatus::LIVE;
      ev.leg_cum_filled_qty = Decimal::zero();
      ev.leg_cum_filled_quote = Decimal::zero();
    } else if (k <= 4) {
      ev.source = EventSource::EXCHANGE_WS;
      ev.exchange_order_id = "E" + std::to_string(leg_dist(rng));
      const Decimal cum = from_units(fill_dist(rng));
      ev.leg_cum_filled_qty = cum;
      ev.leg_cum_filled_quote = cum * price;
      ev.status = (cum >= initial_qty) ? OrderStatus::FILLED : OrderStatus::PARTIALLY_FILLED;
    } else if (k == 5) {
      // Multi-leg FULL_SUCCESS amend keeping same logical qty
      ev.source = EventSource::EXCHANGE_ACK;
      ev.modify_outcome = ModifyOutcome::FULL_SUCCESS;
      ev.replaced_exchange_order_id = current_leg;
      current_leg = "E" + std::to_string(next_leg_num++);
      ev.exchange_order_id = current_leg;
      ev.venue_cid = "prop-cid_r" + std::to_string(next_leg_num);
      ev.status = OrderStatus::LIVE;
      ev.quantity = initial_qty;
    } else if (k == 6) {
      ev.source = EventSource::EXCHANGE_ACK;
      ev.modify_outcome = ModifyOutcome::PARTIAL_CANCEL_ONLY;
      ev.exchange_order_id = current_leg;
      ev.status = OrderStatus::CANCELED;
      ev.error_code = ErrorCode::EXCHANGE_REJECTED;
    } else if (k == 7) {
      ev.source = EventSource::EXCHANGE_ACK;
      ev.modify_outcome = ModifyOutcome::REJECTED;
      ev.exchange_order_id = current_leg;
      ev.status = OrderStatus::REJECTED;
    } else if (k == 8) {
      ev.source = EventSource::EXCHANGE_WS;
      ev.exchange_order_id = "E" + std::to_string(leg_dist(rng));
      const Decimal cum = from_units(fill_dist(rng));
      ev.leg_cum_filled_qty = cum;
      ev.leg_cum_filled_quote = cum * price;
      ev.status = OrderStatus::CANCELED;
    } else {
      ev.source = EventSource::EXCHANGE_WS;
      ev.exchange_order_id = current_leg;
      ev.leg_cum_filled_qty = initial_qty;
      ev.leg_cum_filled_quote = initial_qty * price;
      ev.status = OrderStatus::FILLED;
    }
    events.push_back(std::move(ev));
  }
  return events;
}

TEST(StateMachinePropTest, ShrinkerSanityCheck) {
  std::vector<NormalizedEvent> seq(10);
  for (int i = 0; i < 10; ++i) {
    seq[static_cast<std::size_t>(i)].exec_key = static_cast<std::uint64_t>(i + 1);
  }
  auto min_seq = shrink_counterexample(seq, [](const std::vector<NormalizedEvent>& s) {
    bool has3 = false;
    bool has7 = false;
    for (const auto& e : s) {
      if (e.exec_key == 3) has3 = true;
      if (e.exec_key == 7) has7 = true;
    }
    return has3 && has7;
  });
  ASSERT_EQ(min_seq.size(), 2U);
  EXPECT_EQ(min_seq[0].exec_key, 3U);
  EXPECT_EQ(min_seq[1].exec_key, 7U);
}

TEST(StateMachinePropTest, TerminalImmutabilityAcrossArbitraryTrailingEvents) {
  std::mt19937_64 rng(kFixedSeed);
  constexpr int kTrials = 3000;
  const Decimal initial_qty = from_units(10);  // 1.0
  const Decimal price = Decimal::from_int(60000).value();

  for (int t = 0; t < kTrials; ++t) {
    const auto stream = generate_adversarial_stream(rng, initial_qty, price, 20);
    auto check_fail = [&](const std::vector<NormalizedEvent>& evs) {
      ManagedOrder mo = make_base_order(initial_qty, price);
      bool was_terminal = false;
      OrderStatus term_status = OrderStatus::NEW;
      Decimal term_filled;
      Decimal term_quote;
      std::string term_exch_id;
      Decimal term_price;
      Decimal term_qty;

      for (const auto& ev : evs) {
        const ApplyResult r = apply_event(mo, ev);
        if (was_terminal) {
          if (r.applied || r.delta_filled_qty != Decimal::zero() ||
              r.delta_open_qty_released != Decimal::zero() ||
              mo.record.status != term_status ||
              mo.record.filled_quantity() != term_filled ||
              mo.record.filled_quote() != term_quote ||
              mo.record.exchange_order_id != term_exch_id ||
              mo.record.price != term_price ||
              mo.record.quantity != term_qty) {
            return true;
          }
        } else if (is_terminal(mo.record.status)) {
          was_terminal = true;
          term_status = mo.record.status;
          term_filled = mo.record.filled_quantity();
          term_quote = mo.record.filled_quote();
          term_exch_id = mo.record.exchange_order_id;
          term_price = mo.record.price;
          term_qty = mo.record.quantity;
        }
      }
      return false;
    };

    if (check_fail(stream)) {
      const auto minimal = shrink_counterexample(stream, check_fail);
      FAIL() << "Terminal immutability violated on trial " << t
             << " (shrunk size=" << minimal.size() << "):\n"
             << format_events(minimal);
    }
  }
}

TEST(StateMachinePropTest, MonotonicBoundedFillsAndStatusRank) {
  std::mt19937_64 rng(kFixedSeed + 1);
  constexpr int kTrials = 3000;
  const Decimal price = Decimal::from_int(60000).value();

  for (int t = 0; t < kTrials; ++t) {
    // Non-oversized single-leg / multi-leg capped stream
    const Decimal initial_qty = from_units(10);
    std::vector<NormalizedEvent> stream;
    stream.reserve(18);
    std::uniform_int_distribution<int> kind_dist(0, 7);
    std::uniform_int_distribution<std::int64_t> fill_dist(0, 10);
    std::uniform_int_distribution<std::int64_t> ts_dist(500, 5000);

    for (int i = 0; i < 18; ++i) {
      NormalizedEvent ev;
      ev.exec_key = static_cast<std::uint64_t>(i + 1);
      ev.venue = Venue::BINANCE;
      ev.symbol = "BTCUSDT";
      ev.client_order_id = "prop-cid";
      ev.exchange_order_id = "E1";
      ev.price = price;
      ev.quantity = initial_qty;
      ev.exchange_ts_ms = ts_dist(rng);
      ev.recv_ts_ms = ev.exchange_ts_ms + 1;

      const int k = kind_dist(rng);
      if (k <= 1) {
        ev.status = OrderStatus::LIVE;
      } else if (k <= 4) {
        const Decimal cum = from_units(fill_dist(rng));
        ev.leg_cum_filled_qty = cum;
        ev.leg_cum_filled_quote = cum * price;
        ev.status = (cum >= initial_qty) ? OrderStatus::FILLED : OrderStatus::PARTIALLY_FILLED;
      } else if (k == 5) {
        ev.status = OrderStatus::CANCELED;
        const Decimal cum = from_units(fill_dist(rng));
        ev.leg_cum_filled_qty = cum;
        ev.leg_cum_filled_quote = cum * price;
      } else if (k == 6) {
        ev.status = OrderStatus::REJECTED;
      } else {
        ev.status = OrderStatus::FILLED;
        ev.leg_cum_filled_qty = initial_qty;
        ev.leg_cum_filled_quote = initial_qty * price;
      }
      stream.push_back(std::move(ev));
    }

    auto check_fail = [&](const std::vector<NormalizedEvent>& evs) {
      ManagedOrder mo = make_base_order(initial_qty, price);
      for (const auto& ev : evs) {
        const Decimal prev_filled = mo.record.filled_quantity();
        const OrderStatus prev_status = mo.record.status;
        const std::uint64_t prev_ver = mo.record.version;

        const ApplyResult r = apply_event(mo, ev);
        const Decimal curr_filled = mo.record.filled_quantity();

        if (r.delta_filled_qty.is_negative() ||
            r.delta_open_qty_released.is_negative()) {
          return true;
        }
        if (curr_filled < prev_filled) return true;
        if (curr_filled - prev_filled != r.delta_filled_qty) return true;
        if (curr_filled.is_negative() || curr_filled > mo.record.quantity) {
          return true;
        }
        if (status_rank(mo.record.status) < status_rank(prev_status)) {
          return true;
        }
        if (r.applied && mo.record.version != prev_ver + 1) return true;
        if (!r.applied && mo.record.version != prev_ver) return true;
      }
      return false;
    };

    if (check_fail(stream)) {
      const auto minimal = shrink_counterexample(stream, check_fail);
      FAIL() << "Monotonic/bounded invariant violated on trial " << t
             << " (shrunk size=" << minimal.size() << "):\n"
             << format_events(minimal);
    }
  }
}

TEST(StateMachinePropTest, DuplicateIdempotence) {
  std::mt19937_64 rng(kFixedSeed + 2);
  constexpr int kTrials = 2500;
  const Decimal initial_qty = from_units(10);
  const Decimal price = Decimal::from_int(60000).value();

  for (int t = 0; t < kTrials; ++t) {
    const auto stream = generate_adversarial_stream(rng, initial_qty, price, 16);
    ManagedOrder mo = make_base_order(initial_qty, price);
    for (const auto& ev : stream) {
      (void)apply_event(mo, ev);
    }

    const OrderStatus snap_status = mo.record.status;
    const Decimal snap_filled = mo.record.filled_quantity();
    const Decimal snap_quote = mo.record.filled_quote();
    const std::uint64_t snap_ver = mo.record.version;
    const std::string snap_eid = mo.record.exchange_order_id;

    // Replay a random permutation of the exact same keyed events
    auto replay = stream;
    std::shuffle(replay.begin(), replay.end(), rng);
    for (const auto& ev : replay) {
      const ApplyResult r = apply_event(mo, ev);
      ASSERT_FALSE(r.applied) << "Trial " << t;
      ASSERT_TRUE(r.ignored_duplicate) << "Trial " << t;
      ASSERT_EQ(r.delta_filled_qty, Decimal::zero()) << "Trial " << t;
      ASSERT_EQ(r.delta_open_qty_released, Decimal::zero()) << "Trial " << t;
      ASSERT_EQ(mo.record.status, snap_status);
      ASSERT_EQ(mo.record.filled_quantity(), snap_filled);
      ASSERT_EQ(mo.record.filled_quote(), snap_quote);
      ASSERT_EQ(mo.record.version, snap_ver);
      ASSERT_EQ(mo.record.exchange_order_id, snap_eid);
    }
  }
}

TEST(StateMachinePropTest, PermutationConvergenceOnActiveLegEvents) {
  std::mt19937_64 rng(kFixedSeed + 3);
  constexpr int kTrials = 2500;
  const Decimal price = Decimal::from_int(60000).value();

  for (int t = 0; t < kTrials; ++t) {
    std::uniform_int_distribution<std::int64_t> qty_dist(4, 20);
    const Decimal qty = from_units(qty_dist(rng));
    const std::int64_t total_tenths = qty.raw() / 10'000'000LL;

    std::uniform_int_distribution<int> end_with_cancel_dist(0, 1);
    const bool end_canceled = (end_with_cancel_dist(rng) == 1);

    // Construct monotonic sequence on leg E1
    std::vector<NormalizedEvent> base;
    std::uint64_t key = 1;

    NormalizedEvent ack;
    ack.exec_key = key++;
    ack.source = EventSource::EXCHANGE_ACK;
    ack.exchange_order_id = "E1";
    ack.status = OrderStatus::LIVE;
    ack.price = price;
    ack.quantity = qty;
    ack.exchange_ts_ms = 2000;
    base.push_back(ack);

    std::int64_t max_pf = end_canceled ? (total_tenths - 1) : total_tenths;
    std::int64_t cur = 0;
    std::uniform_int_distribution<std::int64_t> step_dist(1, 3);
    while (cur < max_pf) {
      cur = std::min(max_pf, cur + step_dist(rng));
      if (cur == total_tenths && !end_canceled) {
        break;  // final FILLED event added below
      }
      NormalizedEvent pf;
      pf.exec_key = key++;
      pf.source = EventSource::EXCHANGE_WS;
      pf.exchange_order_id = "E1";
      pf.status = OrderStatus::PARTIALLY_FILLED;
      pf.price = price;
      pf.quantity = qty;
      pf.leg_cum_filled_qty = from_units(cur);
      pf.leg_cum_filled_quote = pf.leg_cum_filled_qty * price;
      pf.exchange_ts_ms = 2000 + static_cast<std::int64_t>(key) * 10;
      base.push_back(pf);
      if (cur == max_pf) break;
    }

    NormalizedEvent term;
    term.exec_key = key++;
    term.source = EventSource::EXCHANGE_WS;
    term.exchange_order_id = "E1";
    term.price = price;
    term.quantity = qty;
    term.exchange_ts_ms = 2000 + static_cast<std::int64_t>(key) * 10;
    if (end_canceled) {
      term.status = OrderStatus::CANCELED;
      term.leg_cum_filled_qty = from_units(cur);
      term.leg_cum_filled_quote = term.leg_cum_filled_qty * price;
    } else {
      term.status = OrderStatus::FILLED;
      term.leg_cum_filled_qty = qty;
      term.leg_cum_filled_quote = qty * price;
    }
    base.push_back(term);

    auto run_seq = [&](const std::vector<NormalizedEvent>& seq) {
      ManagedOrder mo = make_base_order(qty, price);
      Decimal sum_filled;
      Decimal sum_released;
      for (const auto& ev : seq) {
        const ApplyResult r = apply_event(mo, ev);
        sum_filled += r.delta_filled_qty;
        sum_released += r.delta_open_qty_released;
      }
      return std::tuple{mo.record.status, mo.record.exchange_order_id,
                        mo.record.filled_quantity(), mo.record.filled_quote(),
                        mo.record.remaining_quantity(), sum_filled, sum_released};
    };

    const auto expected = run_seq(base);
    for (int p = 0; p < 3; ++p) {
      auto perm = base;
      std::shuffle(perm.begin(), perm.end(), rng);
      const auto actual = run_seq(perm);
      ASSERT_EQ(actual, expected) << "Permutation divergence on trial " << t;
    }
  }
}

TEST(StateMachinePropTest, RiskExposureConservationInvariant) {
  std::mt19937_64 rng(kFixedSeed + 4);
  constexpr int kTrials = 3000;
  const Decimal price = Decimal::from_int(60000).value();

  for (int t = 0; t < kTrials; ++t) {
    std::uniform_int_distribution<std::int64_t> qty_dist(2, 20);
    const Decimal initial_qty = from_units(qty_dist(rng));
    const std::int64_t total_tenths = initial_qty.raw() / 10'000'000LL;

    // Build randomized lifecycle that always finishes in FILLED, CANCELED, or REJECTED
    std::vector<NormalizedEvent> stream;
    std::uniform_int_distribution<int> scenario_dist(0, 3);
    const int scenario = scenario_dist(rng);

    std::uint64_t key = 1;
    if (scenario == 0) {
      // Immediate reject or cancel from NEW
      NormalizedEvent ev;
      ev.exec_key = key++;
      ev.status = (t % 2 == 0) ? OrderStatus::REJECTED : OrderStatus::CANCELED;
      ev.source = (ev.status == OrderStatus::REJECTED)
                      ? EventSource::RISK_REJECT
                      : EventSource::EXCHANGE_ACK;
      ev.error_code = ErrorCode::EXCHANGE_REJECTED;
      stream.push_back(ev);
    } else if (scenario == 1) {
      // Single-leg partial fills -> FILLED or CANCELED
      std::uniform_int_distribution<std::int64_t> fill_dist(0, total_tenths);
      const std::int64_t f1 = fill_dist(rng);
      const std::int64_t f2 = fill_dist(rng);

      NormalizedEvent ack;
      ack.exec_key = key++;
      ack.exchange_order_id = "E1";
      ack.status = OrderStatus::LIVE;
      stream.push_back(ack);

      if (f1 > 0 && f1 < total_tenths) {
        NormalizedEvent pf;
        pf.exec_key = key++;
        pf.exchange_order_id = "E1";
        pf.status = OrderStatus::PARTIALLY_FILLED;
        pf.leg_cum_filled_qty = from_units(f1);
        pf.leg_cum_filled_quote = pf.leg_cum_filled_qty * price;
        stream.push_back(pf);
      }

      const std::int64_t final_f = std::max(f1, f2);
      NormalizedEvent term;
      term.exec_key = key++;
      term.exchange_order_id = "E1";
      if (final_f >= total_tenths || (t % 2 == 0)) {
        term.status = OrderStatus::FILLED;
        term.leg_cum_filled_qty = initial_qty;
        term.leg_cum_filled_quote = initial_qty * price;
      } else {
        term.status = OrderStatus::CANCELED;
        term.leg_cum_filled_qty = from_units(final_f);
        term.leg_cum_filled_quote = term.leg_cum_filled_qty * price;
      }
      stream.push_back(term);
    } else if (scenario == 2) {
      // Multi-leg FULL_SUCCESS with fixed logical qty + old leg CANCELED + new leg fill/cancel
      std::uniform_int_distribution<std::int64_t> leg1_dist(0, total_tenths - 1);
      const std::int64_t leg1_f = leg1_dist(rng);

      if (leg1_f > 0) {
        NormalizedEvent pf1;
        pf1.exec_key = key++;
        pf1.exchange_order_id = "E1";
        pf1.status = OrderStatus::PARTIALLY_FILLED;
        pf1.leg_cum_filled_qty = from_units(leg1_f);
        pf1.leg_cum_filled_quote = pf1.leg_cum_filled_qty * price;
        stream.push_back(pf1);
      } else {
        NormalizedEvent ack;
        ack.exec_key = key++;
        ack.exchange_order_id = "E1";
        ack.status = OrderStatus::LIVE;
        stream.push_back(ack);
      }

      NormalizedEvent amend;
      amend.exec_key = key++;
      amend.source = EventSource::EXCHANGE_ACK;
      amend.modify_outcome = ModifyOutcome::FULL_SUCCESS;
      amend.replaced_exchange_order_id = "E1";
      amend.exchange_order_id = "E2";
      amend.status = OrderStatus::LIVE;
      amend.price = price;
      amend.quantity = initial_qty;
      stream.push_back(amend);

      // Delayed E1 CANCELED report
      NormalizedEvent old_cxl;
      old_cxl.exec_key = key++;
      old_cxl.exchange_order_id = "E1";
      old_cxl.status = OrderStatus::CANCELED;
      old_cxl.leg_cum_filled_qty = from_units(leg1_f);
      old_cxl.leg_cum_filled_quote = old_cxl.leg_cum_filled_qty * price;
      stream.push_back(old_cxl);

      // E2 either fills remaining or partially fills and cancels
      const std::int64_t rem_tenths = total_tenths - leg1_f;
      if (t % 2 == 0) {
        NormalizedEvent fill2;
        fill2.exec_key = key++;
        fill2.exchange_order_id = "E2";
        fill2.status = OrderStatus::FILLED;
        fill2.leg_cum_filled_qty = from_units(rem_tenths);
        fill2.leg_cum_filled_quote = fill2.leg_cum_filled_qty * price;
        stream.push_back(fill2);
      } else {
        std::uniform_int_distribution<std::int64_t> leg2_dist(0, rem_tenths - 1);
        const std::int64_t leg2_f = leg2_dist(rng);
        NormalizedEvent cxl2;
        cxl2.exec_key = key++;
        cxl2.exchange_order_id = "E2";
        cxl2.status = OrderStatus::CANCELED;
        cxl2.leg_cum_filled_qty = from_units(leg2_f);
        cxl2.leg_cum_filled_quote = cxl2.leg_cum_filled_qty * price;
        stream.push_back(cxl2);
      }
    } else {
      // PARTIAL_CANCEL_ONLY after partial fill
      std::uniform_int_distribution<std::int64_t> leg1_dist(0, total_tenths - 1);
      const std::int64_t leg1_f = leg1_dist(rng);
      NormalizedEvent pf;
      pf.exec_key = key++;
      pf.exchange_order_id = "E1";
      pf.status = (leg1_f > 0) ? OrderStatus::PARTIALLY_FILLED : OrderStatus::LIVE;
      pf.leg_cum_filled_qty = from_units(leg1_f);
      pf.leg_cum_filled_quote = pf.leg_cum_filled_qty * price;
      stream.push_back(pf);

      NormalizedEvent pco;
      pco.exec_key = key++;
      pco.source = EventSource::EXCHANGE_ACK;
      pco.modify_outcome = ModifyOutcome::PARTIAL_CANCEL_ONLY;
      pco.exchange_order_id = "E1";
      pco.status = OrderStatus::CANCELED;
      pco.leg_cum_filled_qty = from_units(leg1_f);
      pco.leg_cum_filled_quote = pco.leg_cum_filled_qty * price;
      pco.error_code = ErrorCode::EXCHANGE_REJECTED;
      stream.push_back(pco);
    }

    auto check_fail = [&](const std::vector<NormalizedEvent>& evs) {
      ManagedOrder mo = make_base_order(initial_qty, price);
      Decimal sum_filled;
      Decimal sum_released;
      for (const auto& ev : evs) {
        const ApplyResult r = apply_event(mo, ev);
        sum_filled += r.delta_filled_qty;
        sum_released += r.delta_open_qty_released;
      }
      if (!is_terminal(mo.record.status)) {
        return false;  // shrinking may drop the terminal event
      }
      return (sum_filled + sum_released) != initial_qty;
    };

    if (check_fail(stream)) {
      const auto minimal = shrink_counterexample(stream, check_fail);
      FAIL() << "Exposure conservation violated on trial " << t
             << " (shrunk size=" << minimal.size() << "):\n"
             << format_events(minimal);
    }
  }
}

}  // namespace
