#include "gateway/router/oe_router.h"

#include "common/time/clock.h"
#include "order_entry/common/oe_server.h"

#include <glaze/glaze.hpp>

#include <algorithm>
#include <chrono>
#include <future>
#include <utility>

namespace abex::router {
namespace {

std::int64_t default_steady_ms() noexcept {
  return abex::monotonic_ns() / 1'000'000LL;
}

template <typename T>
bool write_json_str(const T& obj, std::string& out) {
  out.clear();
  const auto ec = glz::write_json(obj, out);
  return !bool(ec);
}

std::uint64_t fnv1a_id_hash(std::string_view sv) noexcept {
  std::uint64_t h = 14695981039346656037ULL;
  for (unsigned char ch : sv) {
    h ^= ch;
    h *= 1099511628211ULL;
  }
  return h;
}

bool is_transient_transport_error(abex::ErrorCode code) noexcept {
  return code == abex::ErrorCode::EXCHANGE_ACK_TIMEOUT ||
         code == abex::ErrorCode::VENUE_DISCONNECTED ||
         code == abex::ErrorCode::VENUE_NOT_READY;
}

}  // namespace

OeRouter::OeRouter(abex::net::Reactor& reactor, OeRouterConfig config)
    : reactor_(reactor),
      config_(std::move(config)),
      clock_ms_(config_.clock_ms ? config_.clock_ms
                                 : std::function<std::int64_t()>(&default_steady_ms)) {
  codecs_.register_default_codecs();
  init_endpoints(abex::Venue::BINANCE, config_.binance_oes);
  init_endpoints(abex::Venue::DERIBIT, config_.deribit_oes);
  refresh_venue_health_snapshot(abex::Venue::BINANCE);
  refresh_venue_health_snapshot(abex::Venue::DERIBIT);
}

OeRouter::~OeRouter() {
  stop();
  if (alive_token_) {
    *alive_token_ = false;
  }
}

void OeRouter::init_endpoints(
    abex::Venue venue,
    const std::vector<abex::config::OeEndpointConfig>& cfgs) {
  auto& list = endpoints_[venue_index(venue)];
  list.reserve(cfgs.size());
  for (const auto& ep_cfg : cfgs) {
    auto ep = std::make_unique<EndpointSession>(config_.max_frame_payload_bytes);
    ep->venue = venue;
    ep->config = ep_cfg;
    ep->health.venue = venue;
    ep->health.active_oe_instance_id = fnv1a_id_hash(ep_cfg.instance_id);
    ep->health.detail = ep_cfg.instance_id + ":" + ep_cfg.role + ":disconnected";

    abex::net::TcpClientConfig tcp_cfg;
    tcp_cfg.host = ep_cfg.host;
    tcp_cfg.port = ep_cfg.port;
    tcp_cfg.tcp_nodelay = true;
    tcp_cfg.auto_reconnect = true;
    tcp_cfg.initial_backoff_ms = config_.reconnect_initial_backoff_ms;
    tcp_cfg.max_backoff_ms = config_.reconnect_max_backoff_ms;
    ep->client = std::make_unique<abex::net::TcpClient>(reactor_, std::move(tcp_cfg));
    wire_endpoint_callbacks(*ep);
    list.push_back(std::move(ep));
  }
}

void OeRouter::wire_endpoint_callbacks(EndpointSession& ep) {
  EndpointSession* ep_ptr = &ep;
  std::shared_ptr<bool> alive = alive_token_;

  ep.client->set_on_connected([this, alive, ep_ptr]() {
    if (!*alive) {
      return;
    }
    on_endpoint_connected(*ep_ptr);
  });
  ep.client->set_on_data([this, alive, ep_ptr](abex::ByteBuffer& buf) {
    if (!*alive) {
      return;
    }
    on_endpoint_data(*ep_ptr, buf);
  });
  ep.client->set_on_disconnected(
      [this, alive, ep_ptr](int err_no, std::string_view reason) {
        if (!*alive) {
          return;
        }
        on_endpoint_disconnected(*ep_ptr, err_no, reason);
      });
}

void OeRouter::start() {
  if (running_) {
    return;
  }
  running_ = true;
  for (std::size_t idx = 0; idx < 2; ++idx) {
    for (auto& ep : endpoints_[idx]) {
      if (ep && ep->client) {
        ep->client->connect();
      }
    }
  }
  schedule_watchdog_timer();
}

void OeRouter::stop() {
  if (!running_ && watchdog_timer_id_ == 0 && pending_requests_.empty()) {
    return;
  }
  running_ = false;
  if (watchdog_timer_id_ != 0) {
    reactor_.cancel_timer(watchdog_timer_id_);
    watchdog_timer_id_ = 0;
  }

  for (std::size_t idx = 0; idx < 2; ++idx) {
    active_endpoint_[idx] = nullptr;
    for (auto& ep : endpoints_[idx]) {
      if (!ep) {
        continue;
      }
      if (ep->reconnect_timer_id != 0) {
        reactor_.cancel_timer(ep->reconnect_timer_id);
        ep->reconnect_timer_id = 0;
      }
      ep->tcp_connected = false;
      ep->authenticated = false;
      ep->health.oe_connected = false;
      ep->health.authenticated = false;
      ep->health.ready = false;
      if (ep->client) {
        ep->client->disconnect();
      }
    }
  }

  for (auto& [req_id, req] : pending_requests_) {
    (void)req_id;
    if (req.timer_id != 0) {
      reactor_.cancel_timer(req.timer_id);
      req.timer_id = 0;
    }
    if (req.kind == PendingKind::QueryOpenOrders) {
      complete_query_open_error(req, "OeRouter stopped");
    } else if (req.kind == PendingKind::QueryOrderStatus) {
      complete_query_status_result(
          req, abex::oms::OrderStatusQueryResult::ERROR, nullptr,
          "OeRouter stopped");
    }
  }
  pending_requests_.clear();

  refresh_venue_health_snapshot(abex::Venue::BINANCE);
  refresh_venue_health_snapshot(abex::Venue::DERIBIT);
}

void OeRouter::on_endpoint_connected(EndpointSession& ep) {
  ep.decoder.reset();
  ep.tcp_connected = true;
  ep.authenticated = false;
  ep.has_health_snapshot = false;
  ep.codec = codecs_.get(1);
  ep.last_rx_ms = now_steady_ms();
  ep.last_tx_ms = ep.last_rx_ms;
  ep.health.oe_connected = false;
  ep.health.authenticated = false;
  ep.health.ready = false;

  abex::protocol::LoginRequest req{
      .proto_ver = 1,
      .venue = std::string(abex::to_string(ep.venue)),
      .instance_id = config_.gateway_id,
      .next_expected_seq = ep.next_expected_seq,
      .reason = {},
  };
  std::string json;
  (void)write_json_str(req, json);
  (void)send_wire_frame(ep, abex::protocol::PacketType::LoginReq, json);
}

void OeRouter::on_endpoint_data(EndpointSession& ep,
                                abex::ByteBuffer& read_buf) {
  ep.last_rx_ms = now_steady_ms();
  const auto span = read_buf.readable_span();
  if (span.empty()) {
    return;
  }

  ep.decoder.feed(std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t*>(span.data()), span.size()));
  read_buf.consume(span.size());

  abex::protocol::DecodedFrame frame;
  while (ep.tcp_connected) {
    const auto status = ep.decoder.next_frame(frame);
    if (status == abex::protocol::DecodeStatus::NeedMoreData) {
      break;
    }
    if (status == abex::protocol::DecodeStatus::ProtocolError) {
      audit_log(abex::logging::LogLevel::WARN,
                "SoupBinTCP decode error on " + ep.config.instance_id + ": " +
                    ep.decoder.error_message());
      mark_endpoint_unhealthy(ep, ep.decoder.error_message());
      schedule_endpoint_reconnect(ep);
      break;
    }
    handle_frame(ep, frame);
  }
}

void OeRouter::on_endpoint_disconnected(EndpointSession& ep,
                                          int err_no,
                                          std::string_view reason) {
  (void)err_no;
  audit_log(abex::logging::LogLevel::WARN,
            "OE disconnected instance=" + ep.config.instance_id +
                " reason=" + std::string(reason));
  ep.tcp_connected = false;
  ep.authenticated = false;
  ep.health.oe_connected = false;
  ep.health.authenticated = false;
  ep.health.ready = false;
  ep.health.exchange_ws_connected = false;
  ep.health.detail =
      ep.config.instance_id + ":" + ep.config.role + ":disconnected";
  elect_active_endpoint(ep.venue);
  refresh_venue_health_snapshot(ep.venue);
}

void OeRouter::handle_frame(EndpointSession& ep,
                            const abex::protocol::DecodedFrame& frame) {
  switch (frame.type) {
    case abex::protocol::PacketType::LoginAccept:
      handle_login_accept(ep, frame.payload);
      break;

    case abex::protocol::PacketType::LoginReject:
      handle_login_reject(ep, frame.payload);
      break;

    case abex::protocol::PacketType::ServerHeartbeat:
      ep.health.last_heartbeat_ms = abex::realtime_ms();
      refresh_venue_health_snapshot(ep.venue);
      break;

    case abex::protocol::PacketType::SequencedData:
    case abex::protocol::PacketType::UnsequencedData: {
      if (!ep.authenticated || ep.codec == nullptr) {
        mark_endpoint_unhealthy(ep, "data frame before LoginAccept");
        schedule_endpoint_reconnect(ep);
        return;
      }
      if (frame.type == abex::protocol::PacketType::SequencedData) {
        ++ep.next_expected_seq;
      }
      abex::protocol::WireEnvelope env;
      std::string err;
      if (!ep.codec->decode_envelope(frame.payload, env, &err)) {
        audit_log(abex::logging::LogLevel::WARN,
                  "WireEnvelope decode failed on " + ep.config.instance_id +
                      ": " + err);
        return;
      }
      handle_data_envelope(ep, env);
      break;
    }

    case abex::protocol::PacketType::EndOfSession:
      audit_log(abex::logging::LogLevel::INFO,
                "OE EndOfSession received on " + ep.config.instance_id);
      mark_endpoint_unhealthy(ep, "EndOfSession");
      schedule_endpoint_reconnect(ep);
      break;

    case abex::protocol::PacketType::LoginReq:
    case abex::protocol::PacketType::ClientHeartbeat:
    case abex::protocol::PacketType::LogoutReq:
      audit_log(abex::logging::LogLevel::WARN,
                "Unexpected client-to-server packet type from OE");
      break;
  }
}

void OeRouter::handle_login_accept(EndpointSession& ep,
                                   std::string_view payload) {
  abex::protocol::LoginAccept accept;
  if (const auto ec = glz::read_json(accept, payload); ec) {
    mark_endpoint_unhealthy(ep, "malformed LoginAccept JSON");
    schedule_endpoint_reconnect(ep);
    return;
  }

  const abex::protocol::IProtocolCodec* selected = codecs_.get(accept.proto_ver);
  if (selected == nullptr) {
    mark_endpoint_unhealthy(ep, "unsupported LoginAccept proto_ver");
    schedule_endpoint_reconnect(ep);
    return;
  }

  ep.authenticated = true;
  ep.proto_ver = accept.proto_ver;
  ep.codec = selected;
  ep.next_expected_seq = std::max<std::uint64_t>(1u, accept.next_expected_seq);
  ep.server_instance_id = accept.instance_id;

  ep.health.venue = ep.venue;
  ep.health.oe_connected = true;
  ep.health.authenticated = true;
  ep.health.last_heartbeat_ms = abex::realtime_ms();
  if (!ep.has_health_snapshot) {
    ep.health.exchange_ws_connected = true;
    ep.health.ready = true;
  }
  ep.health.active_oe_instance_id = fnv1a_id_hash(ep.config.instance_id);
  ep.health.detail = ep.config.instance_id + ":" + ep.config.role + ":active";

  audit_log(abex::logging::LogLevel::INFO,
            "OE LoginAccept instance=" + ep.config.instance_id +
                " proto_ver=" + std::to_string(ep.proto_ver));
  elect_active_endpoint(ep.venue);
  refresh_venue_health_snapshot(ep.venue);
}

void OeRouter::handle_login_reject(EndpointSession& ep,
                                   std::string_view payload) {
  abex::protocol::LoginReject reject;
  (void)glz::read_json(reject, payload);
  audit_log(abex::logging::LogLevel::ERROR,
            "OE LoginReject instance=" + ep.config.instance_id +
                " reason=" + reject.reason);
  mark_endpoint_unhealthy(ep, "LoginReject: " + reject.reason);
  schedule_endpoint_reconnect(ep);
}

void OeRouter::handle_data_envelope(EndpointSession& ep,
                                    const abex::protocol::WireEnvelope& env) {
  if (env.msg_kind == abex::oe::msg_kind::kVenueHealth) {
    abex::VenueHealthSnapshot snap;
    if (const auto ec = glz::read_json(snap, env.payload_json); ec) {
      audit_log(abex::logging::LogLevel::WARN,
                "Malformed VenueHealthSnapshot JSON");
      return;
    }
    snap.venue = ep.venue;
    snap.oe_connected = ep.tcp_connected && ep.authenticated;
    snap.authenticated = ep.authenticated && snap.authenticated;
    if (snap.active_oe_instance_id == 0) {
      snap.active_oe_instance_id = fnv1a_id_hash(ep.config.instance_id);
    }
    if (snap.detail.empty()) {
      snap.detail = ep.config.instance_id + ":" + ep.config.role;
    }
    ep.has_health_snapshot = true;
    ep.health = snap;
    elect_active_endpoint(ep.venue);
    refresh_venue_health_snapshot(ep.venue);
    if (on_health_) {
      on_health_(venue_health(ep.venue));
    }
    return;
  }

  if (env.msg_kind == abex::oe::msg_kind::kTradeEvent) {
    abex::TradeEvent trade;
    if (const auto ec = glz::read_json(trade, env.payload_json); ec) {
      audit_log(abex::logging::LogLevel::WARN, "Malformed TradeEvent JSON");
      return;
    }
    if (on_trade_) {
      on_trade_(trade);
    }
    return;
  }

  if (env.msg_kind == abex::oe::msg_kind::kErrorAck) {
    abex::oe::OeErrorAck ack;
    if (const auto ec = glz::read_json(ack, env.payload_json); ec) {
      audit_log(abex::logging::LogLevel::WARN, "Malformed OeErrorAck JSON");
      return;
    }
    const std::string key = !env.req_id.empty() ? env.req_id : ack.req_id;
    const auto it = pending_requests_.find(key);
    if (it == pending_requests_.end()) {
      return;
    }
    PendingRequest req = std::move(it->second);
    pending_requests_.erase(it);
    if (req.timer_id != 0) {
      reactor_.cancel_timer(req.timer_id);
      req.timer_id = 0;
    }

    if (req.kind == PendingKind::QueryOpenOrders) {
      complete_query_open_error(req, ack.message);
      return;
    }
    if (req.kind == PendingKind::QueryOrderStatus) {
      const auto qres = (ack.code == abex::ErrorCode::ORDER_NOT_FOUND)
                            ? abex::oms::OrderStatusQueryResult::NOT_FOUND
                            : abex::oms::OrderStatusQueryResult::ERROR;
      complete_query_status_result(req, qres, nullptr, ack.message);
      return;
    }

    abex::NormalizedEvent synth;
    synth.exec_key = 0;
    synth.source = abex::EventSource::EXCHANGE_ACK;
    synth.venue = req.venue;
    synth.symbol = req.symbol;
    synth.client_order_id = !ack.client_order_id.empty() ? ack.client_order_id
                                                         : req.client_order_id;
    synth.venue_cid = req.active_venue_cid;
    synth.exchange_order_id = req.exchange_order_id;
    synth.error_code = ack.code;
    synth.venue_error_code = ack.venue_error_code;
    synth.error_message = ack.message;
    synth.retry_after_ms = ack.retry_after_ms;
    synth.recv_ts_ms = abex::realtime_ms();

    if (req.kind == PendingKind::SendOrder) {
      synth.status = is_transient_transport_error(ack.code)
                         ? abex::OrderStatus::NEW
                         : abex::OrderStatus::REJECTED;
    } else if (req.kind == PendingKind::ModifyOrder) {
      synth.status = abex::OrderStatus::LIVE;
      synth.modify_outcome = abex::ModifyOutcome::REJECTED;
    } else {
      synth.status = abex::OrderStatus::NEW;
    }

    if (req.on_ack) {
      req.on_ack(synth);
    }
    return;
  }

  if (env.msg_kind == abex::oe::msg_kind::kQueryOpenOrders ||
      env.msg_kind == "open_orders_snapshot" ||
      env.msg_kind == "open_orders" || env.msg_kind == "open_orders_ack") {
    const auto it = pending_requests_.find(env.req_id);
    if (it == pending_requests_.end()) {
      return;
    }
    PendingRequest req = std::move(it->second);
    pending_requests_.erase(it);
    if (req.timer_id != 0) {
      reactor_.cancel_timer(req.timer_id);
      req.timer_id = 0;
    }
    if (req.kind != PendingKind::QueryOpenOrders || !req.query_open_state) {
      return;
    }

    std::vector<abex::NormalizedEvent> list;
    if (!glz::read_json(list, env.payload_json)) {
      req.query_open_state->ok = true;
      req.query_open_state->orders = std::move(list);
    } else {
      OpenOrdersPayload wrapped;
      constexpr glz::opts kOpenOrdersReadOpts{
          .error_on_unknown_keys = false,
          .error_on_missing_keys = false,
      };
      if (!glz::read<kOpenOrdersReadOpts>(wrapped, env.payload_json)) {
        req.query_open_state->ok = true;
        req.query_open_state->orders = std::move(wrapped.orders);
      } else {
        req.query_open_state->ok = false;
        req.query_open_state->error = "Malformed query_open_orders response";
      }
    }
    req.query_open_state->done = true;
    if (req.query_open_state->notify_done) {
      req.query_open_state->notify_done();
    }
    return;
  }

  if (env.msg_kind == abex::oe::msg_kind::kNormalizedEvent ||
      env.msg_kind == abex::oe::msg_kind::kQueryOrderStatus) {
    abex::NormalizedEvent ev;
    if (const auto ec = glz::read_json(ev, env.payload_json); ec) {
      audit_log(abex::logging::LogLevel::WARN,
                "Malformed NormalizedEvent JSON");
      return;
    }

    if (!env.req_id.empty()) {
      const auto it = pending_requests_.find(env.req_id);
      if (it != pending_requests_.end()) {
        PendingRequest req = std::move(it->second);
        pending_requests_.erase(it);
        if (req.timer_id != 0) {
          reactor_.cancel_timer(req.timer_id);
          req.timer_id = 0;
        }
        if (req.kind == PendingKind::QueryOrderStatus) {
          complete_query_status_result(
              req, abex::oms::OrderStatusQueryResult::FOUND, &ev, {});
          return;
        }
        if (req.kind == PendingKind::QueryOpenOrders && req.query_open_state) {
          req.query_open_state->ok = true;
          req.query_open_state->orders.push_back(ev);
          req.query_open_state->done = true;
          if (req.query_open_state->notify_done) {
            req.query_open_state->notify_done();
          }
          return;
        }
        if (req.on_ack) {
          req.on_ack(ev);
        }
        return;
      }
    }

    if (on_event_) {
      on_event_(ev);
    }
    return;
  }
}

void OeRouter::mark_endpoint_unhealthy(EndpointSession& ep,
                                       std::string_view reason) {
  ep.tcp_connected = false;
  ep.authenticated = false;
  ep.health.oe_connected = false;
  ep.health.authenticated = false;
  ep.health.ready = false;
  ep.health.detail =
      ep.config.instance_id + ":" + ep.config.role + ":" + std::string(reason);
  if (ep.client) {
    ep.client->disconnect();
  }
  elect_active_endpoint(ep.venue);
  refresh_venue_health_snapshot(ep.venue);
}

void OeRouter::schedule_endpoint_reconnect(EndpointSession& ep) {
  if (!running_ || !ep.client) {
    return;
  }
  if (ep.reconnect_timer_id != 0) {
    reactor_.cancel_timer(ep.reconnect_timer_id);
    ep.reconnect_timer_id = 0;
  }
  EndpointSession* ep_ptr = &ep;
  std::shared_ptr<bool> alive = alive_token_;
  const std::int64_t delay_ms =
      std::max<std::int64_t>(10, config_.reconnect_initial_backoff_ms);
  ep.reconnect_timer_id = reactor_.add_timer(delay_ms, [this, alive, ep_ptr]() {
    if (!*alive || !running_) {
      return;
    }
    ep_ptr->reconnect_timer_id = 0;
    if (ep_ptr->client) {
      ep_ptr->client->connect();
    }
  });
}

bool OeRouter::is_endpoint_healthy(const EndpointSession& ep) noexcept {
  return ep.tcp_connected && ep.authenticated && ep.health.oe_connected &&
         ep.health.authenticated;
}

bool OeRouter::is_endpoint_ready(const EndpointSession& ep) noexcept {
  return is_endpoint_healthy(ep) && ep.health.ready;
}

void OeRouter::elect_active_endpoint(abex::Venue venue) {
  const std::size_t idx = venue_index(venue);
  EndpointSession* prev = active_endpoint_[idx];
  EndpointSession* chosen = prev;

  auto find_best = [&](bool require_ready) -> EndpointSession* {
    EndpointSession* primary = nullptr;
    EndpointSession* standby = nullptr;
    for (auto& ep : endpoints_[idx]) {
      if (!ep) {
        continue;
      }
      const bool ok =
          require_ready ? is_endpoint_ready(*ep) : is_endpoint_healthy(*ep);
      if (!ok) {
        continue;
      }
      if (ep->config.role == "PRIMARY") {
        if (primary == nullptr) {
          primary = ep.get();
        }
      } else if (standby == nullptr) {
        standby = ep.get();
      }
    }
    return primary != nullptr ? primary : standby;
  };

  if (chosen != nullptr && !is_endpoint_healthy(*chosen)) {
    chosen = nullptr;
  }

  if (chosen == nullptr) {
    chosen = find_best(/*require_ready=*/true);
    if (chosen == nullptr) {
      chosen = find_best(/*require_ready=*/false);
    }
  } else if (!is_endpoint_ready(*chosen)) {
    if (EndpointSession* ready_ep = find_best(/*require_ready=*/true);
        ready_ep != nullptr) {
      chosen = ready_ep;
    }
  } else if (config_.failback_to_primary && chosen->config.role != "PRIMARY") {
    for (auto& ep : endpoints_[idx]) {
      if (ep && ep->config.role == "PRIMARY" && is_endpoint_ready(*ep)) {
        chosen = ep.get();
        break;
      }
    }
  }

  if (chosen != prev) {
    active_endpoint_[idx] = chosen;
    if (prev != nullptr && chosen != nullptr) {
      failover_counts_[idx].fetch_add(1, std::memory_order_relaxed);
      audit_log(abex::logging::LogLevel::WARN,
                "OE failover venue=" + std::string(abex::to_string(venue)) +
                    " from=" + prev->config.instance_id +
                    " to=" + chosen->config.instance_id);
    }
    refresh_venue_health_snapshot(venue);
    if (on_health_) {
      on_health_(venue_health(venue));
    }
  } else {
    refresh_venue_health_snapshot(venue);
  }
}

void OeRouter::refresh_venue_health_snapshot(abex::Venue venue) {
  const std::size_t idx = venue_index(venue);
  EndpointSession* ep = active_endpoint_[idx];
  abex::VenueHealthSnapshot snap;
  std::string active_id;
  if (ep != nullptr) {
    snap = ep->health;
    snap.venue = venue;
    snap.oe_connected = ep->tcp_connected && ep->authenticated;
    snap.authenticated = ep->authenticated;
    active_id = ep->config.instance_id;
  } else {
    snap.venue = venue;
    snap.oe_connected = false;
    snap.exchange_ws_connected = false;
    snap.authenticated = false;
    snap.ready = false;
    snap.detail = "no healthy OE endpoint";
  }

  std::lock_guard<std::mutex> lock(health_mutex_);
  cached_health_[idx] = std::move(snap);
  cached_active_id_[idx] = std::move(active_id);
}

void OeRouter::schedule_watchdog_timer() {
  if (!running_) {
    return;
  }
  const std::int64_t interval = std::clamp<std::int64_t>(
      config_.heartbeat_interval_ms > 0 ? config_.heartbeat_interval_ms / 2
                                        : 250,
      20, 500);
  std::shared_ptr<bool> alive = alive_token_;
  watchdog_timer_id_ = reactor_.add_timer(interval, [this, alive]() {
    if (!*alive || !running_) {
      return;
    }
    watchdog_timer_id_ = 0;
    on_watchdog_tick();
    schedule_watchdog_timer();
  });
}

void OeRouter::on_watchdog_tick() {
  const std::int64_t now = now_steady_ms();
  for (std::size_t idx = 0; idx < 2; ++idx) {
    for (auto& ep : endpoints_[idx]) {
      if (!ep || !ep->tcp_connected || !ep->authenticated) {
        continue;
      }
      if (config_.heartbeat_timeout_ms > 0 &&
          (now - ep->last_rx_ms) >= config_.heartbeat_timeout_ms) {
        audit_log(abex::logging::LogLevel::WARN,
                  "OE heartbeat timeout on " + ep->config.instance_id);
        mark_endpoint_unhealthy(*ep, "heartbeat timeout");
        schedule_endpoint_reconnect(*ep);
        continue;
      }
      if (config_.heartbeat_interval_ms > 0 &&
          (now - ep->last_tx_ms) >= config_.heartbeat_interval_ms) {
        (void)send_wire_frame(*ep, abex::protocol::PacketType::ClientHeartbeat,
                              "");
      }
    }
  }
}

bool OeRouter::send_wire_frame(EndpointSession& ep,
                               abex::protocol::PacketType type,
                               std::string_view payload) {
  if (!ep.client || !ep.tcp_connected) {
    return false;
  }
  tx_scratch_.clear();
  abex::protocol::encode_frame(type, payload, tx_scratch_);
  if (!ep.client->send(std::as_bytes(std::span{tx_scratch_}))) {
    return false;
  }
  ep.last_tx_ms = now_steady_ms();
  return true;
}

bool OeRouter::send_unsequenced_command(EndpointSession& ep,
                                        std::string_view msg_kind,
                                        std::string_view req_id,
                                        std::string_view payload_json) {
  if (!ep.authenticated || ep.codec == nullptr) {
    return false;
  }
  abex::protocol::WireEnvelope env{
      .msg_kind = std::string(msg_kind),
      .req_id = std::string(req_id),
      .payload_json = std::string(payload_json),
  };
  std::string encoded;
  std::string err;
  if (!ep.codec->encode_envelope(env, encoded, &err)) {
    audit_log(abex::logging::LogLevel::ERROR,
              "WireEnvelope encode failed: " + err);
    return false;
  }
  return send_wire_frame(ep, abex::protocol::PacketType::UnsequencedData,
                         encoded);
}

bool OeRouter::is_venue_connected(abex::Venue venue) const {
  std::lock_guard<std::mutex> lock(health_mutex_);
  return cached_health_[venue_index(venue)].oe_connected;
}

bool OeRouter::is_venue_ready(abex::Venue venue) const {
  std::lock_guard<std::mutex> lock(health_mutex_);
  const auto& h = cached_health_[venue_index(venue)];
  return h.oe_connected && h.authenticated && h.ready;
}

abex::VenueHealthSnapshot OeRouter::venue_health(abex::Venue venue) const {
  std::lock_guard<std::mutex> lock(health_mutex_);
  return cached_health_[venue_index(venue)];
}

std::string OeRouter::active_instance_id(abex::Venue venue) const {
  std::lock_guard<std::mutex> lock(health_mutex_);
  return cached_active_id_[venue_index(venue)];
}

std::uint64_t OeRouter::failover_count(abex::Venue venue) const noexcept {
  return failover_counts_[venue_index(venue)].load(std::memory_order_relaxed);
}

std::string OeRouter::next_req_id() {
  return "gw-" + std::to_string(next_req_seq_++);
}

std::int64_t OeRouter::now_steady_ms() const { return clock_ms_(); }

void OeRouter::audit_log(abex::logging::LogLevel level,
                         std::string_view msg) const noexcept {
  if (config_.shm_log != nullptr && config_.shm_log->is_open()) {
    (void)config_.shm_log->write(config_.shm_log_ring_index, level, "oe_router",
                                 msg);
  }
}

template <typename CmdT>
abex::oms::RouterSendResult OeRouter::dispatch_order_command(
    abex::Venue venue,
    std::string_view symbol,
    std::string_view client_order_id,
    std::string_view active_venue_cid,
    std::string_view exchange_order_id,
    PendingKind kind,
    std::string_view msg_kind,
    const CmdT& cmd,
    abex::oms::AckCallback on_ack) {
  const std::size_t idx = venue_index(venue);
  EndpointSession* ep = active_endpoint_[idx];
  if (ep == nullptr || !is_endpoint_healthy(*ep)) {
    elect_active_endpoint(venue);
    ep = active_endpoint_[idx];
  }
  if (ep == nullptr || !is_endpoint_healthy(*ep)) {
    return abex::oms::RouterSendResult{
        .dispatched = false,
        .error_code = abex::ErrorCode::VENUE_DISCONNECTED,
        .error_message = "No healthy OE endpoint connected for " +
                         std::string(abex::to_string(venue)),
    };
  }
  if (!is_endpoint_ready(*ep)) {
    return abex::oms::RouterSendResult{
        .dispatched = false,
        .error_code = abex::ErrorCode::VENUE_NOT_READY,
        .error_message = "Active OE endpoint not ready for " +
                         std::string(abex::to_string(venue)),
    };
  }

  std::string payload;
  if (!write_json_str(cmd, payload)) {
    return abex::oms::RouterSendResult{
        .dispatched = false,
        .error_code = abex::ErrorCode::VALIDATION_ERROR,
        .error_message = "Failed to serialize OE command",
    };
  }

  const std::string req_id = next_req_id();
  if (!send_unsequenced_command(*ep, msg_kind, req_id, payload)) {
    mark_endpoint_unhealthy(*ep, "send failed");
    schedule_endpoint_reconnect(*ep);
    EndpointSession* fallback = active_endpoint_[idx];
    if (fallback == nullptr || !is_endpoint_ready(*fallback) ||
        !send_unsequenced_command(*fallback, msg_kind, req_id, payload)) {
      return abex::oms::RouterSendResult{
          .dispatched = false,
          .error_code = abex::ErrorCode::VENUE_DISCONNECTED,
          .error_message = "Failed to transmit command to OE",
      };
    }
  }

  PendingRequest pending;
  pending.kind = kind;
  pending.venue = venue;
  pending.symbol = std::string(symbol);
  pending.client_order_id = std::string(client_order_id);
  pending.active_venue_cid = std::string(active_venue_cid);
  pending.exchange_order_id = std::string(exchange_order_id);
  pending.on_ack = std::move(on_ack);

  if (config_.ack_timeout_ms > 0) {
    std::shared_ptr<bool> alive = alive_token_;
    pending.timer_id = reactor_.add_timer(
        config_.ack_timeout_ms, [this, alive, req_id]() {
          if (!*alive) {
            return;
          }
          on_pending_timeout(req_id);
        });
  }
  pending_requests_[req_id] = std::move(pending);

  return abex::oms::RouterSendResult{
      .dispatched = true,
      .error_code = abex::ErrorCode::OK,
  };
}

void OeRouter::on_pending_timeout(const std::string& req_id) {
  const auto it = pending_requests_.find(req_id);
  if (it == pending_requests_.end()) {
    return;
  }
  PendingRequest req = std::move(it->second);
  pending_requests_.erase(it);
  req.timer_id = 0;

  if (req.kind == PendingKind::QueryOpenOrders) {
    complete_query_open_error(req, "query_open_orders timed out");
    return;
  }
  if (req.kind == PendingKind::QueryOrderStatus) {
    complete_query_status_result(
        req, abex::oms::OrderStatusQueryResult::ERROR, nullptr,
        "query_order_status timed out");
    return;
  }

  if (req.on_ack) {
    abex::NormalizedEvent timeout_ev;
    timeout_ev.exec_key = 0;
    timeout_ev.source = abex::EventSource::EXCHANGE_ACK;
    timeout_ev.venue = req.venue;
    timeout_ev.symbol = req.symbol;
    timeout_ev.client_order_id = req.client_order_id;
    timeout_ev.venue_cid = req.active_venue_cid;
    timeout_ev.exchange_order_id = req.exchange_order_id;
    timeout_ev.error_code = abex::ErrorCode::EXCHANGE_ACK_TIMEOUT;
    timeout_ev.error_message = "Timed out waiting for exchange acknowledgement";
    timeout_ev.recv_ts_ms = abex::realtime_ms();
    if (req.kind == PendingKind::ModifyOrder) {
      timeout_ev.status = abex::OrderStatus::LIVE;
      timeout_ev.modify_outcome = abex::ModifyOutcome::REJECTED;
    } else {
      timeout_ev.status = abex::OrderStatus::NEW;
    }
    req.on_ack(timeout_ev);
  }
}

void OeRouter::complete_query_open_error(PendingRequest& req,
                                         std::string_view err_msg) {
  if (!req.query_open_state || req.query_open_state->done) {
    return;
  }
  req.query_open_state->ok = false;
  req.query_open_state->error = std::string(err_msg);
  req.query_open_state->done = true;
  if (req.query_open_state->notify_done) {
    req.query_open_state->notify_done();
  }
}

void OeRouter::complete_query_status_result(
    PendingRequest& req,
    abex::oms::OrderStatusQueryResult result,
    const abex::NormalizedEvent* ev,
    std::string_view err_msg) {
  if (!req.query_status_state || req.query_status_state->done) {
    return;
  }
  req.query_status_state->result = result;
  if (ev != nullptr) {
    req.query_status_state->event = *ev;
  }
  req.query_status_state->error = std::string(err_msg);
  req.query_status_state->done = true;
  if (req.query_status_state->notify_done) {
    req.query_status_state->notify_done();
  }
}

abex::oms::RouterSendResult OeRouter::send_order(
    const abex::SendOrderCmd& cmd, abex::oms::AckCallback on_ack) {
  return dispatch_order_command(cmd.venue, cmd.symbol, cmd.client_order_id,
                                cmd.active_venue_cid, {}, PendingKind::SendOrder,
                                abex::oe::msg_kind::kSendOrder, cmd,
                                std::move(on_ack));
}

abex::oms::RouterSendResult OeRouter::modify_order(
    const abex::ModifyOrderCmd& cmd, abex::oms::AckCallback on_ack) {
  return dispatch_order_command(
      cmd.venue, cmd.symbol, cmd.client_order_id, cmd.active_venue_cid,
      cmd.exchange_order_id, PendingKind::ModifyOrder,
      abex::oe::msg_kind::kModifyOrder, cmd, std::move(on_ack));
}

abex::oms::RouterSendResult OeRouter::cancel_order(
    const abex::CancelOrderCmd& cmd, abex::oms::AckCallback on_ack) {
  return dispatch_order_command(
      cmd.venue, cmd.symbol, cmd.client_order_id, cmd.active_venue_cid,
      cmd.exchange_order_id, PendingKind::CancelOrder,
      abex::oe::msg_kind::kCancelOrder, cmd, std::move(on_ack));
}

bool OeRouter::query_open_orders(abex::Venue venue,
                                   std::optional<std::string_view> symbol,
                                   std::vector<abex::NormalizedEvent>& out,
                                   std::string* err) {
  out.clear();
  auto state = std::make_shared<QueryOpenState>();

  auto initiate_on_reactor = [this, venue, symbol_str =
                                              symbol.has_value()
                                                  ? std::optional<std::string>(
                                                        *symbol)
                                                  : std::nullopt,
                              state]() {
    const std::size_t idx = venue_index(venue);
    EndpointSession* ep = active_endpoint_[idx];
    if (ep == nullptr || !is_endpoint_healthy(*ep)) {
      elect_active_endpoint(venue);
      ep = active_endpoint_[idx];
    }
    if (ep == nullptr || !is_endpoint_healthy(*ep)) {
      state->ok = false;
      state->error = "No healthy OE endpoint connected for " +
                     std::string(abex::to_string(venue));
      state->done = true;
      if (state->notify_done) {
        state->notify_done();
      }
      return;
    }

    abex::QueryOpenOrdersCmd cmd{
        .venue = venue,
        .symbol = symbol_str,
    };
    std::string payload;
    if (!write_json_str(cmd, payload)) {
      state->ok = false;
      state->error = "Failed to serialize QueryOpenOrdersCmd";
      state->done = true;
      if (state->notify_done) {
        state->notify_done();
      }
      return;
    }

    const std::string req_id = next_req_id();
    if (!send_unsequenced_command(*ep, abex::oe::msg_kind::kQueryOpenOrders,
                                  req_id, payload)) {
      state->ok = false;
      state->error = "Failed to send query_open_orders to OE";
      state->done = true;
      if (state->notify_done) {
        state->notify_done();
      }
      return;
    }

    PendingRequest pending;
    pending.kind = PendingKind::QueryOpenOrders;
    pending.venue = venue;
    pending.query_open_state = state;
    if (config_.query_timeout_ms > 0) {
      std::shared_ptr<bool> alive = alive_token_;
      pending.timer_id = reactor_.add_timer(
          config_.query_timeout_ms, [this, alive, req_id]() {
            if (!*alive) {
              return;
            }
            on_pending_timeout(req_id);
          });
    }
    pending_requests_[req_id] = std::move(pending);
  };

  if (reactor_.is_in_reactor_thread() || !reactor_.is_running()) {
    initiate_on_reactor();
    const std::int64_t deadline =
        now_steady_ms() +
        std::max<std::int64_t>(100, config_.query_timeout_ms + 250);
    while (!state->done && now_steady_ms() < deadline) {
      if (!reactor_.poll_once(10)) {
        break;
      }
    }
    if (!state->done) {
      if (err != nullptr) {
        *err = "query_open_orders timed out";
      }
      return false;
    }
    if (!state->ok) {
      if (err != nullptr) {
        *err = state->error;
      }
      return false;
    }
    out = std::move(state->orders);
    return true;
  }

  auto promise = std::make_shared<std::promise<void>>();
  auto future = promise->get_future();
  auto notified = std::make_shared<std::atomic<bool>>(false);
  state->notify_done = [promise, notified]() {
    if (!notified->exchange(true, std::memory_order_acq_rel)) {
      promise->set_value();
    }
  };

  std::shared_ptr<bool> alive = alive_token_;
  reactor_.post([alive, initiate_on_reactor, state]() {
    if (!*alive) {
      state->ok = false;
      state->error = "OeRouter destroyed";
      state->done = true;
      if (state->notify_done) {
        state->notify_done();
      }
      return;
    }
    initiate_on_reactor();
  });

  const auto wait_ms = std::chrono::milliseconds(
      std::max<std::int64_t>(200, config_.query_timeout_ms + 500));
  if (future.wait_for(wait_ms) != std::future_status::ready) {
    if (err != nullptr) {
      *err = "query_open_orders timed out waiting for reactor";
    }
    return false;
  }

  if (!state->ok) {
    if (err != nullptr) {
      *err = state->error;
    }
    return false;
  }
  out = std::move(state->orders);
  return true;
}

abex::oms::OrderStatusQueryResult OeRouter::query_order_status(
    const abex::QueryOrderStatusCmd& cmd,
    abex::NormalizedEvent& out,
    std::string* err) {
  auto state = std::make_shared<QueryStatusState>();

  auto initiate_on_reactor = [this, cmd, state]() {
    const std::size_t idx = venue_index(cmd.venue);
    EndpointSession* ep = active_endpoint_[idx];
    if (ep == nullptr || !is_endpoint_healthy(*ep)) {
      elect_active_endpoint(cmd.venue);
      ep = active_endpoint_[idx];
    }
    if (ep == nullptr || !is_endpoint_healthy(*ep)) {
      state->result = abex::oms::OrderStatusQueryResult::ERROR;
      state->error = "No healthy OE endpoint connected for " +
                     std::string(abex::to_string(cmd.venue));
      state->done = true;
      if (state->notify_done) {
        state->notify_done();
      }
      return;
    }

    std::string payload;
    if (!write_json_str(cmd, payload)) {
      state->result = abex::oms::OrderStatusQueryResult::ERROR;
      state->error = "Failed to serialize QueryOrderStatusCmd";
      state->done = true;
      if (state->notify_done) {
        state->notify_done();
      }
      return;
    }

    const std::string req_id = next_req_id();
    if (!send_unsequenced_command(*ep, abex::oe::msg_kind::kQueryOrderStatus,
                                  req_id, payload)) {
      state->result = abex::oms::OrderStatusQueryResult::ERROR;
      state->error = "Failed to send query_order_status to OE";
      state->done = true;
      if (state->notify_done) {
        state->notify_done();
      }
      return;
    }

    PendingRequest pending;
    pending.kind = PendingKind::QueryOrderStatus;
    pending.venue = cmd.venue;
    pending.symbol = cmd.symbol;
    pending.client_order_id = cmd.client_order_id;
    pending.active_venue_cid = cmd.active_venue_cid;
    pending.exchange_order_id = cmd.exchange_order_id;
    pending.query_status_state = state;
    if (config_.query_timeout_ms > 0) {
      std::shared_ptr<bool> alive = alive_token_;
      pending.timer_id = reactor_.add_timer(
          config_.query_timeout_ms, [this, alive, req_id]() {
            if (!*alive) {
              return;
            }
            on_pending_timeout(req_id);
          });
    }
    pending_requests_[req_id] = std::move(pending);
  };

  if (reactor_.is_in_reactor_thread() || !reactor_.is_running()) {
    initiate_on_reactor();
    const std::int64_t deadline =
        now_steady_ms() +
        std::max<std::int64_t>(100, config_.query_timeout_ms + 250);
    while (!state->done && now_steady_ms() < deadline) {
      if (!reactor_.poll_once(10)) {
        break;
      }
    }
    if (!state->done) {
      if (err != nullptr) {
        *err = "query_order_status timed out";
      }
      return abex::oms::OrderStatusQueryResult::ERROR;
    }
    if (state->result == abex::oms::OrderStatusQueryResult::FOUND) {
      out = state->event;
    } else if (err != nullptr && !state->error.empty()) {
      *err = state->error;
    }
    return state->result;
  }

  auto promise = std::make_shared<std::promise<void>>();
  auto future = promise->get_future();
  auto notified = std::make_shared<std::atomic<bool>>(false);
  state->notify_done = [promise, notified]() {
    if (!notified->exchange(true, std::memory_order_acq_rel)) {
      promise->set_value();
    }
  };

  std::shared_ptr<bool> alive = alive_token_;
  reactor_.post([alive, initiate_on_reactor, state]() {
    if (!*alive) {
      state->result = abex::oms::OrderStatusQueryResult::ERROR;
      state->error = "OeRouter destroyed";
      state->done = true;
      if (state->notify_done) {
        state->notify_done();
      }
      return;
    }
    initiate_on_reactor();
  });

  const auto wait_ms = std::chrono::milliseconds(
      std::max<std::int64_t>(200, config_.query_timeout_ms + 500));
  if (future.wait_for(wait_ms) != std::future_status::ready) {
    if (err != nullptr) {
      *err = "query_order_status timed out waiting for reactor";
    }
    return abex::oms::OrderStatusQueryResult::ERROR;
  }

  if (state->result == abex::oms::OrderStatusQueryResult::FOUND) {
    out = state->event;
  } else if (err != nullptr && !state->error.empty()) {
    *err = state->error;
  }
  return state->result;
}

}  // namespace abex::router
