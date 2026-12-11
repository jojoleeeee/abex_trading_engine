#include "order_entry/common/oe_server.h"

#include <glaze/glaze.hpp>

#include <algorithm>
#include <chrono>
#include <future>
#include <utility>

namespace abex::oe {

namespace {

ClockFn normalize_clock(ClockFn clock) {
  if (clock) {
    return clock;
  }
  return []() noexcept { return default_steady_ms(); };
}

abex::net::TcpServerConfig make_tcp_config(const OeServerConfig& cfg) {
  abex::net::TcpServerConfig tcp;
  tcp.bind_host = cfg.bind_host;
  tcp.port = cfg.port;
  tcp.backlog = cfg.backlog;
  tcp.reuse_addr = cfg.reuse_addr;
  tcp.tcp_nodelay = cfg.tcp_nodelay;
  tcp.tls_ctx = cfg.tls_ctx;
  return tcp;
}

template <typename T>
bool write_json_str(const T& obj, std::string& out) {
  out.clear();
  const auto ec = glz::write_json(obj, out);
  return !bool(ec);
}

}  // namespace

// =============================================================================
// OeSession
// =============================================================================

OeSession::OeSession(std::uint64_t session_id,
                     const abex::protocol::CodecRegistry& codecs,
                     std::optional<abex::Venue> expected_venue,
                     std::string server_instance_id,
                     std::size_t max_frame_payload_bytes,
                     bool reply_to_client_heartbeat,
                     std::int64_t created_at_ms,
                     Hooks hooks)
    : session_id_(session_id),
      codecs_(codecs),
      expected_venue_(expected_venue),
      server_instance_id_(std::move(server_instance_id)),
      reply_to_client_heartbeat_(reply_to_client_heartbeat),
      hooks_(std::move(hooks)),
      decoder_(max_frame_payload_bytes),
      last_rx_ms_(created_at_ms),
      last_tx_ms_(created_at_ms) {}

void OeSession::on_bytes(std::span<const std::uint8_t> data,
                         std::int64_t now_ms) {
  if (closed_ || data.empty()) {
    return;
  }

  last_rx_ms_ = now_ms;
  decoder_.feed(data);

  abex::protocol::DecodedFrame frame;
  while (!closed_) {
    const auto status = decoder_.next_frame(frame);
    if (status == abex::protocol::DecodeStatus::NeedMoreData) {
      break;
    }
    if (status == abex::protocol::DecodeStatus::ProtocolError) {
      abort_protocol(decoder_.error_message());
      break;
    }
    handle_frame(frame, now_ms);
  }
}

bool OeSession::on_timer_tick(std::int64_t now_ms,
                              std::int64_t heartbeat_interval_ms,
                              std::int64_t heartbeat_timeout_ms) {
  if (closed_) {
    return false;
  }

  if (heartbeat_timeout_ms > 0 &&
      (now_ms - last_rx_ms_) >= heartbeat_timeout_ms) {
    audit_log(abex::logging::LogLevel::WARN, "SoupBinTCP heartbeat timeout");
    closed_ = true;
    if (hooks_.close) {
      hooks_.close("heartbeat timeout");
    }
    return false;
  }

  if (authenticated_ && heartbeat_interval_ms > 0 &&
      (now_ms - last_tx_ms_) >= heartbeat_interval_ms) {
    (void)send_heartbeat(now_ms);
  }
  return true;
}

bool OeSession::send_sequenced(std::string_view msg_kind,
                               std::string_view req_id,
                               std::string_view payload_json,
                               std::int64_t now_ms) {
  if (closed_ || !authenticated_ || codec_ == nullptr) {
    return false;
  }

  abex::protocol::WireEnvelope env{
      .msg_kind = std::string(msg_kind),
      .req_id = std::string(req_id),
      .payload_json = std::string(payload_json),
  };

  std::string encoded;
  std::string err;
  if (!codec_->encode_envelope(env, encoded, &err)) {
    audit_log(abex::logging::LogLevel::ERROR,
              "codec encode_envelope failed: " + err);
    return false;
  }

  send_frame(abex::protocol::PacketType::SequencedData, encoded, now_ms);
  ++next_outbound_seq_;
  return true;
}

bool OeSession::send_heartbeat(std::int64_t now_ms) {
  if (closed_) {
    return false;
  }
  send_frame(abex::protocol::PacketType::ServerHeartbeat, "", now_ms);
  return true;
}

void OeSession::close_gracefully(std::string_view reason) {
  if (closed_) {
    return;
  }
  send_frame(abex::protocol::PacketType::EndOfSession, "", last_tx_ms_);
  closed_ = true;
  if (hooks_.close) {
    hooks_.close(reason);
  }
}

void OeSession::handle_frame(const abex::protocol::DecodedFrame& frame,
                             std::int64_t now_ms) {
  last_rx_ms_ = now_ms;

  switch (frame.type) {
    case abex::protocol::PacketType::LoginReq:
      handle_login(frame.payload, now_ms);
      break;

    case abex::protocol::PacketType::ClientHeartbeat:
      if (authenticated_ && reply_to_client_heartbeat_) {
        (void)send_heartbeat(now_ms);
      }
      break;

    case abex::protocol::PacketType::UnsequencedData:
    case abex::protocol::PacketType::SequencedData:
      handle_data_frame(frame);
      break;

    case abex::protocol::PacketType::LogoutReq:
      audit_log(abex::logging::LogLevel::INFO, "client LogoutReq received");
      close_gracefully("client logout");
      break;

    case abex::protocol::PacketType::LoginAccept:
    case abex::protocol::PacketType::LoginReject:
    case abex::protocol::PacketType::ServerHeartbeat:
    case abex::protocol::PacketType::EndOfSession:
      abort_protocol("unexpected server-to-client SoupBinTCP packet type");
      break;
  }
}

void OeSession::handle_login(std::string_view payload, std::int64_t now_ms) {
  if (authenticated_) {
    send_login_reject(proto_ver_, remote_venue_, "duplicate LoginReq", now_ms);
    return;
  }

  abex::protocol::LoginRequest req;
  const auto ec = glz::read_json(req, payload);
  if (ec) {
    send_login_reject(0, "", "malformed LoginRequest JSON", now_ms);
    return;
  }

  const abex::protocol::IProtocolCodec* selected = codecs_.get(req.proto_ver);
  if (selected == nullptr) {
    send_login_reject(req.proto_ver, req.venue, "unsupported proto_ver", now_ms);
    return;
  }

  std::string accept_venue = req.venue;
  if (expected_venue_.has_value()) {
    const auto parsed_venue = abex::parse_venue(req.venue);
    if (!parsed_venue.has_value() || *parsed_venue != *expected_venue_) {
      send_login_reject(req.proto_ver, req.venue, "venue mismatch", now_ms);
      return;
    }
    accept_venue = std::string(abex::to_string(*expected_venue_));
  }

  authenticated_ = true;
  proto_ver_ = req.proto_ver;
  codec_ = selected;
  remote_venue_ = req.venue;
  remote_instance_id_ = req.instance_id;
  next_outbound_seq_ = std::max<std::uint64_t>(1u, req.next_expected_seq);

  abex::protocol::LoginAccept accept{
      .proto_ver = proto_ver_,
      .venue = accept_venue,
      .instance_id = server_instance_id_,
      .next_expected_seq = next_outbound_seq_,
      .reason = {},
  };
  std::string json;
  (void)write_json_str(accept, json);
  send_frame(abex::protocol::PacketType::LoginAccept, json, now_ms);

  audit_log(abex::logging::LogLevel::INFO,
            "session authenticated instance=" + remote_instance_id_);
  if (hooks_.on_authenticated) {
    hooks_.on_authenticated(session_id_, req);
  }
}

void OeSession::handle_data_frame(const abex::protocol::DecodedFrame& frame) {
  if (!authenticated_ || codec_ == nullptr) {
    abort_protocol("data frame received before authentication");
    return;
  }

  abex::protocol::WireEnvelope env;
  std::string err;
  if (!codec_->decode_envelope(frame.payload, env, &err)) {
    abort_protocol("invalid WireEnvelope payload: " + err);
    return;
  }

  audit_log(abex::logging::LogLevel::DEBUG,
            "rx msg_kind=" + env.msg_kind + " req_id=" + env.req_id);
  if (hooks_.on_command) {
    hooks_.on_command(session_id_, env);
  }
}

void OeSession::send_login_reject(std::uint16_t proto_ver,
                                  std::string_view venue,
                                  std::string_view reason,
                                  std::int64_t now_ms) {
  abex::protocol::LoginReject reject{
      .proto_ver = proto_ver,
      .venue = std::string(venue),
      .instance_id = server_instance_id_,
      .next_expected_seq = 1,
      .reason = std::string(reason),
  };
  std::string json;
  (void)write_json_str(reject, json);
  send_frame(abex::protocol::PacketType::LoginReject, json, now_ms);
  audit_log(abex::logging::LogLevel::WARN,
            "login rejected: " + std::string(reason));

  closed_ = true;
  if (hooks_.close) {
    hooks_.close(reason);
  }
}

void OeSession::send_frame(abex::protocol::PacketType type,
                           std::string_view payload,
                           std::int64_t now_ms) {
  tx_scratch_.clear();
  abex::protocol::encode_frame(type, payload, tx_scratch_);
  last_tx_ms_ = now_ms;
  if (hooks_.send_bytes && !tx_scratch_.empty()) {
    hooks_.send_bytes(std::as_bytes(std::span{tx_scratch_}));
  }
}

void OeSession::abort_protocol(std::string_view reason) {
  if (closed_) {
    return;
  }
  audit_log(abex::logging::LogLevel::WARN,
            "protocol abort: " + std::string(reason));
  closed_ = true;
  if (hooks_.close) {
    hooks_.close(reason);
  }
}

void OeSession::audit_log(abex::logging::LogLevel level,
                          std::string_view msg) const noexcept {
  if (hooks_.shm_log != nullptr && hooks_.shm_log->is_open()) {
    (void)hooks_.shm_log->write(hooks_.shm_log_ring_index, level, "oe_server",
                                msg);
  }
}

// =============================================================================
// OeServer
// =============================================================================

OeServer::OeServer(abex::net::Reactor& reactor,
                   OeServerConfig config,
                   ClockFn clock)
    : reactor_(reactor),
      config_(std::move(config)),
      clock_(normalize_clock(std::move(clock))),
      tcp_server_(reactor_, make_tcp_config(config_)) {
  codecs_.register_default_codecs();
  tcp_server_.set_on_accept([this](std::shared_ptr<abex::net::TcpConnection> conn) {
    on_accept(conn);
  });
}

OeServer::~OeServer() { stop_impl(true); }

std::int64_t OeServer::now_ms() const { return clock_(); }

bool OeServer::start(std::string* err) {
  if (running_) {
    return true;
  }
  if (!tcp_server_.start(err)) {
    return false;
  }
  running_ = true;
  schedule_heartbeat_timer();
  return true;
}

void OeServer::stop() { stop_impl(false); }

void OeServer::stop_impl(bool destroying) {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    auto done = std::make_shared<std::promise<void>>();
    auto fut = done->get_future();
    reactor_.post([this, weak_alive, destroying, done]() {
      if (auto guard = weak_alive.lock()) {
        stop_on_reactor(destroying);
      }
      done->set_value();
    });
    while (fut.wait_for(std::chrono::milliseconds(5)) !=
           std::future_status::ready) {
      if (!reactor_.is_running()) {
        break;
      }
    }
    if (fut.wait_for(std::chrono::seconds(0)) != std::future_status::ready) {
      stop_on_reactor(destroying);
    }
    return;
  }
  stop_on_reactor(destroying);
}

void OeServer::stop_on_reactor(bool destroying) {
  if (!running_ && sessions_.empty() && hb_timer_id_ == 0) {
    if (destroying) {
      alive_token_.reset();
    }
    return;
  }
  running_ = false;
  if (hb_timer_id_ != 0) {
    reactor_.cancel_timer(hb_timer_id_);
    hb_timer_id_ = 0;
  }

  std::vector<std::shared_ptr<abex::net::TcpConnection>> conns;
  conns.reserve(sessions_.size());
  for (auto& [sid, entry] : sessions_) {
    (void)sid;
    if (entry.session) {
      entry.session->mark_closed();
    }
    if (entry.conn) {
      entry.conn->set_on_data(nullptr);
      entry.conn->set_on_close(nullptr);
      conns.push_back(entry.conn);
    }
  }
  sessions_.clear();

  for (auto& conn : conns) {
    conn->close();
  }
  tcp_server_.stop();
  if (destroying) {
    alive_token_.reset();
  }
}

void OeServer::on_accept(const std::shared_ptr<abex::net::TcpConnection>& conn) {
  const std::uint64_t sid = next_session_id_++;

  OeSession::Hooks hooks;
  hooks.send_bytes = [weak_conn = std::weak_ptr<abex::net::TcpConnection>(conn)](
                         std::span<const std::byte> data) {
    if (auto c = weak_conn.lock()) {
      c->send(data);
    }
  };
  hooks.close = [weak_conn = std::weak_ptr<abex::net::TcpConnection>(conn)](
                    std::string_view) {
    if (auto c = weak_conn.lock()) {
      c->close();
    }
  };
  hooks.on_authenticated = [this](std::uint64_t session_id,
                                  const abex::protocol::LoginRequest& req) {
    if (on_authenticated_) {
      on_authenticated_(session_id, req);
    }
  };
  hooks.on_command = [this](std::uint64_t session_id,
                            const abex::protocol::WireEnvelope& env) {
    if (on_command_) {
      on_command_(session_id, env);
    }
  };
  hooks.shm_log = config_.shm_log;
  hooks.shm_log_ring_index = config_.shm_log_ring_index;

  auto session = std::make_shared<OeSession>(
      sid, codecs_, config_.expected_venue, config_.server_instance_id,
      config_.max_frame_payload_bytes, config_.reply_to_client_heartbeat,
      now_ms(), std::move(hooks));

  sessions_.emplace(sid, SessionEntry{.conn = conn, .session = session});

  conn->set_on_data([this, weak_sess = std::weak_ptr<OeSession>(session)](
                        const std::shared_ptr<abex::net::TcpConnection>&,
                        abex::ByteBuffer& read_buf) {
    const auto sess = weak_sess.lock();
    if (!sess) {
      read_buf.clear();
      return;
    }
    const auto sp = read_buf.readable_span();
    if (!sp.empty()) {
      const auto* ptr = reinterpret_cast<const std::uint8_t*>(sp.data());
      const std::size_t n = sp.size();
      sess->on_bytes(std::span<const std::uint8_t>(ptr, n), now_ms());
      read_buf.consume(n);
    }
  });

  conn->set_on_close([this, sid](const std::shared_ptr<abex::net::TcpConnection>&,
                                 int, std::string_view reason) {
    remove_session(sid, reason);
  });
}

void OeServer::remove_session(std::uint64_t sid, std::string_view reason) {
  const auto it = sessions_.find(sid);
  if (it == sessions_.end()) {
    return;
  }
  if (it->second.session) {
    it->second.session->mark_closed();
  }
  sessions_.erase(it);
  if (on_session_closed_) {
    on_session_closed_(sid, reason);
  }
}

void OeServer::schedule_heartbeat_timer() {
  if (!running_) {
    return;
  }
  if (config_.heartbeat_interval_ms <= 0 && config_.heartbeat_timeout_ms <= 0) {
    return;
  }

  std::int64_t interval = 1000;
  if (config_.heartbeat_interval_ms > 0 && config_.heartbeat_timeout_ms > 0) {
    interval = std::min(config_.heartbeat_interval_ms,
                        std::max<std::int64_t>(20, config_.heartbeat_timeout_ms / 2));
  } else if (config_.heartbeat_interval_ms > 0) {
    interval = config_.heartbeat_interval_ms;
  } else {
    interval = std::max<std::int64_t>(20, config_.heartbeat_timeout_ms / 2);
  }
  interval = std::max<std::int64_t>(10, interval);

  hb_timer_id_ = reactor_.add_timer(interval, [this]() { on_heartbeat_timer(); });
}

void OeServer::on_heartbeat_timer() {
  hb_timer_id_ = 0;
  if (!running_) {
    return;
  }

  const std::int64_t now = now_ms();
  std::vector<std::shared_ptr<OeSession>> snapshot;
  snapshot.reserve(sessions_.size());
  for (const auto& [sid, entry] : sessions_) {
    (void)sid;
    if (entry.session) {
      snapshot.push_back(entry.session);
    }
  }

  for (const auto& sess : snapshot) {
    (void)sess->on_timer_tick(now, config_.heartbeat_interval_ms,
                              config_.heartbeat_timeout_ms);
  }

  schedule_heartbeat_timer();
}

bool OeServer::send_sequenced(std::uint64_t session_id,
                              std::string_view msg_kind,
                              std::string_view req_id,
                              std::string_view payload_json) {
  const auto it = sessions_.find(session_id);
  if (it == sessions_.end() || !it->second.session) {
    return false;
  }
  return it->second.session->send_sequenced(msg_kind, req_id, payload_json,
                                            now_ms());
}

std::size_t OeServer::broadcast_sequenced(std::string_view msg_kind,
                                          std::string_view req_id,
                                          std::string_view payload_json) {
  const std::int64_t now = now_ms();
  std::size_t sent = 0;
  for (const auto& [sid, entry] : sessions_) {
    (void)sid;
    if (entry.session && entry.session->is_authenticated() &&
        entry.session->send_sequenced(msg_kind, req_id, payload_json, now)) {
      ++sent;
    }
  }
  return sent;
}

bool OeServer::send_event(std::uint64_t session_id,
                          std::string_view req_id,
                          const abex::NormalizedEvent& ev) {
  std::string payload;
  if (!write_json_str(ev, payload)) {
    return false;
  }
  return send_sequenced(session_id, msg_kind::kNormalizedEvent, req_id, payload);
}

std::size_t OeServer::broadcast_event(std::string_view req_id,
                                      const abex::NormalizedEvent& ev) {
  std::string payload;
  if (!write_json_str(ev, payload)) {
    return 0;
  }
  return broadcast_sequenced(msg_kind::kNormalizedEvent, req_id, payload);
}

bool OeServer::send_trade(std::uint64_t session_id,
                          std::string_view req_id,
                          const abex::TradeEvent& trade) {
  std::string payload;
  if (!write_json_str(trade, payload)) {
    return false;
  }
  return send_sequenced(session_id, msg_kind::kTradeEvent, req_id, payload);
}

std::size_t OeServer::broadcast_trade(std::string_view req_id,
                                      const abex::TradeEvent& trade) {
  std::string payload;
  if (!write_json_str(trade, payload)) {
    return 0;
  }
  return broadcast_sequenced(msg_kind::kTradeEvent, req_id, payload);
}

bool OeServer::send_health(std::uint64_t session_id,
                           std::string_view req_id,
                           const abex::VenueHealthSnapshot& health) {
  std::string payload;
  if (!write_json_str(health, payload)) {
    return false;
  }
  return send_sequenced(session_id, msg_kind::kVenueHealth, req_id, payload);
}

std::size_t OeServer::broadcast_health(std::string_view req_id,
                                       const abex::VenueHealthSnapshot& health) {
  std::string payload;
  if (!write_json_str(health, payload)) {
    return 0;
  }
  return broadcast_sequenced(msg_kind::kVenueHealth, req_id, payload);
}

bool OeServer::send_error_ack(std::uint64_t session_id,
                              std::string_view req_id,
                              const OeErrorAck& ack) {
  std::string payload;
  if (!write_json_str(ack, payload)) {
    return false;
  }
  return send_sequenced(session_id, msg_kind::kErrorAck, req_id, payload);
}

std::size_t OeServer::authenticated_session_count() const noexcept {
  std::size_t count = 0;
  for (const auto& [sid, entry] : sessions_) {
    (void)sid;
    if (entry.session && entry.session->is_authenticated()) {
      ++count;
    }
  }
  return count;
}

const OeSession* OeServer::find_session(std::uint64_t session_id) const noexcept {
  const auto it = sessions_.find(session_id);
  if (it == sessions_.end()) {
    return nullptr;
  }
  return it->second.session.get();
}

}  // namespace abex::oe
