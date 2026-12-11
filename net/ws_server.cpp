#include "net/ws_server.h"

#include <llhttp.h>

#include <chrono>
#include <cstdio>
#include <future>
#include <utility>

namespace abex::net {

namespace {

void send_http_error_and_close(Reactor& reactor,
                               const std::shared_ptr<TcpConnection>& conn,
                               int status_code, std::string_view body,
                               std::string_view extra_headers = {}) {
  if (!conn || !conn->is_open()) {
    return;
  }
  std::string resp;
  resp.reserve(256 + body.size() + extra_headers.size());
  resp.append("HTTP/1.1 ");
  resp.append(std::to_string(status_code));
  resp.push_back(' ');
  resp.append(default_http_status_text(status_code));
  resp.append("\r\nContent-Type: text/plain; charset=utf-8\r\n");
  resp.append("Content-Length: ");
  resp.append(std::to_string(body.size()));
  resp.append("\r\nConnection: close\r\n");
  if (!extra_headers.empty()) {
    resp.append(extra_headers);
  }
  resp.append("\r\n");
  resp.append(body);

  conn->send(resp);
  if (conn->write_buffer_size() == 0) {
    conn->close();
    return;
  }
  conn->set_on_write_complete(
      [](const std::shared_ptr<TcpConnection>& c) { c->close(); });
  std::weak_ptr<TcpConnection> weak_c = conn;
  reactor.add_timer(1000, [weak_c]() {
    if (auto c = weak_c.lock()) {
      c->close();
    }
  });
}

}  // namespace

// =============================================================================
// WsServerSession
// =============================================================================

WsServerSession::WsServerSession(Reactor& reactor, SessionId id,
                                 std::shared_ptr<WsPeer> peer,
                                 WsUpgradeRequest upgrade_req,
                                 std::size_t max_outbound_queue,
                                 std::size_t tcp_write_high_water_bytes,
                                 std::function<void()> on_overflow_cb)
    : reactor_(reactor),
      id_(id),
      peer_(std::move(peer)),
      upgrade_req_(std::move(upgrade_req)),
      outbound_ring_(max_outbound_queue),
      tcp_write_high_water_bytes_(tcp_write_high_water_bytes),
      on_overflow_cb_(std::move(on_overflow_cb)) {}

WsServerSession::~WsServerSession() { outbound_ring_.clear(); }

bool WsServerSession::send_text(std::string msg) {
  if (!is_open()) {
    return false;
  }
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<WsServerSession> weak = weak_from_this();
    reactor_.post([weak, msg = std::move(msg)]() mutable {
      if (auto self = weak.lock()) {
        self->enqueue_text_on_reactor(std::move(msg));
      }
    });
    return true;
  }
  if (closing_ || !peer_ || !peer_->is_open()) {
    return false;
  }
  return outbound_ring_.try_push(std::move(msg))
             ? (schedule_drain(), true)
             : (trigger_backpressure_close(), false);
}

void WsServerSession::enqueue_text_on_reactor(std::string msg) {
  if (closing_ || !open_.load(std::memory_order_acquire) || !peer_ ||
      !peer_->is_open()) {
    return;
  }
  if (!outbound_ring_.try_push(std::move(msg))) {
    trigger_backpressure_close();
    return;
  }
  schedule_drain();
}

void WsServerSession::schedule_drain() {
  if (drain_scheduled_ || closing_) {
    return;
  }
  drain_scheduled_ = true;
  std::weak_ptr<WsServerSession> weak = weak_from_this();
  reactor_.defer([weak]() {
    if (auto self = weak.lock()) {
      self->drain_outbound();
    }
  });
}

void WsServerSession::drain_outbound() {
  drain_scheduled_ = false;
  if (closing_ || !open_.load(std::memory_order_acquire) || !peer_ ||
      !peer_->is_open()) {
    return;
  }
  std::string next;
  while (!outbound_ring_.empty()) {
    if (tcp_write_high_water_bytes_ > 0 &&
        peer_->tcp_write_buffer_size() >= tcp_write_high_water_bytes_) {
      // TCP socket is congested; pause popping so BoundedRing applies
      // backpressure until TcpConnection drains.
      break;
    }
    if (!outbound_ring_.try_pop(next)) {
      break;
    }
    if (!peer_->send_text(next)) {
      break;
    }
  }
}

void WsServerSession::trigger_backpressure_close() {
  if (closing_) {
    return;
  }
  closing_ = true;
  open_.store(false, std::memory_order_release);
  overflow_count_.fetch_add(1, std::memory_order_release);

  std::fprintf(stderr,
               "[abex::WsServer] slow consumer overflow on session %llu "
               "(queue=%zu/%zu): closing with 1013 Try Again Later\n",
               static_cast<unsigned long long>(id_), outbound_ring_.size(),
               outbound_ring_.capacity());

  // Flush already-accepted frames from the ring before emitting the 1013 close
  // frame so no accepted message is silently dropped.
  if (peer_ && peer_->is_open()) {
    std::string next;
    while (outbound_ring_.try_pop(next)) {
      if (!peer_->send_text(next)) {
        break;
      }
    }
  }

  if (on_overflow_cb_) {
    on_overflow_cb_();
  }
  if (peer_) {
    peer_->close(1013, "Try Again Later");
  }
}

bool WsServerSession::send_ping(std::string payload) {
  if (!is_open()) {
    return false;
  }
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<WsServerSession> weak = weak_from_this();
    reactor_.post([weak, payload = std::move(payload)]() mutable {
      if (auto self = weak.lock()) {
        self->send_ping(std::move(payload));
      }
    });
    return true;
  }
  if (closing_ || !peer_ || !peer_->is_open()) {
    return false;
  }
  return peer_->send_ping(payload);
}

void WsServerSession::close(std::uint16_t code, std::string reason) {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<WsServerSession> weak = weak_from_this();
    reactor_.post([weak, code, reason = std::move(reason)]() mutable {
      if (auto self = weak.lock()) {
        self->close(code, std::move(reason));
      }
    });
    return;
  }
  if (closing_) {
    return;
  }
  closing_ = true;
  open_.store(false, std::memory_order_release);
  if (peer_) {
    peer_->close(code, reason);
  }
}

// =============================================================================
// WsServer::HandshakeState
// =============================================================================

class WsServer::HandshakeState
    : public std::enable_shared_from_this<HandshakeState> {
 public:
  HandshakeState(WsServer& server, Reactor& reactor,
                 std::shared_ptr<TcpConnection> conn)
      : server_(server),
        reactor_(reactor),
        conn_(std::move(conn)),
        conn_fd_(conn_ ? conn_->fd() : -1) {
    llhttp_settings_init(&settings_);
    settings_.on_url = &HandshakeState::cb_on_url;
    settings_.on_header_field = &HandshakeState::cb_on_header_field;
    settings_.on_header_value = &HandshakeState::cb_on_header_value;
    settings_.on_headers_complete = &HandshakeState::cb_on_headers_complete;
    llhttp_init(&parser_, HTTP_REQUEST, &settings_);
    parser_.data = this;
  }

  void start() {
    std::weak_ptr<HandshakeState> weak = weak_from_this();
    conn_->set_on_data([weak](const std::shared_ptr<TcpConnection>&,
                              abex::ByteBuffer& buf) {
      if (auto self = weak.lock()) {
        self->on_data(buf);
      }
    });
    conn_->set_on_close([weak](const std::shared_ptr<TcpConnection>&, int,
                               std::string_view) {
      if (auto self = weak.lock()) {
        if (self->conn_fd_ >= 0) {
          self->server_.handshakes_.erase(self->conn_fd_);
          self->conn_fd_ = -1;
        }
      }
    });
  }

  void close_now() {
    failed_ = true;
    if (conn_) {
      conn_->close();
    }
  }

 private:
  void on_data(abex::ByteBuffer& buf) {
    if (failed_ || !conn_ || !conn_->is_open()) {
      return;
    }

    const char* data = reinterpret_cast<const char*>(buf.read_ptr());
    const std::size_t len = buf.readable();
    head_bytes_ += len;
    if (head_bytes_ > server_.config_.max_head_bytes) {
      buf.consume(len);
      failed_ = true;
      send_http_error_and_close(reactor_, conn_, 431,
                                "Request Header Fields Too Large");
      return;
    }

    const llhttp_errno_t err = llhttp_execute(&parser_, data, len);
    if (err == HPE_PAUSED_UPGRADE && headers_done_) {
      const char* pos = llhttp_get_error_pos(&parser_);
      const std::size_t consumed =
          (pos != nullptr && pos >= data && pos <= data + len)
              ? static_cast<std::size_t>(pos - data)
              : len;
      buf.consume(consumed);
      handle_upgrade();
      return;
    }

    if (err == HPE_OK) {
      buf.consume(len);
      if (headers_done_) {
        // Request completed without Upgrade: websocket
        failed_ = true;
        send_http_error_and_close(reactor_, conn_, 400,
                                  "Expected WebSocket Upgrade request");
      }
      return;
    }

    buf.consume(len);
    failed_ = true;
    send_http_error_and_close(reactor_, conn_, 400, "Malformed HTTP upgrade");
  }

  void handle_upgrade() {
    if (parser_.method != HTTP_GET) {
      failed_ = true;
      send_http_error_and_close(reactor_, conn_, 400,
                                "WebSocket upgrade requires GET");
      return;
    }
    if (parser_.http_major < 1 ||
        (parser_.http_major == 1 && parser_.http_minor < 1)) {
      failed_ = true;
      send_http_error_and_close(reactor_, conn_, 400,
                                "WebSocket upgrade requires HTTP/1.1+");
      return;
    }

    const auto upgrade = find_header_ci(req_.headers, "Upgrade");
    const auto connection = find_header_ci(req_.headers, "Connection");
    if (!upgrade.has_value() || !ascii_iequals(*upgrade, "websocket") ||
        !connection.has_value() ||
        !header_contains_token_ci(*connection, "Upgrade")) {
      failed_ = true;
      send_http_error_and_close(reactor_, conn_, 400,
                                "Missing Upgrade: websocket / Connection: Upgrade");
      return;
    }

    const auto version = find_header_ci(req_.headers, "Sec-WebSocket-Version");
    if (!version.has_value() || *version != "13") {
      failed_ = true;
      send_http_error_and_close(reactor_, conn_, 426,
                                "Sec-WebSocket-Version: 13 required",
                                "Sec-WebSocket-Version: 13\r\n");
      return;
    }

    const auto ws_key = find_header_ci(req_.headers, "Sec-WebSocket-Key");
    if (!ws_key.has_value() || !is_valid_websocket_key(*ws_key)) {
      failed_ = true;
      send_http_error_and_close(reactor_, conn_, 400,
                                "Invalid Sec-WebSocket-Key");
      return;
    }

    split_target_and_query(req_.target, req_.path, req_.query,
                           req_.query_params);

    if (!server_.config_.allowed_path.empty() &&
        req_.path != server_.config_.allowed_path) {
      failed_ = true;
      send_http_error_and_close(reactor_, conn_, 404, "Not Found");
      return;
    }

    const std::string accept = compute_websocket_accept(*ws_key);
    std::string resp;
    resp.reserve(256);
    resp.append("HTTP/1.1 101 Switching Protocols\r\n");
    resp.append("Upgrade: websocket\r\n");
    resp.append("Connection: Upgrade\r\n");
    resp.append("Sec-WebSocket-Accept: ");
    resp.append(accept);
    resp.append("\r\n\r\n");
    conn_->send(resp);

    // Promote from HandshakeState to WsServerSession + WsPeer.
    auto c = conn_;
    if (conn_fd_ >= 0) {
      server_.handshakes_.erase(conn_fd_);
      conn_fd_ = -1;
    }
    server_.promote_to_ws(c, std::move(req_));
  }

  static int cb_on_url(llhttp_t* p, const char* at, size_t len) {
    auto* self = static_cast<HandshakeState*>(p->data);
    self->req_.target.append(at, len);
    return 0;
  }

  static int cb_on_header_field(llhttp_t* p, const char* at, size_t len) {
    auto* self = static_cast<HandshakeState*>(p->data);
    if (self->cur_in_header_value_) {
      self->req_.headers.push_back(HttpHeader{
          .name = std::move(self->cur_header_field_),
          .value = std::move(self->cur_header_value_),
      });
      self->cur_header_field_.clear();
      self->cur_header_value_.clear();
      self->cur_in_header_value_ = false;
    }
    self->cur_header_field_.append(at, len);
    return 0;
  }

  static int cb_on_header_value(llhttp_t* p, const char* at, size_t len) {
    auto* self = static_cast<HandshakeState*>(p->data);
    self->cur_in_header_value_ = true;
    self->cur_header_value_.append(at, len);
    return 0;
  }

  static int cb_on_headers_complete(llhttp_t* p) {
    auto* self = static_cast<HandshakeState*>(p->data);
    if (!self->cur_header_field_.empty() || self->cur_in_header_value_) {
      self->req_.headers.push_back(HttpHeader{
          .name = std::move(self->cur_header_field_),
          .value = std::move(self->cur_header_value_),
      });
      self->cur_header_field_.clear();
      self->cur_header_value_.clear();
      self->cur_in_header_value_ = false;
    }
    self->headers_done_ = true;
    // Return 2 if llhttp detected Upgrade so it pauses at HPE_PAUSED_UPGRADE;
    // return 1 otherwise so we can cleanly reject non-upgrade requests with 400.
    return p->upgrade ? 2 : 1;
  }

  WsServer& server_;
  Reactor& reactor_;
  std::shared_ptr<TcpConnection> conn_;
  int conn_fd_ = -1;
  llhttp_t parser_{};
  llhttp_settings_t settings_{};

  WsUpgradeRequest req_;
  std::string cur_header_field_;
  std::string cur_header_value_;
  bool cur_in_header_value_ = false;
  std::size_t head_bytes_ = 0;
  bool headers_done_ = false;
  bool failed_ = false;
};

// =============================================================================
// WsServer
// =============================================================================

WsServer::WsServer(Reactor& reactor, WsServerConfig config)
    : reactor_(reactor),
      config_(std::move(config)),
      tcp_server_(
          reactor,
          TcpServerConfig{
              .bind_host = config_.bind_host,
              .port = config_.port,
              .backlog = config_.backlog,
              .reuse_addr = config_.reuse_addr,
              .tcp_nodelay = config_.tcp_nodelay,
              .tls_ctx = config_.tls_ctx,
          }) {
  tcp_server_.set_on_accept([this](std::shared_ptr<TcpConnection> conn) {
    on_accept(std::move(conn));
  });
}

WsServer::~WsServer() { stop_impl(true); }

bool WsServer::start(std::string* err) { return tcp_server_.start(err); }

void WsServer::stop() { stop_impl(false); }

void WsServer::stop_impl(bool destroying) {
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

void WsServer::stop_on_reactor(bool destroying) {
  std::vector<std::shared_ptr<HandshakeState>> hs;
  hs.reserve(handshakes_.size());
  for (auto& [fd, h] : handshakes_) {
    hs.push_back(std::move(h));
  }
  handshakes_.clear();
  for (auto& h : hs) {
    if (h) {
      h->close_now();
    }
  }

  std::vector<std::shared_ptr<WsServerSession>> ss;
  ss.reserve(sessions_.size());
  for (auto& [id, s] : sessions_) {
    ss.push_back(std::move(s));
  }
  sessions_.clear();
  for (auto& s : ss) {
    if (s) {
      s->close(1001, "Server shutting down");
    }
  }

  tcp_server_.stop();
  if (destroying) {
    alive_token_.reset();
  }
}

bool WsServer::send_text(WsServerSession::SessionId id, std::string msg) {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post([this, weak_alive, id, msg = std::move(msg)]() mutable {
      if (auto guard = weak_alive.lock()) {
        send_text(id, std::move(msg));
      }
    });
    return true;
  }
  auto it = sessions_.find(id);
  if (it == sessions_.end() || !it->second) {
    return false;
  }
  return it->second->send_text(std::move(msg));
}

void WsServer::broadcast_text(std::string msg) {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post([this, weak_alive, msg = std::move(msg)]() mutable {
      if (auto guard = weak_alive.lock()) {
        broadcast_text(std::move(msg));
      }
    });
    return;
  }
  std::vector<std::shared_ptr<WsServerSession>> targets;
  targets.reserve(sessions_.size());
  for (auto& [id, s] : sessions_) {
    if (s && s->is_open()) {
      targets.push_back(s);
    }
  }
  for (auto& s : targets) {
    s->send_text(msg);
  }
}

void WsServer::on_accept(std::shared_ptr<TcpConnection> conn) {
  if (!conn) {
    return;
  }
  if (handshakes_.size() + sessions_.size() >= config_.max_conns) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    conn->set_on_connected(
        [this, weak_alive](const std::shared_ptr<TcpConnection>& c) {
          if (auto guard = weak_alive.lock()) {
            send_http_error_and_close(reactor_, c, 503,
                                      "Service Unavailable: max_conns exceeded");
          }
        });
    return;
  }

  auto hs = std::make_shared<HandshakeState>(*this, reactor_, conn);
  handshakes_.emplace(conn->fd(), hs);
  hs->start();
}

void WsServer::promote_to_ws(const std::shared_ptr<TcpConnection>& conn,
                             WsUpgradeRequest upgrade_req) {
  if (!conn || !conn->is_open()) {
    return;
  }

  WsPeerConfig peer_cfg;
  peer_cfg.role = WsRole::kServer;
  peer_cfg.max_message_bytes = config_.max_message_bytes;
  peer_cfg.ping_interval_ms = config_.ping_interval_ms;
  peer_cfg.idle_timeout_ms = config_.idle_timeout_ms;

  auto peer = WsPeer::create(reactor_, conn, peer_cfg);
  const WsServerSession::SessionId sid = next_session_id_++;

  std::weak_ptr<bool> weak_alive = alive_token_;
  std::shared_ptr<WsServerSession> session(new WsServerSession(
      reactor_, sid, peer, std::move(upgrade_req), config_.max_outbound_queue,
      config_.tcp_write_high_water_bytes, nullptr));

  session->on_overflow_cb_ = [this, weak_alive,
                              weak_sess = std::weak_ptr<WsServerSession>(session)]() {
    if (weak_alive.expired()) {
      return;
    }
    total_overflow_count_.fetch_add(1, std::memory_order_release);
    if (on_backpressure_close_) {
      if (auto s = weak_sess.lock()) {
        on_backpressure_close_(s);
      }
    }
  };

  std::weak_ptr<WsServerSession> weak_sess = session;
  peer->set_on_tcp_write_complete([weak_sess]() {
    if (auto s = weak_sess.lock()) {
      if (!s->outbound_ring_.empty()) {
        s->schedule_drain();
      }
    }
  });
  peer->set_on_message(
      [this, weak_alive, weak_sess](std::uint8_t opcode,
                                    std::string_view payload) {
        if (weak_alive.expired()) {
          return;
        }
        if (auto s = weak_sess.lock()) {
          if (on_message_) {
            on_message_(s, opcode, payload);
          }
        }
      });
  peer->set_on_close([this, weak_alive, weak_sess, sid](std::uint16_t code,
                                                        std::string_view reason) {
    if (weak_alive.expired()) {
      return;
    }
    auto s = weak_sess.lock();
    if (s) {
      s->open_.store(false, std::memory_order_release);
      s->closing_ = true;
    }
    sessions_.erase(sid);
    if (s && on_disconnect_) {
      on_disconnect_(s, code, reason);
    }
  });

  sessions_.emplace(sid, session);
  if (on_connect_) {
    on_connect_(session, session->upgrade_request());
  }
  if (conn->is_open()) {
    peer->start();
  }
}

}  // namespace abex::net
