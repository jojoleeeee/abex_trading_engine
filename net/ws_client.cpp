#include "net/ws_client.h"

#include <chrono>
#include <future>
#include <utility>

#include "net/url.h"

namespace abex::net {

WsClient::WsClient(Reactor& reactor, WsClientConfig config)
    : reactor_(reactor), config_(std::move(config)) {
  const auto parsed = parse_url(config_.url);
  if (!parsed.has_value() || !parsed->is_websocket()) {
    config_error_ = "WsClient: invalid ws/wss URL";
    return;
  }
  host_ = parsed->host;
  port_ = parsed->port;
  target_ = parsed->target;
  use_tls_ = parsed->is_tls();

  std::optional<TlsContext> tls_ctx = config_.tls_ctx;
  if (use_tls_ && !tls_ctx.has_value()) {
    std::string tls_err;
    tls_ctx = TlsContext::create_client(TlsClientConfig{}, &tls_err);
    if (!tls_ctx.has_value()) {
      config_error_ = "WsClient TLS init failed: " + tls_err;
      return;
    }
  }

  TcpClientConfig tcp_cfg;
  tcp_cfg.host = host_;
  tcp_cfg.port = port_;
  tcp_cfg.tls_ctx = std::move(tls_ctx);
  tcp_cfg.tls_server_name = config_.tls_server_name;
  tcp_cfg.auto_reconnect = config_.auto_reconnect;
  tcp_cfg.initial_backoff_ms = config_.initial_backoff_ms;
  tcp_cfg.max_backoff_ms = config_.max_backoff_ms;
  tcp_cfg.backoff_multiplier = config_.backoff_multiplier;
  tcp_cfg.connect_timeout_ms = config_.connect_timeout_ms;

  tcp_client_ = std::make_unique<TcpClient>(reactor_, std::move(tcp_cfg));
  std::weak_ptr<bool> weak_alive = alive_token_;
  tcp_client_->set_on_connected([this, weak_alive]() {
    if (auto guard = weak_alive.lock()) {
      on_tcp_connected();
    }
  });
  tcp_client_->set_on_data([this, weak_alive](abex::ByteBuffer& buf) {
    if (auto guard = weak_alive.lock()) {
      on_handshake_data(buf);
    }
  });
  tcp_client_->set_on_disconnected(
      [this, weak_alive](int err_no, std::string_view reason) {
        if (auto guard = weak_alive.lock()) {
          on_tcp_disconnected(err_no, reason);
        }
      });

  init_handshake_parser();
}

WsClient::~WsClient() {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    auto done = std::make_shared<std::promise<void>>();
    auto fut = done->get_future();
    reactor_.post([this, weak_alive, done]() {
      if (auto guard = weak_alive.lock()) {
        teardown_on_reactor();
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
      teardown_on_reactor();
    }
    return;
  }
  teardown_on_reactor();
}

void WsClient::teardown_on_reactor() {
  alive_token_.reset();
  manual_close_ = true;
  if (peer_) {
    peer_->abort();
    peer_.reset();
  }
  if (tcp_client_) {
    tcp_client_->disconnect();
    tcp_client_.reset();
  }
  state_.store(State::kDisconnected, std::memory_order_release);
}

void WsClient::init_handshake_parser() {
  llhttp_settings_init(&settings_);
  settings_.on_header_field = &WsClient::cb_on_header_field;
  settings_.on_header_value = &WsClient::cb_on_header_value;
  settings_.on_headers_complete = &WsClient::cb_on_headers_complete;
  llhttp_init(&parser_, HTTP_RESPONSE, &settings_);
  parser_.data = this;
}

void WsClient::connect() {
  if (!config_error_.empty()) {
    if (on_error_) {
      on_error_(config_error_);
    }
    return;
  }
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post([this, weak_alive]() {
      if (auto guard = weak_alive.lock()) {
        connect();
      }
    });
    return;
  }

  manual_close_ = false;
  if (state() != State::kDisconnected) {
    return;
  }
  state_.store(State::kConnecting, std::memory_order_release);
  tcp_client_->connect();
}

void WsClient::disconnect() {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post([this, weak_alive]() {
      if (auto guard = weak_alive.lock()) {
        disconnect();
      }
    });
    return;
  }

  manual_close_ = true;
  if (peer_) {
    peer_->abort();
    peer_.reset();
  }
  if (tcp_client_) {
    tcp_client_->disconnect();
  }
  state_.store(State::kDisconnected, std::memory_order_release);
}

void WsClient::close(std::uint16_t code, std::string reason) {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post([this, weak_alive, code, reason = std::move(reason)]() mutable {
      if (auto guard = weak_alive.lock()) {
        close(code, std::move(reason));
      }
    });
    return;
  }

  manual_close_ = true;
  if (peer_ && peer_->is_open()) {
    peer_->close(code, reason);
  } else {
    disconnect();
  }
}

bool WsClient::send_text(std::string payload) {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    if (!is_open()) {
      return false;
    }
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post(
        [this, weak_alive, payload = std::move(payload)]() mutable {
          if (auto guard = weak_alive.lock()) {
            send_text(std::move(payload));
          }
        });
    return true;
  }
  if (!is_open() || !peer_) {
    return false;
  }
  return peer_->send_text(payload);
}

bool WsClient::send_binary(std::vector<std::byte> payload) {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    if (!is_open()) {
      return false;
    }
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post(
        [this, weak_alive, payload = std::move(payload)]() mutable {
          if (auto guard = weak_alive.lock()) {
            send_binary(std::move(payload));
          }
        });
    return true;
  }
  if (!is_open() || !peer_) {
    return false;
  }
  return peer_->send_binary(payload);
}

bool WsClient::send_ping(std::string payload) {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    if (!is_open()) {
      return false;
    }
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post(
        [this, weak_alive, payload = std::move(payload)]() mutable {
          if (auto guard = weak_alive.lock()) {
            send_ping(std::move(payload));
          }
        });
    return true;
  }
  if (!is_open() || !peer_) {
    return false;
  }
  return peer_->send_ping(payload);
}

void WsClient::on_tcp_connected() {
  state_.store(State::kHandshaking, std::memory_order_release);
  peer_.reset();
  peer_close_notified_ = false;
  resp_headers_.clear();
  cur_header_field_.clear();
  cur_header_value_.clear();
  cur_in_header_value_ = false;
  upgrade_headers_done_ = false;
  handshake_bytes_seen_ = 0;
  llhttp_reset(&parser_);

  ws_key_ = generate_websocket_key();
  expected_accept_ = compute_websocket_accept(ws_key_);

  std::string req;
  req.reserve(512);
  req.append("GET ");
  req.append(target_);
  req.append(" HTTP/1.1\r\n");

  if (!find_header_ci(config_.headers, "Host").has_value()) {
    req.append("Host: ");
    const bool is_ipv6 = host_.find(':') != std::string::npos;
    if (is_ipv6) {
      req.push_back('[');
      req.append(host_);
      req.push_back(']');
    } else {
      req.append(host_);
    }
    const std::uint16_t def_port = use_tls_ ? 443 : 80;
    if (port_ != def_port) {
      req.push_back(':');
      req.append(std::to_string(port_));
    }
    req.append("\r\n");
  }
  req.append("Upgrade: websocket\r\n");
  req.append("Connection: Upgrade\r\n");
  req.append("Sec-WebSocket-Key: ");
  req.append(ws_key_);
  req.append("\r\n");
  req.append("Sec-WebSocket-Version: 13\r\n");
  for (const auto& h : config_.headers) {
    if (ascii_iequals(h.name, "Upgrade") ||
        ascii_iequals(h.name, "Connection") ||
        ascii_iequals(h.name, "Sec-WebSocket-Key") ||
        ascii_iequals(h.name, "Sec-WebSocket-Version")) {
      continue;
    }
    req.append(h.name);
    req.append(": ");
    req.append(h.value);
    req.append("\r\n");
  }
  req.append("\r\n");

  tcp_client_->send(req);
}

void WsClient::on_handshake_data(abex::ByteBuffer& buf) {
  if (state() != State::kHandshaking) {
    return;
  }

  const char* data = reinterpret_cast<const char*>(buf.read_ptr());
  const std::size_t len = buf.readable();
  handshake_bytes_seen_ += len;
  if (handshake_bytes_seen_ > config_.max_handshake_bytes) {
    buf.consume(len);
    fail_handshake("WebSocket upgrade response exceeded max_handshake_bytes");
    return;
  }

  const llhttp_errno_t err = llhttp_execute(&parser_, data, len);
  if (err == HPE_PAUSED_UPGRADE && upgrade_headers_done_) {
    const char* pos = llhttp_get_error_pos(&parser_);
    const std::size_t consumed =
        (pos != nullptr && pos >= data && pos <= data + len)
            ? static_cast<std::size_t>(pos - data)
            : len;
    buf.consume(consumed);

    std::string val_err;
    if (!validate_upgrade_response(val_err)) {
      fail_handshake(val_err);
      return;
    }

    auto conn = tcp_client_->connection();
    if (!conn || !conn->is_open()) {
      fail_handshake("Underlying TCP connection closed during upgrade");
      return;
    }

    WsPeerConfig peer_cfg;
    peer_cfg.role = WsRole::kClient;
    peer_cfg.max_message_bytes = config_.max_message_bytes;
    peer_cfg.ping_interval_ms = config_.ping_interval_ms;
    peer_cfg.idle_timeout_ms = config_.idle_timeout_ms;

    peer_ = WsPeer::create(reactor_, conn, peer_cfg);
    std::weak_ptr<bool> weak_alive = alive_token_;
    peer_->set_on_message(
        [this, weak_alive](std::uint8_t opcode, std::string_view payload) {
          if (auto guard = weak_alive.lock()) {
            if (on_message_) {
              on_message_(opcode, payload);
            }
          }
        });
    peer_->set_on_pong([this, weak_alive](std::string_view payload) {
      if (auto guard = weak_alive.lock()) {
        if (on_pong_) {
          on_pong_(payload);
        }
      }
    });
    peer_->set_on_close(
        [this, weak_alive](std::uint16_t code, std::string_view reason) {
          auto guard = weak_alive.lock();
          if (!guard) {
            return;
          }
          peer_close_notified_ = true;
          state_.store(State::kDisconnected, std::memory_order_release);
          if (on_close_) {
            on_close_(code, reason);
          }
        });

    state_.store(State::kOpen, std::memory_order_release);
    if (on_open_) {
      on_open_();
    }
    if (peer_ && conn->is_open()) {
      peer_->start();
    }
    return;
  }

  if (err == HPE_OK) {
    buf.consume(len);
    if (upgrade_headers_done_) {
      fail_handshake("Server did not return 101 Switching Protocols");
    }
    return;
  }

  buf.consume(len);
  fail_handshake(std::string("WebSocket handshake HTTP error: ") +
                 llhttp_errno_name(err));
}

bool WsClient::validate_upgrade_response(std::string& err) const {
  if (parser_.status_code != 101) {
    err = "Expected HTTP 101 Switching Protocols, got " +
          std::to_string(parser_.status_code);
    return false;
  }
  const auto upgrade = find_header_ci(resp_headers_, "Upgrade");
  if (!upgrade.has_value() || !ascii_iequals(*upgrade, "websocket")) {
    err = "Missing or invalid Upgrade: websocket header";
    return false;
  }
  const auto connection = find_header_ci(resp_headers_, "Connection");
  if (!connection.has_value() ||
      !header_contains_token_ci(*connection, "Upgrade")) {
    err = "Missing or invalid Connection: Upgrade header";
    return false;
  }
  const auto accept = find_header_ci(resp_headers_, "Sec-WebSocket-Accept");
  if (!accept.has_value() || *accept != expected_accept_) {
    err = "Sec-WebSocket-Accept mismatch";
    return false;
  }
  return true;
}

void WsClient::fail_handshake(std::string_view reason) {
  state_.store(State::kDisconnected, std::memory_order_release);
  if (on_error_) {
    on_error_(reason);
  }
  if (tcp_client_) {
    if (auto conn = tcp_client_->connection()) {
      // Closing underlying TcpConnection preserves TcpClient auto_reconnect.
      conn->close();
    } else {
      tcp_client_->disconnect();
    }
  }
}

void WsClient::on_tcp_disconnected(int, std::string_view reason) {
  const State prev = state_.exchange(State::kDisconnected,
                                     std::memory_order_acq_rel);
  if (peer_) {
    peer_->abort();
    peer_.reset();
  }
  if (manual_close_ && tcp_client_) {
    tcp_client_->disconnect();
  }
  if (prev == State::kOpen && !peer_close_notified_ && on_close_) {
    peer_close_notified_ = true;
    on_close_(1006, reason.empty() ? "Abnormal Closure" : reason);
  } else if ((prev == State::kConnecting || prev == State::kHandshaking) &&
             on_error_) {
    on_error_(reason.empty() ? "Connection failed" : reason);
  }
}

int WsClient::cb_on_header_field(llhttp_t* p, const char* at, size_t len) {
  auto* self = static_cast<WsClient*>(p->data);
  if (self->cur_in_header_value_) {
    self->resp_headers_.push_back(HttpHeader{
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

int WsClient::cb_on_header_value(llhttp_t* p, const char* at, size_t len) {
  auto* self = static_cast<WsClient*>(p->data);
  self->cur_in_header_value_ = true;
  self->cur_header_value_.append(at, len);
  return 0;
}

int WsClient::cb_on_headers_complete(llhttp_t* p) {
  auto* self = static_cast<WsClient*>(p->data);
  if (!self->cur_header_field_.empty() || self->cur_in_header_value_) {
    self->resp_headers_.push_back(HttpHeader{
        .name = std::move(self->cur_header_field_),
        .value = std::move(self->cur_header_value_),
    });
    self->cur_header_field_.clear();
    self->cur_header_value_.clear();
    self->cur_in_header_value_ = false;
  }
  self->upgrade_headers_done_ = true;
  // Return 2 for Upgrade responses (101) so llhttp pauses immediately after
  // headers without waiting for EOF/body.
  return (p->status_code == 101) ? 2 : 1;
}

}  // namespace abex::net
