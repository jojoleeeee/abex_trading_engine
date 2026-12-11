#include "net/http_client.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <future>
#include <utility>

#include "net/url.h"

namespace abex::net {

namespace {

std::string normalize_request_target(std::string_view prefix,
                                     std::string_view path) {
  if (path.empty()) {
    return prefix.empty() ? std::string("/") : std::string(prefix);
  }
  if (prefix.empty() || prefix == "/") {
    if (path.front() == '/' || path.front() == '?') {
      return path.front() == '?' ? "/" + std::string(path) : std::string(path);
    }
    return "/" + std::string(path);
  }
  if (path.front() == '/') {
    return std::string(prefix) + std::string(path);
  }
  if (path.front() == '?') {
    return std::string(prefix) + std::string(path);
  }
  return std::string(prefix) + "/" + std::string(path);
}

std::string serialize_http_request(const HttpClientRequest& req,
                                   std::string_view target,
                                   std::string_view host, std::uint16_t port,
                                   bool use_tls, bool keep_alive) {
  std::string out;
  out.reserve(256 + req.body.size());

  std::string method_upper;
  method_upper.reserve(req.method.size());
  for (unsigned char c : req.method) {
    method_upper.push_back(static_cast<char>(std::toupper(c)));
  }
  if (method_upper.empty()) {
    method_upper = "GET";
  }

  out.append(method_upper);
  out.push_back(' ');
  out.append(target);
  out.append(" HTTP/1.1\r\n");

  const bool has_host = find_header_ci(req.headers, "Host").has_value();
  const bool has_cl =
      find_header_ci(req.headers, "Content-Length").has_value();
  const bool has_conn = find_header_ci(req.headers, "Connection").has_value();

  if (!has_host) {
    out.append("Host: ");
    const bool is_ipv6 = host.find(':') != std::string_view::npos;
    if (is_ipv6) {
      out.push_back('[');
      out.append(host);
      out.push_back(']');
    } else {
      out.append(host);
    }
    const std::uint16_t default_port = use_tls ? 443 : 80;
    if (port != default_port) {
      out.push_back(':');
      out.append(std::to_string(port));
    }
    out.append("\r\n");
  }

  for (const auto& h : req.headers) {
    out.append(h.name);
    out.append(": ");
    out.append(h.value);
    out.append("\r\n");
  }

  if (!has_cl && (!req.body.empty() || method_upper == "POST" ||
                  method_upper == "PUT" || method_upper == "PATCH")) {
    out.append("Content-Length: ");
    out.append(std::to_string(req.body.size()));
    out.append("\r\n");
  }
  if (!has_conn) {
    out.append("Connection: ");
    out.append(keep_alive ? "keep-alive" : "close");
    out.append("\r\n");
  }
  out.append("\r\n");
  out.append(req.body);
  return out;
}

}  // namespace

HttpClient::HttpClient(Reactor& reactor, HttpClientConfig config)
    : reactor_(reactor), config_(std::move(config)) {
  const auto parsed = parse_url(config_.base_url);
  if (!parsed.has_value() || parsed->is_websocket()) {
    config_error_ = "HttpClient: invalid http/https base_url";
    return;
  }
  base_host_ = parsed->host;
  base_port_ = parsed->port;
  use_tls_ = parsed->is_tls();
  if (parsed->target != "/") {
    base_prefix_ = parsed->target;
    while (!base_prefix_.empty() && base_prefix_.back() == '/') {
      base_prefix_.pop_back();
    }
  }

  std::optional<TlsContext> tls_ctx = config_.tls_ctx;
  if (use_tls_ && !tls_ctx.has_value()) {
    std::string tls_err;
    tls_ctx = TlsContext::create_client(TlsClientConfig{}, &tls_err);
    if (!tls_ctx.has_value()) {
      config_error_ = "HttpClient TLS init failed: " + tls_err;
      return;
    }
  }

  TcpClientConfig tcp_cfg;
  tcp_cfg.host = base_host_;
  tcp_cfg.port = base_port_;
  tcp_cfg.tls_ctx = std::move(tls_ctx);
  tcp_cfg.tls_server_name = config_.tls_server_name;
  tcp_cfg.auto_reconnect = false;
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
      on_tcp_data(buf);
    }
  });
  tcp_client_->set_on_disconnected(
      [this, weak_alive](int err_no, std::string_view reason) {
        if (auto guard = weak_alive.lock()) {
          on_tcp_disconnected(err_no, reason);
        }
      });

  init_parser();
}

HttpClient::~HttpClient() {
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

void HttpClient::teardown_on_reactor() {
  alive_token_.reset();
  if (active_.has_value() && active_->timer_id != 0) {
    reactor_.cancel_timer(active_->timer_id);
  }
  for (auto& item : queue_) {
    if (item.timer_id != 0) {
      reactor_.cancel_timer(item.timer_id);
    }
  }
  queue_.clear();
  active_.reset();
  if (tcp_client_) {
    tcp_client_->disconnect();
    tcp_client_.reset();
  }
}

void HttpClient::init_parser() {
  llhttp_settings_init(&settings_);
  settings_.on_message_begin = &HttpClient::cb_on_message_begin;
  settings_.on_status = &HttpClient::cb_on_status;
  settings_.on_header_field = &HttpClient::cb_on_header_field;
  settings_.on_header_value = &HttpClient::cb_on_header_value;
  settings_.on_headers_complete = &HttpClient::cb_on_headers_complete;
  settings_.on_body = &HttpClient::cb_on_body;
  settings_.on_message_complete = &HttpClient::cb_on_message_complete;
  llhttp_init(&parser_, HTTP_RESPONSE, &settings_);
  parser_.data = this;
}

void HttpClient::reset_parser_state() {
  current_resp_ = HttpClientResponse{};
  cur_header_field_.clear();
  cur_header_value_.clear();
  cur_in_header_value_ = false;
  headers_complete_ = false;
  message_complete_ = false;
  response_should_close_ = false;
  body_too_large_ = false;
  llhttp_reset(&parser_);
}

void HttpClient::request(HttpClientRequest req, HttpResponseCallback cb) {
  if (!cb) {
    return;
  }
  if (!config_error_.empty()) {
    HttpClientResponse resp;
    resp.ok = false;
    resp.error = config_error_;
    cb(std::move(resp));
    return;
  }

  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post([this, weak_alive, req = std::move(req),
                   cb = std::move(cb)]() mutable {
      if (auto guard = weak_alive.lock()) {
        enqueue_on_reactor(std::move(req), std::move(cb));
      }
    });
    return;
  }
  enqueue_on_reactor(std::move(req), std::move(cb));
}

void HttpClient::get(std::string path, std::vector<HttpHeader> headers,
                     HttpResponseCallback cb) {
  request(
      HttpClientRequest{
          .method = "GET",
          .path = std::move(path),
          .headers = std::move(headers),
      },
      std::move(cb));
}

void HttpClient::get(std::string path, HttpResponseCallback cb) {
  get(std::move(path), {}, std::move(cb));
}

void HttpClient::post(std::string path, std::vector<HttpHeader> headers,
                      std::string body, HttpResponseCallback cb) {
  request(
      HttpClientRequest{
          .method = "POST",
          .path = std::move(path),
          .headers = std::move(headers),
          .body = std::move(body),
      },
      std::move(cb));
}

void HttpClient::post(std::string path, std::string body,
                      HttpResponseCallback cb) {
  post(std::move(path), {{"Content-Type", "application/json"}}, std::move(body),
       std::move(cb));
}

void HttpClient::close() {
  if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    reactor_.post([this, weak_alive]() {
      if (auto guard = weak_alive.lock()) {
        close();
      }
    });
    return;
  }
  cancel_all_pending("HttpClient closed");
  if (tcp_client_) {
    tcp_client_->disconnect();
  }
  reset_parser_state();
}

void HttpClient::enqueue_on_reactor(HttpClientRequest req,
                                    HttpResponseCallback cb) {
  PendingRequest item;
  item.id = next_req_id_++;
  item.req = std::move(req);
  item.cb = std::move(cb);

  const std::int64_t timeout_ms = item.req.timeout_ms > 0
                                      ? item.req.timeout_ms
                                      : config_.default_request_timeout_ms;
  if (timeout_ms > 0) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    const std::uint64_t req_id = item.id;
    item.timer_id = reactor_.add_timer(timeout_ms, [this, weak_alive, req_id]() {
      if (auto guard = weak_alive.lock()) {
        on_request_timeout(req_id);
      }
    });
  }

  queue_.push_back(std::move(item));
  pump_next();
}

void HttpClient::pump_next() {
  if (active_.has_value() || queue_.empty() || !tcp_client_) {
    return;
  }

  active_ = std::move(queue_.front());
  queue_.pop_front();
  reset_parser_state();

  if (tcp_client_->is_connected()) {
    send_active_request();
  } else if (tcp_client_->state() == TcpClient::State::kDisconnected) {
    tcp_client_->connect();
  }
}

void HttpClient::send_active_request() {
  if (!active_.has_value() || !tcp_client_ || !tcp_client_->is_connected()) {
    return;
  }
  const std::string target =
      normalize_request_target(base_prefix_, active_->req.path);
  const std::string wire =
      serialize_http_request(active_->req, target, base_host_, base_port_,
                             use_tls_, config_.keep_alive);
  tcp_client_->send(wire);
}

void HttpClient::finish_active(HttpClientResponse resp, bool reset_conn) {
  if (!active_.has_value()) {
    return;
  }
  PendingRequest completed = std::move(*active_);
  active_.reset();

  if (completed.timer_id != 0) {
    reactor_.cancel_timer(completed.timer_id);
    completed.timer_id = 0;
  }

  if (reset_conn && tcp_client_ &&
      tcp_client_->state() != TcpClient::State::kDisconnected) {
    tcp_client_->disconnect();
  }
  reset_parser_state();

  if (completed.cb) {
    completed.cb(std::move(resp));
  }

  pump_next();
}

void HttpClient::on_request_timeout(std::uint64_t req_id) {
  if (active_.has_value() && active_->id == req_id) {
    active_->timer_id = 0;
    HttpClientResponse resp;
    resp.ok = false;
    resp.timed_out = true;
    resp.error = "request timeout";
    finish_active(std::move(resp), true);
    return;
  }

  for (auto it = queue_.begin(); it != queue_.end(); ++it) {
    if (it->id == req_id) {
      PendingRequest expired = std::move(*it);
      queue_.erase(it);
      if (expired.cb) {
        HttpClientResponse resp;
        resp.ok = false;
        resp.timed_out = true;
        resp.error = "request timeout";
        expired.cb(std::move(resp));
      }
      return;
    }
  }
}

void HttpClient::on_tcp_connected() {
  if (active_.has_value()) {
    send_active_request();
  }
}

void HttpClient::on_tcp_data(abex::ByteBuffer& buf) {
  if (!active_.has_value()) {
    buf.consume(buf.readable());
    return;
  }

  while (active_.has_value() && buf.readable() > 0) {
    const char* data = reinterpret_cast<const char*>(buf.read_ptr());
    const std::size_t len = buf.readable();
    const llhttp_errno_t err = llhttp_execute(&parser_, data, len);

    if (err == HPE_PAUSED && message_complete_) {
      const char* pos = llhttp_get_error_pos(&parser_);
      const std::size_t consumed =
          (pos != nullptr && pos >= data && pos <= data + len)
              ? static_cast<std::size_t>(pos - data)
              : len;
      buf.consume(consumed);

      HttpClientResponse resp = std::move(current_resp_);
      resp.ok = true;
      const bool should_close = !config_.keep_alive || response_should_close_;
      finish_active(std::move(resp), should_close);
      break;
    }

    if (err == HPE_OK) {
      buf.consume(len);
      break;
    }

    buf.consume(len);
    HttpClientResponse resp;
    resp.ok = false;
    resp.error = body_too_large_
                     ? "response body exceeds max_response_body_bytes"
                     : std::string("HTTP parse error: ") +
                           llhttp_errno_name(err);
    finish_active(std::move(resp), true);
    break;
  }
}

void HttpClient::on_tcp_disconnected(int, std::string_view reason) {
  if (active_.has_value()) {
    if (headers_complete_ && !message_complete_ &&
        llhttp_message_needs_eof(&parser_) != 0) {
      const llhttp_errno_t fin_err = llhttp_finish(&parser_);
      if ((fin_err == HPE_OK || fin_err == HPE_PAUSED) && message_complete_) {
        HttpClientResponse resp = std::move(current_resp_);
        resp.ok = true;
        finish_active(std::move(resp), false);
        return;
      }
    }

    HttpClientResponse resp;
    resp.ok = false;
    resp.error = reason.empty() ? "connection closed" : std::string(reason);
    finish_active(std::move(resp), false);
    return;
  }

  pump_next();
}

void HttpClient::cancel_all_pending(std::string_view reason) {
  if (active_.has_value()) {
    PendingRequest item = std::move(*active_);
    active_.reset();
    if (item.timer_id != 0) {
      reactor_.cancel_timer(item.timer_id);
    }
    if (item.cb) {
      HttpClientResponse resp;
      resp.ok = false;
      resp.error = std::string(reason);
      item.cb(std::move(resp));
    }
  }
  while (!queue_.empty()) {
    PendingRequest item = std::move(queue_.front());
    queue_.pop_front();
    if (item.timer_id != 0) {
      reactor_.cancel_timer(item.timer_id);
    }
    if (item.cb) {
      HttpClientResponse resp;
      resp.ok = false;
      resp.error = std::string(reason);
      item.cb(std::move(resp));
    }
  }
}

int HttpClient::cb_on_message_begin(llhttp_t* p) {
  auto* self = static_cast<HttpClient*>(p->data);
  self->current_resp_ = HttpClientResponse{};
  self->cur_header_field_.clear();
  self->cur_header_value_.clear();
  self->cur_in_header_value_ = false;
  self->headers_complete_ = false;
  self->message_complete_ = false;
  self->response_should_close_ = false;
  self->body_too_large_ = false;
  return 0;
}

int HttpClient::cb_on_status(llhttp_t* p, const char* at, size_t len) {
  auto* self = static_cast<HttpClient*>(p->data);
  self->current_resp_.status_text.append(at, len);
  return 0;
}

int HttpClient::cb_on_header_field(llhttp_t* p, const char* at, size_t len) {
  auto* self = static_cast<HttpClient*>(p->data);
  if (self->cur_in_header_value_) {
    self->current_resp_.headers.push_back(HttpHeader{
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

int HttpClient::cb_on_header_value(llhttp_t* p, const char* at, size_t len) {
  auto* self = static_cast<HttpClient*>(p->data);
  self->cur_in_header_value_ = true;
  self->cur_header_value_.append(at, len);
  return 0;
}

int HttpClient::cb_on_headers_complete(llhttp_t* p) {
  auto* self = static_cast<HttpClient*>(p->data);
  if (!self->cur_header_field_.empty() || self->cur_in_header_value_) {
    self->current_resp_.headers.push_back(HttpHeader{
        .name = std::move(self->cur_header_field_),
        .value = std::move(self->cur_header_value_),
    });
    self->cur_header_field_.clear();
    self->cur_header_value_.clear();
    self->cur_in_header_value_ = false;
  }
  self->current_resp_.status_code = p->status_code;
  self->headers_complete_ = true;
  self->response_should_close_ = (llhttp_should_keep_alive(p) == 0);

  if (self->active_.has_value()) {
    const auto& m = self->active_->req.method;
    if (ascii_iequals(m, "HEAD")) {
      return 1;
    }
  }
  return 0;
}

int HttpClient::cb_on_body(llhttp_t* p, const char* at, size_t len) {
  auto* self = static_cast<HttpClient*>(p->data);
  const std::size_t cap = self->config_.max_response_body_bytes;
  if (len > cap || self->current_resp_.body.size() > cap - len) {
    self->body_too_large_ = true;
    return -1;
  }
  self->current_resp_.body.append(at, len);
  return 0;
}

int HttpClient::cb_on_message_complete(llhttp_t* p) {
  auto* self = static_cast<HttpClient*>(p->data);
  self->message_complete_ = true;
  return HPE_PAUSED;
}

}  // namespace abex::net
