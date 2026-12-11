#include "net/http_server.h"

#include <llhttp.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <future>
#include <utility>

namespace abex::net {

namespace {

std::string to_upper_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char c : s) {
    out.push_back(static_cast<char>(std::toupper(c)));
  }
  return out;
}

std::string serialize_http_response(const HttpResponse& resp, bool close_conn) {
  const std::string_view reason =
      resp.status_text.empty() ? default_http_status_text(resp.status_code)
                               : std::string_view(resp.status_text);

  std::string out;
  out.reserve(256 + resp.body.size());
  out.append("HTTP/1.1 ");
  out.append(std::to_string(resp.status_code));
  out.push_back(' ');
  out.append(reason);
  out.append("\r\n");

  const bool has_ct = find_header_ci(resp.headers, "Content-Type").has_value();
  const bool has_cl =
      find_header_ci(resp.headers, "Content-Length").has_value();
  const bool has_conn = find_header_ci(resp.headers, "Connection").has_value();

  if (!has_ct && !resp.content_type.empty()) {
    out.append("Content-Type: ");
    out.append(resp.content_type);
    out.append("\r\n");
  }
  for (const auto& h : resp.headers) {
    out.append(h.name);
    out.append(": ");
    out.append(h.value);
    out.append("\r\n");
  }
  if (!has_cl) {
    out.append("Content-Length: ");
    out.append(std::to_string(resp.body.size()));
    out.append("\r\n");
  }
  if (!has_conn) {
    out.append("Connection: ");
    out.append(close_conn ? "close" : "keep-alive");
    out.append("\r\n");
  }
  out.append("\r\n");
  out.append(resp.body);
  return out;
}

}  // namespace

class HttpServer::Session : public std::enable_shared_from_this<Session> {
 public:
  Session(HttpServer& server, Reactor& reactor,
          std::shared_ptr<TcpConnection> conn)
      : server_(server),
        reactor_(reactor),
        conn_(std::move(conn)),
        conn_fd_(conn_ ? conn_->fd() : -1) {
    llhttp_settings_init(&settings_);
    settings_.on_message_begin = &Session::cb_on_message_begin;
    settings_.on_url = &Session::cb_on_url;
    settings_.on_header_field = &Session::cb_on_header_field;
    settings_.on_header_value = &Session::cb_on_header_value;
    settings_.on_headers_complete = &Session::cb_on_headers_complete;
    settings_.on_body = &Session::cb_on_body;
    settings_.on_message_complete = &Session::cb_on_message_complete;

    llhttp_init(&parser_, HTTP_REQUEST, &settings_);
    parser_.data = this;
  }

  ~Session() { cancel_timers(); }

  void start() {
    std::weak_ptr<Session> weak = weak_from_this();
    conn_->set_on_data([weak](const std::shared_ptr<TcpConnection>&,
                              abex::ByteBuffer& buf) {
      if (auto self = weak.lock()) {
        self->on_data(buf);
      }
    });
    conn_->set_on_close([weak](const std::shared_ptr<TcpConnection>&, int,
                               std::string_view) {
      if (auto self = weak.lock()) {
        self->on_closed();
      }
    });
  }

  void send_error_and_close(int status_code, std::string_view msg) {
    if (closing_ || !conn_ || !conn_->is_open()) {
      return;
    }
    closing_ = true;
    cancel_timers();
    HttpResponse resp = HttpResponse::json(
        status_code, std::string(R"({"error":")") + std::string(msg) + "\"}");
    resp.force_close = true;
    conn_->send(serialize_http_response(resp, true));
    close_after_flush();
  }

  void close_now() {
    closing_ = true;
    cancel_timers();
    if (conn_) {
      conn_->close();
    }
  }

 private:
  void on_closed() {
    closing_ = true;
    cancel_timers();
    if (conn_fd_ >= 0) {
      server_.sessions_.erase(conn_fd_);
      conn_fd_ = -1;
    }
  }

  void arm_head_timer() {
    cancel_head_timer();
    if (server_.config_.head_timeout_ms <= 0 || closing_) {
      return;
    }
    std::weak_ptr<Session> weak = weak_from_this();
    const std::uint64_t seq = request_seq_;
    head_timer_id_ =
        reactor_.add_timer(server_.config_.head_timeout_ms, [weak, seq]() {
          auto self = weak.lock();
          if (!self || self->closing_ || self->headers_complete_ ||
              self->request_seq_ != seq) {
            return;
          }
          self->head_timer_id_ = 0;
          self->send_error_and_close(408, "Request Timeout");
        });
  }

  void cancel_head_timer() {
    if (head_timer_id_ != 0) {
      reactor_.cancel_timer(head_timer_id_);
      head_timer_id_ = 0;
    }
  }

  void cancel_timers() {
    cancel_head_timer();
    if (close_timer_id_ != 0) {
      reactor_.cancel_timer(close_timer_id_);
      close_timer_id_ = 0;
    }
  }

  void close_after_flush() {
    if (!conn_ || !conn_->is_open()) {
      return;
    }
    if (conn_->write_buffer_size() == 0) {
      conn_->close();
      return;
    }
    std::weak_ptr<Session> weak = weak_from_this();
    conn_->set_on_write_complete([weak](const std::shared_ptr<TcpConnection>& c) {
      if (auto self = weak.lock()) {
        self->cancel_timers();
      }
      c->close();
    });
    if (close_timer_id_ == 0) {
      close_timer_id_ = reactor_.add_timer(2000, [weak]() {
        if (auto self = weak.lock()) {
          self->close_timer_id_ = 0;
          if (self->conn_) {
            self->conn_->close();
          }
        }
      });
    }
  }

  void flush_current_header() {
    if (!cur_header_field_.empty() || cur_in_header_value_) {
      req_.headers.push_back(HttpHeader{
          .name = std::move(cur_header_field_),
          .value = std::move(cur_header_value_),
      });
      cur_header_field_.clear();
      cur_header_value_.clear();
      cur_in_header_value_ = false;
    }
  }

  void on_data(abex::ByteBuffer& buf) { drive_parser(buf); }

  void drive_parser(abex::ByteBuffer& buf) {
    while (!closing_ && !awaiting_response_ && buf.readable() > 0 &&
           conn_ && conn_->is_open()) {
      const char* data = reinterpret_cast<const char*>(buf.read_ptr());
      const std::size_t len = buf.readable();
      message_ready_ = false;
      error_status_ = 0;

      const llhttp_errno_t err = llhttp_execute(&parser_, data, len);

      if (err == HPE_PAUSED && message_ready_) {
        const char* pos = llhttp_get_error_pos(&parser_);
        const std::size_t consumed =
            (pos != nullptr && pos >= data && pos <= data + len)
                ? static_cast<std::size_t>(pos - data)
                : len;
        buf.consume(consumed);
        dispatch_completed_request();
        continue;
      }

      if (err == HPE_OK) {
        buf.consume(len);
        break;
      }

      buf.consume(len);
      const int status = (error_status_ != 0) ? error_status_ : 400;
      send_error_and_close(status, default_http_status_text(status));
      break;
    }
  }

  void dispatch_completed_request() {
    awaiting_response_ = true;
    const std::uint64_t seq = request_seq_;
    const bool keep_alive = req_.keep_alive;
    HttpRequest completed = std::move(req_);
    req_ = HttpRequest{};

    auto replied = std::make_shared<std::atomic<bool>>(false);
    std::weak_ptr<Session> weak_self = weak_from_this();
    std::weak_ptr<bool> weak_server = server_.alive_token_;

    HttpRespondFn respond_fn =
        [this, weak_self, weak_server, replied, seq,
         keep_alive](HttpResponse resp) {
          if (replied->exchange(true, std::memory_order_acq_rel)) {
            return;
          }
          if (weak_server.expired()) {
            return;
          }
          if (reactor_.is_running() && !reactor_.is_in_reactor_thread()) {
            reactor_.post([weak_self, weak_server, resp = std::move(resp), seq,
                           keep_alive]() mutable {
              if (weak_server.expired()) {
                return;
              }
              if (auto self = weak_self.lock()) {
                self->deliver_response(std::move(resp), seq, keep_alive);
              }
            });
            return;
          }
          if (auto self = weak_self.lock()) {
            self->deliver_response(std::move(resp), seq, keep_alive);
          }
        };

    server_.dispatch_request(std::move(completed), std::move(respond_fn));
  }

  void deliver_response(HttpResponse resp, std::uint64_t seq, bool keep_alive) {
    if (closing_ || !conn_ || !conn_->is_open() || seq != request_seq_) {
      return;
    }
    const bool close_conn =
        resp.force_close || !keep_alive || !server_.is_running();
    conn_->send(serialize_http_response(resp, close_conn));

    if (close_conn) {
      closing_ = true;
      cancel_timers();
      close_after_flush();
      return;
    }

    // Prepare parser for the next keep-alive request.
    ++request_seq_;
    head_bytes_ = 0;
    headers_complete_ = false;
    message_ready_ = false;
    awaiting_response_ = false;
    cur_header_field_.clear();
    cur_header_value_.clear();
    cur_in_header_value_ = false;
    llhttp_reset(&parser_);

    if (conn_->read_buffer().readable() > 0) {
      std::weak_ptr<Session> weak = weak_from_this();
      reactor_.defer([weak]() {
        if (auto self = weak.lock()) {
          if (!self->closing_ && self->conn_ && self->conn_->is_open()) {
            self->drive_parser(self->conn_->read_buffer());
          }
        }
      });
    }
  }

  bool add_head_bytes(std::size_t n) {
    head_bytes_ += n;
    if (head_bytes_ > server_.config_.max_head_bytes) {
      error_status_ = 431;
      return false;
    }
    return true;
  }

  static int cb_on_message_begin(llhttp_t* p) {
    auto* self = static_cast<Session*>(p->data);
    self->req_ = HttpRequest{};
    self->head_bytes_ = 0;
    self->headers_complete_ = false;
    self->message_ready_ = false;
    self->cur_header_field_.clear();
    self->cur_header_value_.clear();
    self->cur_in_header_value_ = false;
    self->arm_head_timer();
    return 0;
  }

  static int cb_on_url(llhttp_t* p, const char* at, size_t len) {
    auto* self = static_cast<Session*>(p->data);
    if (!self->add_head_bytes(len)) {
      return -1;
    }
    self->req_.target.append(at, len);
    return 0;
  }

  static int cb_on_header_field(llhttp_t* p, const char* at, size_t len) {
    auto* self = static_cast<Session*>(p->data);
    if (!self->add_head_bytes(len)) {
      return -1;
    }
    if (self->cur_in_header_value_) {
      self->flush_current_header();
    }
    self->cur_header_field_.append(at, len);
    return 0;
  }

  static int cb_on_header_value(llhttp_t* p, const char* at, size_t len) {
    auto* self = static_cast<Session*>(p->data);
    if (!self->add_head_bytes(len)) {
      return -1;
    }
    self->cur_in_header_value_ = true;
    self->cur_header_value_.append(at, len);
    return 0;
  }

  static int cb_on_headers_complete(llhttp_t* p) {
    auto* self = static_cast<Session*>(p->data);
    self->flush_current_header();
    self->headers_complete_ = true;
    self->cancel_head_timer();

    if ((p->flags & F_CONTENT_LENGTH) != 0 &&
        p->content_length > self->server_.config_.max_body_bytes) {
      self->error_status_ = 413;
      return -1;
    }

    if (const auto exp = find_header_ci(self->req_.headers, "Expect");
        exp.has_value() && ascii_iequals(*exp, "100-continue")) {
      if (self->conn_ && self->conn_->is_open()) {
        self->conn_->send("HTTP/1.1 100 Continue\r\n\r\n");
      }
    }
    return 0;
  }

  static int cb_on_body(llhttp_t* p, const char* at, size_t len) {
    auto* self = static_cast<Session*>(p->data);
    const std::size_t cap = self->server_.config_.max_body_bytes;
    if (len > cap || self->req_.body.size() > cap - len) {
      self->error_status_ = 413;
      return -1;
    }
    self->req_.body.append(at, len);
    return 0;
  }

  static int cb_on_message_complete(llhttp_t* p) {
    auto* self = static_cast<Session*>(p->data);
    self->req_.method =
        llhttp_method_name(static_cast<llhttp_method_t>(p->method));
    self->req_.http_major = p->http_major;
    self->req_.http_minor = p->http_minor;
    self->req_.keep_alive = (llhttp_should_keep_alive(p) != 0);
    split_target_and_query(self->req_.target, self->req_.path, self->req_.query,
                           self->req_.query_params);
    self->message_ready_ = true;
    return HPE_PAUSED;
  }

  HttpServer& server_;
  Reactor& reactor_;
  std::shared_ptr<TcpConnection> conn_;
  int conn_fd_ = -1;

  llhttp_t parser_{};
  llhttp_settings_t settings_{};

  HttpRequest req_;
  std::string cur_header_field_;
  std::string cur_header_value_;
  bool cur_in_header_value_ = false;
  std::size_t head_bytes_ = 0;
  bool headers_complete_ = false;
  bool message_ready_ = false;
  bool awaiting_response_ = false;
  bool closing_ = false;
  int error_status_ = 0;
  std::uint64_t request_seq_ = 1;

  Reactor::TimerId head_timer_id_ = 0;
  Reactor::TimerId close_timer_id_ = 0;
};

HttpServer::HttpServer(Reactor& reactor, HttpServerConfig config)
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

HttpServer::~HttpServer() { stop_impl(true); }

void HttpServer::route(std::string method, std::string path,
                       HttpRequestHandler handler) {
  std::string upper = to_upper_ascii(method);
  const std::string key = upper + " " + path;
  routes_.insert_or_assign(key, std::move(handler));
  auto& methods = path_methods_[path];
  if (std::find(methods.begin(), methods.end(), upper) == methods.end()) {
    methods.push_back(std::move(upper));
  }
}

void HttpServer::get(std::string path, HttpRequestHandler handler) {
  route("GET", std::move(path), std::move(handler));
}

void HttpServer::post(std::string path, HttpRequestHandler handler) {
  route("POST", std::move(path), std::move(handler));
}

void HttpServer::set_fallback_handler(HttpRequestHandler handler) {
  fallback_handler_ = std::move(handler);
}

bool HttpServer::start(std::string* err) { return tcp_server_.start(err); }

void HttpServer::stop() { stop_impl(false); }

void HttpServer::stop_impl(bool destroying) {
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

void HttpServer::stop_on_reactor(bool destroying) {
  std::vector<std::shared_ptr<Session>> to_close;
  to_close.reserve(sessions_.size());
  for (auto& [fd, sess] : sessions_) {
    to_close.push_back(std::move(sess));
  }
  sessions_.clear();
  for (auto& sess : to_close) {
    if (sess) {
      sess->close_now();
    }
  }
  tcp_server_.stop();
  if (destroying) {
    alive_token_.reset();
  }
}

void HttpServer::on_accept(std::shared_ptr<TcpConnection> conn) {
  if (!conn) {
    return;
  }
  if (sessions_.size() >= config_.max_conns) {
    rejected_over_max_conns_.fetch_add(1, std::memory_order_relaxed);
    std::weak_ptr<bool> weak_alive = alive_token_;
    conn->set_on_connected(
        [this, weak_alive](const std::shared_ptr<TcpConnection>& c) {
          auto guard = weak_alive.lock();
          if (!guard) {
            return;
          }
          HttpResponse resp = HttpResponse::json(
              503, R"({"error":"Service Unavailable: max_conns exceeded"})");
          resp.force_close = true;
          c->send(serialize_http_response(resp, true));
          if (c->write_buffer_size() == 0) {
            c->close();
          } else {
            c->set_on_write_complete(
                [](const std::shared_ptr<TcpConnection>& wc) { wc->close(); });
            std::weak_ptr<TcpConnection> weak_c = c;
            reactor_.add_timer(1000, [weak_c]() {
              if (auto sc = weak_c.lock()) {
                sc->close();
              }
            });
          }
        });
    return;
  }

  auto session = std::make_shared<Session>(*this, reactor_, conn);
  sessions_.emplace(conn->fd(), session);
  session->start();
}

void HttpServer::dispatch_request(HttpRequest req, HttpRespondFn respond) {
  const std::string key = req.method + " " + req.path;
  if (auto it = routes_.find(key); it != routes_.end() && it->second) {
    it->second(std::move(req), std::move(respond));
    return;
  }

  if (fallback_handler_) {
    fallback_handler_(std::move(req), std::move(respond));
    return;
  }

  if (auto pm_it = path_methods_.find(req.path);
      pm_it != path_methods_.end() && !pm_it->second.empty()) {
    std::string allow;
    for (std::size_t i = 0; i < pm_it->second.size(); ++i) {
      if (i > 0) {
        allow.append(", ");
      }
      allow.append(pm_it->second[i]);
    }
    HttpResponse resp =
        HttpResponse::json(405, R"({"error":"Method Not Allowed"})");
    resp.headers.push_back(HttpHeader{"Allow", std::move(allow)});
    respond(std::move(resp));
    return;
  }

  respond(HttpResponse::json(404, R"({"error":"Not Found"})"));
}

}  // namespace abex::net
