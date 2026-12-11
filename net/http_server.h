#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "common/containers/hash_map.h"
#include "net/http_types.h"
#include "net/reactor.h"
#include "net/tcp_server.h"
#include "net/tls.h"

namespace abex::net {

/// Parsed inbound HTTP/1.1 request passed to `HttpServer` route handlers.
///
/// Contracts & Invariants:
/// - Both `GET` and `POST` (as well as other HTTP methods) preserve their
///   parsed message body in `body`, allowing REST endpoints such as `GET` with
///   JSON bodies to inspect `body`.
/// - `path` contains the request path without `?query`; `query` holds the raw
///   query substring; `query_params` holds percent-decoded key-value pairs.
struct HttpRequest {
  std::string method;
  std::string target;
  std::string path;
  std::string query;
  std::vector<std::pair<std::string, std::string>> query_params;
  std::vector<HttpHeader> headers;
  std::string body;
  int http_major = 1;
  int http_minor = 1;
  bool keep_alive = true;

  /// Returns the first header value matching `name` (case-insensitive).
  [[nodiscard]] std::optional<std::string_view> header(
      std::string_view name) const noexcept {
    return find_header_ci(headers, name);
  }

  /// Returns the first decoded query parameter value for `key`.
  [[nodiscard]] std::optional<std::string_view> query_param(
      std::string_view key) const noexcept {
    for (const auto& [k, v] : query_params) {
      if (k == key) {
        return std::string_view(v);
      }
    }
    return std::nullopt;
  }
};

/// Outbound HTTP/1.1 response returned via `HttpRespondFn`.
struct HttpResponse {
  int status_code = 200;
  std::string status_text;
  std::string content_type = "application/json";
  std::vector<HttpHeader> headers;
  std::string body;
  bool force_close = false;

  [[nodiscard]] static HttpResponse json(int status, std::string json_body) {
    HttpResponse r;
    r.status_code = status;
    r.content_type = "application/json";
    r.body = std::move(json_body);
    return r;
  }

  [[nodiscard]] static HttpResponse text(int status, std::string text_body) {
    HttpResponse r;
    r.status_code = status;
    r.content_type = "text/plain; charset=utf-8";
    r.body = std::move(text_body);
    return r;
  }
};

/// Configuration for `HttpServer`.
struct HttpServerConfig {
  std::string bind_host = "127.0.0.1";
  std::uint16_t port = 0;  // 0 requests an ephemeral OS-assigned port
  int backlog = 128;
  bool reuse_addr = true;
  bool tcp_nodelay = true;
  std::optional<TlsContext> tls_ctx;
  std::size_t max_head_bytes = 32 * 1024;    // 32 KiB -> 431
  std::size_t max_body_bytes = 1024 * 1024;  // 1 MiB -> 413
  std::int64_t head_timeout_ms = 5000;       // 0 disables header timeout -> 408
  std::size_t max_conns = 1024;              // Over limit -> 503
};

/// Thread-safe, at-most-once response continuation passed to handlers.
///
/// Contracts:
/// - May be invoked synchronously inside the handler on the reactor thread OR
///   marshaled to any worker/Core thread and invoked asynchronously later.
/// - Safe to call multiple times: only the first invocation transmits a
///   response; subsequent invocations are no-ops.
/// - Safe to invoke after the client disconnects or the server stops (no-op).
using HttpRespondFn = std::function<void(HttpResponse)>;

/// Route handler signature. Must eventually invoke `respond(HttpResponse)`.
using HttpRequestHandler = std::function<void(HttpRequest, HttpRespondFn)>;

/// Non-blocking `llhttp`-based HTTP/1.1 server running on `Reactor`/`TcpServer`.
///
/// Contracts & Invariants:
/// - Parses full `GET`, `POST`, and arbitrary HTTP/1.1 request bodies via
///   `llhttp` (`Content-Length` and `Transfer-Encoding: chunked`).
/// - Enforces `max_head_bytes` (`431`), `max_body_bytes` (`413`),
///   `head_timeout_ms` (`408`), and `max_conns` (`503`).
/// - Routes by `(method, path)`: returns `405 Method Not Allowed` (with `Allow`
///   header) when `path` is registered for other methods, and `404 Not Found`
///   when `path` is unknown (unless a fallback handler is installed).
/// - Supports HTTP/1.1 keep-alive and `Connection: close`, pausing request
///   parsing cleanly while an async response is in flight so pipelined requests
///   never interleave out of order.
/// - Thread-safety: Route registration must occur before `start()` (or on the
///   reactor thread). `HttpRespondFn` is safe to invoke from any thread.
class HttpServer {
 public:
  HttpServer(Reactor& reactor, HttpServerConfig config);
  ~HttpServer();

  HttpServer(const HttpServer&) = delete;
  HttpServer& operator=(const HttpServer&) = delete;
  HttpServer(HttpServer&&) = delete;
  HttpServer& operator=(HttpServer&&) = delete;

  /// Registers a handler for `(method, path)`. `method` is normalized uppercase.
  void route(std::string method, std::string path, HttpRequestHandler handler);

  /// Convenience helpers for `GET` and `POST`.
  void get(std::string path, HttpRequestHandler handler);
  void post(std::string path, HttpRequestHandler handler);

  /// Optional catch-all handler invoked when no `(method, path)` route matches.
  void set_fallback_handler(HttpRequestHandler handler);

  /// Starts listening and accepting HTTP connections.
  bool start(std::string* err = nullptr);

  /// Stops accepting connections and closes all active HTTP sessions.
  void stop();

  [[nodiscard]] bool is_running() const noexcept { return tcp_server_.is_running(); }
  [[nodiscard]] std::uint16_t port() const noexcept { return tcp_server_.port(); }
  [[nodiscard]] std::size_t active_connection_count() const noexcept {
    return tcp_server_.active_connection_count();
  }
  [[nodiscard]] std::size_t rejected_over_max_conns() const noexcept {
    return rejected_over_max_conns_.load(std::memory_order_acquire);
  }

 private:
  class Session;

  void stop_impl(bool destroying);
  void stop_on_reactor(bool destroying);
  void on_accept(std::shared_ptr<TcpConnection> conn);
  void dispatch_request(HttpRequest req, HttpRespondFn respond);

  Reactor& reactor_;
  HttpServerConfig config_;
  TcpServer tcp_server_;

  abex::HashMap<std::string, HttpRequestHandler> routes_;  // key: "METHOD path"
  abex::HashMap<std::string, std::vector<std::string>> path_methods_;
  HttpRequestHandler fallback_handler_;

  abex::HashMap<int, std::shared_ptr<Session>> sessions_;
  std::atomic<std::size_t> rejected_over_max_conns_{0};
  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::net
