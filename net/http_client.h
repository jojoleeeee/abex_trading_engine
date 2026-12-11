#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <llhttp.h>

#include "net/http_types.h"
#include "net/reactor.h"
#include "net/tcp_client.h"
#include "net/tls.h"

namespace abex::net {

/// Configuration for `HttpClient`.
struct HttpClientConfig {
  /// Base URL such as `"https://test.deribit.com"` or `"http://127.0.0.1:8080"`.
  /// Must be a valid `http://` or `https://` URL.
  std::string base_url;
  /// Optional explicit TLS context (if omitted for `https://`, a default
  /// client `TlsContext` using system CAs is constructed lazily).
  std::optional<TlsContext> tls_ctx;
  std::string tls_server_name;  // Optional SNI override (defaults to URL host)
  std::int64_t connect_timeout_ms = 10000;
  std::int64_t default_request_timeout_ms = 10000;
  std::size_t max_response_body_bytes = 16 * 1024 * 1024;  // 16 MiB
  bool keep_alive = true;
};

/// Outbound HTTP/1.1 request passed to `HttpClient::request()`.
struct HttpClientRequest {
  std::string method = "GET";
  std::string path = "/";  // Path + optional query (e.g. "/api/v2/public/get_time")
  std::vector<HttpHeader> headers;
  std::string body;
  std::int64_t timeout_ms = 0;  // <= 0 uses `HttpClientConfig::default_request_timeout_ms`
};

/// Completed or failed HTTP/1.1 client response.
struct HttpClientResponse {
  bool ok = false;
  bool timed_out = false;
  int status_code = 0;
  std::string status_text;
  std::vector<HttpHeader> headers;
  std::string body;
  std::string error;

  [[nodiscard]] std::optional<std::string_view> header(
      std::string_view name) const noexcept {
    return find_header_ci(headers, name);
  }
};

using HttpResponseCallback = std::function<void(HttpClientResponse)>;

/// Non-blocking `llhttp` + `TcpClient` HTTP/HTTPS client.
///
/// Contracts & Invariants:
/// - Supports `http://` and `https://` (TLS), `Content-Length`,
///   `Transfer-Encoding: chunked`, and EOF-terminated HTTP/1.1 responses.
/// - Requests are serialized in FIFO order over a persistent keep-alive
///   `TcpClient` connection (reconnecting automatically if the server closed
///   an earlier keep-alive socket).
/// - Each request enforces its per-request timeout (`timeout_ms` or
///   `default_request_timeout_ms`), invoking the callback once with
///   `timed_out = true` and resetting the connection if an in-flight response
///   stalls.
/// - Thread-safety: Driven on `Reactor`'s thread. `request()`, `get()`,
///   `post()`, and `close()` safely marshal via `Reactor::post()` when invoked
///   from another thread. Callbacks always execute on `Reactor`'s thread.
class HttpClient {
 public:
  HttpClient(Reactor& reactor, HttpClientConfig config);
  ~HttpClient();

  HttpClient(const HttpClient&) = delete;
  HttpClient& operator=(const HttpClient&) = delete;
  HttpClient(HttpClient&&) = delete;
  HttpClient& operator=(HttpClient&&) = delete;

  /// Enqueues an HTTP request. Callback is guaranteed to fire at most once
  /// (unless `HttpClient` is destroyed while requests are still pending).
  void request(HttpClientRequest req, HttpResponseCallback cb);

  /// Convenience `GET` helpers.
  void get(std::string path, std::vector<HttpHeader> headers,
           HttpResponseCallback cb);
  void get(std::string path, HttpResponseCallback cb);

  /// Convenience `POST` helpers.
  void post(std::string path, std::vector<HttpHeader> headers, std::string body,
            HttpResponseCallback cb);
  void post(std::string path, std::string body, HttpResponseCallback cb);

  /// Closes any active connection and fails all pending/in-flight requests.
  void close();

  [[nodiscard]] bool is_connected() const noexcept {
    return tcp_client_ && tcp_client_->is_connected();
  }
  [[nodiscard]] std::size_t pending_request_count() const noexcept {
    return queue_.size() + (active_.has_value() ? 1u : 0u);
  }

 private:
  struct PendingRequest {
    std::uint64_t id = 0;
    HttpClientRequest req;
    HttpResponseCallback cb;
    Reactor::TimerId timer_id = 0;
  };

  void enqueue_on_reactor(HttpClientRequest req, HttpResponseCallback cb);
  void teardown_on_reactor();
  void pump_next();
  void send_active_request();
  void finish_active(HttpClientResponse resp, bool reset_conn);
  void on_request_timeout(std::uint64_t req_id);
  void on_tcp_connected();
  void on_tcp_data(abex::ByteBuffer& buf);
  void on_tcp_disconnected(int err_no, std::string_view reason);
  void init_parser();
  void reset_parser_state();
  void cancel_all_pending(std::string_view reason);

  static int cb_on_message_begin(llhttp_t* p);
  static int cb_on_status(llhttp_t* p, const char* at, size_t len);
  static int cb_on_header_field(llhttp_t* p, const char* at, size_t len);
  static int cb_on_header_value(llhttp_t* p, const char* at, size_t len);
  static int cb_on_headers_complete(llhttp_t* p);
  static int cb_on_body(llhttp_t* p, const char* at, size_t len);
  static int cb_on_message_complete(llhttp_t* p);

  Reactor& reactor_;
  HttpClientConfig config_;
  std::string base_host_;
  std::uint16_t base_port_ = 0;
  std::string base_prefix_;
  bool use_tls_ = false;
  std::string config_error_;

  std::unique_ptr<TcpClient> tcp_client_;
  std::deque<PendingRequest> queue_;
  std::optional<PendingRequest> active_;
  std::uint64_t next_req_id_ = 1;

  llhttp_t parser_{};
  llhttp_settings_t settings_{};
  HttpClientResponse current_resp_;
  std::string cur_header_field_;
  std::string cur_header_value_;
  bool cur_in_header_value_ = false;
  bool headers_complete_ = false;
  bool message_complete_ = false;
  bool response_should_close_ = false;
  bool body_too_large_ = false;

  std::shared_ptr<bool> alive_token_ = std::make_shared<bool>(true);
};

}  // namespace abex::net
