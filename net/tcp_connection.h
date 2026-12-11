#pragma once

#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>

#include "common/buffer/byte_buffer.h"
#include "net/reactor.h"
#include "net/tls.h"

namespace abex::net {

/// Non-blocking TCP (or TLS-over-TCP) connection driven by `Reactor`.
///
/// Contracts & Invariants:
/// - Must always be managed via `std::shared_ptr<TcpConnection>` created through
///   `TcpConnection::create()`.
/// - Owns the connected socket `fd` and optional `TlsSession`; on `close()` or
///   destruction, unwatches `fd` from `Reactor`, releases `TlsSession`, and
///   closes `fd` in strict order (`unwatch` -> `TlsSession::reset` -> `::close`).
/// - Uses `abex::ByteBuffer` for both inbound read buffering and outbound
///   partial-write queuing, compacting automatically to avoid unbounded growth.
/// - Level-triggered write optimization: `kEventWrite` is armed only while
///   handshake requires write or `write_buf_` is non-empty, preventing busy
///   wakeups on idle writable sockets.
/// - For TLS connections, `on_connected` fires only after the TLS handshake
///   succeeds; `send()` calls made before handshake completion queue safely into
///   `write_buf_` and flush automatically upon handshake completion.
/// - Thread-safety: Core I/O state lives on the `Reactor` thread. `send()` and
///   `close()` safely marshal via `Reactor::post()` if invoked from another
///   thread.
class TcpConnection : public std::enable_shared_from_this<TcpConnection> {
 public:
  using ConnectedCallback =
      std::function<void(const std::shared_ptr<TcpConnection>&)>;
  using DataCallback = std::function<void(const std::shared_ptr<TcpConnection>&,
                                          abex::ByteBuffer& read_buf)>;
  using CloseCallback =
      std::function<void(const std::shared_ptr<TcpConnection>&, int err_no,
                         std::string_view reason)>;
  using WriteCompleteCallback =
      std::function<void(const std::shared_ptr<TcpConnection>&)>;

  /// Factory creating a `TcpConnection` taking ownership of `fd`.
  /// Precondition: `fd >= 0` is an already-connected non-blocking TCP socket.
  [[nodiscard]] static std::shared_ptr<TcpConnection> create(
      Reactor& reactor, int fd, std::optional<TlsSession> tls = std::nullopt);

  ~TcpConnection();

  TcpConnection(const TcpConnection&) = delete;
  TcpConnection& operator=(const TcpConnection&) = delete;
  TcpConnection(TcpConnection&&) = delete;
  TcpConnection& operator=(TcpConnection&&) = delete;

  /// Registers `fd` with the reactor and initiates TLS handshake (if enabled)
  /// or immediately signals `on_connected` (if plaintext).
  /// Must be called on the reactor thread (or before `Reactor::run()`).
  void start();

  /// Queues `data` for non-blocking transmission and flushes immediately if on
  /// the reactor thread and connected. Safe to call from any thread.
  void send(std::span<const std::byte> data);

  /// Convenience overload accepting a string payload. Safe from any thread.
  void send(std::string_view data);

  /// Closes the connection idempotently, releasing the fd and invoking
  /// `on_close` once. Safe to call from any thread or re-entrantly from
  /// callbacks.
  void close();

  void set_on_connected(ConnectedCallback cb) { on_connected_ = std::move(cb); }
  void set_on_data(DataCallback cb) { on_data_ = std::move(cb); }
  void set_on_close(CloseCallback cb) { on_close_ = std::move(cb); }
  void set_on_write_complete(WriteCompleteCallback cb) {
    on_write_complete_ = std::move(cb);
  }

  /// Internal lifecycle hook used by `TcpServer` / `TcpClient` so user
  /// `set_on_close()` callbacks do not clobber owner tracking.
  void set_owner_close_hook(CloseCallback cb) {
    owner_close_hook_ = std::move(cb);
  }

  [[nodiscard]] int fd() const noexcept { return fd_; }
  [[nodiscard]] bool is_open() const noexcept { return open_; }
  [[nodiscard]] bool is_connected() const noexcept { return connected_; }
  [[nodiscard]] bool is_tls() const noexcept { return tls_.has_value(); }
  [[nodiscard]] bool is_tls_handshake_done() const noexcept;

  [[nodiscard]] abex::ByteBuffer& read_buffer() noexcept { return read_buf_; }
  [[nodiscard]] std::size_t write_buffer_size() const noexcept {
    return write_buf_.readable();
  }

 private:
  TcpConnection(Reactor& reactor, int fd, std::optional<TlsSession> tls);

  void on_io_event(int fd, std::uint32_t events);
  void update_interest(std::uint32_t events);
  void drive_handshake();
  void handle_read();
  void flush_write();
  void close_internal(int err_no, std::string_view reason);

  Reactor& reactor_;
  int fd_ = -1;
  std::optional<TlsSession> tls_;

  abex::ByteBuffer read_buf_;
  abex::ByteBuffer write_buf_;

  std::uint32_t watched_events_ = kEventNone;
  bool started_ = false;
  bool open_ = true;
  bool connected_ = false;

  ConnectedCallback on_connected_;
  DataCallback on_data_;
  CloseCallback on_close_;
  WriteCompleteCallback on_write_complete_;
  CloseCallback owner_close_hook_;
};

}  // namespace abex::net
