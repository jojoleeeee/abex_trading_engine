#pragma once

#include <cstddef>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

struct ssl_ctx_st;
struct ssl_st;

namespace abex::net {

/// Configuration for a client-side `TlsContext`.
struct TlsClientConfig {
  bool verify_peer = true;
  bool use_default_ca = true;
  std::string ca_file;  // Optional PEM CA file path
  std::string ca_dir;   // Optional CA directory path
  std::string ca_pem;   // Optional in-memory PEM CA certificate(s)
};

/// Configuration for a server-side `TlsContext`.
struct TlsServerConfig {
  std::string cert_file;  // PEM certificate chain file path
  std::string key_file;   // PEM private key file path
  std::string cert_pem;   // Optional in-memory PEM certificate(s)
  std::string key_pem;    // Optional in-memory PEM private key
  bool verify_client = false;
};

/// Result of a non-blocking `TlsSession` operation.
enum class TlsIoStatus {
  kOk,         // Handshake finished or >0 bytes transferred
  kWantRead,   // Socket must become readable before retrying
  kWantWrite,  // Socket must become writable before retrying
  kClosed,     // Clean TLS close_notify / EOF
  kError,      // Fatal TLS or I/O failure (see `last_error()`)
};

/// Shared, reference-counted OpenSSL `SSL_CTX` wrapper for client or server TLS.
///
/// Contracts & Invariants:
/// - Enforces TLS 1.2+ (`TLS1_2_VERSION`) and configures
///   `SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER` so
///   compacting `abex::ByteBuffer` writes are safe across `SSL_ERROR_WANT_WRITE`.
/// - Copyable and movable; internal `SSL_CTX` is reference-counted via
///   `std::shared_ptr` so created `TlsSession` instances outlive `TlsContext`
///   copies safely.
/// - Thread-safety: Once constructed, creating `TlsSession` objects from a
///   const `TlsContext` is safe across threads.
class TlsContext {
 public:
  enum class Mode { kClient, kServer };

  TlsContext() noexcept = default;

  /// Creates a client TLS context configured with CA verification options.
  /// Returns `std::nullopt` and populates `err` if initialization fails.
  [[nodiscard]] static std::optional<TlsContext> create_client(
      const TlsClientConfig& cfg, std::string* err = nullptr);

  /// Creates a server TLS context from PEM file paths or in-memory PEM strings
  /// and verifies that the private key matches the certificate.
  /// Returns `std::nullopt` and populates `err` if loading or verification fails.
  [[nodiscard]] static std::optional<TlsContext> create_server(
      const TlsServerConfig& cfg, std::string* err = nullptr);

  [[nodiscard]] bool is_valid() const noexcept { return ctx_ != nullptr; }
  explicit operator bool() const noexcept { return is_valid(); }

  [[nodiscard]] Mode mode() const noexcept { return mode_; }
  [[nodiscard]] ssl_ctx_st* raw() const noexcept { return ctx_.get(); }

 private:
  friend class TlsSession;

  TlsContext(std::shared_ptr<ssl_ctx_st> ctx, Mode mode) noexcept
      : ctx_(std::move(ctx)), mode_(mode) {}

  std::shared_ptr<ssl_ctx_st> ctx_;
  Mode mode_ = Mode::kClient;
};

/// Non-blocking per-connection OpenSSL `SSL` session.
///
/// Contracts & Invariants:
/// - Does NOT own the underlying socket `fd` (`SSL_set_fd` uses `BIO_NOCLOSE`).
///   Callers must destroy `TlsSession` before closing `fd`.
/// - In client mode, when `server_hostname` is non-empty:
///   - IPv4/IPv6 literals configure `X509_VERIFY_PARAM_set1_ip_asc` for IP SAN
///     verification (without setting SNI, per RFC 6066).
///   - DNS hostnames configure both SNI (`SSL_set_tlsext_host_name`) and
///     hostname verification (`SSL_set1_host`).
/// - Because OpenSSL buffers entire decrypted TLS records internally, callers
///   using a level-triggered `Poller` MUST drain `read()` in a loop while
///   `has_pending()` is `true` even if the socket fd is no longer readable.
/// - Move-only; single-threaded (owned by a single `Reactor` / `TcpConnection`).
class TlsSession {
 public:
  TlsSession() noexcept = default;
  ~TlsSession();

  TlsSession(const TlsSession&) = delete;
  TlsSession& operator=(const TlsSession&) = delete;
  TlsSession(TlsSession&& other) noexcept;
  TlsSession& operator=(TlsSession&& other) noexcept;

  /// Creates a `TlsSession` bound to a non-blocking socket `fd`.
  /// In client mode, `server_hostname` enables SNI and certificate hostname/IP
  /// verification when `verify_peer` is enabled on `ctx`.
  /// Returns `std::nullopt` and populates `err` on invalid state/OpenSSL failure.
  [[nodiscard]] static std::optional<TlsSession> create(
      const TlsContext& ctx, int fd, std::string_view server_hostname = {},
      std::string* err = nullptr);

  /// Drives the TLS handshake (`SSL_do_handshake`).
  /// Returns `kOk` once the handshake is complete, `kWantRead`/`kWantWrite`
  /// when socket readiness is needed, or `kClosed`/`kError` on failure.
  [[nodiscard]] TlsIoStatus handshake();

  /// Returns `true` iff the TLS handshake has completed.
  [[nodiscard]] bool is_handshake_done() const noexcept;

  /// Reads up to `out.size()` decrypted plaintext bytes into `out`.
  /// Sets `bytes_read` on `kOk` (0 on non-`kOk` statuses).
  [[nodiscard]] TlsIoStatus read(std::span<std::byte> out,
                                 std::size_t& bytes_read);

  /// Writes up to `data.size()` plaintext bytes over TLS.
  /// Partial writes may return `kOk` with `bytes_written < data.size()`.
  [[nodiscard]] TlsIoStatus write(std::span<const std::byte> data,
                                  std::size_t& bytes_written);

  /// Sends TLS `close_notify` (`SSL_shutdown`).
  [[nodiscard]] TlsIoStatus shutdown();

  /// Returns `true` if OpenSSL holds buffered decrypted bytes ready to be read
  /// without further socket I/O (`SSL_pending() > 0`).
  [[nodiscard]] bool has_pending() const noexcept;

  /// Returns OpenSSL's `X509_V_OK` (0) or verification error code.
  [[nodiscard]] long verify_result() const noexcept;

  /// Returns a human-readable description of the most recent TLS error.
  [[nodiscard]] const std::string& last_error() const noexcept {
    return last_error_;
  }

  [[nodiscard]] bool is_valid() const noexcept { return ssl_ != nullptr; }

 private:
  struct SslDeleter {
    void operator()(ssl_st* s) const noexcept;
  };

  TlsSession(std::shared_ptr<ssl_ctx_st> ctx_ref,
             std::unique_ptr<ssl_st, SslDeleter> ssl) noexcept;

  void capture_openssl_error(std::string_view prefix);

  std::shared_ptr<ssl_ctx_st> ctx_ref_;
  std::unique_ptr<ssl_st, SslDeleter> ssl_;
  std::string last_error_;
};

}  // namespace abex::net
