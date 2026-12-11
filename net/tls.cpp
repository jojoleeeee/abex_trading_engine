#include "net/tls.h"

#include <arpa/inet.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#include <cerrno>
#include <cstring>
#include <limits>
#include <utility>

namespace abex::net {

namespace {

std::string drain_openssl_errors(std::string_view prefix) {
  std::string details;
  unsigned long code = 0;
  while ((code = ERR_get_error()) != 0) {
    char buf[256]{};
    ERR_error_string_n(code, buf, sizeof(buf));
    if (!details.empty()) {
      details += "; ";
    }
    details += buf;
  }
  if (prefix.empty()) {
    return details;
  }
  if (details.empty()) {
    return std::string(prefix);
  }
  return std::string(prefix) + ": " + details;
}

void set_error(std::string* err, std::string msg) {
  if (err != nullptr) {
    *err = std::move(msg);
  }
}

bool is_ip_literal(const std::string& host) noexcept {
  struct in_addr v4 {};
  struct in6_addr v6 {};
  return ::inet_pton(AF_INET, host.c_str(), &v4) == 1 ||
         ::inet_pton(AF_INET6, host.c_str(), &v6) == 1;
}

struct BioDeleter {
  void operator()(BIO* b) const noexcept { BIO_free(b); }
};
struct X509Deleter {
  void operator()(X509* x) const noexcept { X509_free(x); }
};
struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};

bool load_ca_pem_into_store(SSL_CTX* ctx, const std::string& pem,
                            std::string* err) {
  if (pem.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    set_error(err, "TlsContext: ca_pem exceeds BIO size limit");
    return false;
  }
  std::unique_ptr<BIO, BioDeleter> bio(
      BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio) {
    set_error(err, drain_openssl_errors("BIO_new_mem_buf(ca_pem)"));
    return false;
  }

  X509_STORE* store = SSL_CTX_get_cert_store(ctx);
  if (!store) {
    set_error(err, "TlsContext: missing X509_STORE");
    return false;
  }

  int loaded = 0;
  ERR_clear_error();
  for (;;) {
    std::unique_ptr<X509, X509Deleter> cert(
        PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
    if (!cert) {
      break;
    }
    if (X509_STORE_add_cert(store, cert.get()) != 1) {
      set_error(err, drain_openssl_errors("X509_STORE_add_cert"));
      return false;
    }
    ++loaded;
  }
  ERR_clear_error();

  if (loaded == 0) {
    set_error(err, "TlsContext: no X509 certificates found in ca_pem");
    return false;
  }
  return true;
}

bool load_server_pem_cert_and_key(SSL_CTX* ctx, const std::string& cert_pem,
                                  const std::string& key_pem,
                                  std::string* err) {
  if (cert_pem.size() >
          static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
      key_pem.size() >
          static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    set_error(err, "TlsContext: PEM payload exceeds BIO size limit");
    return false;
  }

  std::unique_ptr<BIO, BioDeleter> cert_bio(
      BIO_new_mem_buf(cert_pem.data(), static_cast<int>(cert_pem.size())));
  if (!cert_bio) {
    set_error(err, drain_openssl_errors("BIO_new_mem_buf(cert_pem)"));
    return false;
  }

  ERR_clear_error();
  std::unique_ptr<X509, X509Deleter> leaf(
      PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr));
  if (!leaf) {
    set_error(err, drain_openssl_errors("PEM_read_bio_X509(leaf)"));
    return false;
  }
  if (SSL_CTX_use_certificate(ctx, leaf.get()) != 1) {
    set_error(err, drain_openssl_errors("SSL_CTX_use_certificate"));
    return false;
  }

  for (;;) {
    X509* chain_cert =
        PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr);
    if (!chain_cert) {
      break;
    }
    if (SSL_CTX_add_extra_chain_cert(ctx, chain_cert) != 1) {
      X509_free(chain_cert);
      set_error(err, drain_openssl_errors("SSL_CTX_add_extra_chain_cert"));
      return false;
    }
  }
  ERR_clear_error();

  std::unique_ptr<BIO, BioDeleter> key_bio(
      BIO_new_mem_buf(key_pem.data(), static_cast<int>(key_pem.size())));
  if (!key_bio) {
    set_error(err, drain_openssl_errors("BIO_new_mem_buf(key_pem)"));
    return false;
  }
  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
      PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr));
  if (!pkey) {
    set_error(err, drain_openssl_errors("PEM_read_bio_PrivateKey"));
    return false;
  }
  if (SSL_CTX_use_PrivateKey(ctx, pkey.get()) != 1) {
    set_error(err, drain_openssl_errors("SSL_CTX_use_PrivateKey"));
    return false;
  }
  return true;
}

void configure_common_ctx(SSL_CTX* ctx) noexcept {
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
  SSL_CTX_set_mode(
      ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
}

}  // namespace

std::optional<TlsContext> TlsContext::create_client(const TlsClientConfig& cfg,
                                                    std::string* err) {
  ERR_clear_error();
  std::shared_ptr<SSL_CTX> ctx(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
  if (!ctx) {
    set_error(err, drain_openssl_errors("SSL_CTX_new(client)"));
    return std::nullopt;
  }

  configure_common_ctx(ctx.get());

  if (cfg.verify_peer) {
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
    if (cfg.use_default_ca && SSL_CTX_set_default_verify_paths(ctx.get()) != 1) {
      set_error(err, drain_openssl_errors("SSL_CTX_set_default_verify_paths"));
      return std::nullopt;
    }
    if (!cfg.ca_file.empty() || !cfg.ca_dir.empty()) {
      const char* file = cfg.ca_file.empty() ? nullptr : cfg.ca_file.c_str();
      const char* dir = cfg.ca_dir.empty() ? nullptr : cfg.ca_dir.c_str();
      if (SSL_CTX_load_verify_locations(ctx.get(), file, dir) != 1) {
        set_error(err, drain_openssl_errors("SSL_CTX_load_verify_locations"));
        return std::nullopt;
      }
    }
    if (!cfg.ca_pem.empty() &&
        !load_ca_pem_into_store(ctx.get(), cfg.ca_pem, err)) {
      return std::nullopt;
    }
  } else {
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_NONE, nullptr);
  }

  return TlsContext(std::move(ctx), Mode::kClient);
}

std::optional<TlsContext> TlsContext::create_server(const TlsServerConfig& cfg,
                                                    std::string* err) {
  ERR_clear_error();
  std::shared_ptr<SSL_CTX> ctx(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
  if (!ctx) {
    set_error(err, drain_openssl_errors("SSL_CTX_new(server)"));
    return std::nullopt;
  }

  configure_common_ctx(ctx.get());

  if (!cfg.cert_pem.empty() && !cfg.key_pem.empty()) {
    if (!load_server_pem_cert_and_key(ctx.get(), cfg.cert_pem, cfg.key_pem,
                                      err)) {
      return std::nullopt;
    }
  } else if (!cfg.cert_file.empty() && !cfg.key_file.empty()) {
    if (SSL_CTX_use_certificate_chain_file(ctx.get(), cfg.cert_file.c_str()) !=
        1) {
      set_error(err,
                drain_openssl_errors("SSL_CTX_use_certificate_chain_file"));
      return std::nullopt;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx.get(), cfg.key_file.c_str(),
                                    SSL_FILETYPE_PEM) != 1) {
      set_error(err, drain_openssl_errors("SSL_CTX_use_PrivateKey_file"));
      return std::nullopt;
    }
  } else {
    set_error(
        err,
        "TlsContext::create_server: cert/key files or PEM strings required");
    return std::nullopt;
  }

  if (SSL_CTX_check_private_key(ctx.get()) != 1) {
    set_error(err, drain_openssl_errors("SSL_CTX_check_private_key"));
    return std::nullopt;
  }

  SSL_CTX_set_verify(
      ctx.get(),
      cfg.verify_client ? (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT)
                        : SSL_VERIFY_NONE,
      nullptr);

  return TlsContext(std::move(ctx), Mode::kServer);
}

void TlsSession::SslDeleter::operator()(ssl_st* s) const noexcept {
  SSL_free(s);
}

TlsSession::TlsSession(std::shared_ptr<ssl_ctx_st> ctx_ref,
                       std::unique_ptr<ssl_st, SslDeleter> ssl) noexcept
    : ctx_ref_(std::move(ctx_ref)), ssl_(std::move(ssl)) {}

TlsSession::~TlsSession() = default;
TlsSession::TlsSession(TlsSession&& other) noexcept = default;
TlsSession& TlsSession::operator=(TlsSession&& other) noexcept = default;

std::optional<TlsSession> TlsSession::create(const TlsContext& ctx, int fd,
                                             std::string_view server_hostname,
                                             std::string* err) {
  if (!ctx.is_valid() || fd < 0) {
    set_error(err, "TlsSession::create: invalid TlsContext or fd");
    return std::nullopt;
  }

  ERR_clear_error();
  std::unique_ptr<ssl_st, SslDeleter> ssl(SSL_new(ctx.ctx_.get()));
  if (!ssl) {
    set_error(err, drain_openssl_errors("SSL_new"));
    return std::nullopt;
  }

  if (SSL_set_fd(ssl.get(), fd) != 1) {
    set_error(err, drain_openssl_errors("SSL_set_fd"));
    return std::nullopt;
  }

  if (ctx.mode() == TlsContext::Mode::kClient) {
    SSL_set_connect_state(ssl.get());
    if (!server_hostname.empty()) {
      std::string host(server_hostname);
      SSL_set_hostflags(ssl.get(), X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
      if (is_ip_literal(host)) {
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl.get()),
                                          host.c_str()) != 1) {
          set_error(err,
                    drain_openssl_errors("X509_VERIFY_PARAM_set1_ip_asc"));
          return std::nullopt;
        }
      } else {
        if (SSL_set_tlsext_host_name(ssl.get(), host.c_str()) != 1) {
          set_error(err, drain_openssl_errors("SSL_set_tlsext_host_name"));
          return std::nullopt;
        }
        if (SSL_set1_host(ssl.get(), host.c_str()) != 1) {
          set_error(err, drain_openssl_errors("SSL_set1_host"));
          return std::nullopt;
        }
      }
    }
  } else {
    SSL_set_accept_state(ssl.get());
  }

  return TlsSession(ctx.ctx_, std::move(ssl));
}

TlsIoStatus TlsSession::handshake() {
  if (!ssl_) {
    last_error_ = "TlsSession::handshake: uninitialized session";
    return TlsIoStatus::kError;
  }
  ERR_clear_error();
  const int rc = SSL_do_handshake(ssl_.get());
  if (rc == 1) {
    last_error_.clear();
    return TlsIoStatus::kOk;
  }
  const int ssl_err = SSL_get_error(ssl_.get(), rc);
  switch (ssl_err) {
    case SSL_ERROR_WANT_READ:
      return TlsIoStatus::kWantRead;
    case SSL_ERROR_WANT_WRITE:
      return TlsIoStatus::kWantWrite;
    case SSL_ERROR_ZERO_RETURN:
      return TlsIoStatus::kClosed;
    default:
      capture_openssl_error("SSL_do_handshake");
      return TlsIoStatus::kError;
  }
}

bool TlsSession::is_handshake_done() const noexcept {
  return ssl_ != nullptr && SSL_is_init_finished(ssl_.get()) == 1;
}

TlsIoStatus TlsSession::read(std::span<std::byte> out,
                             std::size_t& bytes_read) {
  bytes_read = 0;
  if (!ssl_) {
    last_error_ = "TlsSession::read: uninitialized session";
    return TlsIoStatus::kError;
  }
  if (out.empty()) {
    return TlsIoStatus::kOk;
  }

  const int max_len = static_cast<int>(std::min<std::size_t>(
      out.size(), static_cast<std::size_t>(std::numeric_limits<int>::max())));

  ERR_clear_error();
  const int rc = SSL_read(ssl_.get(), out.data(), max_len);
  if (rc > 0) {
    bytes_read = static_cast<std::size_t>(rc);
    last_error_.clear();
    return TlsIoStatus::kOk;
  }

  const int ssl_err = SSL_get_error(ssl_.get(), rc);
  switch (ssl_err) {
    case SSL_ERROR_WANT_READ:
      return TlsIoStatus::kWantRead;
    case SSL_ERROR_WANT_WRITE:
      return TlsIoStatus::kWantWrite;
    case SSL_ERROR_ZERO_RETURN:
      return TlsIoStatus::kClosed;
    case SSL_ERROR_SYSCALL:
      if (rc == 0 && errno == 0) {
        return TlsIoStatus::kClosed;
      }
      capture_openssl_error("SSL_read");
      return TlsIoStatus::kError;
    default:
      capture_openssl_error("SSL_read");
      return TlsIoStatus::kError;
  }
}

TlsIoStatus TlsSession::write(std::span<const std::byte> data,
                              std::size_t& bytes_written) {
  bytes_written = 0;
  if (!ssl_) {
    last_error_ = "TlsSession::write: uninitialized session";
    return TlsIoStatus::kError;
  }
  if (data.empty()) {
    return TlsIoStatus::kOk;
  }

  const int max_len = static_cast<int>(std::min<std::size_t>(
      data.size(), static_cast<std::size_t>(std::numeric_limits<int>::max())));

  ERR_clear_error();
  const int rc = SSL_write(ssl_.get(), data.data(), max_len);
  if (rc > 0) {
    bytes_written = static_cast<std::size_t>(rc);
    last_error_.clear();
    return TlsIoStatus::kOk;
  }

  const int ssl_err = SSL_get_error(ssl_.get(), rc);
  switch (ssl_err) {
    case SSL_ERROR_WANT_READ:
      return TlsIoStatus::kWantRead;
    case SSL_ERROR_WANT_WRITE:
      return TlsIoStatus::kWantWrite;
    case SSL_ERROR_ZERO_RETURN:
      return TlsIoStatus::kClosed;
    default:
      capture_openssl_error("SSL_write");
      return TlsIoStatus::kError;
  }
}

TlsIoStatus TlsSession::shutdown() {
  if (!ssl_) {
    return TlsIoStatus::kClosed;
  }
  ERR_clear_error();
  const int rc = SSL_shutdown(ssl_.get());
  if (rc >= 0) {
    return (rc == 1) ? TlsIoStatus::kOk : TlsIoStatus::kWantRead;
  }
  const int ssl_err = SSL_get_error(ssl_.get(), rc);
  if (ssl_err == SSL_ERROR_WANT_READ) {
    return TlsIoStatus::kWantRead;
  }
  if (ssl_err == SSL_ERROR_WANT_WRITE) {
    return TlsIoStatus::kWantWrite;
  }
  capture_openssl_error("SSL_shutdown");
  return TlsIoStatus::kError;
}

bool TlsSession::has_pending() const noexcept {
  return ssl_ != nullptr && SSL_pending(ssl_.get()) > 0;
}

long TlsSession::verify_result() const noexcept {
  return ssl_ != nullptr ? SSL_get_verify_result(ssl_.get()) : X509_V_ERR_INVALID_CALL;
}

void TlsSession::capture_openssl_error(std::string_view prefix) {
  last_error_ = drain_openssl_errors(prefix);
  if (last_error_ == prefix) {
    const long vr = verify_result();
    if (vr != X509_V_OK) {
      last_error_ += std::string(": ") + X509_verify_cert_error_string(vr);
    } else if (errno != 0) {
      last_error_ += std::string(": ") + std::strerror(errno);
    }
  }
}

}  // namespace abex::net
