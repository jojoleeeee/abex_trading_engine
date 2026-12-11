#pragma once

// Ed25519 key management, RFC 8032 signing/verification, and exchange-specific
// authentication encoding helpers for Deribit and Binance.

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

// Forward-declare OpenSSL's EVP_PKEY underlying struct to avoid leaking OpenSSL
// headers into unrelated translation units.
struct evp_pkey_st;

namespace abex::crypto {

namespace detail {
struct EvpPkeyDeleter {
  void operator()(evp_pkey_st* p) const noexcept;
};
}  // namespace detail

/// Move-only RAII wrapper around an OpenSSL Ed25519 EVP_PKEY.
///
/// Invariants:
/// - A default-constructed or moved-from Ed25519Key is invalid (`is_valid() == false`).
/// - Keys loaded via `from_raw_seed_32` always hold both private and public key material
///   (`has_private_key() == true`).
/// - Keys loaded via `from_raw_public_32` hold only public key material
///   (`has_private_key() == false`); calling `sign()` on them throws `std::runtime_error`.
/// - Keys loaded via PEM may hold either a private key (PKCS#8) or a public key (SPKI),
///   reflected by `has_private_key()`.
///
/// Thread safety:
/// - Distinct OpenSSL EVP_MD_CTX objects are created per `sign()` and `verify()` call,
///   so concurrent `const` calls to `sign()` / `verify()` on an immutable Ed25519Key
///   across threads are safe once initialized.
/// - Mutating operations (move assignment, destruction) require external synchronization.
class Ed25519Key {
 public:
  Ed25519Key() noexcept = default;
  ~Ed25519Key();

  Ed25519Key(const Ed25519Key&) = delete;
  Ed25519Key& operator=(const Ed25519Key&) = delete;

  Ed25519Key(Ed25519Key&& other) noexcept;
  Ed25519Key& operator=(Ed25519Key&& other) noexcept;

  /// Loads an Ed25519 private (PKCS#8) or public (SPKI) key from a PEM string.
  /// Returns `std::nullopt` and populates `err` (if non-null) on parse failure
  /// or if the key algorithm is not Ed25519.
  [[nodiscard]] static std::optional<Ed25519Key> from_pem_string(
      std::string_view pem, std::string* err = nullptr);

  /// Loads an Ed25519 private or public key from a PEM file on disk.
  /// Returns `std::nullopt` and populates `err` (if non-null) on I/O or parse failure.
  [[nodiscard]] static std::optional<Ed25519Key> from_pem_file(
      const std::string& path, std::string* err = nullptr);

  /// Constructs an Ed25519 keypair from a 32-byte RFC 8032 private seed.
  /// Returns `std::nullopt` if `seed32.size() != 32` or OpenSSL rejects the key.
  [[nodiscard]] static std::optional<Ed25519Key> from_raw_seed_32(
      std::span<const std::uint8_t> seed32, std::string* err = nullptr);

  /// Constructs a verify-only Ed25519 key from a 32-byte raw public key.
  /// Returns `std::nullopt` if `pub32.size() != 32` or OpenSSL rejects the key.
  [[nodiscard]] static std::optional<Ed25519Key> from_raw_public_32(
      std::span<const std::uint8_t> pub32, std::string* err = nullptr);

  /// Returns true if the wrapper holds a valid Ed25519 key (public or private).
  [[nodiscard]] bool is_valid() const noexcept { return key_ != nullptr; }

  /// Explicit boolean conversion matching `is_valid()`.
  explicit operator bool() const noexcept { return is_valid(); }

  /// Returns true if private key material is available for signing.
  [[nodiscard]] bool has_private_key() const noexcept { return is_valid() && has_private_; }

  /// Exports the 32-byte raw public key if the key is valid.
  [[nodiscard]] std::optional<std::array<std::uint8_t, 32>> raw_public_32() const;

  /// Signs `msg` (may be empty) using PureEdDSA (Ed25519) and returns the 64-byte signature.
  /// Precondition: `has_private_key() == true`.
  /// Throws `std::runtime_error` if the key is invalid, lacks private key material,
  /// or OpenSSL signing fails.
  [[nodiscard]] std::array<std::uint8_t, 64> sign(
      std::span<const std::uint8_t> msg) const;

  /// Verifies a 64-byte Ed25519 signature `sig` against `msg`.
  /// Returns `false` if the key is invalid, `sig.size() != 64`, or verification fails.
  [[nodiscard]] bool verify(std::span<const std::uint8_t> msg,
                            std::span<const std::uint8_t> sig) const;

 private:
  Ed25519Key(evp_pkey_st* pkey, bool has_private) noexcept;

  std::unique_ptr<evp_pkey_st, detail::EvpPkeyDeleter> key_;
  bool has_private_ = false;
};

/// Encodes arbitrary bytes into standard Base64 (`A-Za-z0-9+/`) with `=` padding.
[[nodiscard]] std::string base64_encode(std::span<const std::uint8_t> data);

/// Encodes arbitrary bytes into URL-safe Base64 (`A-Za-z0-9-_`) without `=` padding.
[[nodiscard]] std::string base64url_encode_nopad(std::span<const std::uint8_t> data);

/// Percent-encodes `input` per RFC 3986, leaving only unreserved bytes
/// (`A-Za-z0-9-_.~`) unescaped and encoding all other bytes as `%XX` (uppercase hex).
/// Notably escapes `+`, `/`, and `=` for Binance REST query signatures.
[[nodiscard]] std::string percent_encode(std::string_view input);

/// Computes a Deribit `client_signature` over canonical payload
/// `"{timestamp_ms}\n{nonce}\n{data}"` and returns Base64url without `=` padding.
/// Throws `std::runtime_error` if `key` cannot sign.
[[nodiscard]] std::string sign_deribit_auth(const Ed25519Key& key,
                                            std::int64_t timestamp_ms,
                                            std::string_view nonce,
                                            std::string_view data);

/// Computes a Binance WebSocket API Ed25519 signature:
/// sorts `params` alphabetically by parameter key, formats `k1=v1&k2=v2...`,
/// signs the exact ASCII payload bytes, and returns standard Base64.
/// Throws `std::runtime_error` if `key` cannot sign.
[[nodiscard]] std::string sign_binance_ws_params(
    const Ed25519Key& key,
    const std::vector<std::pair<std::string, std::string>>& params);

/// Computes a Binance REST Ed25519 signature over the exact transmitted
/// `exact_query_string` bytes, returning percent-encoded standard Base64.
/// Throws `std::runtime_error` if `key` cannot sign.
[[nodiscard]] std::string sign_binance_rest_query(
    const Ed25519Key& key, std::string_view exact_query_string);

}  // namespace abex::crypto
