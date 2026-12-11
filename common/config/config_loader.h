#pragma once

#include "common/decimal/fixed_decimal.h"
#include "common/models/order.h"

#include <glaze/glaze.hpp>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace abex::config {

/// Per-instrument pre-trade risk thresholds loaded from `config/risk_limits.json`.
///
/// Representation & Invariants:
/// - Declared in named namespace `abex::config` to ensure external linkage for
///   glaze JSON reflection.
/// - Numeric fields are serialized as fixed-point decimal strings (no scientific
///   notation) and validated via `abex::Decimal::parse`.
/// - `min_order_size` and `min_notional` default to `"0"` so lower bounds can
///   be omitted when testing exchange-side filter rejections.
/// - `validate_risk_limits()` enforces: valid `venue` (`BINANCE` / `DERIBIT`),
///   non-empty `symbol`, unique `(venue, symbol)` pairs, `max_order_size > 0`,
///   `0 <= min_order_size <= max_order_size`, `max_notional > 0`,
///   `0 <= min_notional <= max_notional`, and `max_position > 0`.
struct InstrumentRiskLimit {
  std::string venue;
  std::string symbol;
  std::string max_order_size;
  std::string min_order_size{"0"};
  std::string max_notional;
  std::string min_notional{"0"};
  std::string max_position;
};

/// Top-level pre-trade risk configuration snapshot.
struct RiskLimitsConfig {
  bool seed_positions_from_exchange{false};
  std::vector<InstrumentRiskLimit> limits;
};

/// Stateless Order Entry TCP/SoupBinTCP endpoint descriptor.
///
/// Invariants:
/// - `instance_id` and `host` are non-empty.
/// - `port` is in [1, 65535].
/// - `role` is `"PRIMARY"` or `"STANDBY"`.
struct OeEndpointConfig {
  std::string instance_id;
  std::string host;
  std::uint16_t port{0};
  std::string role{"PRIMARY"};
};

/// Top-level gateway daemon configuration loaded from `config/gateway.json`.
///
/// Invariants:
/// - `http_bind_addr`, `wal_path`, and `risk_config_path` are non-empty.
/// - `http_port > 0`, `ws_port > 0`, and `http_port != ws_port`.
/// - `wal_mode` is `"SHM_ASYNC"` or `"SYNC_FSYNC"`.
/// - `ack_timeout_ms > 0`.
/// - Every configured OE endpoint passes validation with unique `instance_id`s
///   per venue and at most one `"PRIMARY"` endpoint per venue.
struct GatewayConfig {
  std::string http_bind_addr{"127.0.0.1"};
  std::uint16_t http_port{8080};
  std::uint16_t ws_port{8081};
  std::string wal_mode{"SHM_ASYNC"};
  std::string wal_path{"data/gateway_wal.jsonl"};
  std::uint32_t ack_timeout_ms{5000};
  std::string risk_config_path{"config/risk_limits.json"};
  std::vector<OeEndpointConfig> binance_oes;
  std::vector<OeEndpointConfig> deribit_oes;
};

/// Venue API credential entry supporting both Deribit (`clientId`) and Binance
/// (`apiKey`) authentication schemas.
struct VenueCredential {
  std::string venue;
  std::string environment;
  std::string rest;
  std::string ws;
  std::string keyType;
  std::optional<std::string> clientId;
  std::optional<std::string> apiKey;
  std::string privateKey;
};

/// Top-level venue credentials bundle (`config/credentials.local.json`).
struct CredentialsConfig {
  std::optional<VenueCredential> deribit;
  std::optional<VenueCredential> binance;
};

/// Outcome of a `HotReloadableConfig::reload_if_changed()` check.
enum class ReloadStatus : std::uint8_t {
  Unchanged = 0,
  Reloaded = 1,
  Failed = 2,
};

/// Result returned by `HotReloadableConfig::reload_if_changed()`.
struct ReloadResult {
  ReloadStatus status{ReloadStatus::Failed};
  std::string error;

  [[nodiscard]] explicit operator bool() const noexcept {
    return status != ReloadStatus::Failed;
  }
};

/// Validates all fields and cross-field invariants of `RiskLimitsConfig`.
/// Returns `true` on success; otherwise populates `err` (if non-null) and
/// returns `false`.
[[nodiscard]] bool validate_risk_limits(const RiskLimitsConfig& cfg,
                                        std::string* err = nullptr);

/// Validates all fields and endpoint invariants of `GatewayConfig`.
/// Returns `true` on success; otherwise populates `err` (if non-null) and
/// returns `false`.
[[nodiscard]] bool validate_gateway_config(const GatewayConfig& cfg,
                                           std::string* err = nullptr);

/// Validates present entries inside `CredentialsConfig`.
/// Ensures at least one venue credential is present and each present entry has
/// matching venue name, URLs, `privateKey`, and venue-specific key identifier
/// (`clientId` for Deribit, `apiKey` for Binance).
[[nodiscard]] bool validate_credentials_config(const CredentialsConfig& cfg,
                                               std::string* err = nullptr);

/// Reads, JSON-parses, and validates `RiskLimitsConfig` from `path`.
/// On failure, `out` is left unmodified and `err` (if non-null) describes the error.
[[nodiscard]] bool load_risk_limits_file(const std::filesystem::path& path,
                                         RiskLimitsConfig& out,
                                         std::string* err = nullptr);

/// Reads, JSON-parses, and validates `GatewayConfig` from `path`.
/// On failure, `out` is left unmodified and `err` (if non-null) describes the error.
[[nodiscard]] bool load_gateway_config_file(const std::filesystem::path& path,
                                            GatewayConfig& out,
                                            std::string* err = nullptr);

/// Reads, JSON-parses, and validates `CredentialsConfig` from `path`.
/// On failure, `out` is left unmodified and `err` (if non-null) describes the error.
[[nodiscard]] bool load_credentials_file(const std::filesystem::path& path,
                                         CredentialsConfig& out,
                                         std::string* err = nullptr);

namespace detail {

[[nodiscard]] inline bool read_file_bytes(const std::filesystem::path& path,
                                          std::string& content_out,
                                          std::string* err) {
  std::error_code ec;
  if (!std::filesystem::exists(path, ec) || ec) {
    if (err != nullptr) {
      *err = "config file does not exist: " + path.string();
    }
    return false;
  }
  if (!std::filesystem::is_regular_file(path, ec) || ec) {
    if (err != nullptr) {
      *err = "config path is not a regular file: " + path.string();
    }
    return false;
  }

  std::ifstream ifs(path, std::ios::binary | std::ios::ate);
  if (!ifs.is_open()) {
    if (err != nullptr) {
      *err = "failed to open config file: " + path.string();
    }
    return false;
  }

  const std::ifstream::pos_type end_pos = ifs.tellg();
  if (end_pos < 0) {
    if (err != nullptr) {
      *err = "failed to determine config file size: " + path.string();
    }
    return false;
  }

  content_out.resize(static_cast<std::size_t>(end_pos));
  ifs.seekg(0, std::ios::beg);
  if (!content_out.empty() &&
      !ifs.read(content_out.data(),
                static_cast<std::streamsize>(content_out.size()))) {
    if (err != nullptr) {
      *err = "failed to read config file: " + path.string();
    }
    return false;
  }
  return true;
}

}  // namespace detail

/// Thread-safe snapshot holder supporting atomic hot-reload with clean rollback.
///
/// Thread-safety & Lifetime:
/// - `snapshot()` may be called concurrently from any thread (e.g. Core trading
///   thread) while the Control thread calls `reload_if_changed()`.
/// - `snapshot_` is replaced only after disk read, JSON parse, and `validator`
///   all succeed; readers holding a previously returned `std::shared_ptr<const T>`
///   continue seeing a consistent immutable snapshot.
/// - Disk I/O, parsing, and validation never hold `snapshot_mutex_`, so readers
///   never block on filesystem operations.
///
/// Rollback & Change Detection:
/// - Checks file mtime and raw file content against the last successfully loaded
///   version.
/// - If the file is missing, unreadable, malformed JSON, or rejected by
///   `validator`, `reload_if_changed()` returns `ReloadStatus::Failed` with an
///   error description and preserves the previous valid snapshot untouched.
template <typename T>
class HotReloadableConfig {
 public:
  HotReloadableConfig() = default;
  HotReloadableConfig(const HotReloadableConfig&) = delete;
  HotReloadableConfig& operator=(const HotReloadableConfig&) = delete;
  HotReloadableConfig(HotReloadableConfig&&) = delete;
  HotReloadableConfig& operator=(HotReloadableConfig&&) = delete;

  /// Loads and validates the initial configuration from `path`.
  /// Returns `true` on success; on failure leaves `snapshot()` unchanged and
  /// populates `err` (if non-null).
  template <typename Validator>
  [[nodiscard]] bool load_initial(const std::filesystem::path& path,
                                  Validator&& validator,
                                  std::string* err = nullptr) {
    std::lock_guard<std::mutex> reload_lock(reload_mutex_);

    std::error_code ec;
    const auto mtime = std::filesystem::last_write_time(path, ec);
    if (ec) {
      if (err != nullptr) {
        *err = "failed to stat config file '" + path.string() +
               "': " + ec.message();
      }
      return false;
    }

    std::string raw_content;
    if (!detail::read_file_bytes(path, raw_content, err)) {
      return false;
    }

    T candidate{};
    const auto parse_ec = glz::read_json(candidate, raw_content);
    if (parse_ec) {
      if (err != nullptr) {
        *err = "JSON parse error in '" + path.string() +
               "': " + glz::format_error(parse_ec, raw_content);
      }
      return false;
    }

    std::string val_err;
    if (!validator(candidate, &val_err)) {
      if (err != nullptr) {
        *err = val_err.empty() ? "validation failed" : std::move(val_err);
      }
      return false;
    }

    auto next_snap = std::make_shared<const T>(std::move(candidate));
    path_ = path;
    last_mtime_ = mtime;
    last_content_ = std::move(raw_content);
    initialized_ = true;

    {
      std::lock_guard<std::mutex> snap_lock(snapshot_mutex_);
      snapshot_ = std::move(next_snap);
      ++version_;
    }
    return true;
  }

  /// Convenience overload without custom validator.
  [[nodiscard]] bool load_initial(const std::filesystem::path& path,
                                  std::string* err = nullptr) {
    return load_initial(
        path, [](const T&, std::string*) noexcept { return true; }, err);
  }

  /// Checks `path_` mtime and content; if changed, parses and validates a new
  /// snapshot, swapping atomically on success or keeping the existing valid
  /// snapshot intact on any error.
  template <typename Validator>
  [[nodiscard]] ReloadResult reload_if_changed(Validator&& validator) {
    std::lock_guard<std::mutex> reload_lock(reload_mutex_);

    if (!initialized_) {
      return ReloadResult{ReloadStatus::Failed,
                          "HotReloadableConfig has not been initialized"};
    }

    std::error_code ec;
    const auto mtime = std::filesystem::last_write_time(path_, ec);
    if (ec) {
      return ReloadResult{ReloadStatus::Failed,
                          "failed to stat config file '" + path_.string() +
                              "': " + ec.message()};
    }

    std::string raw_content;
    std::string io_err;
    if (!detail::read_file_bytes(path_, raw_content, &io_err)) {
      return ReloadResult{ReloadStatus::Failed, std::move(io_err)};
    }

    if (raw_content == last_content_) {
      last_mtime_ = mtime;
      return ReloadResult{ReloadStatus::Unchanged, {}};
    }

    T candidate{};
    const auto parse_ec = glz::read_json(candidate, raw_content);
    if (parse_ec) {
      return ReloadResult{ReloadStatus::Failed,
                          "JSON parse error in '" + path_.string() +
                              "': " + glz::format_error(parse_ec, raw_content)};
    }

    std::string val_err;
    if (!validator(candidate, &val_err)) {
      return ReloadResult{
          ReloadStatus::Failed,
          val_err.empty() ? "validation failed" : std::move(val_err)};
    }

    auto next_snap = std::make_shared<const T>(std::move(candidate));
    last_mtime_ = mtime;
    last_content_ = std::move(raw_content);

    {
      std::lock_guard<std::mutex> snap_lock(snapshot_mutex_);
      snapshot_ = std::move(next_snap);
      ++version_;
    }
    return ReloadResult{ReloadStatus::Reloaded, {}};
  }

  /// Convenience overload without custom validator.
  [[nodiscard]] ReloadResult reload_if_changed() {
    return reload_if_changed(
        [](const T&, std::string*) noexcept { return true; });
  }

  /// Returns an immutable snapshot shared_ptr (may be null before `load_initial`).
  [[nodiscard]] std::shared_ptr<const T> snapshot() const noexcept {
    std::lock_guard<std::mutex> snap_lock(snapshot_mutex_);
    return snapshot_;
  }

  /// Monotonically incremented on `load_initial` and each `Reloaded` swap.
  [[nodiscard]] std::uint64_t version() const noexcept {
    std::lock_guard<std::mutex> snap_lock(snapshot_mutex_);
    return version_;
  }

  /// Returns the tracked configuration file path (empty before `load_initial`).
  [[nodiscard]] std::filesystem::path path() const {
    std::lock_guard<std::mutex> reload_lock(reload_mutex_);
    return path_;
  }

 private:
  mutable std::mutex reload_mutex_;
  std::filesystem::path path_;
  std::filesystem::file_time_type last_mtime_{};
  std::string last_content_;
  bool initialized_{false};

  mutable std::mutex snapshot_mutex_;
  std::shared_ptr<const T> snapshot_;
  std::uint64_t version_{0};
};

}  // namespace abex::config
