#include "common/config/config_loader.h"

#include <cctype>
#include <unordered_set>

namespace abex::config {
namespace {

bool set_error(std::string* err, std::string_view msg) {
  if (err != nullptr) {
    *err = std::string(msg);
  }
  return false;
}

bool has_whitespace(std::string_view sv) noexcept {
  for (unsigned char ch : sv) {
    if (std::isspace(ch) != 0) {
      return true;
    }
  }
  return false;
}

bool parse_decimal_field(std::string_view raw,
                         std::string_view field_name,
                         std::size_t idx,
                         abex::Decimal& out,
                         std::string* err) {
  const auto parsed = abex::Decimal::parse(raw);
  if (!parsed.has_value()) {
    return set_error(err, "limits[" + std::to_string(idx) + "]." +
                              std::string(field_name) +
                              " is not a valid Decimal: '" + std::string(raw) +
                              "'");
  }
  out = *parsed;
  return true;
}

bool validate_oe_list(std::string_view list_name,
                      const std::vector<OeEndpointConfig>& oes,
                      std::string* err) {
  std::unordered_set<std::string> seen_ids;
  int primary_count = 0;

  for (std::size_t i = 0; i < oes.size(); ++i) {
    const auto& ep = oes[i];
    const std::string prefix =
        std::string(list_name) + "[" + std::to_string(i) + "]";

    if (ep.instance_id.empty()) {
      return set_error(err, prefix + ".instance_id must not be empty");
    }
    if (!seen_ids.insert(ep.instance_id).second) {
      return set_error(err, prefix + ".instance_id is duplicated: '" +
                                ep.instance_id + "'");
    }
    if (ep.host.empty() || has_whitespace(ep.host)) {
      return set_error(err, prefix + ".host must be non-empty without whitespace");
    }
    if (ep.port == 0) {
      return set_error(err, prefix + ".port must be > 0");
    }
    if (ep.role == "PRIMARY") {
      ++primary_count;
      if (primary_count > 1) {
        return set_error(err, std::string(list_name) +
                                  " must contain at most one PRIMARY endpoint");
      }
    } else if (ep.role != "STANDBY") {
      return set_error(err, prefix + ".role must be PRIMARY or STANDBY, got '" +
                                ep.role + "'");
    }
  }
  return true;
}

bool validate_venue_credential(const VenueCredential& cred,
                               std::string_view expected_venue,
                               bool require_client_id,
                               bool require_api_key,
                               std::string* err) {
  if (cred.venue != expected_venue) {
    return set_error(err, "credential venue mismatch: expected '" +
                              std::string(expected_venue) + "', got '" +
                              cred.venue + "'");
  }
  if (cred.environment.empty()) {
    return set_error(err, cred.venue + ".environment must not be empty");
  }
  if (cred.rest.empty() || cred.ws.empty()) {
    return set_error(err, cred.venue + ".rest and .ws must not be empty");
  }
  if (cred.keyType.empty()) {
    return set_error(err, cred.venue + ".keyType must not be empty");
  }
  if (require_client_id && (!cred.clientId.has_value() || cred.clientId->empty())) {
    return set_error(err, cred.venue + ".clientId must be present and non-empty");
  }
  if (require_api_key && (!cred.apiKey.has_value() || cred.apiKey->empty())) {
    return set_error(err, cred.venue + ".apiKey must be present and non-empty");
  }
  if (cred.privateKey.empty()) {
    return set_error(err, cred.venue + ".privateKey must not be empty");
  }
  return true;
}

template <typename T, typename Validator>
bool load_and_validate_json(const std::filesystem::path& path,
                            T& out,
                            Validator&& validator,
                            std::string* err) {
  std::string raw_content;
  if (!detail::read_file_bytes(path, raw_content, err)) {
    return false;
  }

  T candidate{};
  const auto parse_ec = glz::read_json(candidate, raw_content);
  if (parse_ec) {
    return set_error(err, "JSON parse error in '" + path.string() +
                              "': " + glz::format_error(parse_ec, raw_content));
  }

  if (!validator(candidate, err)) {
    return false;
  }

  out = std::move(candidate);
  return true;
}

}  // namespace

bool validate_risk_limits(const RiskLimitsConfig& cfg, std::string* err) {
  if (cfg.limits.empty()) {
    return set_error(err, "risk limits must contain at least one instrument");
  }

  std::unordered_set<std::string> seen_instruments;
  for (std::size_t i = 0; i < cfg.limits.size(); ++i) {
    const auto& lim = cfg.limits[i];
    if (!abex::parse_venue(lim.venue).has_value()) {
      return set_error(err, "limits[" + std::to_string(i) +
                                "].venue is invalid: '" + lim.venue + "'");
    }
    if (lim.symbol.empty() || has_whitespace(lim.symbol)) {
      return set_error(err, "limits[" + std::to_string(i) +
                                "].symbol must be non-empty without whitespace");
    }

    const std::string key = lim.venue + ":" + lim.symbol;
    if (!seen_instruments.insert(key).second) {
      return set_error(err, "duplicate risk limit entry for " + key);
    }

    abex::Decimal max_order_size;
    abex::Decimal min_order_size;
    abex::Decimal max_notional;
    abex::Decimal min_notional;
    abex::Decimal max_position;

    if (!parse_decimal_field(lim.max_order_size, "max_order_size", i,
                             max_order_size, err) ||
        !parse_decimal_field(lim.min_order_size, "min_order_size", i,
                             min_order_size, err) ||
        !parse_decimal_field(lim.max_notional, "max_notional", i, max_notional,
                             err) ||
        !parse_decimal_field(lim.min_notional, "min_notional", i, min_notional,
                             err) ||
        !parse_decimal_field(lim.max_position, "max_position", i, max_position,
                             err)) {
      return false;
    }

    if (!max_order_size.is_positive()) {
      return set_error(err, "limits[" + std::to_string(i) +
                                "].max_order_size must be > 0");
    }
    if (min_order_size.is_negative()) {
      return set_error(err, "limits[" + std::to_string(i) +
                                "].min_order_size must be >= 0");
    }
    if (min_order_size > max_order_size) {
      return set_error(err, "limits[" + std::to_string(i) +
                                "].min_order_size exceeds max_order_size");
    }

    if (!max_notional.is_positive()) {
      return set_error(err, "limits[" + std::to_string(i) +
                                "].max_notional must be > 0");
    }
    if (min_notional.is_negative()) {
      return set_error(err, "limits[" + std::to_string(i) +
                                "].min_notional must be >= 0");
    }
    if (min_notional > max_notional) {
      return set_error(err, "limits[" + std::to_string(i) +
                                "].min_notional exceeds max_notional");
    }

    if (!max_position.is_positive()) {
      return set_error(err, "limits[" + std::to_string(i) +
                                "].max_position must be > 0");
    }
  }

  return true;
}

bool validate_gateway_config(const GatewayConfig& cfg, std::string* err) {
  if (cfg.http_bind_addr.empty() || has_whitespace(cfg.http_bind_addr)) {
    return set_error(err, "http_bind_addr must be non-empty without whitespace");
  }
  if (cfg.http_port == 0) {
    return set_error(err, "http_port must be > 0");
  }
  if (cfg.ws_port == 0) {
    return set_error(err, "ws_port must be > 0");
  }
  if (cfg.http_port == cfg.ws_port) {
    return set_error(err, "http_port and ws_port must be distinct");
  }
  if (cfg.wal_mode != "SHM_ASYNC" && cfg.wal_mode != "SYNC_FSYNC") {
    return set_error(err,
                     "wal_mode must be 'SHM_ASYNC' or 'SYNC_FSYNC', got '" +
                         cfg.wal_mode + "'");
  }
  if (cfg.wal_path.empty()) {
    return set_error(err, "wal_path must not be empty");
  }
  if (cfg.ack_timeout_ms == 0) {
    return set_error(err, "ack_timeout_ms must be > 0");
  }
  if (cfg.risk_config_path.empty()) {
    return set_error(err, "risk_config_path must not be empty");
  }

  if (!validate_oe_list("binance_oes", cfg.binance_oes, err)) {
    return false;
  }
  if (!validate_oe_list("deribit_oes", cfg.deribit_oes, err)) {
    return false;
  }

  return true;
}

bool validate_credentials_config(const CredentialsConfig& cfg, std::string* err) {
  if (!cfg.deribit.has_value() && !cfg.binance.has_value()) {
    return set_error(err, "credentials config must define deribit and/or binance");
  }
  if (cfg.deribit.has_value() &&
      !validate_venue_credential(*cfg.deribit, "DERIBIT", true, false, err)) {
    return false;
  }
  if (cfg.binance.has_value() &&
      !validate_venue_credential(*cfg.binance, "BINANCE", false, true, err)) {
    return false;
  }
  return true;
}

bool load_risk_limits_file(const std::filesystem::path& path,
                           RiskLimitsConfig& out,
                           std::string* err) {
  return load_and_validate_json(path, out, validate_risk_limits, err);
}

bool load_gateway_config_file(const std::filesystem::path& path,
                              GatewayConfig& out,
                              std::string* err) {
  return load_and_validate_json(path, out, validate_gateway_config, err);
}

bool load_credentials_file(const std::filesystem::path& path,
                           CredentialsConfig& out,
                           std::string* err) {
  return load_and_validate_json(path, out, validate_credentials_config, err);
}

}  // namespace abex::config
