#include "order_entry/deribit/deribit_oe.h"

#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <filesystem>
#include <limits>
#include <random>
#include <string>
#include <utility>

namespace abex::oe::deribit {

namespace wire {

// All glaze-reflected wire structs reside in named namespace
// `abex::oe::deribit::wire` to guarantee external linkage.

struct EmptyParams {};

template <typename ParamsT>
struct RpcRequest {
  std::string jsonrpc{"2.0"};
  std::int64_t id{0};
  std::string method;
  ParamsT params{};
};

struct AuthParams {
  std::string grant_type{"client_signature"};
  std::string client_id;
  std::int64_t timestamp{0};
  std::string nonce;
  std::string data;
  std::string signature;
};

struct SetHeartbeatParams {
  std::int64_t interval{10};
};

struct SubscribeParams {
  std::vector<std::string> channels;
};

struct BuySellParams {
  std::string instrument_name;
  glz::raw_json amount{"0"};
  std::string type;
  std::optional<glz::raw_json> price;
  std::string label;
  std::string time_in_force;
};

struct EditParams {
  std::string order_id;
  std::optional<glz::raw_json> amount;
  std::optional<glz::raw_json> price;
};

struct CancelParams {
  std::string order_id;
};

struct CancelByLabelParams {
  std::string label;
};

struct GetOpenOrdersParams {
  std::optional<std::string> instrument_name;
};

struct GetOrderStateParams {
  std::string order_id;
};

struct GetOrderStateByLabelParams {
  std::string label;
  std::optional<std::string> currency;
};

struct RpcResponseEnvelope {
  std::optional<std::int64_t> id;
  std::optional<glz::raw_json> result;
  std::optional<DeribitRpcError> error;
};

struct TimeResponseEnvelope {
  std::optional<std::int64_t> result;
  std::optional<DeribitRpcError> error;
};

struct WsMessagePeek {
  std::optional<std::int64_t> id;
  std::optional<std::string> method;
  std::optional<glz::raw_json> params;
  std::optional<glz::raw_json> result;
  std::optional<DeribitRpcError> error;
};

struct WsHeartbeatParams {
  std::string type;
};

struct WsSubscriptionParams {
  std::string channel;
  glz::raw_json data{"null"};
};

struct DeribitOrderWire {
  std::string order_id;
  std::string label;
  std::string instrument_name;
  std::string direction;
  std::string order_type;
  std::string order_state;
  glz::raw_json price{"null"};
  glz::raw_json amount{"0"};
  glz::raw_json filled_amount{"0"};
  glz::raw_json average_price{"0"};
  std::int64_t creation_timestamp{0};
  std::int64_t last_update_timestamp{0};
};

struct DeribitTradeWire {
  std::string trade_id;
  std::string order_id;
  std::string label;
  std::string instrument_name;
  std::string direction;
  glz::raw_json price{"0"};
  glz::raw_json amount{"0"};
  glz::raw_json fee{"0"};
  std::string fee_currency;
  std::int64_t timestamp{0};
};

struct DeribitOrderActionResult {
  glz::raw_json order{"null"};
  std::optional<std::vector<glz::raw_json>> trades;
};

}  // namespace wire

namespace {

constexpr glz::opts kReadOpts{
    .error_on_unknown_keys = false,
    .error_on_missing_keys = false,
};

bool set_err(std::string* err, std::string_view msg) {
  if (err != nullptr) {
    err->assign(msg);
  }
  return false;
}

std::string_view trim_ws(std::string_view sv) noexcept {
  while (!sv.empty() &&
         std::isspace(static_cast<unsigned char>(sv.front())) != 0) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() &&
         std::isspace(static_cast<unsigned char>(sv.back())) != 0) {
    sv.remove_suffix(1);
  }
  return sv;
}

std::string to_lower_ascii(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (unsigned char c : sv) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

int hex_nibble(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

std::optional<std::vector<std::uint8_t>> decode_hex(std::string_view hex) {
  if (hex.empty() || (hex.size() % 2) != 0) {
    return std::nullopt;
  }
  std::vector<std::uint8_t> out;
  out.reserve(hex.size() / 2);
  for (std::size_t i = 0; i < hex.size(); i += 2) {
    const int hi = hex_nibble(hex[i]);
    const int lo = hex_nibble(hex[i + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
  }
  return out;
}

std::optional<std::vector<std::uint8_t>> decode_base64_any(std::string_view in) {
  if (in.empty()) {
    return std::nullopt;
  }
  std::string norm;
  norm.reserve(in.size() + 4);
  for (unsigned char c : in) {
    if (std::isspace(c) != 0) {
      continue;
    }
    if (c == '-') {
      norm.push_back('+');
    } else if (c == '_') {
      norm.push_back('/');
    } else {
      norm.push_back(static_cast<char>(c));
    }
  }
  if (norm.empty()) {
    return std::nullopt;
  }
  while ((norm.size() % 4) != 0) {
    norm.push_back('=');
  }

  auto b64_val = [](unsigned char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };

  std::vector<std::uint8_t> out;
  out.reserve((norm.size() / 4) * 3);
  for (std::size_t i = 0; i < norm.size(); i += 4) {
    const char c0 = norm[i];
    const char c1 = norm[i + 1];
    const char c2 = norm[i + 2];
    const char c3 = norm[i + 3];
    const int v0 = b64_val(static_cast<unsigned char>(c0));
    const int v1 = b64_val(static_cast<unsigned char>(c1));
    if (v0 < 0 || v1 < 0) {
      return std::nullopt;
    }
    const bool pad2 = (c2 == '=');
    const bool pad3 = (c3 == '=');
    if (pad2 && !pad3) {
      return std::nullopt;
    }
    if ((pad2 || pad3) && (i + 4 != norm.size())) {
      return std::nullopt;
    }
    const int v2 = pad2 ? 0 : b64_val(static_cast<unsigned char>(c2));
    const int v3 = pad3 ? 0 : b64_val(static_cast<unsigned char>(c3));
    if (v2 < 0 || v3 < 0) {
      return std::nullopt;
    }
    const std::uint32_t triple =
        (static_cast<std::uint32_t>(v0) << 18) |
        (static_cast<std::uint32_t>(v1) << 12) |
        (static_cast<std::uint32_t>(v2) << 6) |
        static_cast<std::uint32_t>(v3);
    out.push_back(static_cast<std::uint8_t>((triple >> 16) & 0xFF));
    if (!pad2) {
      out.push_back(static_cast<std::uint8_t>((triple >> 8) & 0xFF));
    }
    if (!pad3) {
      out.push_back(static_cast<std::uint8_t>(triple & 0xFF));
    }
  }
  return out;
}

std::optional<std::string> infer_deribit_currency(std::string_view symbol) {
  if (symbol.empty()) {
    return std::nullopt;
  }
  const auto dash = symbol.find('-');
  if (dash == std::string_view::npos || dash == 0) {
    return std::nullopt;
  }
  return std::string(symbol.substr(0, dash));
}

template <typename T>
std::string write_json_checked(const T& obj) {
  std::string out;
  (void)glz::write_json(obj, out);
  return out;
}

std::optional<abex::Decimal> safe_mul(abex::Decimal a, abex::Decimal b) {
  return a.checked_mul(b);
}

std::string expand_scientific_decimal(std::string_view token) {
  const auto e_pos = token.find_first_of("eE");
  if (e_pos == std::string_view::npos) {
    return std::string(token);
  }
  std::string_view mantissa = token.substr(0, e_pos);
  std::string_view exp_sv = token.substr(e_pos + 1);
  if (mantissa.empty() || exp_sv.empty()) {
    return {};
  }

  bool neg = false;
  if (mantissa.front() == '-') {
    neg = true;
    mantissa.remove_prefix(1);
  } else if (mantissa.front() == '+') {
    return {};
  }
  if (mantissa.empty()) {
    return {};
  }

  const auto dot_pos = mantissa.find('.');
  std::string_view int_part = mantissa;
  std::string_view frac_part;
  if (dot_pos != std::string_view::npos) {
    int_part = mantissa.substr(0, dot_pos);
    frac_part = mantissa.substr(dot_pos + 1);
    if (int_part.empty() || frac_part.empty() ||
        frac_part.find('.') != std::string_view::npos) {
      return {};
    }
  }

  for (unsigned char c : int_part) {
    if (std::isdigit(c) == 0) return {};
  }
  for (unsigned char c : frac_part) {
    if (std::isdigit(c) == 0) return {};
  }

  int exp_val = 0;
  if (!exp_sv.empty() && exp_sv.front() == '+') {
    exp_sv.remove_prefix(1);
  }
  if (exp_sv.empty()) {
    return {};
  }
  const auto [ptr, ec] =
      std::from_chars(exp_sv.data(), exp_sv.data() + exp_sv.size(), exp_val);
  if (ec != std::errc{} || ptr != exp_sv.data() + exp_sv.size()) {
    return {};
  }

  std::string digits;
  digits.reserve(int_part.size() + frac_part.size());
  digits.append(int_part);
  digits.append(frac_part);

  // Strip leading zeros while tracking effective exponent.
  std::size_t first_nz = 0;
  while (first_nz < digits.size() && digits[first_nz] == '0') {
    ++first_nz;
  }
  if (first_nz == digits.size()) {
    return "0";
  }
  digits.erase(0, first_nz);

  const long long net_exp =
      static_cast<long long>(exp_val) - static_cast<long long>(frac_part.size());

  std::string fixed;
  if (neg) {
    fixed.push_back('-');
  }

  if (net_exp >= 0) {
    if (net_exp > 18) {
      return {};  // Exceeds Decimal range cleanly
    }
    fixed.append(digits);
    fixed.append(static_cast<std::size_t>(net_exp), '0');
    return fixed;
  }

  const long long shift = -net_exp;
  if (shift < static_cast<long long>(digits.size())) {
    const std::size_t split =
        digits.size() - static_cast<std::size_t>(shift);
    fixed.append(digits, 0, split);
    const std::size_t frac_len = std::min<std::size_t>(
        digits.size() - split, abex::Decimal::kScaleDigits);
    if (frac_len > 0) {
      fixed.push_back('.');
      fixed.append(digits, split, frac_len);
    }
    return fixed;
  }

  const long long leading_zeros = shift - static_cast<long long>(digits.size());
  if (leading_zeros >= abex::Decimal::kScaleDigits) {
    return "0";
  }
  fixed.append("0.");
  fixed.append(static_cast<std::size_t>(leading_zeros), '0');
  const std::size_t take = std::min<std::size_t>(
      digits.size(),
      static_cast<std::size_t>(abex::Decimal::kScaleDigits - leading_zeros));
  fixed.append(digits, 0, take);
  return fixed;
}

}  // namespace

std::optional<abex::crypto::Ed25519Key> load_deribit_signing_key(
    std::string_view private_key_spec, std::string* err) {
  const std::string_view trimmed = trim_ws(private_key_spec);
  if (trimmed.empty()) {
    set_err(err, "Deribit private key is empty");
    return std::nullopt;
  }

  if (trimmed.find("-----BEGIN") != std::string_view::npos) {
    return abex::crypto::Ed25519Key::from_pem_string(trimmed, err);
  }

  if (trimmed.size() == 64) {
    if (const auto raw = decode_hex(trimmed); raw.has_value()) {
      return abex::crypto::Ed25519Key::from_raw_seed_32(*raw, err);
    }
  }

  if (const auto decoded = decode_base64_any(trimmed); decoded.has_value()) {
    if (decoded->size() == 32) {
      return abex::crypto::Ed25519Key::from_raw_seed_32(*decoded, err);
    }
    if (decoded->size() == 64) {
      return abex::crypto::Ed25519Key::from_raw_seed_32(
          std::span<const std::uint8_t>(decoded->data(), 32), err);
    }
    if (decoded->size() > 32) {
      const std::string b64 = abex::crypto::base64_encode(*decoded);
      const std::string pem =
          "-----BEGIN PRIVATE KEY-----\n" + b64 +
          "\n-----END PRIVATE KEY-----\n";
      if (auto k = abex::crypto::Ed25519Key::from_pem_string(pem, nullptr);
          k.has_value()) {
        return k;
      }
    }
  }

  if (trimmed.find('\n') == std::string_view::npos &&
      trimmed.find('\r') == std::string_view::npos) {
    std::error_code ec;
    const std::filesystem::path p(trimmed);
    if (std::filesystem::exists(p, ec) && !ec &&
        std::filesystem::is_regular_file(p, ec) && !ec) {
      return abex::crypto::Ed25519Key::from_pem_file(std::string(trimmed), err);
    }
  }

  set_err(err,
          "unsupported Deribit private key format (expected PEM, file path, "
          "64-char hex seed, or Base64 Ed25519 key)");
  return std::nullopt;
}

std::string generate_deribit_nonce() {
  std::array<std::uint8_t, 16> bytes{};
  if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
    std::random_device rd;
    for (auto& b : bytes) {
      b = static_cast<std::uint8_t>(rd() & 0xFFu);
    }
  }
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.resize(32);
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    out[i * 2] = kHex[(bytes[i] >> 4) & 0x0F];
    out[i * 2 + 1] = kHex[bytes[i] & 0x0F];
  }
  return out;
}

std::optional<abex::Decimal> parse_deribit_decimal_token(
    std::string_view raw_json_token) {
  std::string_view s = trim_ws(raw_json_token);
  if (s.empty() || s == "null") {
    return std::nullopt;
  }
  if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
    s = trim_ws(s.substr(1, s.size() - 2));
  }
  if (s.empty() || s == "market_price" || s == "null") {
    return std::nullopt;
  }
  if (s.find_first_of("eE") != std::string_view::npos) {
    const std::string expanded = expand_scientific_decimal(s);
    if (expanded.empty()) {
      return std::nullopt;
    }
    return abex::Decimal::parse(expanded);
  }
  return abex::Decimal::parse(s);
}

abex::ErrorCode map_deribit_error(int code, std::string_view message) {
  switch (code) {
    case 10028:
      return abex::ErrorCode::RATE_LIMIT_EXCEEDED;
    case 10002:
    case 13004:
    case 13009:
      return abex::ErrorCode::VENUE_NOT_READY;
    case 10004:
    case 11044:
      return abex::ErrorCode::ORDER_NOT_FOUND;
    case 10040:
    case 10005:
    case 11043:
      return abex::ErrorCode::INVALID_ORDER_STATE;
    case 10009:
      return abex::ErrorCode::EXCHANGE_REJECTED;
    case 10020:
    case 11050: {
      const std::string lower = to_lower_ascii(message);
      if (lower.find("bad_request") != std::string::npos ||
          lower.find("invalid_params") != std::string::npos ||
          lower.find("missing") != std::string::npos) {
        return abex::ErrorCode::VALIDATION_ERROR;
      }
      return abex::ErrorCode::EXCHANGE_REJECTED;
    }
    default:
      return abex::ErrorCode::EXCHANGE_REJECTED;
  }
}

std::optional<abex::OrderStatus> map_deribit_order_status(
    std::string_view order_state,
    abex::Decimal amount,
    abex::Decimal filled_amount) {
  if (order_state == "open") {
    if (filled_amount.is_positive()) {
      if (amount.is_positive() && filled_amount >= amount) {
        return abex::OrderStatus::FILLED;
      }
      return abex::OrderStatus::PARTIALLY_FILLED;
    }
    return abex::OrderStatus::LIVE;
  }
  if (order_state == "filled") {
    return abex::OrderStatus::FILLED;
  }
  if (order_state == "cancelled" || order_state == "canceled") {
    return abex::OrderStatus::CANCELED;
  }
  if (order_state == "rejected") {
    return abex::OrderStatus::REJECTED;
  }
  if (order_state == "untriggered") {
    return abex::OrderStatus::LIVE;
  }
  return std::nullopt;
}

std::string_view map_deribit_tif(abex::TimeInForce tif,
                                 abex::OrderType type) noexcept {
  if (type == abex::OrderType::MARKET) {
    if (tif == abex::TimeInForce::FOK) {
      return "fill_or_kill";
    }
    return "immediate_or_cancel";
  }
  switch (tif) {
    case abex::TimeInForce::GTC:
      return "good_til_cancelled";
    case abex::TimeInForce::IOC:
      return "immediate_or_cancel";
    case abex::TimeInForce::FOK:
      return "fill_or_kill";
  }
  return "good_til_cancelled";
}

std::string compute_deribit_order_exec_key_str(
    std::string_view order_id,
    std::string_view order_state,
    std::string_view filled_amount,
    std::int64_t last_update_ts_ms,
    std::string_view price,
    std::string_view amount) {
  std::string out;
  out.reserve(32 + order_id.size() + order_state.size() + filled_amount.size() +
              price.size() + amount.size());
  out.append("deribit:order:");
  out.append(order_id);
  out.push_back(':');
  out.append(order_state);
  out.push_back(':');
  out.append(filled_amount);
  out.push_back(':');
  out.append(std::to_string(last_update_ts_ms));
  out.push_back(':');
  out.append(price);
  out.push_back(':');
  out.append(amount);
  return out;
}

std::uint64_t hash_exec_key_64(std::string_view key_str) noexcept {
  constexpr std::uint64_t kFnvOffset = 14695981039346656037ULL;
  constexpr std::uint64_t kFnvPrime = 1099511628211ULL;
  std::uint64_t h = kFnvOffset;
  for (unsigned char c : key_str) {
    h ^= static_cast<std::uint64_t>(c);
    h *= kFnvPrime;
  }
  return h == 0 ? 1ULL : h;
}

std::string build_deribit_auth_request_json(
    std::int64_t rpc_id,
    std::string_view client_id,
    const abex::crypto::Ed25519Key& key,
    std::int64_t timestamp_ms,
    std::string_view nonce,
    std::string_view data) {
  const std::string signature =
      abex::crypto::sign_deribit_auth(key, timestamp_ms, nonce, data);
  wire::RpcRequest<wire::AuthParams> req;
  req.id = rpc_id;
  req.method = "public/auth";
  req.params.grant_type = "client_signature";
  req.params.client_id = std::string(client_id);
  req.params.timestamp = timestamp_ms;
  req.params.nonce = std::string(nonce);
  req.params.data = std::string(data);
  req.params.signature = signature;
  return write_json_checked(req);
}

std::string build_deribit_set_heartbeat_json(std::int64_t rpc_id,
                                             std::int64_t interval_sec) {
  wire::RpcRequest<wire::SetHeartbeatParams> req;
  req.id = rpc_id;
  req.method = "public/set_heartbeat";
  req.params.interval = std::max<std::int64_t>(10, interval_sec);
  return write_json_checked(req);
}

std::string build_deribit_subscribe_json(
    std::int64_t rpc_id, std::span<const std::string_view> channels) {
  wire::RpcRequest<wire::SubscribeParams> req;
  req.id = rpc_id;
  req.method = "private/subscribe";
  req.params.channels.reserve(channels.size());
  for (const auto ch : channels) {
    req.params.channels.emplace_back(ch);
  }
  return write_json_checked(req);
}

std::string build_deribit_test_json(std::int64_t rpc_id) {
  wire::RpcRequest<wire::EmptyParams> req;
  req.id = rpc_id;
  req.method = "public/test";
  return write_json_checked(req);
}

bool encode_send_order_rpc(std::int64_t rpc_id,
                           const abex::SendOrderCmd& cmd,
                           std::string& method_out,
                           std::string& path_out,
                           std::string& body_out,
                           std::string* err) {
  if (cmd.client_order_id.empty()) {
    return set_err(err, "client_order_id must not be empty");
  }
  if (cmd.client_order_id.size() > 64) {
    return set_err(err, "Deribit label (client_order_id) exceeds 64 characters");
  }
  if (cmd.symbol.empty()) {
    return set_err(err, "symbol must not be empty");
  }
  if (!cmd.quantity.is_positive()) {
    return set_err(err, "quantity must be positive");
  }
  if (cmd.type == abex::OrderType::LIMIT) {
    if (!cmd.price.has_value() || !cmd.price->is_positive()) {
      return set_err(err, "LIMIT order requires positive price");
    }
  }

  method_out =
      (cmd.side == abex::Side::BUY) ? "private/buy" : "private/sell";
  path_out = "/api/v2/" + method_out;

  wire::RpcRequest<wire::BuySellParams> req;
  req.id = rpc_id;
  req.method = method_out;
  req.params.instrument_name = cmd.symbol;
  req.params.amount = glz::raw_json{cmd.quantity.to_string()};
  req.params.type =
      (cmd.type == abex::OrderType::LIMIT) ? "limit" : "market";
  if (cmd.type == abex::OrderType::LIMIT && cmd.price.has_value()) {
    req.params.price = glz::raw_json{cmd.price->to_string()};
  }
  req.params.label = cmd.client_order_id;
  req.params.time_in_force = std::string(map_deribit_tif(cmd.tif, cmd.type));

  body_out = write_json_checked(req);
  return true;
}

bool encode_modify_order_rpc(std::int64_t rpc_id,
                             const abex::ModifyOrderCmd& cmd,
                             std::string& path_out,
                             std::string& body_out,
                             std::string* err) {
  if (cmd.exchange_order_id.empty()) {
    return set_err(err, "Deribit private/edit requires exchange_order_id");
  }
  if (!cmd.new_price.has_value() && !cmd.new_quantity.has_value()) {
    return set_err(err, "modify_order requires new_price or new_quantity");
  }
  if (cmd.new_price.has_value() && !cmd.new_price->is_positive()) {
    return set_err(err, "modify_order new_price must be positive");
  }
  if (cmd.new_quantity.has_value() && !cmd.new_quantity->is_positive()) {
    return set_err(err, "modify_order new_quantity must be positive");
  }

  path_out = "/api/v2/private/edit";
  wire::RpcRequest<wire::EditParams> req;
  req.id = rpc_id;
  req.method = "private/edit";
  req.params.order_id = cmd.exchange_order_id;
  if (cmd.new_quantity.has_value()) {
    req.params.amount = glz::raw_json{cmd.new_quantity->to_string()};
  } else if (cmd.remaining_quantity.is_positive()) {
    req.params.amount = glz::raw_json{cmd.remaining_quantity.to_string()};
  }
  if (cmd.new_price.has_value()) {
    req.params.price = glz::raw_json{cmd.new_price->to_string()};
  }

  body_out = write_json_checked(req);
  return true;
}

bool encode_cancel_order_rpc(std::int64_t rpc_id,
                             const abex::CancelOrderCmd& cmd,
                             std::string& method_out,
                             std::string& path_out,
                             std::string& body_out,
                             bool& is_by_label_out,
                             std::string* err) {
  if (!cmd.exchange_order_id.empty()) {
    is_by_label_out = false;
    method_out = "private/cancel";
    path_out = "/api/v2/private/cancel";
    wire::RpcRequest<wire::CancelParams> req;
    req.id = rpc_id;
    req.method = method_out;
    req.params.order_id = cmd.exchange_order_id;
    body_out = write_json_checked(req);
    return true;
  }

  if (cmd.client_order_id.empty()) {
    return set_err(
        err, "cancel_order requires exchange_order_id or client_order_id");
  }
  if (cmd.client_order_id.size() > 64) {
    return set_err(err, "Deribit label (client_order_id) exceeds 64 characters");
  }

  is_by_label_out = true;
  method_out = "private/cancel_by_label";
  path_out = "/api/v2/private/cancel_by_label";
  wire::RpcRequest<wire::CancelByLabelParams> req;
  req.id = rpc_id;
  req.method = method_out;
  req.params.label = cmd.client_order_id;
  body_out = write_json_checked(req);
  return true;
}

void encode_query_open_orders_rpc(std::int64_t rpc_id,
                                  const abex::QueryOpenOrdersCmd& cmd,
                                  std::string& path_out,
                                  std::string& body_out) {
  wire::RpcRequest<wire::GetOpenOrdersParams> req;
  req.id = rpc_id;
  if (cmd.symbol.has_value() && !cmd.symbol->empty()) {
    req.method = "private/get_open_orders_by_instrument";
    path_out = "/api/v2/private/get_open_orders_by_instrument";
    req.params.instrument_name = *cmd.symbol;
  } else {
    req.method = "private/get_open_orders";
    path_out = "/api/v2/private/get_open_orders";
  }
  body_out = write_json_checked(req);
}

bool encode_query_order_status_rpc(std::int64_t rpc_id,
                                   const abex::QueryOrderStatusCmd& cmd,
                                   std::string& path_out,
                                   std::string& body_out,
                                   bool& is_by_label_out,
                                   std::string* err) {
  if (!cmd.exchange_order_id.empty()) {
    is_by_label_out = false;
    path_out = "/api/v2/private/get_order_state";
    wire::RpcRequest<wire::GetOrderStateParams> req;
    req.id = rpc_id;
    req.method = "private/get_order_state";
    req.params.order_id = cmd.exchange_order_id;
    body_out = write_json_checked(req);
    return true;
  }

  if (cmd.client_order_id.empty()) {
    return set_err(
        err,
        "query_order_status requires exchange_order_id or client_order_id");
  }
  is_by_label_out = true;
  path_out = "/api/v2/private/get_order_state_by_label";
  wire::RpcRequest<wire::GetOrderStateByLabelParams> req;
  req.id = rpc_id;
  req.method = "private/get_order_state_by_label";
  req.params.label = cmd.client_order_id;
  req.params.currency = infer_deribit_currency(cmd.symbol);
  body_out = write_json_checked(req);
  return true;
}

bool normalize_deribit_order_json(
    std::string_view order_json,
    abex::EventSource source,
    std::int64_t recv_ts_ms,
    abex::NormalizedEvent& out,
    std::string_view fallback_client_order_id,
    std::span<const abex::TradeEvent> associated_trades,
    std::string* err) {
  wire::DeribitOrderWire w{};
  const auto ec = glz::read<kReadOpts>(w, order_json);
  if (ec) {
    return set_err(err, "failed to parse Deribit order JSON: " +
                            glz::format_error(ec, order_json));
  }
  if (w.order_id.empty()) {
    return set_err(err, "Deribit order missing order_id");
  }

  const auto amount_opt = parse_deribit_decimal_token(w.amount.str);
  const auto filled_opt = parse_deribit_decimal_token(w.filled_amount.str);
  const abex::Decimal amount = amount_opt.value_or(abex::Decimal::zero());
  const abex::Decimal filled = filled_opt.value_or(abex::Decimal::zero());
  const auto price_opt = parse_deribit_decimal_token(w.price.str);
  const auto avg_opt = parse_deribit_decimal_token(w.average_price.str);

  const auto mapped_status =
      map_deribit_order_status(w.order_state, amount, filled);
  if (!mapped_status.has_value()) {
    return set_err(err, "unrecognized Deribit order_state: '" + w.order_state + "'");
  }

  const abex::Decimal price = price_opt.value_or(abex::Decimal::zero());
  const std::int64_t ts_ms =
      w.last_update_timestamp > 0 ? w.last_update_timestamp
                                  : w.creation_timestamp;

  abex::Decimal cum_quote = abex::Decimal::zero();
  if (filled.is_positive()) {
    if (avg_opt.has_value() && avg_opt->is_positive()) {
      cum_quote = safe_mul(filled, *avg_opt).value_or(abex::Decimal::zero());
    } else if (!associated_trades.empty()) {
      for (const auto& t : associated_trades) {
        if (t.exchange_order_id.empty() || t.exchange_order_id == w.order_id) {
          const auto tq = safe_mul(t.quantity, t.price);
          if (tq.has_value()) {
            cum_quote = cum_quote.checked_add(*tq).value_or(cum_quote);
          }
        }
      }
    } else if (price.is_positive()) {
      cum_quote = safe_mul(filled, price).value_or(abex::Decimal::zero());
    }
  }

  const std::string price_key =
      price_opt.has_value() ? price_opt->to_string() : "market_price";
  const std::string exec_key_str = compute_deribit_order_exec_key_str(
      w.order_id, w.order_state, filled.to_string(), ts_ms, price_key,
      amount.to_string());

  out = abex::NormalizedEvent{};
  out.exec_key_str = exec_key_str;
  out.exec_key = hash_exec_key_64(exec_key_str);
  out.source = source;
  out.venue = abex::Venue::DERIBIT;
  out.symbol = std::move(w.instrument_name);
  out.client_order_id =
      !w.label.empty() ? std::move(w.label) : std::string(fallback_client_order_id);
  out.venue_cid = out.client_order_id;
  out.exchange_order_id = std::move(w.order_id);
  out.status = *mapped_status;
  out.modify_outcome = abex::ModifyOutcome::NONE;
  out.price = price;
  out.quantity = amount;
  out.leg_cum_filled_qty = filled;
  out.leg_cum_filled_quote = cum_quote;
  out.exchange_ts_ms = ts_ms;
  out.recv_ts_ms = recv_ts_ms;
  if (!associated_trades.empty()) {
    const auto& last_trade = associated_trades.back();
    out.last_fill_qty = last_trade.quantity;
    out.last_fill_price = last_trade.price;
    out.trade_id = last_trade.trade_id;
  }
  return true;
}

bool normalize_deribit_trade_json(std::string_view trade_json,
                                std::int64_t recv_ts_ms,
                                abex::TradeEvent& out,
                                std::string* err) {
  wire::DeribitTradeWire w{};
  const auto ec = glz::read<kReadOpts>(w, trade_json);
  if (ec) {
    return set_err(err, "failed to parse Deribit trade JSON: " +
                            glz::format_error(ec, trade_json));
  }
  if (w.trade_id.empty()) {
    return set_err(err, "Deribit trade missing trade_id");
  }

  const auto price_opt = parse_deribit_decimal_token(w.price.str);
  const auto qty_opt = parse_deribit_decimal_token(w.amount.str);
  const auto fee_opt = parse_deribit_decimal_token(w.fee.str);
  if (!price_opt.has_value() || !qty_opt.has_value()) {
    return set_err(err, "Deribit trade missing valid price or amount");
  }

  out = abex::TradeEvent{};
  out.venue = abex::Venue::DERIBIT;
  out.symbol = std::move(w.instrument_name);
  out.trade_id = std::move(w.trade_id);
  out.exchange_order_id = std::move(w.order_id);
  out.client_order_id = std::move(w.label);
  out.side = (to_lower_ascii(w.direction) == "sell") ? abex::Side::SELL
                                                     : abex::Side::BUY;
  out.price = *price_opt;
  out.quantity = *qty_opt;
  out.fee = fee_opt.value_or(abex::Decimal::zero());
  out.fee_currency = std::move(w.fee_currency);
  out.exchange_ts_ms = w.timestamp;
  out.recv_ts_ms = recv_ts_ms;
  return true;
}

ParsedDeribitWsMessage parse_deribit_ws_message(std::string_view payload,
                                                std::int64_t recv_ts_ms) {
  ParsedDeribitWsMessage out;
  wire::WsMessagePeek peek{};
  const auto ec = glz::read<kReadOpts>(peek, payload);
  if (ec) {
    out.kind = DeribitWsMsgKind::INVALID;
    out.error = "JSON parse error: " + glz::format_error(ec, payload);
    return out;
  }

  if (peek.id.has_value() && !peek.method.has_value()) {
    out.kind = DeribitWsMsgKind::RPC_RESPONSE;
    out.rpc_id = peek.id;
    out.rpc_error = std::move(peek.error);
    if (peek.result.has_value()) {
      out.result_json = std::move(peek.result->str);
    }
    return out;
  }

  if (!peek.method.has_value()) {
    out.kind = DeribitWsMsgKind::INVALID;
    out.error = "Deribit WS message missing both id and method";
    return out;
  }

  if (*peek.method == "heartbeat") {
    if (!peek.params.has_value()) {
      out.kind = DeribitWsMsgKind::HEARTBEAT_KEEPALIVE;
      return out;
    }
    wire::WsHeartbeatParams hb{};
    if (glz::read<kReadOpts>(hb, peek.params->str)) {
      out.kind = DeribitWsMsgKind::INVALID;
      out.error = "invalid heartbeat params";
      return out;
    }
    out.kind = (hb.type == "test_request")
                   ? DeribitWsMsgKind::HEARTBEAT_TEST_REQUEST
                   : DeribitWsMsgKind::HEARTBEAT_KEEPALIVE;
    return out;
  }

  if (*peek.method == "subscription") {
    if (!peek.params.has_value()) {
      out.kind = DeribitWsMsgKind::INVALID;
      out.error = "subscription message missing params";
      return out;
    }
    wire::WsSubscriptionParams sub{};
    const auto sub_ec = glz::read<kReadOpts>(sub, peek.params->str);
    if (sub_ec) {
      out.kind = DeribitWsMsgKind::INVALID;
      out.error = "invalid subscription params: " +
                  glz::format_error(sub_ec, peek.params->str);
      return out;
    }
    out.channel = std::move(sub.channel);

    const std::string_view data_sv = trim_ws(sub.data.str);
    if (out.channel.starts_with("user.orders.")) {
      out.kind = DeribitWsMsgKind::SUBSCRIPTION_ORDERS;
      if (!data_sv.empty() && data_sv.front() == '[') {
        std::vector<glz::raw_json> arr;
        if (glz::read<kReadOpts>(arr, data_sv)) {
          out.kind = DeribitWsMsgKind::INVALID;
          out.error = "failed to parse user.orders array";
          return out;
        }
        for (const auto& elem : arr) {
          abex::NormalizedEvent ev;
          std::string norm_err;
          if (!normalize_deribit_order_json(
                  elem.str, abex::EventSource::EXCHANGE_WS, recv_ts_ms, ev,
                  {}, {}, &norm_err)) {
            out.kind = DeribitWsMsgKind::INVALID;
            out.error = std::move(norm_err);
            return out;
          }
          out.orders.push_back(std::move(ev));
        }
      } else {
        abex::NormalizedEvent ev;
        std::string norm_err;
        if (!normalize_deribit_order_json(
                data_sv, abex::EventSource::EXCHANGE_WS, recv_ts_ms, ev, {},
                {}, &norm_err)) {
          out.kind = DeribitWsMsgKind::INVALID;
          out.error = std::move(norm_err);
          return out;
        }
        out.orders.push_back(std::move(ev));
      }
      return out;
    }

    if (out.channel.starts_with("user.trades.")) {
      out.kind = DeribitWsMsgKind::SUBSCRIPTION_TRADES;
      if (!data_sv.empty() && data_sv.front() == '[') {
        std::vector<glz::raw_json> arr;
        if (glz::read<kReadOpts>(arr, data_sv)) {
          out.kind = DeribitWsMsgKind::INVALID;
          out.error = "failed to parse user.trades array";
          return out;
        }
        for (const auto& elem : arr) {
          abex::TradeEvent trd;
          std::string norm_err;
          if (!normalize_deribit_trade_json(elem.str, recv_ts_ms, trd,
                                            &norm_err)) {
            out.kind = DeribitWsMsgKind::INVALID;
            out.error = std::move(norm_err);
            return out;
          }
          out.trades.push_back(std::move(trd));
        }
      } else {
        abex::TradeEvent trd;
        std::string norm_err;
        if (!normalize_deribit_trade_json(data_sv, recv_ts_ms, trd, &norm_err)) {
          out.kind = DeribitWsMsgKind::INVALID;
          out.error = std::move(norm_err);
          return out;
        }
        out.trades.push_back(std::move(trd));
      }
      return out;
    }

    out.kind = DeribitWsMsgKind::OTHER_NOTIFICATION;
    return out;
  }

  out.kind = DeribitWsMsgKind::OTHER_NOTIFICATION;
  return out;
}

ParsedDeribitRestResponse parse_deribit_rest_response(std::string_view body) {
  ParsedDeribitRestResponse out;
  wire::RpcResponseEnvelope env{};
  const auto ec = glz::read<kReadOpts>(env, body);
  if (ec) {
    out.ok = false;
    out.error = "failed to parse Deribit JSON-RPC response: " +
                glz::format_error(ec, body);
    return out;
  }
  if (env.error.has_value()) {
    out.ok = false;
    out.rpc_error = std::move(env.error);
    out.error = out.rpc_error->message;
    return out;
  }
  if (!env.result.has_value()) {
    out.ok = false;
    out.error = "Deribit JSON-RPC response missing both result and error";
    return out;
  }
  out.ok = true;
  out.result_json = std::move(env.result->str);
  return out;
}

// =============================================================================
// DeribitOe Async Adapter
// =============================================================================

namespace {

abex::net::HttpClientConfig make_http_cfg(const DeribitOeConfig& cfg) {
  abex::net::HttpClientConfig h;
  h.base_url = cfg.rest_url;
  h.tls_ctx = cfg.tls_ctx;
  h.connect_timeout_ms = cfg.request_timeout_ms;
  h.default_request_timeout_ms = cfg.request_timeout_ms;
  h.keep_alive = true;
  return h;
}

abex::net::WsClientConfig make_ws_cfg(const DeribitOeConfig& cfg) {
  abex::net::WsClientConfig w;
  w.url = cfg.ws_url;
  w.tls_ctx = cfg.tls_ctx;
  w.connect_timeout_ms = cfg.request_timeout_ms;
  w.ping_interval_ms = 15000;
  w.idle_timeout_ms = 45000;
  w.auto_reconnect = true;
  return w;
}

}  // namespace

DeribitOe::DeribitOe(abex::net::Reactor& reactor,
                     DeribitOeConfig config,
                     abex::oe::OeServer* oe_server)
    : reactor_(reactor),
      config_(std::move(config)),
      oe_server_(oe_server),
      rate_limiter_(config_.rate_limiter_config, config_.clock),
      http_client_(reactor_, make_http_cfg(config_)),
      ws_client_(reactor_, make_ws_cfg(config_)) {
  ws_client_.set_on_open([this]() { on_ws_open(); });
  ws_client_.set_on_message(
      [this](std::uint8_t opcode, std::string_view payload) {
        on_ws_message(opcode, payload);
      });
  ws_client_.set_on_close([this](std::uint16_t code, std::string_view reason) {
    on_ws_close(code, reason);
  });
  ws_client_.set_on_error([this](std::string_view err) { on_ws_error(err); });

  if (oe_server_ != nullptr) {
    oe_server_->set_command_handler(
        [this](std::uint64_t sid, const abex::protocol::WireEnvelope& env) {
          handle_command(sid, env);
        });
    oe_server_->set_on_session_authenticated(
        [this](std::uint64_t sid, const abex::protocol::LoginRequest&) {
          if (oe_server_ != nullptr) {
            oe_server_->send_health(sid, "", health_snapshot());
          }
        });
  }
}

DeribitOe::~DeribitOe() {
  stop();
  if (oe_server_ != nullptr) {
    oe_server_->set_command_handler(nullptr);
    oe_server_->set_on_session_authenticated(nullptr);
  }
}

std::int64_t DeribitOe::steady_now_ms() const {
  if (config_.clock) {
    return config_.clock();
  }
  return abex::oe::default_steady_ms();
}

std::int64_t DeribitOe::wall_now_ms() const {
  if (config_.wall_clock_ms) {
    return config_.wall_clock_ms();
  }
  return abex::realtime_ms();
}

void DeribitOe::audit_log(abex::logging::LogLevel level,
                          std::string_view msg) const noexcept {
  if (config_.shm_log != nullptr && config_.shm_log->is_open()) {
    (void)config_.shm_log->write(config_.shm_log_ring_index, level,
                                  "deribit_oe", msg);
  }
}

bool DeribitOe::start(std::string* err) {
  if (running_) {
    return true;
  }
  if (config_.client_id.empty()) {
    return set_err(err, "Deribit client_id must not be empty");
  }
  auto key = load_deribit_signing_key(config_.private_key, err);
  if (!key.has_value() || !key->has_private_key()) {
    if (err != nullptr && err->empty()) {
      *err = "Deribit signing key must contain private key material";
    }
    return false;
  }
  signing_key_ = std::move(*key);
  running_ = true;
  ws_connect_initiated_ = false;
  health_detail_ = "syncing_clock";
  publish_health();
  start_clock_sync(true);
  return true;
}

void DeribitOe::stop() {
  if (!running_) {
    return;
  }
  running_ = false;
  if (clock_sync_timer_id_ != 0) {
    reactor_.cancel_timer(clock_sync_timer_id_);
    clock_sync_timer_id_ = 0;
  }
  if (token_refresh_timer_id_ != 0) {
    reactor_.cancel_timer(token_refresh_timer_id_);
    token_refresh_timer_id_ = 0;
  }
  if (retry_timer_id_ != 0) {
    reactor_.cancel_timer(retry_timer_id_);
    retry_timer_id_ = 0;
  }

  pending_ws_rpcs_.clear();
  for (auto& waiter : auth_waiters_) {
    if (waiter.cb) {
      waiter.cb(false, std::nullopt);
    }
  }
  auth_waiters_.clear();

  exchange_ws_connected_ = false;
  ws_authenticated_ = false;
  ws_subscribed_ = false;
  rest_authenticated_ = false;
  rest_auth_in_flight_ = false;
  ready_ = false;
  ws_connect_initiated_ = false;
  access_token_.clear();
  refresh_token_.clear();
  health_detail_ = "stopped";

  ws_client_.disconnect();
  http_client_.close();
  alive_token_.reset();
}

void DeribitOe::sync_clock_now() {
  if (!running_) {
    return;
  }
  start_clock_sync(false);
}

void DeribitOe::start_clock_sync(bool initial_connect) {
  if (!running_) {
    return;
  }
  const std::int64_t t0_ms = wall_now_ms();
  std::weak_ptr<bool> weak_alive = alive_token_;

  http_client_.get(
      "/api/v2/public/get_time",
      [this, weak_alive, t0_ms, initial_connect](
          abex::net::HttpClientResponse resp) {
        if (weak_alive.expired() || !running_) {
          return;
        }
        if (!resp.ok || resp.status_code < 200 || resp.status_code >= 300) {
          audit_log(abex::logging::LogLevel::WARN,
                    "get_time failed: " + resp.error);
          if (initial_connect) {
            health_detail_ = "clock_sync_retrying";
            publish_health();
            schedule_startup_retry();
          }
          return;
        }

        wire::TimeResponseEnvelope parsed{};
        if (glz::read<kReadOpts>(parsed, resp.body) ||
            !parsed.result.has_value()) {
          audit_log(abex::logging::LogLevel::WARN,
                    "get_time invalid response body");
          if (initial_connect) {
            schedule_startup_retry();
          }
          return;
        }

        const std::int64_t t1_ms = wall_now_ms();
        const std::int64_t local_mid_ms =
            t0_ms + ((t1_ms - t0_ms) / 2);
        clock_offset_.update(*parsed.result, local_mid_ms);
        audit_log(abex::logging::LogLevel::INFO,
                  "clock synced offset_ms=" +
                      std::to_string(clock_offset_.offset_ms()));

        schedule_clock_sync_timer();
        if (initial_connect) {
          authenticate_rest(true);
        } else {
          publish_health();
        }
      });
}

void DeribitOe::schedule_clock_sync_timer() {
  if (!running_ || config_.clock_sync_interval_ms <= 0) {
    return;
  }
  if (clock_sync_timer_id_ != 0) {
    reactor_.cancel_timer(clock_sync_timer_id_);
  }
  std::weak_ptr<bool> weak_alive = alive_token_;
  clock_sync_timer_id_ = reactor_.add_timer(
      config_.clock_sync_interval_ms, [this, weak_alive]() {
        clock_sync_timer_id_ = 0;
        if (!weak_alive.expired() && running_) {
          start_clock_sync(false);
        }
      });
}

void DeribitOe::schedule_startup_retry() {
  if (!running_ || retry_timer_id_ != 0) {
    return;
  }
  std::weak_ptr<bool> weak_alive = alive_token_;
  const std::int64_t delay = std::max<std::int64_t>(50, config_.retry_backoff_ms);
  retry_timer_id_ = reactor_.add_timer(delay, [this, weak_alive]() {
    retry_timer_id_ = 0;
    if (weak_alive.expired() || !running_) {
      return;
    }
    if (!rest_authenticated_) {
      start_clock_sync(true);
    }
  });
}

void DeribitOe::authenticate_rest(bool connect_ws_after) {
  if (!running_ || rest_auth_in_flight_) {
    return;
  }
  rest_auth_in_flight_ = true;

  const auto decision = rate_limiter_.try_acquire(RateLimitOp::QUERY);
  if (!decision.allowed) {
    rest_auth_in_flight_ = false;
    schedule_startup_retry();
    return;
  }

  const std::int64_t ts_ms = clock_offset_.adjust(wall_now_ms());
  const std::string nonce = generate_deribit_nonce();
  const std::string body = build_deribit_auth_request_json(
      next_rpc_id_++, config_.client_id, signing_key_, ts_ms, nonce, "");

  abex::net::HttpClientRequest req;
  req.method = "POST";
  req.path = "/api/v2/public/auth";
  req.headers.push_back({"Content-Type", "application/json"});
  req.body = body;

  std::weak_ptr<bool> weak_alive = alive_token_;
  http_client_.request(
      std::move(req),
      [this, weak_alive, connect_ws_after](abex::net::HttpClientResponse resp) {
        if (weak_alive.expired() || !running_) {
          return;
        }
        rest_auth_in_flight_ = false;

        auto notify_waiters = [&](bool ok,
                                  const std::optional<DeribitRpcError>& err) {
          auto waiters = std::move(auth_waiters_);
          auth_waiters_.clear();
          for (auto& w : waiters) {
            if (w.cb) {
              w.cb(ok, err);
            }
          }
        };

        if (!resp.ok) {
          rate_limiter_.on_success();
          rest_authenticated_ = false;
          update_ready_state("rest_auth_transport_error");
          notify_waiters(false, std::nullopt);
          if (connect_ws_after) {
            schedule_startup_retry();
          }
          return;
        }

        const auto parsed = parse_deribit_rest_response(resp.body);
        if (!parsed.ok) {
          if (parsed.rpc_error.has_value() && parsed.rpc_error->code == 10028) {
            rate_limiter_.on_too_many_requests();
          }
          rest_authenticated_ = false;
          update_ready_state("rest_auth_failed");
          notify_waiters(false, parsed.rpc_error);
          if (connect_ws_after) {
            schedule_startup_retry();
          }
          return;
        }

        rate_limiter_.on_success();
        DeribitAuthResult auth_res{};
        if (glz::read<kReadOpts>(auth_res, parsed.result_json) ||
            auth_res.access_token.empty()) {
          rest_authenticated_ = false;
          update_ready_state("rest_auth_parse_error");
          notify_waiters(false, std::nullopt);
          if (connect_ws_after) {
            schedule_startup_retry();
          }
          return;
        }

        access_token_ = std::move(auth_res.access_token);
        refresh_token_ = std::move(auth_res.refresh_token);
        const std::int64_t expires_sec =
            auth_res.expires_in > 0 ? auth_res.expires_in : 900;
        token_expires_at_ms_ = steady_now_ms() + expires_sec * 1000;
        rest_authenticated_ = true;

        schedule_token_refresh(expires_sec);
        update_ready_state(ws_subscribed_ ? "ready" : "connecting_ws");
        notify_waiters(true, std::nullopt);

        if (connect_ws_after && !ws_connect_initiated_) {
          ws_connect_initiated_ = true;
          ws_client_.connect();
        }
      });
}

void DeribitOe::schedule_token_refresh(std::int64_t expires_in_sec) {
  if (!running_ || expires_in_sec <= 0) {
    return;
  }
  if (token_refresh_timer_id_ != 0) {
    reactor_.cancel_timer(token_refresh_timer_id_);
  }
  // Proactive refresh at ~80% of expires_in.
  const std::int64_t refresh_delay_ms =
      std::max<std::int64_t>(500, expires_in_sec * 800);
  std::weak_ptr<bool> weak_alive = alive_token_;
  token_refresh_timer_id_ = reactor_.add_timer(
      refresh_delay_ms, [this, weak_alive]() {
        token_refresh_timer_id_ = 0;
        if (!weak_alive.expired() && running_) {
          authenticate_rest(false);
        }
      });
}

void DeribitOe::on_ws_open() {
  if (!running_) {
    return;
  }
  exchange_ws_connected_ = true;
  ws_authenticated_ = false;
  ws_subscribed_ = false;
  pending_ws_rpcs_.clear();
  update_ready_state("ws_authenticating");

  const std::int64_t rpc_id = next_rpc_id_++;
  const std::int64_t ts_ms = clock_offset_.adjust(wall_now_ms());
  const std::string nonce = generate_deribit_nonce();
  send_ws_rpc(WsRpcKind::AUTH,
              build_deribit_auth_request_json(
                  rpc_id, config_.client_id, signing_key_, ts_ms, nonce, ""));
  pending_ws_rpcs_[rpc_id] = WsRpcKind::AUTH;
}

void DeribitOe::send_ws_rpc(WsRpcKind kind, std::string json_payload) {
  (void)kind;
  audit_log(abex::logging::LogLevel::DEBUG, "ws_tx: " + json_payload);
  ws_client_.send_text(std::move(json_payload));
}

void DeribitOe::on_ws_message(std::uint8_t /*opcode*/,
                              std::string_view payload) {
  if (!running_) {
    return;
  }
  audit_log(abex::logging::LogLevel::DEBUG,
            "ws_rx: " + std::string(payload));

  const auto parsed = parse_deribit_ws_message(payload, wall_now_ms());
  switch (parsed.kind) {
    case DeribitWsMsgKind::INVALID:
      audit_log(abex::logging::LogLevel::WARN,
                "invalid Deribit WS frame: " + parsed.error);
      return;

    case DeribitWsMsgKind::RPC_RESPONSE: {
      if (!parsed.rpc_id.has_value()) {
        return;
      }
      const auto it = pending_ws_rpcs_.find(*parsed.rpc_id);
      if (it == pending_ws_rpcs_.end()) {
        return;
      }
      const WsRpcKind kind = it->second;
      pending_ws_rpcs_.erase(it);

      if (parsed.rpc_error.has_value()) {
        audit_log(abex::logging::LogLevel::ERROR,
                  "WS RPC error code=" +
                      std::to_string(parsed.rpc_error->code) + " msg=" +
                      parsed.rpc_error->message);
        if (kind == WsRpcKind::AUTH || kind == WsRpcKind::SUBSCRIBE) {
          ws_authenticated_ = false;
          ws_subscribed_ = false;
          update_ready_state("ws_rpc_error");
          ws_client_.close(1011, "ws_handshake_rpc_failed");
          return;
        }
      }

      if (kind == WsRpcKind::AUTH) {
        ws_authenticated_ = true;
        update_ready_state("ws_setting_heartbeat");
        const std::int64_t hb_id = next_rpc_id_++;
        pending_ws_rpcs_[hb_id] = WsRpcKind::SET_HEARTBEAT;
        ws_client_.send_text(build_deribit_set_heartbeat_json(
            hb_id, config_.ws_heartbeat_interval_sec));
      } else if (kind == WsRpcKind::SET_HEARTBEAT) {
        update_ready_state("ws_subscribing");
        const std::int64_t sub_id = next_rpc_id_++;
        const std::array<std::string_view, 2> channels{
            kChannelUserOrders, kChannelUserTrades};
        pending_ws_rpcs_[sub_id] = WsRpcKind::SUBSCRIBE;
        ws_client_.send_text(build_deribit_subscribe_json(sub_id, channels));
      } else if (kind == WsRpcKind::SUBSCRIBE) {
        ws_subscribed_ = true;
        last_heartbeat_ms_ = steady_now_ms();
        update_ready_state("ready");
      } else if (kind == WsRpcKind::TEST) {
        last_heartbeat_ms_ = steady_now_ms();
      }
      return;
    }

    case DeribitWsMsgKind::HEARTBEAT_TEST_REQUEST: {
      last_heartbeat_ms_ = steady_now_ms();
      const std::int64_t test_id = next_rpc_id_++;
      pending_ws_rpcs_[test_id] = WsRpcKind::TEST;
      ws_client_.send_text(build_deribit_test_json(test_id));
      return;
    }

    case DeribitWsMsgKind::HEARTBEAT_KEEPALIVE:
      last_heartbeat_ms_ = steady_now_ms();
      return;

    case DeribitWsMsgKind::SUBSCRIPTION_ORDERS:
      for (const auto& ev : parsed.orders) {
        emit_event(0, "", ev);
      }
      return;

    case DeribitWsMsgKind::SUBSCRIPTION_TRADES:
      for (const auto& trd : parsed.trades) {
        emit_trade(0, "", trd);
      }
      return;

    case DeribitWsMsgKind::OTHER_NOTIFICATION:
      return;
  }
}

void DeribitOe::on_ws_close(std::uint16_t /*code*/, std::string_view reason) {
  if (!running_) {
    return;
  }
  exchange_ws_connected_ = false;
  ws_authenticated_ = false;
  ws_subscribed_ = false;
  pending_ws_rpcs_.clear();
  update_ready_state(reason.empty() ? "ws_closed" : std::string(reason));
}

void DeribitOe::on_ws_error(std::string_view err) {
  if (!running_) {
    return;
  }
  audit_log(abex::logging::LogLevel::WARN,
            "WS error: " + std::string(err));
  update_ready_state(err);
}

void DeribitOe::update_ready_state(std::string_view detail) {
  ready_ = running_ && exchange_ws_connected_ && ws_authenticated_ &&
           ws_subscribed_ && rest_authenticated_;
  if (!detail.empty()) {
    health_detail_.assign(detail);
  }
  publish_health();
}

abex::VenueHealthSnapshot DeribitOe::health_snapshot() const {
  abex::VenueHealthSnapshot snap;
  snap.venue = abex::Venue::DERIBIT;
  snap.oe_connected =
      oe_server_ != nullptr ? oe_server_->authenticated_session_count() > 0
                            : true;
  snap.exchange_ws_connected = exchange_ws_connected_;
  snap.authenticated = ws_authenticated_ && rest_authenticated_;
  snap.ready = ready_;
  snap.clock_offset_ms = clock_offset_.offset_ms();
  snap.last_heartbeat_ms = last_heartbeat_ms_;
  snap.active_oe_instance_id = config_.instance_id;
  snap.rate_limit_used_pct = rate_limiter_.used_pct();
  snap.rate_limit_cooldown_until_ms = rate_limiter_.cooldown_until_ms();
  snap.detail = health_detail_;
  return snap;
}

void DeribitOe::publish_health() {
  const auto snap = health_snapshot();
  if (oe_server_ != nullptr) {
    (void)oe_server_->broadcast_health("", snap);
  }
  if (on_health_) {
    on_health_(snap);
  }
}

void DeribitOe::emit_event(std::uint64_t session_id,
                           std::string_view req_id,
                           const abex::NormalizedEvent& ev) {
  if (oe_server_ != nullptr) {
    if (session_id != 0) {
      (void)oe_server_->send_event(session_id, req_id, ev);
    } else {
      (void)oe_server_->broadcast_event(req_id, ev);
    }
  }
  if (on_event_) {
    on_event_(session_id, req_id, ev);
  }
}

void DeribitOe::emit_trade(std::uint64_t session_id,
                           std::string_view req_id,
                           const abex::TradeEvent& trade) {
  if (oe_server_ != nullptr) {
    if (session_id != 0) {
      (void)oe_server_->send_trade(session_id, req_id, trade);
    } else {
      (void)oe_server_->broadcast_trade(req_id, trade);
    }
  }
  if (on_trade_) {
    on_trade_(session_id, req_id, trade);
  }
}

void DeribitOe::emit_error_ack(std::uint64_t session_id,
                               std::string_view req_id,
                               const abex::oe::OeErrorAck& ack) {
  if (oe_server_ != nullptr && session_id != 0) {
    (void)oe_server_->send_error_ack(session_id, req_id, ack);
  }
  if (on_error_ack_) {
    on_error_ack_(session_id, req_id, ack);
  }
}

void DeribitOe::handle_command(std::uint64_t session_id,
                               const abex::protocol::WireEnvelope& env) {
  if (!running_) {
    emit_error_ack(session_id, env.req_id,
                   OeErrorAck{
                       .req_id = env.req_id,
                       .venue = abex::Venue::DERIBIT,
                       .code = abex::ErrorCode::VENUE_NOT_READY,
                       .message = "Deribit OE adapter is not running",
                   });
    return;
  }

  if (env.msg_kind == abex::oe::msg_kind::kSendOrder) {
    abex::SendOrderCmd cmd{};
    if (const auto ec = glz::read_json(cmd, env.payload_json); ec) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .venue = abex::Venue::DERIBIT,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "invalid SendOrderCmd JSON: " +
                                    glz::format_error(ec, env.payload_json),
                     });
      return;
    }
    if (cmd.venue != abex::Venue::DERIBIT) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .client_order_id = cmd.client_order_id,
                         .venue = abex::Venue::DERIBIT,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "venue mismatch: expected DERIBIT",
                     });
      return;
    }
    handle_send_order(session_id, env.req_id, cmd);
    return;
  }

  if (env.msg_kind == abex::oe::msg_kind::kModifyOrder) {
    abex::ModifyOrderCmd cmd{};
    if (const auto ec = glz::read_json(cmd, env.payload_json); ec) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .venue = abex::Venue::DERIBIT,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "invalid ModifyOrderCmd JSON: " +
                                    glz::format_error(ec, env.payload_json),
                     });
      return;
    }
    if (cmd.venue != abex::Venue::DERIBIT) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .client_order_id = cmd.client_order_id,
                         .venue = abex::Venue::DERIBIT,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "venue mismatch: expected DERIBIT",
                     });
      return;
    }
    handle_modify_order(session_id, env.req_id, cmd);
    return;
  }

  if (env.msg_kind == abex::oe::msg_kind::kCancelOrder) {
    abex::CancelOrderCmd cmd{};
    if (const auto ec = glz::read_json(cmd, env.payload_json); ec) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .venue = abex::Venue::DERIBIT,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "invalid CancelOrderCmd JSON: " +
                                    glz::format_error(ec, env.payload_json),
                     });
      return;
    }
    if (cmd.venue != abex::Venue::DERIBIT) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .client_order_id = cmd.client_order_id,
                         .venue = abex::Venue::DERIBIT,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "venue mismatch: expected DERIBIT",
                     });
      return;
    }
    handle_cancel_order(session_id, env.req_id, cmd);
    return;
  }

  if (env.msg_kind == abex::oe::msg_kind::kQueryOpenOrders) {
    abex::QueryOpenOrdersCmd cmd{};
    if (const auto ec = glz::read_json(cmd, env.payload_json); ec) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .venue = abex::Venue::DERIBIT,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "invalid QueryOpenOrdersCmd JSON: " +
                                    glz::format_error(ec, env.payload_json),
                     });
      return;
    }
    if (cmd.venue.has_value() && *cmd.venue != abex::Venue::DERIBIT) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .venue = abex::Venue::DERIBIT,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "venue mismatch: expected DERIBIT",
                     });
      return;
    }
    handle_query_open_orders(session_id, env.req_id, cmd);
    return;
  }

  if (env.msg_kind == abex::oe::msg_kind::kQueryOrderStatus) {
    abex::QueryOrderStatusCmd cmd{};
    if (const auto ec = glz::read_json(cmd, env.payload_json); ec) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .venue = abex::Venue::DERIBIT,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "invalid QueryOrderStatusCmd JSON: " +
                                    glz::format_error(ec, env.payload_json),
                     });
      return;
    }
    if (cmd.venue != abex::Venue::DERIBIT) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .client_order_id = cmd.client_order_id,
                         .venue = abex::Venue::DERIBIT,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "venue mismatch: expected DERIBIT",
                     });
      return;
    }
    handle_query_order_status(session_id, env.req_id, cmd);
    return;
  }

  emit_error_ack(session_id, env.req_id,
                 OeErrorAck{
                     .req_id = env.req_id,
                     .venue = abex::Venue::DERIBIT,
                     .code = abex::ErrorCode::VALIDATION_ERROR,
                     .message = "unsupported msg_kind: " + env.msg_kind,
                 });
}

void DeribitOe::invoke_private_rest(std::string path,
                                    std::string body,
                                    abex::oe::RateLimitOp rate_op,
                                    bool allow_auth_retry,
                                    RestRpcCallback cb) {
  if (!rest_authenticated_ || access_token_.empty()) {
    ParsedDeribitRestResponse empty{};
    empty.error = "Deribit REST session is not authenticated";
    cb(false, 0, empty.error, empty);
    return;
  }

  const auto decision = rate_limiter_.try_acquire(rate_op);
  if (!decision.allowed) {
    ParsedDeribitRestResponse rl{};
    rl.ok = false;
    rl.rpc_error = DeribitRpcError{
        .code = 10028,
        .message = decision.reason,
    };
    rl.error = decision.reason;
    cb(true, 429, "", rl);
    return;
  }

  abex::net::HttpClientRequest req;
  req.method = "POST";
  req.path = path;
  req.headers.push_back({"Content-Type", "application/json"});
  req.headers.push_back({"Authorization", "Bearer " + access_token_});
  req.body = body;

  audit_log(abex::logging::LogLevel::DEBUG,
            "rest_tx " + path + ": " + body);

  std::weak_ptr<bool> weak_alive = alive_token_;
  http_client_.request(
      std::move(req),
      [this, weak_alive, path = std::move(path), body = std::move(body),
       rate_op, allow_auth_retry, cb = std::move(cb)](
          abex::net::HttpClientResponse resp) mutable {
        if (weak_alive.expired() || !running_) {
          return;
        }
        if (!resp.ok) {
          ParsedDeribitRestResponse fail{};
          fail.ok = false;
          fail.error = resp.timed_out ? "HTTP request timed out" : resp.error;
          cb(false, resp.status_code, fail.error, fail);
          return;
        }

        audit_log(abex::logging::LogLevel::DEBUG,
                  "rest_rx " + path + " status=" +
                      std::to_string(resp.status_code) + ": " + resp.body);

        const auto parsed = parse_deribit_rest_response(resp.body);
        if (parsed.ok) {
          rate_limiter_.on_success();
          cb(true, resp.status_code, "", parsed);
          return;
        }

        if (parsed.rpc_error.has_value()) {
          const int err_code = parsed.rpc_error->code;
          if (err_code == 10028 || resp.status_code == 429) {
            rate_limiter_.on_too_many_requests();
            cb(true, resp.status_code, "", parsed);
            return;
          }
          if ((err_code == 10002 || err_code == 13009) && allow_auth_retry) {
            rest_authenticated_ = false;
            auth_waiters_.push_back(QueuedAuthWaiter{
                .cb = [this, weak_alive, path = std::move(path),
                       body = std::move(body), rate_op,
                       cb = std::move(cb)](
                          bool auth_ok,
                          const std::optional<DeribitRpcError>& auth_err) mutable {
                  if (weak_alive.expired() || !running_) {
                    return;
                  }
                  if (!auth_ok) {
                    ParsedDeribitRestResponse fail{};
                    fail.ok = false;
                    fail.rpc_error = auth_err.value_or(
                        DeribitRpcError{13009, "re-authentication failed"});
                    fail.error = fail.rpc_error->message;
                    cb(true, 401, "", fail);
                    return;
                  }
                  invoke_private_rest(std::move(path), std::move(body), rate_op,
                                      false, std::move(cb));
                },
            });
            authenticate_rest(false);
            return;
          }
        }

        rate_limiter_.on_success();
        cb(true, resp.status_code, "", parsed);
      });
}

void DeribitOe::handle_send_order(std::uint64_t session_id,
                                  const std::string& req_id,
                                  const abex::SendOrderCmd& cmd) {
  if (!ready_) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::DERIBIT,
                       .code = abex::ErrorCode::VENUE_NOT_READY,
                       .message = "Deribit OE is not ready",
                   });
    return;
  }

  std::string method;
  std::string path;
  std::string body;
  std::string enc_err;
  if (!encode_send_order_rpc(next_rpc_id_++, cmd, method, path, body, &enc_err)) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::DERIBIT,
                       .code = abex::ErrorCode::VALIDATION_ERROR,
                       .message = std::move(enc_err),
                   });
    return;
  }

  invoke_private_rest(
      std::move(path), std::move(body), RateLimitOp::NEW_ORDER, true,
      [this, session_id, req_id, cmd](bool transport_ok,
                                      int http_status,
                                      std::string_view transport_err,
                                      const ParsedDeribitRestResponse& parsed) {
        if (!transport_ok) {
          const bool is_timeout =
              transport_err.find("timed out") != std::string_view::npos;
          emit_error_ack(
              session_id, req_id,
              OeErrorAck{
                  .req_id = req_id,
                  .client_order_id = cmd.client_order_id,
                  .venue = abex::Venue::DERIBIT,
                  .code = is_timeout ? abex::ErrorCode::EXCHANGE_ACK_TIMEOUT
                                     : abex::ErrorCode::VENUE_DISCONNECTED,
                  .message = std::string(transport_err),
              });
          return;
        }

        if (!parsed.ok) {
          const int native_code =
              parsed.rpc_error.has_value() ? parsed.rpc_error->code : http_status;
          const std::string msg =
              parsed.rpc_error.has_value() ? parsed.rpc_error->message : parsed.error;
          const abex::ErrorCode mapped =
              parsed.rpc_error.has_value()
                  ? map_deribit_error(native_code, msg)
                  : abex::ErrorCode::EXCHANGE_REJECTED;

          if (abex::is_retryable(mapped)) {
            std::optional<std::int64_t> retry_after;
            if (mapped == abex::ErrorCode::RATE_LIMIT_EXCEEDED) {
              const std::int64_t cd = rate_limiter_.cooldown_until_ms();
              const std::int64_t now = steady_now_ms();
              retry_after = std::max<std::int64_t>(1, cd - now);
            }
            emit_error_ack(session_id, req_id,
                           OeErrorAck{
                               .req_id = req_id,
                               .client_order_id = cmd.client_order_id,
                               .venue = abex::Venue::DERIBIT,
                               .code = mapped,
                               .message = msg,
                               .venue_error_code = std::to_string(native_code),
                               .retry_after_ms = retry_after,
                           });
            return;
          }

          abex::NormalizedEvent rej;
          rej.source = abex::EventSource::EXCHANGE_ACK;
          rej.venue = abex::Venue::DERIBIT;
          rej.symbol = cmd.symbol;
          rej.client_order_id = cmd.client_order_id;
          rej.venue_cid = cmd.client_order_id;
          rej.status = abex::OrderStatus::REJECTED;
          rej.price = cmd.price.value_or(abex::Decimal::zero());
          rej.quantity = cmd.quantity;
          rej.error_code = mapped;
          rej.venue_error_code = std::to_string(native_code);
          rej.error_message = msg;
          rej.recv_ts_ms = wall_now_ms();
          emit_event(session_id, req_id, rej);
          return;
        }

        wire::DeribitOrderActionResult action_res{};
        if (const auto ec = glz::read<kReadOpts>(action_res, parsed.result_json);
            ec) {
          emit_error_ack(session_id, req_id,
                         OeErrorAck{
                             .req_id = req_id,
                             .client_order_id = cmd.client_order_id,
                             .venue = abex::Venue::DERIBIT,
                             .code = abex::ErrorCode::EXCHANGE_REJECTED,
                             .message = "failed to parse Deribit order result",
                         });
          return;
        }

        const std::int64_t now = wall_now_ms();
        std::vector<abex::TradeEvent> trades;
        if (action_res.trades.has_value()) {
          for (const auto& t_raw : *action_res.trades) {
            abex::TradeEvent te;
            if (normalize_deribit_trade_json(t_raw.str, now, te)) {
              if (te.client_order_id.empty()) {
                te.client_order_id = cmd.client_order_id;
              }
              trades.push_back(std::move(te));
            }
          }
        }

        abex::NormalizedEvent ev;
        std::string norm_err;
        if (!normalize_deribit_order_json(
                action_res.order.str, abex::EventSource::EXCHANGE_ACK, now, ev,
                cmd.client_order_id, trades, &norm_err)) {
          emit_error_ack(session_id, req_id,
                         OeErrorAck{
                             .req_id = req_id,
                             .client_order_id = cmd.client_order_id,
                             .venue = abex::Venue::DERIBIT,
                             .code = abex::ErrorCode::EXCHANGE_REJECTED,
                             .message = std::move(norm_err),
                         });
          return;
        }

        emit_event(session_id, req_id, ev);
        for (const auto& te : trades) {
          emit_trade(session_id, req_id, te);
        }
      });
}

void DeribitOe::handle_modify_order(std::uint64_t session_id,
                                    const std::string& req_id,
                                    const abex::ModifyOrderCmd& cmd) {
  if (!ready_) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::DERIBIT,
                       .code = abex::ErrorCode::VENUE_NOT_READY,
                       .message = "Deribit OE is not ready",
                   });
    return;
  }

  std::string path;
  std::string body;
  std::string enc_err;
  if (!encode_modify_order_rpc(next_rpc_id_++, cmd, path, body, &enc_err)) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::DERIBIT,
                       .code = abex::ErrorCode::VALIDATION_ERROR,
                       .message = std::move(enc_err),
                   });
    return;
  }

  invoke_private_rest(
      std::move(path), std::move(body), RateLimitOp::MODIFY_ORDER, true,
      [this, session_id, req_id, cmd](bool transport_ok,
                                      int http_status,
                                      std::string_view transport_err,
                                      const ParsedDeribitRestResponse& parsed) {
        if (!transport_ok) {
          const bool is_timeout =
              transport_err.find("timed out") != std::string_view::npos;
          emit_error_ack(
              session_id, req_id,
              OeErrorAck{
                  .req_id = req_id,
                  .client_order_id = cmd.client_order_id,
                  .venue = abex::Venue::DERIBIT,
                  .code = is_timeout ? abex::ErrorCode::EXCHANGE_ACK_TIMEOUT
                                     : abex::ErrorCode::VENUE_DISCONNECTED,
                  .message = std::string(transport_err),
              });
          return;
        }

        if (!parsed.ok) {
          const int native_code =
              parsed.rpc_error.has_value() ? parsed.rpc_error->code : http_status;
          const std::string msg =
              parsed.rpc_error.has_value() ? parsed.rpc_error->message : parsed.error;
          const abex::ErrorCode mapped =
              parsed.rpc_error.has_value()
                  ? map_deribit_error(native_code, msg)
                  : abex::ErrorCode::EXCHANGE_REJECTED;

          if (mapped == abex::ErrorCode::RATE_LIMIT_EXCEEDED ||
              mapped == abex::ErrorCode::VENUE_NOT_READY) {
            std::optional<std::int64_t> retry_after;
            if (mapped == abex::ErrorCode::RATE_LIMIT_EXCEEDED) {
              retry_after = std::max<std::int64_t>(
                  1, rate_limiter_.cooldown_until_ms() - steady_now_ms());
            }
            emit_error_ack(session_id, req_id,
                           OeErrorAck{
                               .req_id = req_id,
                               .client_order_id = cmd.client_order_id,
                               .venue = abex::Venue::DERIBIT,
                               .code = mapped,
                               .message = msg,
                               .venue_error_code = std::to_string(native_code),
                               .retry_after_ms = retry_after,
                           });
            return;
          }

          abex::NormalizedEvent rej;
          rej.source = abex::EventSource::EXCHANGE_ACK;
          rej.venue = abex::Venue::DERIBIT;
          rej.symbol = cmd.symbol;
          rej.client_order_id = cmd.client_order_id;
          rej.exchange_order_id = cmd.exchange_order_id;
          rej.modify_outcome = abex::ModifyOutcome::REJECTED;
          rej.error_code = mapped;
          rej.venue_error_code = std::to_string(native_code);
          rej.error_message = msg;
          rej.recv_ts_ms = wall_now_ms();
          emit_event(session_id, req_id, rej);
          return;
        }

        wire::DeribitOrderActionResult action_res{};
        if (glz::read<kReadOpts>(action_res, parsed.result_json)) {
          emit_error_ack(session_id, req_id,
                         OeErrorAck{
                             .req_id = req_id,
                             .client_order_id = cmd.client_order_id,
                             .venue = abex::Venue::DERIBIT,
                             .code = abex::ErrorCode::EXCHANGE_REJECTED,
                             .message = "failed to parse Deribit edit result",
                         });
          return;
        }

        const std::int64_t now = wall_now_ms();
        std::vector<abex::TradeEvent> trades;
        if (action_res.trades.has_value()) {
          for (const auto& t_raw : *action_res.trades) {
            abex::TradeEvent te;
            if (normalize_deribit_trade_json(t_raw.str, now, te)) {
              if (te.client_order_id.empty()) {
                te.client_order_id = cmd.client_order_id;
              }
              trades.push_back(std::move(te));
            }
          }
        }

        abex::NormalizedEvent ev;
        std::string norm_err;
        if (!normalize_deribit_order_json(
                action_res.order.str, abex::EventSource::EXCHANGE_ACK, now, ev,
                cmd.client_order_id, trades, &norm_err)) {
          emit_error_ack(session_id, req_id,
                         OeErrorAck{
                             .req_id = req_id,
                             .client_order_id = cmd.client_order_id,
                             .venue = abex::Venue::DERIBIT,
                             .code = abex::ErrorCode::EXCHANGE_REJECTED,
                             .message = std::move(norm_err),
                         });
          return;
        }

        ev.modify_outcome = abex::ModifyOutcome::FULL_SUCCESS;
        if (ev.exchange_order_id.empty()) {
          ev.exchange_order_id = cmd.exchange_order_id;
        }
        emit_event(session_id, req_id, ev);
        for (const auto& te : trades) {
          emit_trade(session_id, req_id, te);
        }
      });
}

void DeribitOe::handle_cancel_order(std::uint64_t session_id,
                                    const std::string& req_id,
                                    const abex::CancelOrderCmd& cmd) {
  if (!ready_) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::DERIBIT,
                       .code = abex::ErrorCode::VENUE_NOT_READY,
                       .message = "Deribit OE is not ready",
                   });
    return;
  }

  std::string method;
  std::string path;
  std::string body;
  bool is_by_label = false;
  std::string enc_err;
  if (!encode_cancel_order_rpc(next_rpc_id_++, cmd, method, path, body,
                               is_by_label, &enc_err)) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::DERIBIT,
                       .code = abex::ErrorCode::VALIDATION_ERROR,
                       .message = std::move(enc_err),
                   });
    return;
  }

  invoke_private_rest(
      std::move(path), std::move(body), RateLimitOp::CANCEL_ORDER, true,
      [this, session_id, req_id, cmd, is_by_label](
          bool transport_ok,
          int http_status,
          std::string_view transport_err,
          const ParsedDeribitRestResponse& parsed) {
        if (!transport_ok) {
          const bool is_timeout =
              transport_err.find("timed out") != std::string_view::npos;
          emit_error_ack(
              session_id, req_id,
              OeErrorAck{
                  .req_id = req_id,
                  .client_order_id = cmd.client_order_id,
                  .venue = abex::Venue::DERIBIT,
                  .code = is_timeout ? abex::ErrorCode::EXCHANGE_ACK_TIMEOUT
                                     : abex::ErrorCode::VENUE_DISCONNECTED,
                  .message = std::string(transport_err),
              });
          return;
        }

        if (!parsed.ok) {
          const int native_code =
              parsed.rpc_error.has_value() ? parsed.rpc_error->code : http_status;
          const std::string msg =
              parsed.rpc_error.has_value() ? parsed.rpc_error->message : parsed.error;
          const abex::ErrorCode mapped =
              parsed.rpc_error.has_value()
                  ? map_deribit_error(native_code, msg)
                  : abex::ErrorCode::EXCHANGE_REJECTED;
          std::optional<std::int64_t> retry_after;
          if (mapped == abex::ErrorCode::RATE_LIMIT_EXCEEDED) {
            retry_after = std::max<std::int64_t>(
                1, rate_limiter_.cooldown_until_ms() - steady_now_ms());
          }
          emit_error_ack(session_id, req_id,
                         OeErrorAck{
                             .req_id = req_id,
                             .client_order_id = cmd.client_order_id,
                             .venue = abex::Venue::DERIBIT,
                             .code = mapped,
                             .message = msg,
                             .venue_error_code = std::to_string(native_code),
                             .retry_after_ms = retry_after,
                         });
          return;
        }

        const std::int64_t now = wall_now_ms();
        const std::string_view res_sv = trim_ws(parsed.result_json);
        if (is_by_label && !res_sv.empty() && res_sv.front() != '{') {
          std::int64_t canceled_count = 0;
          if (glz::read_json(canceled_count, res_sv)) {
            emit_error_ack(session_id, req_id,
                           OeErrorAck{
                               .req_id = req_id,
                               .client_order_id = cmd.client_order_id,
                               .venue = abex::Venue::DERIBIT,
                               .code = abex::ErrorCode::EXCHANGE_REJECTED,
                               .message = "unexpected cancel_by_label result",
                           });
            return;
          }
          if (canceled_count <= 0) {
            emit_error_ack(
                session_id, req_id,
                OeErrorAck{
                    .req_id = req_id,
                    .client_order_id = cmd.client_order_id,
                    .venue = abex::Venue::DERIBIT,
                    .code = abex::ErrorCode::ORDER_NOT_FOUND,
                    .message = "no open order matched label",
                    .venue_error_code = "10004",
                });
            return;
          }

          abex::NormalizedEvent ev;
          ev.exec_key_str = "deribit:cancel_by_label:" + cmd.client_order_id;
          ev.exec_key = hash_exec_key_64(ev.exec_key_str);
          ev.source = abex::EventSource::EXCHANGE_ACK;
          ev.venue = abex::Venue::DERIBIT;
          ev.symbol = cmd.symbol;
          ev.client_order_id = cmd.client_order_id;
          ev.venue_cid = cmd.client_order_id;
          ev.status = abex::OrderStatus::CANCELED;
          ev.recv_ts_ms = now;
          emit_event(session_id, req_id, ev);
          return;
        }

        abex::NormalizedEvent ev;
        std::string norm_err;
        if (!normalize_deribit_order_json(
                res_sv, abex::EventSource::EXCHANGE_ACK, now, ev,
                cmd.client_order_id, {}, &norm_err)) {
          emit_error_ack(session_id, req_id,
                         OeErrorAck{
                             .req_id = req_id,
                             .client_order_id = cmd.client_order_id,
                             .venue = abex::Venue::DERIBIT,
                             .code = abex::ErrorCode::EXCHANGE_REJECTED,
                             .message = std::move(norm_err),
                         });
          return;
        }
        emit_event(session_id, req_id, ev);
      });
}

void DeribitOe::handle_query_open_orders(std::uint64_t session_id,
                                         const std::string& req_id,
                                         const abex::QueryOpenOrdersCmd& cmd) {
  if (!ready_) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .venue = abex::Venue::DERIBIT,
                       .code = abex::ErrorCode::VENUE_NOT_READY,
                       .message = "Deribit OE is not ready",
                   });
    return;
  }

  std::string path;
  std::string body;
  encode_query_open_orders_rpc(next_rpc_id_++, cmd, path, body);

  invoke_private_rest(
      std::move(path), std::move(body), RateLimitOp::QUERY, true,
      [this, session_id, req_id, cmd](bool transport_ok,
                                      int http_status,
                                      std::string_view transport_err,
                                      const ParsedDeribitRestResponse& parsed) {
        if (!transport_ok) {
          emit_error_ack(session_id, req_id,
                         OeErrorAck{
                             .req_id = req_id,
                             .venue = abex::Venue::DERIBIT,
                             .code = abex::ErrorCode::VENUE_DISCONNECTED,
                             .message = std::string(transport_err),
                         });
          return;
        }

        if (!parsed.ok) {
          const int native_code =
              parsed.rpc_error.has_value() ? parsed.rpc_error->code : http_status;
          const std::string msg =
              parsed.rpc_error.has_value() ? parsed.rpc_error->message : parsed.error;
          const abex::ErrorCode mapped =
              parsed.rpc_error.has_value()
                  ? map_deribit_error(native_code, msg)
                  : abex::ErrorCode::EXCHANGE_REJECTED;
          emit_error_ack(session_id, req_id,
                         OeErrorAck{
                             .req_id = req_id,
                             .venue = abex::Venue::DERIBIT,
                             .code = mapped,
                             .message = msg,
                             .venue_error_code = std::to_string(native_code),
                         });
          return;
        }

        std::vector<glz::raw_json> raw_orders;
        if (glz::read<kReadOpts>(raw_orders, parsed.result_json)) {
          emit_error_ack(session_id, req_id,
                         OeErrorAck{
                             .req_id = req_id,
                             .venue = abex::Venue::DERIBIT,
                             .code = abex::ErrorCode::EXCHANGE_REJECTED,
                             .message = "failed to parse get_open_orders array",
                         });
          return;
        }

        const std::int64_t now = wall_now_ms();
        OpenOrdersSnapshot snap;
        snap.req_id = req_id;
        snap.venue = abex::Venue::DERIBIT;
        snap.symbol = cmd.symbol;
        snap.orders.reserve(raw_orders.size());

        for (const auto& ro : raw_orders) {
          abex::NormalizedEvent ev;
          if (normalize_deribit_order_json(ro.str, abex::EventSource::RECONCILE,
                                           now, ev)) {
            emit_event(session_id, req_id, ev);
            snap.orders.push_back(std::move(ev));
          }
        }
        snap.count = snap.orders.size();

        if (oe_server_ != nullptr && session_id != 0) {
          const std::string snap_json = write_json_checked(snap);
          (void)oe_server_->send_sequenced(
              session_id, kMsgKindOpenOrdersSnapshot, req_id, snap_json);
        }
      });
}

void DeribitOe::handle_query_order_status(
    std::uint64_t session_id,
    const std::string& req_id,
    const abex::QueryOrderStatusCmd& cmd) {
  if (!ready_) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::DERIBIT,
                       .code = abex::ErrorCode::VENUE_NOT_READY,
                       .message = "Deribit OE is not ready",
                   });
    return;
  }

  std::string path;
  std::string body;
  bool is_by_label = false;
  std::string enc_err;
  if (!encode_query_order_status_rpc(next_rpc_id_++, cmd, path, body,
                                     is_by_label, &enc_err)) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::DERIBIT,
                       .code = abex::ErrorCode::VALIDATION_ERROR,
                       .message = std::move(enc_err),
                   });
    return;
  }

  invoke_private_rest(
      std::move(path), std::move(body), RateLimitOp::QUERY, true,
      [this, session_id, req_id, cmd, is_by_label](
          bool transport_ok,
          int http_status,
          std::string_view transport_err,
          const ParsedDeribitRestResponse& parsed) {
        if (!transport_ok) {
          emit_error_ack(session_id, req_id,
                         OeErrorAck{
                             .req_id = req_id,
                             .client_order_id = cmd.client_order_id,
                             .venue = abex::Venue::DERIBIT,
                             .code = abex::ErrorCode::VENUE_DISCONNECTED,
                             .message = std::string(transport_err),
                         });
          return;
        }

        if (!parsed.ok) {
          const int native_code =
              parsed.rpc_error.has_value() ? parsed.rpc_error->code : http_status;
          const std::string msg =
              parsed.rpc_error.has_value() ? parsed.rpc_error->message : parsed.error;
          const abex::ErrorCode mapped =
              parsed.rpc_error.has_value()
                  ? map_deribit_error(native_code, msg)
                  : abex::ErrorCode::EXCHANGE_REJECTED;
          emit_error_ack(session_id, req_id,
                         OeErrorAck{
                             .req_id = req_id,
                             .client_order_id = cmd.client_order_id,
                             .venue = abex::Venue::DERIBIT,
                             .code = mapped,
                             .message = msg,
                             .venue_error_code = std::to_string(native_code),
                         });
          return;
        }

        const std::int64_t now = wall_now_ms();
        const std::string_view res_sv = trim_ws(parsed.result_json);
        if (is_by_label || (!res_sv.empty() && res_sv.front() == '[')) {
          std::vector<glz::raw_json> arr;
          if (glz::read<kReadOpts>(arr, res_sv)) {
            emit_error_ack(session_id, req_id,
                           OeErrorAck{
                               .req_id = req_id,
                               .client_order_id = cmd.client_order_id,
                               .venue = abex::Venue::DERIBIT,
                               .code = abex::ErrorCode::EXCHANGE_REJECTED,
                               .message = "failed to parse get_order_state_by_label",
                           });
            return;
          }
          if (arr.empty()) {
            emit_error_ack(
                session_id, req_id,
                OeErrorAck{
                    .req_id = req_id,
                    .client_order_id = cmd.client_order_id,
                    .venue = abex::Venue::DERIBIT,
                    .code = abex::ErrorCode::ORDER_NOT_FOUND,
                    .message = "order not found on Deribit",
                    .venue_error_code = "10004",
                });
            return;
          }

          std::optional<abex::NormalizedEvent> best;
          for (const auto& elem : arr) {
            abex::NormalizedEvent candidate;
            if (normalize_deribit_order_json(
                    elem.str, abex::EventSource::RECONCILE, now, candidate,
                    cmd.client_order_id)) {
              if (!best.has_value() ||
                  candidate.exchange_ts_ms >= best->exchange_ts_ms) {
                best = std::move(candidate);
              }
            }
          }
          if (!best.has_value()) {
            emit_error_ack(session_id, req_id,
                           OeErrorAck{
                               .req_id = req_id,
                               .client_order_id = cmd.client_order_id,
                               .venue = abex::Venue::DERIBIT,
                               .code = abex::ErrorCode::EXCHANGE_REJECTED,
                               .message = "failed to normalize Deribit order state",
                           });
            return;
          }
          emit_event(session_id, req_id, *best);
          return;
        }

        abex::NormalizedEvent ev;
        std::string norm_err;
        if (!normalize_deribit_order_json(
                res_sv, abex::EventSource::RECONCILE, now, ev,
                cmd.client_order_id, {}, &norm_err)) {
          emit_error_ack(session_id, req_id,
                         OeErrorAck{
                             .req_id = req_id,
                             .client_order_id = cmd.client_order_id,
                             .venue = abex::Venue::DERIBIT,
                             .code = abex::ErrorCode::EXCHANGE_REJECTED,
                             .message = std::move(norm_err),
                         });
          return;
        }
        emit_event(session_id, req_id, ev);
      });
}

}  // namespace abex::oe::deribit
