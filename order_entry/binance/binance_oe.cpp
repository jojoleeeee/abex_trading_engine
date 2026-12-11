#include "order_entry/binance/binance_oe.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <filesystem>
#include <limits>
#include <string>
#include <utility>

namespace abex::oe::binance {

namespace wire {

// All glaze-reflected wire structs reside in named namespace
// `abex::oe::binance::wire` to guarantee external linkage.

struct RpcRequestNoParams {
  std::string id;
  std::string method;
};

template <typename ParamsT>
struct RpcRequest {
  std::string id;
  std::string method;
  ParamsT params{};
};

struct SessionLogonParams {
  std::string apiKey;
  std::string signature;
  std::int64_t timestamp{0};
};

struct PlaceOrderParams {
  std::string symbol;
  std::string side;
  std::string type;
  std::optional<std::string> timeInForce;
  std::string quantity;
  std::optional<std::string> price;
  std::string newClientOrderId;
  std::string newOrderRespType{"FULL"};
  std::optional<std::int64_t> recvWindow;
  std::int64_t timestamp{0};
  std::optional<std::string> apiKey;
  std::optional<std::string> signature;
};

struct AmendOrderParams {
  std::string symbol;
  std::optional<std::uint64_t> orderId;
  std::optional<std::string> origClientOrderId;
  std::string newQty;
  std::optional<std::string> newClientOrderId;
  std::optional<std::int64_t> recvWindow;
  std::int64_t timestamp{0};
  std::optional<std::string> apiKey;
  std::optional<std::string> signature;
};

struct CancelOrderParams {
  std::string symbol;
  std::optional<std::uint64_t> orderId;
  std::optional<std::string> origClientOrderId;
  std::optional<std::int64_t> recvWindow;
  std::int64_t timestamp{0};
  std::optional<std::string> apiKey;
  std::optional<std::string> signature;
};

struct OpenOrdersStatusParams {
  std::optional<std::string> symbol;
  std::optional<std::int64_t> recvWindow;
  std::int64_t timestamp{0};
  std::optional<std::string> apiKey;
  std::optional<std::string> signature;
};

struct OrderStatusParams {
  std::string symbol;
  std::optional<std::uint64_t> orderId;
  std::optional<std::string> origClientOrderId;
  std::optional<std::int64_t> recvWindow;
  std::int64_t timestamp{0};
  std::optional<std::string> apiKey;
  std::optional<std::string> signature;
};

struct BinanceErrorData {
  std::optional<std::int64_t> retryAfter;
};

struct BinanceWsPeek {
  std::optional<glz::raw_json> id;
  std::optional<int> status;
  std::optional<glz::raw_json> result;
  std::optional<BinanceRpcError> error;
  std::optional<std::vector<abex::oe::BinanceRateLimitEntry>> rateLimits;
  std::optional<std::int64_t> subscriptionId;
  std::optional<glz::raw_json> event;
  std::optional<std::string> e;
};

struct BinanceTimeResult {
  std::int64_t serverTime{0};
};

struct BinanceSessionLogonResult {
  std::string apiKey;
  std::int64_t authorizedSince{0};
};

struct BinanceUserDataSubResult {
  std::int64_t subscriptionId{0};
};

struct BinanceFillWire {
  glz::raw_json price{"0"};
  glz::raw_json qty{"0"};
  glz::raw_json commission{"0"};
  std::string commissionAsset;
  std::int64_t tradeId{0};
};

struct BinanceOrderWire {
  std::string symbol;
  std::int64_t orderId{0};
  std::string clientOrderId;
  std::optional<std::string> origClientOrderId;
  glz::raw_json price{"0"};
  glz::raw_json origQty{"0"};
  glz::raw_json qty{"0"};
  glz::raw_json executedQty{"0"};
  glz::raw_json cummulativeQuoteQty{"0"};
  glz::raw_json cumulativeQuoteQty{"0"};
  std::string status;
  std::string timeInForce;
  std::string type;
  std::string side;
  std::int64_t transactTime{0};
  std::int64_t workingTime{0};
  std::int64_t updateTime{0};
  std::int64_t time{0};
  std::vector<BinanceFillWire> fills;
};

struct BinanceAmendResultWire {
  std::int64_t transactTime{0};
  std::optional<glz::raw_json> amendedOrder;
};

struct BinanceExecReportWire {
  std::string e;
  std::int64_t E{0};
  std::string s;
  std::string c;
  std::optional<std::string> C;
  std::string S;
  std::string o;
  std::string f;
  glz::raw_json q{"0"};
  glz::raw_json p{"0"};
  std::string x;
  std::string X;
  std::int64_t i{0};
  glz::raw_json l{"0"};
  glz::raw_json z{"0"};
  glz::raw_json L{"0"};
  glz::raw_json n{"0"};
  std::optional<std::string> N;
  std::int64_t T{0};
  std::int64_t t{-1};
  glz::raw_json Z{"0"};
};

struct BinanceEventTypePeek {
  std::optional<std::string> e;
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

std::string strip_json_quotes(std::string_view raw) {
  const std::string_view s = trim_ws(raw);
  if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
    return std::string(s.substr(1, s.size() - 2));
  }
  return std::string(s);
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

template <typename T>
std::string write_json_checked(const T& obj) {
  std::string out;
  (void)glz::write_json(obj, out);
  return out;
}

std::optional<std::uint64_t> parse_uint64_strict(std::string_view sv) noexcept {
  if (sv.empty()) {
    return std::nullopt;
  }
  std::uint64_t v = 0;
  const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), v);
  if (ec != std::errc{} || ptr != sv.data() + sv.size() || v == 0) {
    return std::nullopt;
  }
  return v;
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
      return {};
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

std::string to_hex_64(std::uint64_t val) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(16, '0');
  for (int i = 15; i >= 0; --i) {
    out[static_cast<std::size_t>(i)] = kHex[val & 0xFULL];
    val >>= 4;
  }
  return out;
}

std::string map_status_to_exec_type(std::string_view binance_status,
                                    bool has_fills) noexcept {
  if (binance_status == "NEW") return "NEW";
  if (binance_status == "CANCELED" || binance_status == "CANCELLED") {
    return "CANCELED";
  }
  if (binance_status == "REJECTED") return "REJECTED";
  if (binance_status == "EXPIRED" || binance_status == "EXPIRED_IN_MATCH") {
    return "EXPIRED";
  }
  if (has_fills && (binance_status == "PARTIALLY_FILLED" ||
                    binance_status == "FILLED")) {
    return "TRADE";
  }
  return std::string(binance_status);
}

template <typename ParamsT>
void maybe_attach_signature(
    ParamsT& params,
    std::vector<std::pair<std::string, std::string>>& kv,
    const abex::crypto::Ed25519Key* sign_key,
    std::string_view api_key) {
  if (sign_key == nullptr || !sign_key->has_private_key() || api_key.empty()) {
    return;
  }
  params.apiKey = std::string(api_key);
  kv.emplace_back("apiKey", std::string(api_key));
  params.signature = abex::crypto::sign_binance_ws_params(*sign_key, kv);
}

abex::net::WsClientConfig make_ws_cfg(const BinanceOeConfig& cfg) {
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

// =============================================================================
// Pure Codec, Normalization & Error-Mapping Functions
// =============================================================================

std::optional<abex::crypto::Ed25519Key> load_binance_signing_key(
    std::string_view private_key_spec, std::string* err) {
  const std::string_view trimmed = trim_ws(private_key_spec);
  if (trimmed.empty()) {
    set_err(err, "Binance private key is empty");
    return std::nullopt;
  }

  if (trimmed.find("-----BEGIN") != std::string_view::npos) {
    auto k = abex::crypto::Ed25519Key::from_pem_string(trimmed, err);
    if (k.has_value() && !k->has_private_key()) {
      set_err(err, "Binance PEM key does not contain private key material");
      return std::nullopt;
    }
    return k;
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
          k.has_value() && k->has_private_key()) {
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
      auto k = abex::crypto::Ed25519Key::from_pem_file(std::string(trimmed), err);
      if (k.has_value() && !k->has_private_key()) {
        set_err(err, "Binance PEM key file does not contain private key");
        return std::nullopt;
      }
      return k;
    }
  }

  set_err(err,
          "unsupported Binance private key format (expected PEM, file path, "
          "64-char hex seed, or Base64 Ed25519 key)");
  return std::nullopt;
}

bool is_valid_binance_client_order_id(std::string_view cid) noexcept {
  if (cid.empty() || cid.size() > kMaxBinanceClientOrderIdLen) {
    return false;
  }
  for (unsigned char c : cid) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '_';
    if (!ok) {
      return false;
    }
  }
  return true;
}

std::string make_binance_client_order_id(std::string_view candidate,
                                         std::uint64_t revision) {
  if (revision == 0 && is_valid_binance_client_order_id(candidate)) {
    return std::string(candidate);
  }

  const std::string rev_suffix =
      revision > 0 ? ("_r" + std::to_string(revision)) : "";
  if (!candidate.empty() && is_valid_binance_client_order_id(candidate) &&
      candidate.size() + rev_suffix.size() <= kMaxBinanceClientOrderIdLen) {
    return std::string(candidate) + rev_suffix;
  }

  const std::uint64_t h = hash_exec_key_64(candidate);
  std::string out = "abex-" + to_hex_64(h) + rev_suffix;
  if (out.size() > kMaxBinanceClientOrderIdLen) {
    out.resize(kMaxBinanceClientOrderIdLen);
  }
  return out;
}

abex::ErrorCode map_binance_error(int ws_status,
                                  int native_code,
                                  std::string_view /*message*/) {
  if (ws_status == 429 || ws_status == 418 || native_code == -1015) {
    return abex::ErrorCode::RATE_LIMIT_EXCEEDED;
  }
  switch (native_code) {
    case -1002:
    case -2014:
    case -2015:
      return abex::ErrorCode::VENUE_NOT_READY;
    case -2011:
    case -2013:
      return abex::ErrorCode::ORDER_NOT_FOUND;
    case -1100:
    case -1102:
    case -1104:
    case -1105:
    case -1106:
      return abex::ErrorCode::VALIDATION_ERROR;
    case -2010:
    case -1013:
    case -1121:
    case -1021:
    case -1022:
    default:
      return abex::ErrorCode::EXCHANGE_REJECTED;
  }
}

std::optional<abex::OrderStatus> map_binance_order_status(
    std::string_view binance_status, abex::Decimal cum_filled_qty) {
  if (binance_status == "NEW") {
    return abex::OrderStatus::LIVE;
  }
  if (binance_status == "PARTIALLY_FILLED") {
    return abex::OrderStatus::PARTIALLY_FILLED;
  }
  if (binance_status == "FILLED") {
    return abex::OrderStatus::FILLED;
  }
  if (binance_status == "CANCELED" || binance_status == "CANCELLED") {
    return abex::OrderStatus::CANCELED;
  }
  if (binance_status == "PENDING_CANCEL") {
    return cum_filled_qty.is_positive() ? abex::OrderStatus::PARTIALLY_FILLED
                                        : abex::OrderStatus::LIVE;
  }
  if (binance_status == "REJECTED") {
    return abex::OrderStatus::REJECTED;
  }
  if (binance_status == "EXPIRED" || binance_status == "EXPIRED_IN_MATCH") {
    return abex::OrderStatus::CANCELED;
  }
  return std::nullopt;
}

std::optional<abex::Decimal> parse_binance_decimal_token(
    std::string_view raw_json_token) {
  std::string_view s = trim_ws(raw_json_token);
  if (s.empty() || s == "null") {
    return std::nullopt;
  }
  if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
    s = trim_ws(s.substr(1, s.size() - 2));
  }
  if (s.empty() || s == "null") {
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

std::string compute_binance_exec_key_str(std::int64_t order_id,
                                         std::string_view exec_type,
                                         std::string_view order_status,
                                         std::int64_t trade_id,
                                         std::string_view cum_filled_qty,
                                         std::string_view order_qty,
                                         std::int64_t transact_time_ms) {
  std::string out;
  out.reserve(64 + exec_type.size() + order_status.size() +
              cum_filled_qty.size() + order_qty.size());
  out.append("binance:exec:");
  out.append(std::to_string(order_id));
  out.push_back(':');
  out.append(exec_type);
  out.push_back(':');
  out.append(order_status);
  out.push_back(':');
  out.append(std::to_string(trade_id));
  out.push_back(':');
  out.append(cum_filled_qty);
  out.push_back(':');
  out.append(order_qty);
  out.push_back(':');
  out.append(std::to_string(transact_time_ms));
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

std::string build_binance_time_request_json(std::string_view rpc_id) {
  wire::RpcRequestNoParams req{
      .id = std::string(rpc_id),
      .method = "time",
  };
  return write_json_checked(req);
}

std::string build_binance_session_logon_json(
    std::string_view rpc_id,
    std::string_view api_key,
    const abex::crypto::Ed25519Key& key,
    std::int64_t timestamp_ms) {
  const std::string ts_str = std::to_string(timestamp_ms);
  const std::vector<std::pair<std::string, std::string>> sign_params{
      {"apiKey", std::string(api_key)},
      {"timestamp", ts_str},
  };
  wire::RpcRequest<wire::SessionLogonParams> req;
  req.id = std::string(rpc_id);
  req.method = "session.logon";
  req.params.apiKey = std::string(api_key);
  req.params.timestamp = timestamp_ms;
  req.params.signature = abex::crypto::sign_binance_ws_params(key, sign_params);
  return write_json_checked(req);
}

std::string build_binance_user_data_subscribe_json(std::string_view rpc_id) {
  wire::RpcRequestNoParams req{
      .id = std::string(rpc_id),
      .method = "userDataStream.subscribe",
  };
  return write_json_checked(req);
}

bool encode_send_order_ws(std::string_view rpc_id,
                          const abex::SendOrderCmd& cmd,
                          std::int64_t timestamp_ms,
                          std::int64_t recv_window_ms,
                          std::string& json_out,
                          std::string& effective_venue_cid_out,
                          std::string* err,
                          const abex::crypto::Ed25519Key* sign_key,
                          std::string_view api_key) {
  if (cmd.symbol.empty()) {
    return set_err(err, "Binance order.place requires non-empty symbol");
  }
  if (!cmd.quantity.is_positive()) {
    return set_err(err, "Binance order.place requires positive quantity");
  }
  if (cmd.type == abex::OrderType::LIMIT) {
    if (!cmd.price.has_value() || !cmd.price->is_positive()) {
      return set_err(err, "Binance LIMIT order requires positive price");
    }
  }

  const std::string_view raw_cid = !cmd.active_venue_cid.empty()
                                       ? std::string_view(cmd.active_venue_cid)
                                       : std::string_view(cmd.client_order_id);
  effective_venue_cid_out = make_binance_client_order_id(raw_cid);

  wire::RpcRequest<wire::PlaceOrderParams> req;
  req.id = std::string(rpc_id);
  req.method = "order.place";
  req.params.symbol = cmd.symbol;
  req.params.side = std::string(abex::to_string(cmd.side));
  req.params.type = std::string(abex::to_string(cmd.type));
  req.params.quantity = cmd.quantity.to_string();
  req.params.newClientOrderId = effective_venue_cid_out;
  req.params.newOrderRespType = "FULL";
  req.params.timestamp = timestamp_ms;

  std::vector<std::pair<std::string, std::string>> kv{
      {"newClientOrderId", req.params.newClientOrderId},
      {"newOrderRespType", req.params.newOrderRespType},
      {"quantity", req.params.quantity},
      {"side", req.params.side},
      {"symbol", req.params.symbol},
      {"timestamp", std::to_string(timestamp_ms)},
      {"type", req.params.type},
  };
  if (recv_window_ms > 0) {
    req.params.recvWindow = recv_window_ms;
    kv.emplace_back("recvWindow", std::to_string(recv_window_ms));
  }
  if (cmd.type == abex::OrderType::LIMIT && cmd.price.has_value()) {
    req.params.price = cmd.price->to_string();
    req.params.timeInForce = std::string(abex::to_string(cmd.tif));
    kv.emplace_back("price", *req.params.price);
    kv.emplace_back("timeInForce", *req.params.timeInForce);
  }

  maybe_attach_signature(req.params, kv, sign_key, api_key);
  json_out = write_json_checked(req);
  return true;
}

bool encode_amend_order_ws(std::string_view rpc_id,
                           const abex::ModifyOrderCmd& cmd,
                           std::int64_t timestamp_ms,
                           std::int64_t recv_window_ms,
                           std::string& json_out,
                           std::string& effective_new_cid_out,
                           std::string* err,
                           const abex::crypto::Ed25519Key* sign_key,
                           std::string_view api_key) {
  if (cmd.symbol.empty()) {
    return set_err(err, "Binance order.amend.keepPriority requires symbol");
  }
  if (cmd.new_price.has_value() &&
      (!cmd.current_price.has_value() ||
       *cmd.new_price != *cmd.current_price)) {
    return set_err(
        err,
        "Binance Spot atomic modify (order.amend.keepPriority) only supports "
        "quantity reduction without price changes");
  }
  if (!cmd.new_quantity.has_value() || !cmd.new_quantity->is_positive()) {
    return set_err(
        err,
        "Binance Spot atomic modify requires positive new_quantity");
  }
  if (cmd.current_quantity.has_value() &&
      *cmd.new_quantity >= *cmd.current_quantity) {
    return set_err(
        err,
        "Binance Spot atomic modify requires new_quantity < current_quantity");
  }

  const auto order_id_opt = parse_uint64_strict(cmd.exchange_order_id);
  const std::string orig_cid = !cmd.active_venue_cid.empty()
                                   ? cmd.active_venue_cid
                                   : cmd.client_order_id;
  if (!order_id_opt.has_value() && orig_cid.empty()) {
    return set_err(
        err,
        "Binance order.amend.keepPriority requires exchange_order_id or "
        "active_venue_cid");
  }

  wire::RpcRequest<wire::AmendOrderParams> req;
  req.id = std::string(rpc_id);
  req.method = "order.amend.keepPriority";
  req.params.symbol = cmd.symbol;
  req.params.newQty = cmd.new_quantity->to_string();
  req.params.timestamp = timestamp_ms;

  std::vector<std::pair<std::string, std::string>> kv{
      {"newQty", req.params.newQty},
      {"symbol", req.params.symbol},
      {"timestamp", std::to_string(timestamp_ms)},
  };
  if (order_id_opt.has_value()) {
    req.params.orderId = *order_id_opt;
    kv.emplace_back("orderId", std::to_string(*order_id_opt));
  } else {
    const std::string sanitized_orig = make_binance_client_order_id(orig_cid);
    req.params.origClientOrderId = sanitized_orig;
    kv.emplace_back("origClientOrderId", sanitized_orig);
  }

  if (!cmd.new_venue_cid.empty()) {
    effective_new_cid_out =
        make_binance_client_order_id(cmd.new_venue_cid);
    req.params.newClientOrderId = effective_new_cid_out;
    kv.emplace_back("newClientOrderId", effective_new_cid_out);
  } else {
    effective_new_cid_out.clear();
  }

  if (recv_window_ms > 0) {
    req.params.recvWindow = recv_window_ms;
    kv.emplace_back("recvWindow", std::to_string(recv_window_ms));
  }

  maybe_attach_signature(req.params, kv, sign_key, api_key);
  json_out = write_json_checked(req);
  return true;
}

bool encode_cancel_order_ws(std::string_view rpc_id,
                            const abex::CancelOrderCmd& cmd,
                            std::int64_t timestamp_ms,
                            std::int64_t recv_window_ms,
                            std::string& json_out,
                            std::string* err,
                            const abex::crypto::Ed25519Key* sign_key,
                            std::string_view api_key) {
  if (cmd.symbol.empty()) {
    return set_err(err, "Binance order.cancel requires symbol");
  }

  const auto order_id_opt = parse_uint64_strict(cmd.exchange_order_id);
  const std::string orig_cid = !cmd.active_venue_cid.empty()
                                   ? cmd.active_venue_cid
                                   : cmd.client_order_id;
  if (!order_id_opt.has_value() && orig_cid.empty()) {
    return set_err(
        err,
        "Binance order.cancel requires exchange_order_id or client_order_id");
  }

  wire::RpcRequest<wire::CancelOrderParams> req;
  req.id = std::string(rpc_id);
  req.method = "order.cancel";
  req.params.symbol = cmd.symbol;
  req.params.timestamp = timestamp_ms;

  std::vector<std::pair<std::string, std::string>> kv{
      {"symbol", req.params.symbol},
      {"timestamp", std::to_string(timestamp_ms)},
  };
  if (order_id_opt.has_value()) {
    req.params.orderId = *order_id_opt;
    kv.emplace_back("orderId", std::to_string(*order_id_opt));
  } else {
    const std::string sanitized_orig = make_binance_client_order_id(orig_cid);
    req.params.origClientOrderId = sanitized_orig;
    kv.emplace_back("origClientOrderId", sanitized_orig);
  }
  if (recv_window_ms > 0) {
    req.params.recvWindow = recv_window_ms;
    kv.emplace_back("recvWindow", std::to_string(recv_window_ms));
  }

  maybe_attach_signature(req.params, kv, sign_key, api_key);
  json_out = write_json_checked(req);
  return true;
}

std::string encode_query_open_orders_ws(
    std::string_view rpc_id,
    const abex::QueryOpenOrdersCmd& cmd,
    std::int64_t timestamp_ms,
    std::int64_t recv_window_ms,
    const abex::crypto::Ed25519Key* sign_key,
    std::string_view api_key) {
  wire::RpcRequest<wire::OpenOrdersStatusParams> req;
  req.id = std::string(rpc_id);
  req.method = "openOrders.status";
  req.params.timestamp = timestamp_ms;

  std::vector<std::pair<std::string, std::string>> kv{
      {"timestamp", std::to_string(timestamp_ms)},
  };
  if (cmd.symbol.has_value() && !cmd.symbol->empty()) {
    req.params.symbol = *cmd.symbol;
    kv.emplace_back("symbol", *cmd.symbol);
  }
  if (recv_window_ms > 0) {
    req.params.recvWindow = recv_window_ms;
    kv.emplace_back("recvWindow", std::to_string(recv_window_ms));
  }

  maybe_attach_signature(req.params, kv, sign_key, api_key);
  return write_json_checked(req);
}

bool encode_query_order_status_ws(std::string_view rpc_id,
                                  const abex::QueryOrderStatusCmd& cmd,
                                  std::int64_t timestamp_ms,
                                  std::int64_t recv_window_ms,
                                  std::string& json_out,
                                  std::string* err,
                                  const abex::crypto::Ed25519Key* sign_key,
                                  std::string_view api_key) {
  if (cmd.symbol.empty()) {
    return set_err(err, "Binance order.status requires symbol");
  }

  const auto order_id_opt = parse_uint64_strict(cmd.exchange_order_id);
  const std::string orig_cid = !cmd.active_venue_cid.empty()
                                   ? cmd.active_venue_cid
                                   : cmd.client_order_id;
  if (!order_id_opt.has_value() && orig_cid.empty()) {
    return set_err(
        err,
        "Binance order.status requires exchange_order_id or client_order_id");
  }

  wire::RpcRequest<wire::OrderStatusParams> req;
  req.id = std::string(rpc_id);
  req.method = "order.status";
  req.params.symbol = cmd.symbol;
  req.params.timestamp = timestamp_ms;

  std::vector<std::pair<std::string, std::string>> kv{
      {"symbol", req.params.symbol},
      {"timestamp", std::to_string(timestamp_ms)},
  };
  if (order_id_opt.has_value()) {
    req.params.orderId = *order_id_opt;
    kv.emplace_back("orderId", std::to_string(*order_id_opt));
  } else {
    const std::string sanitized_orig = make_binance_client_order_id(orig_cid);
    req.params.origClientOrderId = sanitized_orig;
    kv.emplace_back("origClientOrderId", sanitized_orig);
  }
  if (recv_window_ms > 0) {
    req.params.recvWindow = recv_window_ms;
    kv.emplace_back("recvWindow", std::to_string(recv_window_ms));
  }

  maybe_attach_signature(req.params, kv, sign_key, api_key);
  json_out = write_json_checked(req);
  return true;
}

bool normalize_binance_order_json(std::string_view order_json,
                                  abex::EventSource source,
                                  std::int64_t recv_ts_ms,
                                  abex::NormalizedEvent& out,
                                  std::vector<abex::TradeEvent>* trades_out,
                                  std::string_view fallback_client_order_id,
                                  std::string_view fallback_venue_cid,
                                  std::string* err) {
  wire::BinanceOrderWire w{};
  const auto ec = glz::read<kReadOpts>(w, order_json);
  if (ec) {
    return set_err(err, "failed to parse Binance order JSON: " +
                            glz::format_error(ec, order_json));
  }
  if (w.orderId <= 0) {
    return set_err(err, "Binance order JSON missing positive orderId");
  }

  const auto qty_opt = parse_binance_decimal_token(w.origQty.str)
                           .or_else([&] { return parse_binance_decimal_token(w.qty.str); });
  const auto filled_opt = parse_binance_decimal_token(w.executedQty.str);
  const auto price_opt = parse_binance_decimal_token(w.price.str);
  const auto quote_opt =
      parse_binance_decimal_token(w.cummulativeQuoteQty.str)
          .or_else([&] {
            return parse_binance_decimal_token(w.cumulativeQuoteQty.str);
          });

  const abex::Decimal qty = qty_opt.value_or(abex::Decimal::zero());
  const abex::Decimal filled = filled_opt.value_or(abex::Decimal::zero());
  const abex::Decimal price = price_opt.value_or(abex::Decimal::zero());
  const abex::Decimal cum_quote = quote_opt.value_or(abex::Decimal::zero());

  const auto mapped_status = map_binance_order_status(w.status, filled);
  if (!mapped_status.has_value()) {
    return set_err(err, "unrecognized Binance order status: '" + w.status + "'");
  }

  const std::int64_t ts_ms =
      w.transactTime > 0
          ? w.transactTime
          : (w.updateTime > 0 ? w.updateTime
                              : (w.workingTime > 0 ? w.workingTime : w.time));

  // C vs c rule on order.cancel responses: origClientOrderId holds the original
  // order ID while clientOrderId holds the cancel request ID.
  std::string resolved_venue_cid;
  if (w.origClientOrderId.has_value() && !w.origClientOrderId->empty()) {
    resolved_venue_cid = *w.origClientOrderId;
  } else if (!w.clientOrderId.empty()) {
    resolved_venue_cid = w.clientOrderId;
  } else {
    resolved_venue_cid = std::string(fallback_venue_cid);
  }

  const std::string resolved_client_id =
      !fallback_client_order_id.empty()
          ? std::string(fallback_client_order_id)
          : resolved_venue_cid;

  const abex::Side side =
      (w.side == "SELL") ? abex::Side::SELL : abex::Side::BUY;
  const std::string exch_order_id = std::to_string(w.orderId);

  std::int64_t last_trade_id = -1;
  std::optional<abex::Decimal> last_fill_qty;
  std::optional<abex::Decimal> last_fill_price;
  std::optional<std::string> last_trade_id_str;

  for (const auto& f : w.fills) {
    const auto fp = parse_binance_decimal_token(f.price.str);
    const auto fq = parse_binance_decimal_token(f.qty.str);
    const auto fc = parse_binance_decimal_token(f.commission.str);
    if (!fp.has_value() || !fq.has_value()) {
      continue;
    }
    last_trade_id = f.tradeId;
    last_fill_qty = *fq;
    last_fill_price = *fp;
    if (f.tradeId >= 0) {
      last_trade_id_str = std::to_string(f.tradeId);
    }
    if (trades_out != nullptr && f.tradeId >= 0) {
      abex::TradeEvent te;
      te.venue = abex::Venue::BINANCE;
      te.symbol = w.symbol;
      te.trade_id = std::to_string(f.tradeId);
      te.exchange_order_id = exch_order_id;
      te.client_order_id = resolved_client_id;
      te.side = side;
      te.price = *fp;
      te.quantity = *fq;
      te.fee = fc.value_or(abex::Decimal::zero());
      te.fee_currency = f.commissionAsset;
      te.exchange_ts_ms = ts_ms;
      te.recv_ts_ms = recv_ts_ms;
      trades_out->push_back(std::move(te));
    }
  }

  const bool has_fills = !w.fills.empty() && last_trade_id >= 0;
  const std::string exec_type = map_status_to_exec_type(w.status, has_fills);
  const std::string exec_key_str = compute_binance_exec_key_str(
      w.orderId, exec_type, w.status, has_fills ? last_trade_id : -1,
      filled.to_string(), qty.to_string(), ts_ms);

  out = abex::NormalizedEvent{};
  out.exec_key_str = exec_key_str;
  out.exec_key = hash_exec_key_64(exec_key_str);
  out.source = source;
  out.venue = abex::Venue::BINANCE;
  out.symbol = std::move(w.symbol);
  out.client_order_id = resolved_client_id;
  out.venue_cid = resolved_venue_cid;
  out.exchange_order_id = exch_order_id;
  out.status = *mapped_status;
  out.modify_outcome = abex::ModifyOutcome::NONE;
  out.price = price;
  out.quantity = qty;
  out.leg_cum_filled_qty = filled;
  out.leg_cum_filled_quote = cum_quote;
  out.last_fill_qty = last_fill_qty;
  out.last_fill_price = last_fill_price;
  out.trade_id = std::move(last_trade_id_str);
  out.exchange_ts_ms = ts_ms;
  out.recv_ts_ms = recv_ts_ms;
  return true;
}

bool normalize_binance_amend_result_json(
    std::string_view result_json,
    std::int64_t recv_ts_ms,
    abex::NormalizedEvent& out,
    std::string_view fallback_client_order_id,
    std::string_view fallback_venue_cid,
    std::optional<abex::Decimal> fallback_price,
    std::optional<abex::Decimal> fallback_qty,
    std::string* err) {
  wire::BinanceAmendResultWire wrapper{};
  const auto wec = glz::read<kReadOpts>(wrapper, result_json);
  if (wec) {
    return set_err(err, "failed to parse Binance amend result JSON: " +
                            glz::format_error(wec, result_json));
  }

  const std::string_view order_sv =
      wrapper.amendedOrder.has_value() ? std::string_view(wrapper.amendedOrder->str)
                                       : result_json;

  wire::BinanceOrderWire w{};
  const auto ec = glz::read<kReadOpts>(w, order_sv);
  if (ec) {
    return set_err(err, "failed to parse Binance amendedOrder JSON: " +
                            glz::format_error(ec, order_sv));
  }
  if (w.orderId <= 0) {
    return set_err(err, "Binance amend response missing positive orderId");
  }

  const auto qty_opt = parse_binance_decimal_token(w.qty.str)
                           .or_else([&] { return parse_binance_decimal_token(w.origQty.str); });
  const auto filled_opt = parse_binance_decimal_token(w.executedQty.str);
  const auto price_opt = parse_binance_decimal_token(w.price.str);
  const auto quote_opt =
      parse_binance_decimal_token(w.cumulativeQuoteQty.str)
          .or_else([&] {
            return parse_binance_decimal_token(w.cummulativeQuoteQty.str);
          });

  const abex::Decimal qty =
      qty_opt.value_or(fallback_qty.value_or(abex::Decimal::zero()));
  const abex::Decimal filled = filled_opt.value_or(abex::Decimal::zero());
  const abex::Decimal price =
      price_opt.value_or(fallback_price.value_or(abex::Decimal::zero()));
  const abex::Decimal cum_quote = quote_opt.value_or(abex::Decimal::zero());

  std::string status_str = w.status;
  abex::OrderStatus mapped = abex::OrderStatus::LIVE;
  if (!status_str.empty()) {
    const auto st_opt = map_binance_order_status(status_str, filled);
    if (!st_opt.has_value()) {
      return set_err(err,
                     "unrecognized Binance amended status: '" + status_str + "'");
    }
    mapped = *st_opt;
  } else {
    mapped = filled.is_positive() ? abex::OrderStatus::PARTIALLY_FILLED
                                  : abex::OrderStatus::LIVE;
    status_str = filled.is_positive() ? "PARTIALLY_FILLED" : "NEW";
  }

  const std::int64_t ts_ms =
      wrapper.transactTime > 0
          ? wrapper.transactTime
          : (w.transactTime > 0 ? w.transactTime
                                : (w.updateTime > 0 ? w.updateTime : w.workingTime));

  const std::string resolved_venue_cid =
      !w.clientOrderId.empty() ? w.clientOrderId
                               : std::string(fallback_venue_cid);
  const std::string resolved_client_id =
      !fallback_client_order_id.empty()
          ? std::string(fallback_client_order_id)
          : (w.origClientOrderId.has_value() && !w.origClientOrderId->empty()
                 ? *w.origClientOrderId
                 : resolved_venue_cid);

  const std::string exec_key_str = compute_binance_exec_key_str(
      w.orderId, "REPLACED", status_str, -1, filled.to_string(),
      qty.to_string(), ts_ms);

  out = abex::NormalizedEvent{};
  out.exec_key_str = exec_key_str;
  out.exec_key = hash_exec_key_64(exec_key_str);
  out.source = abex::EventSource::EXCHANGE_ACK;
  out.venue = abex::Venue::BINANCE;
  out.symbol = std::move(w.symbol);
  out.client_order_id = resolved_client_id;
  out.venue_cid = resolved_venue_cid;
  out.exchange_order_id = std::to_string(w.orderId);
  out.replaced_exchange_order_id.clear();  // In-place atomic amend preserves orderId
  out.status = mapped;
  out.modify_outcome = abex::ModifyOutcome::FULL_SUCCESS;
  out.price = price;
  out.quantity = qty;
  out.leg_cum_filled_qty = filled;
  out.leg_cum_filled_quote = cum_quote;
  out.exchange_ts_ms = ts_ms;
  out.recv_ts_ms = recv_ts_ms;
  return true;
}

bool normalize_binance_execution_report_json(
    std::string_view exec_report_json,
    std::int64_t recv_ts_ms,
    abex::NormalizedEvent& out,
    std::optional<abex::TradeEvent>& trade_out,
    std::string* err) {
  trade_out.reset();
  wire::BinanceExecReportWire er{};
  const auto ec = glz::read<kReadOpts>(er, exec_report_json);
  if (ec) {
    return set_err(err, "failed to parse Binance executionReport JSON: " +
                            glz::format_error(ec, exec_report_json));
  }
  if (er.e != "executionReport") {
    return set_err(err, "Binance event is not executionReport");
  }
  if (er.i <= 0) {
    return set_err(err, "Binance executionReport missing positive orderId (i)");
  }

  const auto qty_opt = parse_binance_decimal_token(er.q.str);
  const auto price_opt = parse_binance_decimal_token(er.p.str);
  const auto filled_opt = parse_binance_decimal_token(er.z.str);
  const auto cum_quote_opt = parse_binance_decimal_token(er.Z.str);
  const auto last_qty_opt = parse_binance_decimal_token(er.l.str);
  const auto last_price_opt = parse_binance_decimal_token(er.L.str);
  const auto fee_opt = parse_binance_decimal_token(er.n.str);

  const abex::Decimal qty = qty_opt.value_or(abex::Decimal::zero());
  const abex::Decimal price = price_opt.value_or(abex::Decimal::zero());
  const abex::Decimal filled = filled_opt.value_or(abex::Decimal::zero());
  const abex::Decimal cum_quote = cum_quote_opt.value_or(abex::Decimal::zero());

  const auto mapped_status = map_binance_order_status(er.X, filled);
  if (!mapped_status.has_value()) {
    return set_err(err, "unrecognized Binance executionReport status X='" +
                            er.X + "'");
  }

  // Critical C vs c rule: on CANCELED / REPLACED / EXPIRED reports, Binance
  // places the cancel/amend request ID in `c` and the original order ID in `C`.
  const std::string_view orig_cid_sv =
      er.C.has_value() ? std::string_view(*er.C) : std::string_view{};
  const std::string resolved_cid =
      !orig_cid_sv.empty() ? std::string(orig_cid_sv) : er.c;

  const std::int64_t ts_ms = er.T > 0 ? er.T : er.E;
  const std::string exch_order_id = std::to_string(er.i);
  const std::string exec_key_str = compute_binance_exec_key_str(
      er.i, er.x, er.X, er.t, filled.to_string(), qty.to_string(), ts_ms);

  out = abex::NormalizedEvent{};
  out.exec_key_str = exec_key_str;
  out.exec_key = hash_exec_key_64(exec_key_str);
  out.source = abex::EventSource::EXCHANGE_WS;
  out.venue = abex::Venue::BINANCE;
  out.symbol = er.s;
  out.client_order_id = resolved_cid;
  out.venue_cid = resolved_cid;
  out.exchange_order_id = exch_order_id;
  out.status = *mapped_status;
  out.modify_outcome = (er.x == "REPLACED") ? abex::ModifyOutcome::FULL_SUCCESS
                                            : abex::ModifyOutcome::NONE;
  out.price = price;
  out.quantity = qty;
  out.leg_cum_filled_qty = filled;
  out.leg_cum_filled_quote = cum_quote;
  out.exchange_ts_ms = ts_ms;
  out.recv_ts_ms = recv_ts_ms;

  if (er.x == "TRADE" && er.t >= 0) {
    if (last_qty_opt.has_value() && last_qty_opt->is_positive()) {
      out.last_fill_qty = *last_qty_opt;
    }
    if (last_price_opt.has_value() && last_price_opt->is_positive()) {
      out.last_fill_price = *last_price_opt;
    }
    out.trade_id = std::to_string(er.t);

    abex::TradeEvent te;
    te.venue = abex::Venue::BINANCE;
    te.symbol = er.s;
    te.trade_id = *out.trade_id;
    te.exchange_order_id = exch_order_id;
    te.client_order_id = resolved_cid;
    te.side = (er.S == "SELL") ? abex::Side::SELL : abex::Side::BUY;
    te.price = last_price_opt.value_or(price);
    te.quantity = last_qty_opt.value_or(abex::Decimal::zero());
    te.fee = fee_opt.value_or(abex::Decimal::zero());
    te.fee_currency = er.N.value_or("");
    te.exchange_ts_ms = ts_ms;
    te.recv_ts_ms = recv_ts_ms;
    trade_out = std::move(te);
  }

  return true;
}

ParsedBinanceWsMessage parse_binance_ws_message(std::string_view payload,
                                                std::int64_t recv_ts_ms) {
  ParsedBinanceWsMessage out;
  wire::BinanceWsPeek peek{};
  const auto ec = glz::read<kReadOpts>(peek, payload);
  if (ec) {
    out.kind = BinanceWsMsgKind::INVALID;
    out.error = "JSON parse error: " + glz::format_error(ec, payload);
    return out;
  }

  if (peek.rateLimits.has_value()) {
    out.rate_limits = std::move(*peek.rateLimits);
  }

  // Case 1: RPC response (has id and/or status)
  if (peek.id.has_value() || peek.status.has_value()) {
    out.kind = BinanceWsMsgKind::RPC_RESPONSE;
    if (peek.id.has_value()) {
      out.rpc_id = strip_json_quotes(peek.id->str);
    }
    out.status = peek.status.value_or(0);
    if (peek.result.has_value()) {
      out.result_json = std::move(peek.result->str);
    }
    if (peek.error.has_value()) {
      if (peek.error->data.has_value()) {
        wire::BinanceErrorData ed{};
        if (!glz::read<kReadOpts>(ed, peek.error->data->str) &&
            ed.retryAfter.has_value() && *ed.retryAfter > 0) {
          out.retry_after_ms = *ed.retryAfter;
        }
      }
      out.rpc_error = std::move(peek.error);
    }
    return out;
  }

  // Case 2: Wrapped userDataStream push {"subscriptionId": ..., "event": {...}}
  std::string_view event_sv;
  if (peek.event.has_value()) {
    out.subscription_id = peek.subscriptionId;
    event_sv = peek.event->str;
  } else if (peek.e.has_value()) {
    // Case 3: Raw unwrapped event {"e": "executionReport", ...}
    event_sv = payload;
  } else {
    out.kind = BinanceWsMsgKind::INVALID;
    out.error = "unrecognized Binance WS frame";
    return out;
  }

  wire::BinanceEventTypePeek ev_peek{};
  if (glz::read<kReadOpts>(ev_peek, event_sv) || !ev_peek.e.has_value()) {
    out.kind = BinanceWsMsgKind::INVALID;
    out.error = "Binance WS event missing event type 'e'";
    return out;
  }
  out.event_type = *ev_peek.e;

  if (out.event_type == "executionReport") {
    abex::NormalizedEvent norm;
    std::optional<abex::TradeEvent> trade;
    std::string norm_err;
    if (!normalize_binance_execution_report_json(event_sv, recv_ts_ms, norm,
                                                 trade, &norm_err)) {
      out.kind = BinanceWsMsgKind::INVALID;
      out.error = std::move(norm_err);
      return out;
    }
    out.kind = BinanceWsMsgKind::EXECUTION_REPORT;
    out.order_event = std::move(norm);
    out.trade_event = std::move(trade);
    return out;
  }

  out.kind = BinanceWsMsgKind::OTHER_USER_EVENT;
  return out;
}

// =============================================================================
// BinanceOe Async Adapter
// =============================================================================

BinanceOe::BinanceOe(abex::net::Reactor& reactor,
                     BinanceOeConfig config,
                     abex::oe::OeServer* oe_server)
    : reactor_(reactor),
      config_(std::move(config)),
      oe_server_(oe_server),
      rate_limiter_(config_.rate_limiter_config, config_.clock),
      ws_client_(reactor_, make_ws_cfg(config_)) {
  ws_client_.set_on_open([this]() { on_ws_open(); });
  ws_client_.set_on_message(
      [this](std::uint8_t opcode, std::string_view payload) {
        on_ws_message(opcode, payload);
      });
  ws_client_.set_on_pong(
      [this](std::string_view payload) { on_ws_pong(payload); });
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

BinanceOe::~BinanceOe() {
  stop();
  if (oe_server_ != nullptr) {
    oe_server_->set_command_handler(nullptr);
    oe_server_->set_on_session_authenticated(nullptr);
  }
}

std::int64_t BinanceOe::steady_now_ms() const {
  if (config_.clock) {
    return config_.clock();
  }
  return abex::oe::default_steady_ms();
}

std::int64_t BinanceOe::wall_now_ms() const {
  if (config_.wall_clock_ms) {
    return config_.wall_clock_ms();
  }
  return abex::realtime_ms();
}

std::int64_t BinanceOe::adjusted_wall_now_ms() const {
  return clock_offset_.adjust(wall_now_ms());
}

void BinanceOe::audit_log(abex::logging::LogLevel level,
                          std::string_view msg) const noexcept {
  if (config_.shm_log != nullptr && config_.shm_log->is_open()) {
    (void)config_.shm_log->write(config_.shm_log_ring_index, level,
                                  "binance_oe", msg);
  }
}

bool BinanceOe::start(std::string* err) {
  if (running_) {
    return true;
  }
  if (config_.ws_url.find("testnet.binance.vision") != std::string::npos) {
    return set_err(
        err,
        "testnet.binance.vision is forbidden; use demo-ws-api.binance.com");
  }
  if (config_.api_key.empty()) {
    return set_err(err, "Binance api_key must not be empty");
  }
  auto key = load_binance_signing_key(config_.private_key, err);
  if (!key.has_value() || !key->has_private_key()) {
    if (err != nullptr && err->empty()) {
      *err = "Binance signing key must contain private key material";
    }
    return false;
  }
  signing_key_ = std::move(*key);
  running_ = true;
  exchange_ws_connected_ = false;
  authenticated_ = false;
  subscribed_ = false;
  ready_ = false;
  health_detail_ = "connecting_ws";
  publish_health();
  ws_client_.connect();
  return true;
}

void BinanceOe::stop() {
  if (!running_) {
    return;
  }
  running_ = false;
  if (clock_sync_timer_id_ != 0) {
    reactor_.cancel_timer(clock_sync_timer_id_);
    clock_sync_timer_id_ = 0;
  }
  if (handshake_retry_timer_id_ != 0) {
    reactor_.cancel_timer(handshake_retry_timer_id_);
    handshake_retry_timer_id_ = 0;
  }

  fail_all_pending_rpcs(abex::ErrorCode::VENUE_DISCONNECTED,
                        "Binance OE adapter stopped");

  exchange_ws_connected_ = false;
  authenticated_ = false;
  subscribed_ = false;
  ready_ = false;
  subscription_id_.reset();
  health_detail_ = "stopped";

  ws_client_.disconnect();
  alive_token_.reset();
}

void BinanceOe::sync_clock_now() {
  if (!running_ || !exchange_ws_connected_) {
    return;
  }
  send_time_sync(!authenticated_);
}

std::string BinanceOe::next_rpc_id() {
  return std::to_string(next_rpc_seq_++);
}

void BinanceOe::register_pending_rpc(const std::string& rpc_id,
                                     PendingRpc pending) {
  const bool is_order_or_query =
      pending.kind != PendingRpcKind::TIME &&
      pending.kind != PendingRpcKind::SESSION_LOGON &&
      pending.kind != PendingRpcKind::USER_DATA_SUBSCRIBE;

  if (is_order_or_query && config_.request_timeout_ms > 0) {
    std::weak_ptr<bool> weak_alive = alive_token_;
    pending.timeout_timer_id = reactor_.add_timer(
        config_.request_timeout_ms, [this, weak_alive, rpc_id]() {
          if (weak_alive.expired() || !running_) {
            return;
          }
          const auto it = pending_rpcs_.find(rpc_id);
          if (it == pending_rpcs_.end()) {
            return;
          }
          PendingRpc timed_out = std::move(it->second);
          pending_rpcs_.erase(it);
          const abex::ErrorCode code =
              (timed_out.kind == PendingRpcKind::OPEN_ORDERS_STATUS ||
               timed_out.kind == PendingRpcKind::ORDER_STATUS)
                  ? abex::ErrorCode::VENUE_DISCONNECTED
                  : abex::ErrorCode::EXCHANGE_ACK_TIMEOUT;
          emit_error_ack(timed_out.session_id, timed_out.req_id,
                         OeErrorAck{
                             .req_id = timed_out.req_id,
                             .client_order_id = timed_out.client_order_id,
                             .venue = abex::Venue::BINANCE,
                             .code = code,
                             .message = "Binance WS API request timed out",
                         });
        });
  }
  pending_rpcs_.insert_or_assign(rpc_id, std::move(pending));
}

void BinanceOe::fail_all_pending_rpcs(abex::ErrorCode code,
                                      std::string_view reason) {
  auto pending_map = std::move(pending_rpcs_);
  pending_rpcs_.clear();
  for (auto& [rpc_id, p] : pending_map) {
    (void)rpc_id;
    if (p.timeout_timer_id != 0) {
      reactor_.cancel_timer(p.timeout_timer_id);
      p.timeout_timer_id = 0;
    }
    if (p.kind == PendingRpcKind::TIME ||
        p.kind == PendingRpcKind::SESSION_LOGON ||
        p.kind == PendingRpcKind::USER_DATA_SUBSCRIBE) {
      continue;
    }
    emit_error_ack(p.session_id, p.req_id,
                   OeErrorAck{
                       .req_id = p.req_id,
                       .client_order_id = p.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = code,
                       .message = std::string(reason),
                   });
  }
}

void BinanceOe::on_ws_open() {
  if (!running_) {
    return;
  }
  exchange_ws_connected_ = true;
  authenticated_ = false;
  subscribed_ = false;
  ready_ = false;
  subscription_id_.reset();
  if (handshake_retry_timer_id_ != 0) {
    reactor_.cancel_timer(handshake_retry_timer_id_);
    handshake_retry_timer_id_ = 0;
  }
  update_ready_state("ws_syncing_clock");
  send_time_sync(true);
}

void BinanceOe::send_time_sync(bool initial_handshake) {
  if (!running_ || !exchange_ws_connected_) {
    return;
  }
  const std::string rpc_id = next_rpc_id();
  PendingRpc p;
  p.kind = PendingRpcKind::TIME;
  p.t0_ms = wall_now_ms();
  p.initial_handshake = initial_handshake;
  pending_rpcs_.insert_or_assign(rpc_id, std::move(p));

  const std::string payload = build_binance_time_request_json(rpc_id);
  audit_log(abex::logging::LogLevel::DEBUG, "ws_tx: " + payload);
  ws_client_.send_text(payload);
}

void BinanceOe::send_session_logon() {
  if (!running_ || !exchange_ws_connected_) {
    return;
  }
  update_ready_state("ws_authenticating");
  const std::string rpc_id = next_rpc_id();
  PendingRpc p;
  p.kind = PendingRpcKind::SESSION_LOGON;
  p.initial_handshake = true;
  pending_rpcs_.insert_or_assign(rpc_id, std::move(p));

  const std::int64_t ts_ms = adjusted_wall_now_ms();
  const std::string payload = build_binance_session_logon_json(
      rpc_id, config_.api_key, signing_key_, ts_ms);
  audit_log(abex::logging::LogLevel::DEBUG, "ws_tx: " + payload);
  ws_client_.send_text(payload);
}

void BinanceOe::send_user_data_subscribe() {
  if (!running_ || !exchange_ws_connected_) {
    return;
  }
  update_ready_state("ws_subscribing_user_data");
  const std::string rpc_id = next_rpc_id();
  PendingRpc p;
  p.kind = PendingRpcKind::USER_DATA_SUBSCRIBE;
  p.initial_handshake = true;
  pending_rpcs_.insert_or_assign(rpc_id, std::move(p));

  const std::string payload = build_binance_user_data_subscribe_json(rpc_id);
  audit_log(abex::logging::LogLevel::DEBUG, "ws_tx: " + payload);
  ws_client_.send_text(payload);
}

void BinanceOe::schedule_clock_sync_timer() {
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
        if (!weak_alive.expired() && running_ && exchange_ws_connected_) {
          send_time_sync(false);
        }
      });
}

void BinanceOe::schedule_handshake_retry() {
  if (!running_ || !exchange_ws_connected_ || handshake_retry_timer_id_ != 0) {
    return;
  }
  std::weak_ptr<bool> weak_alive = alive_token_;
  handshake_retry_timer_id_ = reactor_.add_timer(1000, [this, weak_alive]() {
    handshake_retry_timer_id_ = 0;
    if (weak_alive.expired() || !running_ || !exchange_ws_connected_) {
      return;
    }
    if (!authenticated_) {
      send_time_sync(true);
    } else if (!subscribed_) {
      send_user_data_subscribe();
    }
  });
}

void BinanceOe::on_ws_pong(std::string_view /*payload*/) {
  if (!running_) {
    return;
  }
  last_heartbeat_ms_ = steady_now_ms();
}

void BinanceOe::on_ws_close(std::uint16_t /*code*/, std::string_view reason) {
  if (!running_) {
    return;
  }
  exchange_ws_connected_ = false;
  authenticated_ = false;
  subscribed_ = false;
  ready_ = false;
  subscription_id_.reset();
  if (clock_sync_timer_id_ != 0) {
    reactor_.cancel_timer(clock_sync_timer_id_);
    clock_sync_timer_id_ = 0;
  }
  if (handshake_retry_timer_id_ != 0) {
    reactor_.cancel_timer(handshake_retry_timer_id_);
    handshake_retry_timer_id_ = 0;
  }
  fail_all_pending_rpcs(abex::ErrorCode::VENUE_DISCONNECTED,
                        reason.empty() ? "Binance WS disconnected" : reason);
  update_ready_state(reason.empty() ? "ws_closed" : reason);
}

void BinanceOe::on_ws_error(std::string_view err) {
  if (!running_) {
    return;
  }
  audit_log(abex::logging::LogLevel::WARN,
            "Binance WS error: " + std::string(err));
  update_ready_state(err);
}

void BinanceOe::on_ws_message(std::uint8_t /*opcode*/,
                              std::string_view payload) {
  if (!running_) {
    return;
  }
  last_heartbeat_ms_ = steady_now_ms();
  audit_log(abex::logging::LogLevel::DEBUG,
            "ws_rx: " + std::string(payload));

  const auto msg = parse_binance_ws_message(payload, wall_now_ms());
  if (!msg.rate_limits.empty()) {
    rate_limiter_.sync_from_entries(msg.rate_limits);
  }

  switch (msg.kind) {
    case BinanceWsMsgKind::INVALID:
      audit_log(abex::logging::LogLevel::WARN,
                "invalid Binance WS frame: " + msg.error);
      return;

    case BinanceWsMsgKind::RPC_RESPONSE: {
      if (msg.rpc_id.empty()) {
        return;
      }
      const auto it = pending_rpcs_.find(msg.rpc_id);
      if (it == pending_rpcs_.end()) {
        return;
      }
      PendingRpc pending = std::move(it->second);
      pending_rpcs_.erase(it);
      if (pending.timeout_timer_id != 0) {
        reactor_.cancel_timer(pending.timeout_timer_id);
        pending.timeout_timer_id = 0;
      }

      if (pending.kind == PendingRpcKind::TIME ||
          pending.kind == PendingRpcKind::SESSION_LOGON ||
          pending.kind == PendingRpcKind::USER_DATA_SUBSCRIBE) {
        handle_system_rpc_response(pending, msg);
      } else {
        handle_order_rpc_response(pending, msg);
      }
      return;
    }

    case BinanceWsMsgKind::EXECUTION_REPORT:
      if (msg.order_event.has_value()) {
        emit_event(0, "", *msg.order_event);
      }
      if (msg.trade_event.has_value()) {
        emit_trade(0, "", *msg.trade_event);
      }
      return;

    case BinanceWsMsgKind::OTHER_USER_EVENT:
      if (msg.event_type == "eventStreamTerminated" && authenticated_) {
        subscribed_ = false;
        update_ready_state("user_stream_terminated_resubscribing");
        send_user_data_subscribe();
      }
      return;
  }
}

void BinanceOe::handle_system_rpc_response(const PendingRpc& pending,
                                           const ParsedBinanceWsMessage& msg) {
  if (msg.status == 429 || msg.status == 418 ||
      (msg.rpc_error.has_value() && msg.rpc_error->code == -1015)) {
    const int code =
        msg.status == 418 ? 418 : (msg.status == 429 ? 429 : -1015);
    rate_limiter_.on_exchange_rate_limit(code, msg.retry_after_ms);
    update_ready_state("handshake_rate_limited");
    schedule_handshake_retry();
    return;
  }

  if (pending.kind == PendingRpcKind::TIME) {
    if (msg.status != 200 || msg.rpc_error.has_value()) {
      audit_log(abex::logging::LogLevel::WARN, "Binance WS time sync failed");
      if (pending.initial_handshake) {
        update_ready_state("clock_sync_retrying");
        schedule_handshake_retry();
      }
      return;
    }
    wire::BinanceTimeResult tr{};
    if (glz::read<kReadOpts>(tr, msg.result_json) || tr.serverTime <= 0) {
      audit_log(abex::logging::LogLevel::WARN,
                "Binance WS time response missing serverTime");
      if (pending.initial_handshake) {
        schedule_handshake_retry();
      }
      return;
    }
    const std::int64_t t1_ms = wall_now_ms();
    const std::int64_t local_mid_ms =
        pending.t0_ms + ((t1_ms - pending.t0_ms) / 2);
    clock_offset_.update(tr.serverTime, local_mid_ms);
    audit_log(abex::logging::LogLevel::INFO,
              "clock synced offset_ms=" +
                  std::to_string(clock_offset_.offset_ms()));
    schedule_clock_sync_timer();
    if (pending.initial_handshake && !authenticated_) {
      send_session_logon();
    } else {
      publish_health();
    }
    return;
  }

  if (pending.kind == PendingRpcKind::SESSION_LOGON) {
    if (msg.status != 200 || msg.rpc_error.has_value()) {
      const int native_code =
          msg.rpc_error.has_value() ? msg.rpc_error->code : msg.status;
      audit_log(abex::logging::LogLevel::ERROR,
                "Binance session.logon failed code=" +
                    std::to_string(native_code));
      authenticated_ = false;
      subscribed_ = false;
      if (native_code == -1021) {
        update_ready_state("session_logon_clock_resync");
        send_time_sync(true);
      } else {
        update_ready_state("session_logon_failed");
        schedule_handshake_retry();
      }
      return;
    }

    wire::BinanceSessionLogonResult logon_res{};
    if (glz::read<kReadOpts>(logon_res, msg.result_json) ||
        logon_res.authorizedSince <= 0) {
      authenticated_ = false;
      update_ready_state("session_logon_invalid_result");
      schedule_handshake_retry();
      return;
    }

    authenticated_ = true;
    send_user_data_subscribe();
    return;
  }

  if (pending.kind == PendingRpcKind::USER_DATA_SUBSCRIBE) {
    if (msg.status != 200 || msg.rpc_error.has_value()) {
      audit_log(abex::logging::LogLevel::ERROR,
                "Binance userDataStream.subscribe failed");
      subscribed_ = false;
      update_ready_state("user_data_subscribe_failed");
      schedule_handshake_retry();
      return;
    }
    wire::BinanceUserDataSubResult sub_res{};
    if (glz::read<kReadOpts>(sub_res, msg.result_json)) {
      subscribed_ = false;
      update_ready_state("user_data_subscribe_invalid_result");
      schedule_handshake_retry();
      return;
    }
    subscription_id_ = sub_res.subscriptionId;
    subscribed_ = true;
    last_heartbeat_ms_ = steady_now_ms();
    update_ready_state("ready");
  }
}

void BinanceOe::handle_order_rpc_response(const PendingRpc& pending,
                                          const ParsedBinanceWsMessage& msg) {
  if (msg.status == 429 || msg.status == 418 ||
      (msg.rpc_error.has_value() && msg.rpc_error->code == -1015)) {
    const int native_code =
        msg.rpc_error.has_value() ? msg.rpc_error->code : msg.status;
    rate_limiter_.on_exchange_rate_limit(
        msg.status == 418 ? 418 : (msg.status == 429 ? 429 : -1015),
        msg.retry_after_ms);
    const std::int64_t retry_after = msg.retry_after_ms.value_or(
        std::max<std::int64_t>(1, rate_limiter_.cooldown_until_ms() -
                                      steady_now_ms()));
    emit_error_ack(
        pending.session_id, pending.req_id,
        OeErrorAck{
            .req_id = pending.req_id,
            .client_order_id = pending.client_order_id,
            .venue = abex::Venue::BINANCE,
            .code = abex::ErrorCode::RATE_LIMIT_EXCEEDED,
            .message = msg.rpc_error.has_value()
                           ? msg.rpc_error->msg
                           : "Binance WS API rate limit exceeded",
            .venue_error_code = std::to_string(native_code),
            .retry_after_ms = retry_after,
        });
    publish_health();
    return;
  }

  if (msg.rpc_error.has_value() || msg.status < 200 || msg.status >= 300) {
    const int native_code =
        msg.rpc_error.has_value() ? msg.rpc_error->code : msg.status;
    const std::string err_msg =
        msg.rpc_error.has_value() ? msg.rpc_error->msg
                                  : "Binance WS API request failed";
    const abex::ErrorCode mapped =
        map_binance_error(msg.status, native_code, err_msg);

    if (native_code == -1021) {
      audit_log(abex::logging::LogLevel::WARN,
                "Binance -1021 timestamp error; triggering clock resync");
      sync_clock_now();
    } else if (native_code == -2015 || native_code == -2014 ||
               native_code == -1002) {
      authenticated_ = false;
      subscribed_ = false;
      update_ready_state("auth_error_" + std::to_string(native_code));
    }

    emit_error_ack(pending.session_id, pending.req_id,
                   OeErrorAck{
                       .req_id = pending.req_id,
                       .client_order_id = pending.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = mapped,
                       .message = err_msg,
                       .venue_error_code = std::to_string(native_code),
                   });
    return;
  }

  const std::int64_t now = wall_now_ms();

  if (pending.kind == PendingRpcKind::ORDER_PLACE) {
    abex::NormalizedEvent ev;
    std::vector<abex::TradeEvent> trades;
    std::string norm_err;
    if (!normalize_binance_order_json(
            msg.result_json, abex::EventSource::EXCHANGE_ACK, now, ev, &trades,
            pending.client_order_id, pending.venue_cid, &norm_err)) {
      emit_error_ack(pending.session_id, pending.req_id,
                     OeErrorAck{
                         .req_id = pending.req_id,
                         .client_order_id = pending.client_order_id,
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::EXCHANGE_REJECTED,
                         .message = std::move(norm_err),
                     });
      return;
    }
    emit_event(pending.session_id, pending.req_id, ev);
    for (const auto& te : trades) {
      emit_trade(pending.session_id, pending.req_id, te);
    }
    return;
  }

  if (pending.kind == PendingRpcKind::ORDER_AMEND) {
    abex::NormalizedEvent ev;
    std::string norm_err;
    if (!normalize_binance_amend_result_json(
            msg.result_json, now, ev, pending.client_order_id,
            pending.venue_cid, pending.price, pending.quantity, &norm_err)) {
      emit_error_ack(pending.session_id, pending.req_id,
                     OeErrorAck{
                         .req_id = pending.req_id,
                         .client_order_id = pending.client_order_id,
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::EXCHANGE_REJECTED,
                         .message = std::move(norm_err),
                     });
      return;
    }
    emit_event(pending.session_id, pending.req_id, ev);
    return;
  }

  if (pending.kind == PendingRpcKind::ORDER_CANCEL) {
    abex::NormalizedEvent ev;
    std::string norm_err;
    if (!normalize_binance_order_json(
            msg.result_json, abex::EventSource::EXCHANGE_ACK, now, ev, nullptr,
            pending.client_order_id, pending.venue_cid, &norm_err)) {
      emit_error_ack(pending.session_id, pending.req_id,
                     OeErrorAck{
                         .req_id = pending.req_id,
                         .client_order_id = pending.client_order_id,
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::EXCHANGE_REJECTED,
                         .message = std::move(norm_err),
                     });
      return;
    }
    emit_event(pending.session_id, pending.req_id, ev);
    return;
  }

  if (pending.kind == PendingRpcKind::OPEN_ORDERS_STATUS) {
    std::vector<glz::raw_json> raw_orders;
    if (glz::read<kReadOpts>(raw_orders, msg.result_json)) {
      emit_error_ack(pending.session_id, pending.req_id,
                     OeErrorAck{
                         .req_id = pending.req_id,
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::EXCHANGE_REJECTED,
                         .message = "failed to parse Binance openOrders.status array",
                     });
      return;
    }

    OpenOrdersPayload payload;
    payload.orders.reserve(raw_orders.size());
    for (const auto& ro : raw_orders) {
      abex::NormalizedEvent ev;
      if (normalize_binance_order_json(ro.str, abex::EventSource::RECONCILE,
                                       now, ev)) {
        payload.orders.push_back(std::move(ev));
      }
    }

    if (oe_server_ != nullptr && pending.session_id != 0) {
      // Emit ONLY ONE WireEnvelope with kQueryOpenOrders and {"orders":[...]}
      // matching OeRouter's QueryOpenOrders correlation contract.
      const std::string snap_json = write_json_checked(payload);
      (void)oe_server_->send_sequenced(
          pending.session_id, abex::oe::msg_kind::kQueryOpenOrders,
          pending.req_id, snap_json);
    } else if (on_event_) {
      for (const auto& ev : payload.orders) {
        on_event_(pending.session_id, pending.req_id, ev);
      }
    }
    return;
  }

  if (pending.kind == PendingRpcKind::ORDER_STATUS) {
    abex::NormalizedEvent ev;
    std::string norm_err;
    if (!normalize_binance_order_json(
            msg.result_json, abex::EventSource::RECONCILE, now, ev, nullptr,
            pending.client_order_id, pending.venue_cid, &norm_err)) {
      emit_error_ack(pending.session_id, pending.req_id,
                     OeErrorAck{
                         .req_id = pending.req_id,
                         .client_order_id = pending.client_order_id,
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::EXCHANGE_REJECTED,
                         .message = std::move(norm_err),
                     });
      return;
    }
    emit_event(pending.session_id, pending.req_id, ev);
    return;
  }
}

void BinanceOe::handle_command(std::uint64_t session_id,
                               const abex::protocol::WireEnvelope& env) {
  if (!running_) {
    emit_error_ack(session_id, env.req_id,
                   OeErrorAck{
                       .req_id = env.req_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VENUE_NOT_READY,
                       .message = "Binance OE adapter is not running",
                   });
    return;
  }

  if (env.msg_kind == abex::oe::msg_kind::kSendOrder) {
    abex::SendOrderCmd cmd{};
    if (const auto ec = glz::read_json(cmd, env.payload_json); ec) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "invalid SendOrderCmd JSON: " +
                                    glz::format_error(ec, env.payload_json),
                     });
      return;
    }
    if (cmd.venue != abex::Venue::BINANCE) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .client_order_id = cmd.client_order_id,
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "venue mismatch: expected BINANCE",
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
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "invalid ModifyOrderCmd JSON: " +
                                    glz::format_error(ec, env.payload_json),
                     });
      return;
    }
    if (cmd.venue != abex::Venue::BINANCE) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .client_order_id = cmd.client_order_id,
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "venue mismatch: expected BINANCE",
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
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "invalid CancelOrderCmd JSON: " +
                                    glz::format_error(ec, env.payload_json),
                     });
      return;
    }
    if (cmd.venue != abex::Venue::BINANCE) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .client_order_id = cmd.client_order_id,
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "venue mismatch: expected BINANCE",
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
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "invalid QueryOpenOrdersCmd JSON: " +
                                    glz::format_error(ec, env.payload_json),
                     });
      return;
    }
    if (cmd.venue.has_value() && *cmd.venue != abex::Venue::BINANCE) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "venue mismatch: expected BINANCE",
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
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "invalid QueryOrderStatusCmd JSON: " +
                                    glz::format_error(ec, env.payload_json),
                     });
      return;
    }
    if (cmd.venue != abex::Venue::BINANCE) {
      emit_error_ack(session_id, env.req_id,
                     OeErrorAck{
                         .req_id = env.req_id,
                         .client_order_id = cmd.client_order_id,
                         .venue = abex::Venue::BINANCE,
                         .code = abex::ErrorCode::VALIDATION_ERROR,
                         .message = "venue mismatch: expected BINANCE",
                     });
      return;
    }
    handle_query_order_status(session_id, env.req_id, cmd);
    return;
  }

  emit_error_ack(session_id, env.req_id,
                 OeErrorAck{
                     .req_id = env.req_id,
                     .venue = abex::Venue::BINANCE,
                     .code = abex::ErrorCode::VALIDATION_ERROR,
                     .message = "unsupported msg_kind: " + env.msg_kind,
                 });
}

void BinanceOe::handle_send_order(std::uint64_t session_id,
                                  const std::string& req_id,
                                  const abex::SendOrderCmd& cmd) {
  if (!ready_) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VENUE_NOT_READY,
                       .message = "Binance OE is not ready",
                   });
    return;
  }

  const std::string rpc_id = next_rpc_id();
  std::string ws_json;
  std::string eff_cid;
  std::string enc_err;
  const abex::crypto::Ed25519Key* sk =
      config_.sign_every_request ? &signing_key_ : nullptr;
  if (!encode_send_order_ws(rpc_id, cmd, adjusted_wall_now_ms(),
                            config_.recv_window_ms, ws_json, eff_cid, &enc_err,
                            sk, config_.api_key)) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VALIDATION_ERROR,
                       .message = std::move(enc_err),
                   });
    return;
  }

  const auto decision = rate_limiter_.try_acquire(RateLimitOp::NEW_ORDER, 1);
  if (!decision.allowed) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::RATE_LIMIT_EXCEEDED,
                       .message = decision.reason,
                       .retry_after_ms = decision.retry_after_ms,
                   });
    publish_health();
    return;
  }

  PendingRpc pending;
  pending.kind = PendingRpcKind::ORDER_PLACE;
  pending.session_id = session_id;
  pending.req_id = req_id;
  pending.client_order_id = cmd.client_order_id;
  pending.venue_cid = eff_cid;
  pending.symbol = cmd.symbol;
  pending.price = cmd.price;
  pending.quantity = cmd.quantity;
  register_pending_rpc(rpc_id, std::move(pending));

  audit_log(abex::logging::LogLevel::DEBUG, "ws_tx: " + ws_json);
  if (!ws_client_.send_text(std::move(ws_json))) {
    if (const auto it = pending_rpcs_.find(rpc_id); it != pending_rpcs_.end()) {
      if (it->second.timeout_timer_id != 0) {
        reactor_.cancel_timer(it->second.timeout_timer_id);
      }
      pending_rpcs_.erase(it);
    }
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VENUE_DISCONNECTED,
                       .message = "Binance WS send failed",
                   });
  }
}

void BinanceOe::handle_modify_order(std::uint64_t session_id,
                                    const std::string& req_id,
                                    const abex::ModifyOrderCmd& cmd) {
  if (!ready_) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VENUE_NOT_READY,
                       .message = "Binance OE is not ready",
                   });
    return;
  }

  const std::string rpc_id = next_rpc_id();
  std::string ws_json;
  std::string eff_new_cid;
  std::string enc_err;
  const abex::crypto::Ed25519Key* sk =
      config_.sign_every_request ? &signing_key_ : nullptr;
  if (!encode_amend_order_ws(rpc_id, cmd, adjusted_wall_now_ms(),
                             config_.recv_window_ms, ws_json, eff_new_cid,
                             &enc_err, sk, config_.api_key)) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VALIDATION_ERROR,
                       .message = std::move(enc_err),
                   });
    return;
  }

  // Binance order.amend.keepPriority request weight is 4.
  const auto decision = rate_limiter_.try_acquire(RateLimitOp::MODIFY_ORDER, 4);
  if (!decision.allowed) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::RATE_LIMIT_EXCEEDED,
                       .message = decision.reason,
                       .retry_after_ms = decision.retry_after_ms,
                   });
    publish_health();
    return;
  }

  PendingRpc pending;
  pending.kind = PendingRpcKind::ORDER_AMEND;
  pending.session_id = session_id;
  pending.req_id = req_id;
  pending.client_order_id = cmd.client_order_id;
  pending.venue_cid =
      !eff_new_cid.empty() ? eff_new_cid : cmd.active_venue_cid;
  pending.symbol = cmd.symbol;
  pending.exchange_order_id = cmd.exchange_order_id;
  pending.price = cmd.current_price;
  pending.quantity = cmd.new_quantity;
  register_pending_rpc(rpc_id, std::move(pending));

  audit_log(abex::logging::LogLevel::DEBUG, "ws_tx: " + ws_json);
  if (!ws_client_.send_text(std::move(ws_json))) {
    if (const auto it = pending_rpcs_.find(rpc_id); it != pending_rpcs_.end()) {
      if (it->second.timeout_timer_id != 0) {
        reactor_.cancel_timer(it->second.timeout_timer_id);
      }
      pending_rpcs_.erase(it);
    }
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VENUE_DISCONNECTED,
                       .message = "Binance WS send failed",
                   });
  }
}

void BinanceOe::handle_cancel_order(std::uint64_t session_id,
                                    const std::string& req_id,
                                    const abex::CancelOrderCmd& cmd) {
  if (!ready_) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VENUE_NOT_READY,
                       .message = "Binance OE is not ready",
                   });
    return;
  }

  const std::string rpc_id = next_rpc_id();
  std::string ws_json;
  std::string enc_err;
  const abex::crypto::Ed25519Key* sk =
      config_.sign_every_request ? &signing_key_ : nullptr;
  if (!encode_cancel_order_ws(rpc_id, cmd, adjusted_wall_now_ms(),
                              config_.recv_window_ms, ws_json, &enc_err, sk,
                              config_.api_key)) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VALIDATION_ERROR,
                       .message = std::move(enc_err),
                   });
    return;
  }

  const auto decision = rate_limiter_.try_acquire(RateLimitOp::CANCEL_ORDER, 1);
  if (!decision.allowed) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::RATE_LIMIT_EXCEEDED,
                       .message = decision.reason,
                       .retry_after_ms = decision.retry_after_ms,
                   });
    publish_health();
    return;
  }

  PendingRpc pending;
  pending.kind = PendingRpcKind::ORDER_CANCEL;
  pending.session_id = session_id;
  pending.req_id = req_id;
  pending.client_order_id = cmd.client_order_id;
  pending.venue_cid =
      !cmd.active_venue_cid.empty() ? cmd.active_venue_cid : cmd.client_order_id;
  pending.symbol = cmd.symbol;
  pending.exchange_order_id = cmd.exchange_order_id;
  register_pending_rpc(rpc_id, std::move(pending));

  audit_log(abex::logging::LogLevel::DEBUG, "ws_tx: " + ws_json);
  if (!ws_client_.send_text(std::move(ws_json))) {
    if (const auto it = pending_rpcs_.find(rpc_id); it != pending_rpcs_.end()) {
      if (it->second.timeout_timer_id != 0) {
        reactor_.cancel_timer(it->second.timeout_timer_id);
      }
      pending_rpcs_.erase(it);
    }
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VENUE_DISCONNECTED,
                       .message = "Binance WS send failed",
                   });
  }
}

void BinanceOe::handle_query_open_orders(std::uint64_t session_id,
                                         const std::string& req_id,
                                         const abex::QueryOpenOrdersCmd& cmd) {
  if (!ready_) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VENUE_NOT_READY,
                       .message = "Binance OE is not ready",
                   });
    return;
  }

  const std::uint32_t weight =
      (cmd.symbol.has_value() && !cmd.symbol->empty()) ? 6u : 80u;
  const auto decision = rate_limiter_.try_acquire(RateLimitOp::QUERY, weight);
  if (!decision.allowed) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::RATE_LIMIT_EXCEEDED,
                       .message = decision.reason,
                       .retry_after_ms = decision.retry_after_ms,
                   });
    publish_health();
    return;
  }

  const std::string rpc_id = next_rpc_id();
  const abex::crypto::Ed25519Key* sk =
      config_.sign_every_request ? &signing_key_ : nullptr;
  std::string ws_json = encode_query_open_orders_ws(
      rpc_id, cmd, adjusted_wall_now_ms(), config_.recv_window_ms, sk,
      config_.api_key);

  PendingRpc pending;
  pending.kind = PendingRpcKind::OPEN_ORDERS_STATUS;
  pending.session_id = session_id;
  pending.req_id = req_id;
  if (cmd.symbol.has_value()) {
    pending.symbol = *cmd.symbol;
  }
  register_pending_rpc(rpc_id, std::move(pending));

  audit_log(abex::logging::LogLevel::DEBUG, "ws_tx: " + ws_json);
  if (!ws_client_.send_text(std::move(ws_json))) {
    if (const auto it = pending_rpcs_.find(rpc_id); it != pending_rpcs_.end()) {
      if (it->second.timeout_timer_id != 0) {
        reactor_.cancel_timer(it->second.timeout_timer_id);
      }
      pending_rpcs_.erase(it);
    }
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VENUE_DISCONNECTED,
                       .message = "Binance WS send failed",
                   });
  }
}

void BinanceOe::handle_query_order_status(
    std::uint64_t session_id,
    const std::string& req_id,
    const abex::QueryOrderStatusCmd& cmd) {
  if (!ready_) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VENUE_NOT_READY,
                       .message = "Binance OE is not ready",
                   });
    return;
  }

  const std::string rpc_id = next_rpc_id();
  std::string ws_json;
  std::string enc_err;
  const abex::crypto::Ed25519Key* sk =
      config_.sign_every_request ? &signing_key_ : nullptr;
  if (!encode_query_order_status_ws(rpc_id, cmd, adjusted_wall_now_ms(),
                                    config_.recv_window_ms, ws_json, &enc_err,
                                    sk, config_.api_key)) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VALIDATION_ERROR,
                       .message = std::move(enc_err),
                   });
    return;
  }

  const auto decision = rate_limiter_.try_acquire(RateLimitOp::QUERY, 4);
  if (!decision.allowed) {
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::RATE_LIMIT_EXCEEDED,
                       .message = decision.reason,
                       .retry_after_ms = decision.retry_after_ms,
                   });
    publish_health();
    return;
  }

  PendingRpc pending;
  pending.kind = PendingRpcKind::ORDER_STATUS;
  pending.session_id = session_id;
  pending.req_id = req_id;
  pending.client_order_id = cmd.client_order_id;
  pending.venue_cid =
      !cmd.active_venue_cid.empty() ? cmd.active_venue_cid : cmd.client_order_id;
  pending.symbol = cmd.symbol;
  pending.exchange_order_id = cmd.exchange_order_id;
  register_pending_rpc(rpc_id, std::move(pending));

  audit_log(abex::logging::LogLevel::DEBUG, "ws_tx: " + ws_json);
  if (!ws_client_.send_text(std::move(ws_json))) {
    if (const auto it = pending_rpcs_.find(rpc_id); it != pending_rpcs_.end()) {
      if (it->second.timeout_timer_id != 0) {
        reactor_.cancel_timer(it->second.timeout_timer_id);
      }
      pending_rpcs_.erase(it);
    }
    emit_error_ack(session_id, req_id,
                   OeErrorAck{
                       .req_id = req_id,
                       .client_order_id = cmd.client_order_id,
                       .venue = abex::Venue::BINANCE,
                       .code = abex::ErrorCode::VENUE_DISCONNECTED,
                       .message = "Binance WS send failed",
                   });
  }
}

void BinanceOe::update_ready_state(std::string_view detail) {
  ready_ =
      running_ && exchange_ws_connected_ && authenticated_ && subscribed_;
  if (!detail.empty()) {
    health_detail_.assign(detail);
  }
  publish_health();
}

abex::VenueHealthSnapshot BinanceOe::health_snapshot() const {
  abex::VenueHealthSnapshot snap;
  snap.venue = abex::Venue::BINANCE;
  snap.oe_connected =
      oe_server_ != nullptr ? oe_server_->authenticated_session_count() > 0
                            : true;
  snap.exchange_ws_connected = exchange_ws_connected_;
  snap.authenticated = authenticated_;
  snap.ready = ready_;
  snap.clock_offset_ms = clock_offset_.offset_ms();
  snap.last_heartbeat_ms = last_heartbeat_ms_;
  snap.active_oe_instance_id = config_.instance_id;
  snap.rate_limit_used_pct = rate_limiter_.used_pct();
  snap.rate_limit_cooldown_until_ms = rate_limiter_.cooldown_until_ms();
  snap.detail = health_detail_;
  return snap;
}

void BinanceOe::publish_health() {
  const auto snap = health_snapshot();
  if (oe_server_ != nullptr) {
    (void)oe_server_->broadcast_health("", snap);
  }
  if (on_health_) {
    on_health_(snap);
  }
}

void BinanceOe::emit_event(std::uint64_t session_id,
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

void BinanceOe::emit_trade(std::uint64_t session_id,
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

void BinanceOe::emit_error_ack(std::uint64_t session_id,
                               std::string_view req_id,
                               const abex::oe::OeErrorAck& ack) {
  if (oe_server_ != nullptr && session_id != 0) {
    (void)oe_server_->send_error_ack(session_id, req_id, ack);
  }
  if (on_error_ack_) {
    on_error_ack_(session_id, req_id, ack);
  }
}

}  // namespace abex::oe::binance
