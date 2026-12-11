#pragma once

#include <cctype>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace abex::net {

/// Single HTTP header name-value pair.
struct HttpHeader {
  std::string name;
  std::string value;
};

/// Case-insensitive ASCII equality comparison for HTTP header names/tokens.
[[nodiscard]] inline bool ascii_iequals(std::string_view a,
                                        std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) !=
        std::tolower(static_cast<unsigned char>(b[i]))) {
      return false;
    }
  }
  return true;
}

/// Returns `true` if comma-separated HTTP header value `header_value` contains
/// `token` (compared ASCII case-insensitively with OWS trimmed).
[[nodiscard]] inline bool header_contains_token_ci(
    std::string_view header_value, std::string_view token) noexcept {
  std::size_t pos = 0;
  while (pos <= header_value.size()) {
    const std::size_t comma = header_value.find(',', pos);
    std::string_view part = (comma == std::string_view::npos)
                                ? header_value.substr(pos)
                                : header_value.substr(pos, comma - pos);
    while (!part.empty() && (part.front() == ' ' || part.front() == '\t')) {
      part.remove_prefix(1);
    }
    while (!part.empty() && (part.back() == ' ' || part.back() == '\t')) {
      part.remove_suffix(1);
    }
    if (!part.empty() && ascii_iequals(part, token)) {
      return true;
    }
    if (comma == std::string_view::npos) {
      break;
    }
    pos = comma + 1;
  }
  return false;
}

/// Finds the first header matching `name` (ASCII case-insensitive).
[[nodiscard]] inline std::optional<std::string_view> find_header_ci(
    const std::vector<HttpHeader>& headers, std::string_view name) noexcept {
  for (const auto& h : headers) {
    if (ascii_iequals(h.name, name)) {
      return std::string_view(h.value);
    }
  }
  return std::nullopt;
}

/// Returns the standard HTTP/1.1 reason phrase for `status_code`.
[[nodiscard]] inline std::string_view default_http_status_text(
    int status_code) noexcept {
  switch (status_code) {
    case 100:
      return "Continue";
    case 101:
      return "Switching Protocols";
    case 200:
      return "OK";
    case 201:
      return "Created";
    case 202:
      return "Accepted";
    case 204:
      return "No Content";
    case 400:
      return "Bad Request";
    case 401:
      return "Unauthorized";
    case 403:
      return "Forbidden";
    case 404:
      return "Not Found";
    case 405:
      return "Method Not Allowed";
    case 408:
      return "Request Timeout";
    case 409:
      return "Conflict";
    case 413:
      return "Payload Too Large";
    case 415:
      return "Unsupported Media Type";
    case 422:
      return "Unprocessable Entity";
    case 426:
      return "Upgrade Required";
    case 429:
      return "Too Many Requests";
    case 431:
      return "Request Header Fields Too Large";
    case 500:
      return "Internal Server Error";
    case 501:
      return "Not Implemented";
    case 502:
      return "Bad Gateway";
    case 503:
      return "Service Unavailable";
    case 504:
      return "Gateway Timeout";
    default:
      return "Unknown";
  }
}

/// Percent-decodes an application/x-www-form-urlencoded or URI component
/// string (decoding `%XX` hex escapes and `'+'` as `' '` when `plus_as_space`
/// is true). Invalid `%` sequences are copied verbatim.
[[nodiscard]] inline std::string percent_decode(std::string_view input,
                                              bool plus_as_space = true) {
  auto hex_val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };

  std::string out;
  out.reserve(input.size());
  for (std::size_t i = 0; i < input.size(); ++i) {
    const char c = input[i];
    if (c == '%' && i + 2 < input.size()) {
      const int hi = hex_val(input[i + 1]);
      const int lo = hex_val(input[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out.push_back(static_cast<char>((hi << 4) | lo));
        i += 2;
        continue;
      }
    }
    if (plus_as_space && c == '+') {
      out.push_back(' ');
    } else {
      out.push_back(c);
    }
  }
  return out;
}

/// Splits a raw HTTP request target (e.g. `"/order?clientOrderId=123"`) into
/// `path`, raw `query`, and decoded `query_params`.
inline void split_target_and_query(
    std::string_view target, std::string& out_path, std::string& out_query,
    std::vector<std::pair<std::string, std::string>>& out_params) {
  out_params.clear();
  const std::size_t qpos = target.find('?');
  if (qpos == std::string_view::npos) {
    out_path.assign(target);
    out_query.clear();
    return;
  }
  out_path.assign(target.substr(0, qpos));
  out_query.assign(target.substr(qpos + 1));

  std::string_view rem = out_query;
  while (!rem.empty()) {
    const std::size_t amp = rem.find('&');
    const std::string_view pair =
        (amp == std::string_view::npos) ? rem : rem.substr(0, amp);
    if (!pair.empty()) {
      const std::size_t eq = pair.find('=');
      if (eq == std::string_view::npos) {
        out_params.emplace_back(percent_decode(pair), std::string{});
      } else {
        out_params.emplace_back(percent_decode(pair.substr(0, eq)),
                                percent_decode(pair.substr(eq + 1)));
      }
    }
    if (amp == std::string_view::npos) {
      break;
    }
    rem.remove_prefix(amp + 1);
  }
}

}  // namespace abex::net
