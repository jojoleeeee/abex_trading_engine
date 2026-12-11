#pragma once

#include <cctype>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace abex::net {

/// Parsed components of an HTTP or WebSocket URL.
///
/// Invariants when returned by `parse_url()`:
/// - `scheme` is lowercase and one of `"http"`, `"https"`, `"ws"`, `"wss"`.
/// - `host` is non-empty (IPv6 literals are unbracketed, e.g. `"::1"`).
/// - `port` is in `[1, 65535]`, defaulting to `443` for TLS schemes and `80`
///   for plaintext schemes when omitted in the input URL.
/// - `target` always begins with `'/'` (defaulting to `"/"`) and includes any
///   optional `?query` suffix, with `#fragment` stripped.
struct ParsedUrl {
  std::string scheme;
  std::string host;
  std::uint16_t port{0};
  std::string target;

  /// Returns `true` for `"https"` and `"wss"`.
  [[nodiscard]] bool is_tls() const noexcept {
    return scheme == "https" || scheme == "wss";
  }

  /// Returns `true` for `"ws"` and `"wss"`.
  [[nodiscard]] bool is_websocket() const noexcept {
    return scheme == "ws" || scheme == "wss";
  }
};

namespace detail {

[[nodiscard]] inline std::optional<std::uint16_t> parse_port_str(
    std::string_view s) noexcept {
  if (s.empty() || s.size() > 5) {
    return std::nullopt;
  }
  std::uint32_t value = 0;
  for (unsigned char c : s) {
    if (c < '0' || c > '9') {
      return std::nullopt;
    }
    value = value * 10u + static_cast<std::uint32_t>(c - '0');
  }
  if (value == 0 || value > 65535u) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>(value);
}

[[nodiscard]] inline bool has_control_or_space(std::string_view s) noexcept {
  for (unsigned char c : s) {
    if (c <= 0x20 || c == 0x7F) {
      return true;
    }
  }
  return false;
}

}  // namespace detail

/// Parses `http://`, `https://`, `ws://`, and `wss://` URLs.
///
/// Supports domain names, IPv4 literals, bracketed IPv6 literals (`[::1]:8443`),
/// explicit ports, paths, and query strings. Returns `std::nullopt` on invalid
/// schemes, empty hosts, malformed IPv6 brackets, userinfo (`@`), control/space
/// characters, or out-of-range ports.
[[nodiscard]] inline std::optional<ParsedUrl> parse_url(std::string_view url) {
  if (url.empty() || detail::has_control_or_space(url)) {
    return std::nullopt;
  }

  const std::size_t scheme_end = url.find("://");
  if (scheme_end == std::string_view::npos || scheme_end == 0) {
    return std::nullopt;
  }

  std::string scheme;
  scheme.reserve(scheme_end);
  for (unsigned char c : url.substr(0, scheme_end)) {
    scheme.push_back(static_cast<char>(std::tolower(c)));
  }
  if (scheme != "http" && scheme != "https" && scheme != "ws" &&
      scheme != "wss") {
    return std::nullopt;
  }

  const std::string_view rest = url.substr(scheme_end + 3);
  const std::size_t delim = rest.find_first_of("/?#");
  const std::string_view authority =
      (delim == std::string_view::npos) ? rest : rest.substr(0, delim);

  if (authority.empty() || authority.find('@') != std::string_view::npos) {
    return std::nullopt;
  }

  std::string_view host_sv;
  std::uint16_t port = (scheme == "https" || scheme == "wss") ? 443 : 80;

  if (authority.front() == '[') {
    const std::size_t close_bracket = authority.find(']');
    if (close_bracket == std::string_view::npos || close_bracket == 1) {
      return std::nullopt;
    }
    host_sv = authority.substr(1, close_bracket - 1);
    if (host_sv.find('[') != std::string_view::npos) {
      return std::nullopt;
    }
    const std::string_view tail = authority.substr(close_bracket + 1);
    if (!tail.empty()) {
      if (tail.front() != ':') {
        return std::nullopt;
      }
      const auto parsed_port = detail::parse_port_str(tail.substr(1));
      if (!parsed_port.has_value()) {
        return std::nullopt;
      }
      port = *parsed_port;
    }
  } else {
    const std::size_t colon = authority.find(':');
    if (colon != std::string_view::npos) {
      if (authority.find(':', colon + 1) != std::string_view::npos) {
        return std::nullopt;
      }
      host_sv = authority.substr(0, colon);
      const auto parsed_port = detail::parse_port_str(authority.substr(colon + 1));
      if (!parsed_port.has_value()) {
        return std::nullopt;
      }
      port = *parsed_port;
    } else {
      host_sv = authority;
    }
    if (host_sv.find(']') != std::string_view::npos) {
      return std::nullopt;
    }
  }

  if (host_sv.empty()) {
    return std::nullopt;
  }

  std::string target = "/";
  if (delim != std::string_view::npos && rest[delim] != '#') {
    std::string_view raw_target = rest.substr(delim);
    const std::size_t frag = raw_target.find('#');
    if (frag != std::string_view::npos) {
      raw_target = raw_target.substr(0, frag);
    }
    if (!raw_target.empty()) {
      if (raw_target.front() == '?') {
        target.append(raw_target);
      } else {
        target.assign(raw_target);
      }
    }
  }

  return ParsedUrl{
      .scheme = std::move(scheme),
      .host = std::string(host_sv),
      .port = port,
      .target = std::move(target),
  };
}

}  // namespace abex::net
