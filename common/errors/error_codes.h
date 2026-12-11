#pragma once

#include <glaze/glaze.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace abex {

/// Unified gateway error codes (DESIGN_API.md Section 4.2).
///
/// Covers `OK` plus all 12 gateway error classifications across input
/// validation, state conflicts, pre-trade risk, exchange rejects, rate limits,
/// venue availability, and acknowledgement timeouts.
enum class ErrorCode : std::uint8_t {
  OK = 0,
  VALIDATION_ERROR,
  ORDER_NOT_FOUND,
  CLIENT_ORDER_ID_CONFLICT,
  INVALID_ORDER_STATE,
  RISK_MAX_ORDER_SIZE,
  RISK_MAX_NOTIONAL,
  RISK_POSITION_LIMIT,
  EXCHANGE_REJECTED,
  RATE_LIMIT_EXCEEDED,
  VENUE_DISCONNECTED,
  VENUE_NOT_READY,
  EXCHANGE_ACK_TIMEOUT,
};

/// Returns the HTTP status code mapped to each gateway ErrorCode.
[[nodiscard]] constexpr int http_status(ErrorCode code) noexcept {
  switch (code) {
    case ErrorCode::OK:
      return 200;
    case ErrorCode::EXCHANGE_ACK_TIMEOUT:
      return 202;
    case ErrorCode::VALIDATION_ERROR:
      return 400;
    case ErrorCode::ORDER_NOT_FOUND:
      return 404;
    case ErrorCode::CLIENT_ORDER_ID_CONFLICT:
    case ErrorCode::INVALID_ORDER_STATE:
      return 409;
    case ErrorCode::RISK_MAX_ORDER_SIZE:
    case ErrorCode::RISK_MAX_NOTIONAL:
    case ErrorCode::RISK_POSITION_LIMIT:
    case ErrorCode::EXCHANGE_REJECTED:
      return 422;
    case ErrorCode::RATE_LIMIT_EXCEEDED:
      return 429;
    case ErrorCode::VENUE_DISCONNECTED:
    case ErrorCode::VENUE_NOT_READY:
      return 503;
  }
  return 500;
}

/// Returns the canonical uppercase string representation of an ErrorCode.
[[nodiscard]] constexpr std::string_view to_string(ErrorCode code) noexcept {
  switch (code) {
    case ErrorCode::OK:
      return "OK";
    case ErrorCode::VALIDATION_ERROR:
      return "VALIDATION_ERROR";
    case ErrorCode::ORDER_NOT_FOUND:
      return "ORDER_NOT_FOUND";
    case ErrorCode::CLIENT_ORDER_ID_CONFLICT:
      return "CLIENT_ORDER_ID_CONFLICT";
    case ErrorCode::INVALID_ORDER_STATE:
      return "INVALID_ORDER_STATE";
    case ErrorCode::RISK_MAX_ORDER_SIZE:
      return "RISK_MAX_ORDER_SIZE";
    case ErrorCode::RISK_MAX_NOTIONAL:
      return "RISK_MAX_NOTIONAL";
    case ErrorCode::RISK_POSITION_LIMIT:
      return "RISK_POSITION_LIMIT";
    case ErrorCode::EXCHANGE_REJECTED:
      return "EXCHANGE_REJECTED";
    case ErrorCode::RATE_LIMIT_EXCEEDED:
      return "RATE_LIMIT_EXCEEDED";
    case ErrorCode::VENUE_DISCONNECTED:
      return "VENUE_DISCONNECTED";
    case ErrorCode::VENUE_NOT_READY:
      return "VENUE_NOT_READY";
    case ErrorCode::EXCHANGE_ACK_TIMEOUT:
      return "EXCHANGE_ACK_TIMEOUT";
  }
  return "UNKNOWN";
}

/// Parses a canonical ErrorCode name; returns std::nullopt if unrecognized.
[[nodiscard]] constexpr std::optional<ErrorCode> parse_error_code(std::string_view s) noexcept {
  if (s == "OK") return ErrorCode::OK;
  if (s == "VALIDATION_ERROR") return ErrorCode::VALIDATION_ERROR;
  if (s == "ORDER_NOT_FOUND") return ErrorCode::ORDER_NOT_FOUND;
  if (s == "CLIENT_ORDER_ID_CONFLICT") return ErrorCode::CLIENT_ORDER_ID_CONFLICT;
  if (s == "INVALID_ORDER_STATE") return ErrorCode::INVALID_ORDER_STATE;
  if (s == "RISK_MAX_ORDER_SIZE") return ErrorCode::RISK_MAX_ORDER_SIZE;
  if (s == "RISK_MAX_NOTIONAL") return ErrorCode::RISK_MAX_NOTIONAL;
  if (s == "RISK_POSITION_LIMIT") return ErrorCode::RISK_POSITION_LIMIT;
  if (s == "EXCHANGE_REJECTED") return ErrorCode::EXCHANGE_REJECTED;
  if (s == "RATE_LIMIT_EXCEEDED") return ErrorCode::RATE_LIMIT_EXCEEDED;
  if (s == "VENUE_DISCONNECTED") return ErrorCode::VENUE_DISCONNECTED;
  if (s == "VENUE_NOT_READY") return ErrorCode::VENUE_NOT_READY;
  if (s == "EXCHANGE_ACK_TIMEOUT") return ErrorCode::EXCHANGE_ACK_TIMEOUT;
  return std::nullopt;
}

/// Returns true if the error condition is transient and safe to retry.
[[nodiscard]] constexpr bool is_retryable(ErrorCode code) noexcept {
  switch (code) {
    case ErrorCode::RATE_LIMIT_EXCEEDED:
    case ErrorCode::VENUE_DISCONNECTED:
    case ErrorCode::VENUE_NOT_READY:
    case ErrorCode::EXCHANGE_ACK_TIMEOUT:
      return true;
    default:
      return false;
  }
}

/// Glaze-serializable error payload matching DESIGN_API.md Section 4.1.
/// Declared in named namespace `abex` to ensure external linkage for glaze.
struct GatewayError {
  ErrorCode code{ErrorCode::OK};
  std::string message;
  bool retryable{false};
  std::optional<std::string> venue;
  std::optional<std::string> venueErrorCode;
  std::optional<std::int64_t> retryAfterMs;
};

}  // namespace abex

template <>
struct glz::meta<abex::ErrorCode> {
  static constexpr std::string_view name = "abex::ErrorCode";
  using enum abex::ErrorCode;
  static constexpr auto value = enumerate(
      "OK", OK,
      "VALIDATION_ERROR", VALIDATION_ERROR,
      "ORDER_NOT_FOUND", ORDER_NOT_FOUND,
      "CLIENT_ORDER_ID_CONFLICT", CLIENT_ORDER_ID_CONFLICT,
      "INVALID_ORDER_STATE", INVALID_ORDER_STATE,
      "RISK_MAX_ORDER_SIZE", RISK_MAX_ORDER_SIZE,
      "RISK_MAX_NOTIONAL", RISK_MAX_NOTIONAL,
      "RISK_POSITION_LIMIT", RISK_POSITION_LIMIT,
      "EXCHANGE_REJECTED", EXCHANGE_REJECTED,
      "RATE_LIMIT_EXCEEDED", RATE_LIMIT_EXCEEDED,
      "VENUE_DISCONNECTED", VENUE_DISCONNECTED,
      "VENUE_NOT_READY", VENUE_NOT_READY,
      "EXCHANGE_ACK_TIMEOUT", EXCHANGE_ACK_TIMEOUT);
};
