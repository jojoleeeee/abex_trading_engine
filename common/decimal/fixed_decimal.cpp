#include "common/decimal/fixed_decimal.h"

#include <limits>
#include <stdexcept>

namespace abex {

namespace {

#if defined(__GNUC__) || defined(__clang__)
__extension__ using i128 = __int128;
__extension__ using u128 = unsigned __int128;
#else
#error "abex::Decimal requires __int128 compiler support"
#endif

constexpr bool fits_int64(i128 val) noexcept {
  return val >= static_cast<i128>(std::numeric_limits<std::int64_t>::min()) &&
         val <= static_cast<i128>(std::numeric_limits<std::int64_t>::max());
}

}  // namespace

std::optional<Decimal> Decimal::from_int(std::int64_t whole) noexcept {
  const i128 scaled = static_cast<i128>(whole) * static_cast<i128>(kScale);
  if (!fits_int64(scaled)) {
    return std::nullopt;
  }
  return Decimal{static_cast<std::int64_t>(scaled)};
}

std::optional<Decimal> Decimal::parse(std::string_view s) noexcept {
  if (s.empty()) {
    return std::nullopt;
  }

  std::size_t pos = 0;
  bool negative = false;
  if (s[pos] == '-') {
    negative = true;
    ++pos;
  }

  if (pos >= s.size()) {
    return std::nullopt;
  }

  // Integer part: require at least one ASCII digit.
  if (s[pos] < '0' || s[pos] > '9') {
    return std::nullopt;
  }

  // Maximum integer magnitude is floor(|INT64_MIN| / 10^8) = 92233720368.
  constexpr u128 kMaxIntPart = 92233720368ULL;
  u128 int_part = 0;
  while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
    int_part = int_part * 10 + static_cast<u128>(s[pos] - '0');
    if (int_part > kMaxIntPart) {
      return std::nullopt;
    }
    ++pos;
  }

  u128 frac_part = 0;
  if (pos < s.size()) {
    if (s[pos] != '.') {
      return std::nullopt;
    }
    ++pos;
    // Require at least one digit after the decimal point.
    if (pos >= s.size()) {
      return std::nullopt;
    }

    int frac_digits = 0;
    while (pos < s.size()) {
      const char ch = s[pos];
      if (ch < '0' || ch > '9') {
        return std::nullopt;
      }
      ++frac_digits;
      if (frac_digits > kScaleDigits) {
        return std::nullopt;
      }
      frac_part = frac_part * 10 + static_cast<u128>(ch - '0');
      ++pos;
    }

    for (int i = frac_digits; i < kScaleDigits; ++i) {
      frac_part *= 10;
    }
  }

  const i128 magnitude =
      static_cast<i128>(int_part) * static_cast<i128>(kScale) + static_cast<i128>(frac_part);
  const i128 signed_val = negative ? -magnitude : magnitude;
  if (!fits_int64(signed_val)) {
    return std::nullopt;
  }
  return Decimal{static_cast<std::int64_t>(signed_val)};
}

std::string Decimal::to_string() const {
  if (raw_ == 0) {
    return "0";
  }

  const bool negative = raw_ < 0;
  const std::uint64_t abs_raw =
      negative ? static_cast<std::uint64_t>(-static_cast<i128>(raw_))
               : static_cast<std::uint64_t>(raw_);

  constexpr std::uint64_t kUScale = static_cast<std::uint64_t>(kScale);
  const std::uint64_t whole = abs_raw / kUScale;
  std::uint64_t frac = abs_raw % kUScale;

  std::string out;
  out.reserve(24);
  if (negative) {
    out.push_back('-');
  }
  out.append(std::to_string(whole));

  if (frac != 0) {
    out.push_back('.');
    char frac_buf[kScaleDigits];
    for (int i = kScaleDigits - 1; i >= 0; --i) {
      frac_buf[i] = static_cast<char>('0' + (frac % 10));
      frac /= 10;
    }
    std::size_t len = kScaleDigits;
    while (len > 0 && frac_buf[len - 1] == '0') {
      --len;
    }
    out.append(frac_buf, len);
  }

  return out;
}

std::optional<Decimal> Decimal::checked_neg() const noexcept {
  if (raw_ == std::numeric_limits<std::int64_t>::min()) {
    return std::nullopt;
  }
  return Decimal{static_cast<std::int64_t>(-raw_)};
}

std::optional<Decimal> Decimal::checked_abs() const noexcept {
  if (raw_ >= 0) {
    return *this;
  }
  return checked_neg();
}

std::optional<Decimal> Decimal::checked_add(Decimal rhs) const noexcept {
  const i128 sum = static_cast<i128>(raw_) + static_cast<i128>(rhs.raw_);
  if (!fits_int64(sum)) {
    return std::nullopt;
  }
  return Decimal{static_cast<std::int64_t>(sum)};
}

std::optional<Decimal> Decimal::checked_sub(Decimal rhs) const noexcept {
  const i128 diff = static_cast<i128>(raw_) - static_cast<i128>(rhs.raw_);
  if (!fits_int64(diff)) {
    return std::nullopt;
  }
  return Decimal{static_cast<std::int64_t>(diff)};
}

std::optional<Decimal> Decimal::checked_mul(Decimal rhs) const noexcept {
  const i128 prod = static_cast<i128>(raw_) * static_cast<i128>(rhs.raw_);
  const i128 scaled = prod / static_cast<i128>(kScale);
  if (!fits_int64(scaled)) {
    return std::nullopt;
  }
  return Decimal{static_cast<std::int64_t>(scaled)};
}

std::optional<Decimal> Decimal::checked_div(Decimal rhs) const noexcept {
  if (rhs.raw_ == 0) {
    return std::nullopt;
  }
  const i128 num = static_cast<i128>(raw_) * static_cast<i128>(kScale);
  const i128 quot = num / static_cast<i128>(rhs.raw_);
  if (!fits_int64(quot)) {
    return std::nullopt;
  }
  return Decimal{static_cast<std::int64_t>(quot)};
}

Decimal Decimal::abs() const {
  const auto res = checked_abs();
  if (!res.has_value()) {
    throw std::overflow_error("Decimal::abs overflow");
  }
  return *res;
}

Decimal Decimal::operator-() const {
  const auto res = checked_neg();
  if (!res.has_value()) {
    throw std::overflow_error("Decimal negation overflow");
  }
  return *res;
}

Decimal Decimal::operator+(Decimal rhs) const {
  const auto res = checked_add(rhs);
  if (!res.has_value()) {
    throw std::overflow_error("Decimal addition overflow");
  }
  return *res;
}

Decimal Decimal::operator-(Decimal rhs) const {
  const auto res = checked_sub(rhs);
  if (!res.has_value()) {
    throw std::overflow_error("Decimal subtraction overflow");
  }
  return *res;
}

Decimal Decimal::operator*(Decimal rhs) const {
  const auto res = checked_mul(rhs);
  if (!res.has_value()) {
    throw std::overflow_error("Decimal multiplication overflow");
  }
  return *res;
}

Decimal Decimal::operator/(Decimal rhs) const {
  if (rhs.raw_ == 0) {
    throw std::domain_error("Decimal division by zero");
  }
  const auto res = checked_div(rhs);
  if (!res.has_value()) {
    throw std::overflow_error("Decimal division overflow");
  }
  return *res;
}

Decimal& Decimal::operator+=(Decimal rhs) {
  *this = *this + rhs;
  return *this;
}

Decimal& Decimal::operator-=(Decimal rhs) {
  *this = *this - rhs;
  return *this;
}

Decimal& Decimal::operator*=(Decimal rhs) {
  *this = *this * rhs;
  return *this;
}

Decimal& Decimal::operator/=(Decimal rhs) {
  *this = *this / rhs;
  return *this;
}

}  // namespace abex
