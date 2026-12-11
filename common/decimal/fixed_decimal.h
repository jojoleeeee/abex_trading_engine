#pragma once

#include <compare>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#if __has_include(<glaze/glaze.hpp>)
#include <glaze/glaze.hpp>
#endif

namespace abex {

/// Exact base-10 fixed-point decimal with scale 10^8 (8 fractional digits).
///
/// Representation & Invariants:
/// - Backed by a signed 64-bit integer `raw_` representing `value * 10^8`.
/// - Exact representable range is [-92233720368.54775808, 92233720368.54775807].
/// - Value semantics: trivially copyable, zero heap allocation, deterministic
///   across platforms (no IEEE-754 floating-point rounding or scientific notation).
/// - `parse()` rejects empty strings, whitespace, `'+'`, scientific notation
///   (`'e'`/`'E'`), multiple decimal points, leading/trailing dots (`".5"`, `"5."`),
///   more than 8 fractional digits (strictly lossless; no silent truncation),
///   non-digit characters, and values outside the int64 range. `"-0"` / `"-0.0"`
///   normalizes to canonical zero (`raw_ == 0`).
/// - `to_string()` ALWAYS emits a canonical fixed-point decimal string with no
///   scientific notation and trailing fractional zeros stripped (e.g.,
///   `0.00000001` -> `"0.00000001"`, `60000.00` -> `"60000"`, `0.100` -> `"0.1"`,
///   `0` -> `"0"`).
/// - Arithmetic uses `__int128` intermediates for multiplication and division to
///   prevent intermediate overflow. Multiplication and division truncate toward
///   zero at the 10^-8 unit so fills/notional calculations never overshoot.
/// - `checked_*` methods are `noexcept` and return `std::nullopt` on overflow
///   or division by zero. Overloaded operators (`+`, `-`, `*`, `/`, unary `-`)
///   and `abs()` throw `std::overflow_error` on overflow and `std::domain_error`
///   on division by zero.
///
/// Thread-safety:
/// - Immutable value type; concurrent reads are safe, concurrent writes to the
///   same instance require external synchronization.
class Decimal {
 public:
  static constexpr std::int64_t kScale = 100'000'000LL;
  static constexpr int kScaleDigits = 8;

  constexpr Decimal() noexcept = default;

  [[nodiscard]] static constexpr Decimal zero() noexcept { return Decimal{0}; }

  [[nodiscard]] static constexpr Decimal from_raw(std::int64_t raw) noexcept {
    return Decimal{raw};
  }

  /// Constructs a Decimal from a whole integer if `whole * kScale` fits in int64_t.
  [[nodiscard]] static std::optional<Decimal> from_int(std::int64_t whole) noexcept;

  /// Parses a strict fixed-point decimal string. Returns std::nullopt on invalid
  /// syntax, >8 fractional digits, scientific notation, or overflow.
  [[nodiscard]] static std::optional<Decimal> parse(std::string_view s) noexcept;

  /// Formats as canonical fixed-point decimal string (never scientific notation).
  [[nodiscard]] std::string to_string() const;

  [[nodiscard]] constexpr std::int64_t raw() const noexcept { return raw_; }
  [[nodiscard]] constexpr bool is_zero() const noexcept { return raw_ == 0; }
  [[nodiscard]] constexpr bool is_positive() const noexcept { return raw_ > 0; }
  [[nodiscard]] constexpr bool is_negative() const noexcept { return raw_ < 0; }

  [[nodiscard]] std::optional<Decimal> checked_abs() const noexcept;
  [[nodiscard]] std::optional<Decimal> checked_neg() const noexcept;
  [[nodiscard]] std::optional<Decimal> checked_add(Decimal rhs) const noexcept;
  [[nodiscard]] std::optional<Decimal> checked_sub(Decimal rhs) const noexcept;
  [[nodiscard]] std::optional<Decimal> checked_mul(Decimal rhs) const noexcept;
  [[nodiscard]] std::optional<Decimal> checked_div(Decimal rhs) const noexcept;

  [[nodiscard]] Decimal abs() const;

  [[nodiscard]] Decimal operator-() const;
  [[nodiscard]] Decimal operator+(Decimal rhs) const;
  [[nodiscard]] Decimal operator-(Decimal rhs) const;
  [[nodiscard]] Decimal operator*(Decimal rhs) const;
  [[nodiscard]] Decimal operator/(Decimal rhs) const;

  Decimal& operator+=(Decimal rhs);
  Decimal& operator-=(Decimal rhs);
  Decimal& operator*=(Decimal rhs);
  Decimal& operator/=(Decimal rhs);

  [[nodiscard]] constexpr auto operator<=>(const Decimal&) const noexcept = default;
  [[nodiscard]] constexpr bool operator==(const Decimal&) const noexcept = default;

 private:
  explicit constexpr Decimal(std::int64_t raw) noexcept : raw_(raw) {}

  std::int64_t raw_{0};
};

}  // namespace abex

#if __has_include(<glaze/glaze.hpp>)
namespace glz::detail {

template <>
struct to<JSON, abex::Decimal> {
  template <auto Opts>
  static void op(const abex::Decimal& value, is_context auto&& ctx, auto&&... args) noexcept {
    const std::string s = value.to_string();
    to<JSON, std::string>::template op<Opts>(s, ctx, args...);
  }
};

template <>
struct from<JSON, abex::Decimal> {
  template <auto Opts>
  static void op(abex::Decimal& value, is_context auto&& ctx, auto&& it, auto&& end) noexcept {
    std::string s;
    from<JSON, std::string>::template op<Opts>(s, ctx, it, end);
    if (static_cast<bool>(ctx.error)) {
      return;
    }
    const auto parsed = abex::Decimal::parse(s);
    if (!parsed.has_value()) {
      ctx.error = error_code::syntax_error;
      return;
    }
    value = *parsed;
  }
};

}  // namespace glz::detail
#endif
