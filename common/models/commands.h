#pragma once

#include "common/decimal/fixed_decimal.h"
#include "common/models/order.h"

#include <glaze/glaze.hpp>
#include <openssl/evp.h>

#include <array>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace abex {

/// Internal command to submit a new order to an Order Entry process.
struct SendOrderCmd {
  std::string client_order_id;
  Venue venue{Venue::BINANCE};
  std::string symbol;
  Side side{Side::BUY};
  OrderType type{OrderType::LIMIT};
  std::optional<Decimal> price;
  Decimal quantity;
  TimeInForce tif{TimeInForce::GTC};
  std::string active_venue_cid;
  std::int64_t created_at_ms{0};
};

/// Internal command to amend an active limit order (`price` and/or `quantity`).
struct ModifyOrderCmd {
  std::string client_order_id;
  Venue venue{Venue::BINANCE};
  std::string symbol;
  std::string exchange_order_id;
  std::optional<Decimal> new_price;
  std::optional<Decimal> new_quantity;
  std::optional<Decimal> current_price;
  std::optional<Decimal> current_quantity;
  Decimal remaining_quantity;
  std::string active_venue_cid;
  std::string new_venue_cid;
  std::uint64_t revision{0};
};

/// Internal command to cancel an open order (supports `NEW` fallback via client ID).
struct CancelOrderCmd {
  std::string client_order_id;
  Venue venue{Venue::BINANCE};
  std::string symbol;
  std::string exchange_order_id;
  std::string active_venue_cid;
};

/// Internal query for active open orders on a venue (optionally filtered by symbol).
struct QueryOpenOrdersCmd {
  std::optional<Venue> venue;
  std::optional<std::string> symbol;
};

/// Internal query for the latest exchange state of a single order.
struct QueryOrderStatusCmd {
  std::string client_order_id;
  Venue venue{Venue::BINANCE};
  std::string symbol;
  std::string exchange_order_id;
  std::string active_venue_cid;
};

/// Computes a deterministic SHA-256 hex fingerprint (64 lowercase hex chars)
/// over the canonical SendOrderCmd fields:
/// `(venue, symbol, side, type, normalized price, normalized quantity, tif)`.
///
/// Field boundaries are explicitly length-prefixed so arbitrary symbols cannot
/// cause prefix/delimiter collisions. Normalization via `Decimal::to_string()`
/// guarantees equivalent numeric strings (e.g. `"60000.00"` and `"60000"`)
/// produce identical fingerprints for client retry idempotency (DESIGN_API.md 5.4).
[[nodiscard]] inline std::string compute_send_fingerprint(const SendOrderCmd& cmd) {
  std::string canonical;
  const auto append_field = [&canonical](std::string_view sv) {
    canonical.append(std::to_string(sv.size()));
    canonical.push_back(':');
    canonical.append(sv);
    canonical.push_back('|');
  };

  append_field(to_string(cmd.venue));
  append_field(cmd.symbol);
  append_field(to_string(cmd.side));
  append_field(to_string(cmd.type));
  if (cmd.price.has_value()) {
    append_field(cmd.price->to_string());
  } else {
    append_field("<null>");
  }
  append_field(cmd.quantity.to_string());
  append_field(to_string(cmd.tif));

  std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
  unsigned int digest_len = 0;
  if (EVP_Digest(canonical.data(), canonical.size(), digest.data(), &digest_len,
                 EVP_sha256(), nullptr) != 1 ||
      digest_len != 32) {
    throw std::runtime_error("OpenSSL EVP_Digest(SHA256) failed");
  }

  static constexpr char kHex[] = "0123456789abcdef";
  std::string hex;
  hex.resize(64);
  for (std::size_t i = 0; i < 32; ++i) {
    hex[i * 2] = kHex[(digest[i] >> 4) & 0x0F];
    hex[i * 2 + 1] = kHex[digest[i] & 0x0F];
  }
  return hex;
}

}  // namespace abex
