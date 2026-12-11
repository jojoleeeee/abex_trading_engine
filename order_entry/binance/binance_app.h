#pragma once

// Process runner and CLI parser for the `abex_oe_binance` role
// (`ABEX_ROLE_OE_BINANCE`).
//
// Contracts & Invariants:
// - Parses `--config`, `--credentials`, `--listen-port`, `--listen-host`,
//   `--instance-id`, `--shm-log`, and `--help` / `-h`.
// - Loads `CredentialsConfig` via `abex::config::load_credentials_file()` and
//   requires a valid `binance` credential entry (`apiKey` and `privateKey`).
// - Optionally reads `GatewayConfig` (`--config`) to infer `listen_host`,
//   `listen_port`, and `instance_id` when not overridden by explicit CLI flags.
// - Runs `NetRuntime`, `OeServer`, and `BinanceOe` cleanly until
//   `RoleConfig::stop_flag` becomes true (e.g. SIGINT/SIGTERM), then shuts
//   down all components in reverse dependency order.

#include "core/app_role.h"

#include <cstdint>
#include <filesystem>
#include <string>

namespace abex::oe::binance {

/// Parsed CLI options for `abex_oe_binance`.
struct BinanceAppOptions {
  std::filesystem::path config_path;
  std::filesystem::path credentials_path{"config/credentials.local.json"};
  std::string listen_host{"127.0.0.1"};
  std::uint16_t listen_port{9101};
  std::string instance_id{"oe-binance-primary"};
  std::string shm_log_target;
  bool listen_host_explicit{false};
  bool listen_port_explicit{false};
  bool instance_id_explicit{false};
};

/// Parses CLI arguments into `opts`. Sets `help_requested = true` on `--help` /
/// `-h`. Returns `false` and populates `err` on invalid flags or missing values.
[[nodiscard]] bool parse_binance_args(int argc,
                                      char** argv,
                                      BinanceAppOptions& opts,
                                      bool& help_requested,
                                      std::string* err = nullptr);

}  // namespace abex::oe::binance
