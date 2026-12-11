#pragma once

// Unified role entrypoint contract for ABEX processes.
// Each binary role links core/abex_main.cpp with its own role implementation
// selected at compile time via ABEX_ROLE_*.

#include <atomic>

namespace abex {

struct RoleConfig {
  int argc = 0;
  char** argv = nullptr;
  std::atomic<bool>* stop_flag = nullptr;
};

int run_role_gateway(const RoleConfig& cfg);
int run_role_oe_binance(const RoleConfig& cfg);
int run_role_oe_deribit(const RoleConfig& cfg);
int run_role_logd(const RoleConfig& cfg);

}  // namespace abex
