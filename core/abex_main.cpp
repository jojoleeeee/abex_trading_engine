#include "core/app_role.h"

#include <openssl/ssl.h>

#include <atomic>
#include <csignal>
#include <cstdio>
#include <cstring>

namespace {

std::atomic<bool> g_stop_requested{false};

void handle_shutdown_signal(int /*sig*/) {
  g_stop_requested.store(true, std::memory_order_release);
}

const char* current_role_name() {
#if defined(ABEX_ROLE_GATEWAY)
  return "gateway";
#elif defined(ABEX_ROLE_OE_BINANCE)
  return "oe_binance";
#elif defined(ABEX_ROLE_OE_DERIBIT)
  return "oe_deribit";
#elif defined(ABEX_ROLE_LOGD)
  return "logd";
#else
#error "Must define one of ABEX_ROLE_GATEWAY, ABEX_ROLE_OE_BINANCE, ABEX_ROLE_OE_DERIBIT, ABEX_ROLE_LOGD"
#endif
}

}  // namespace

#ifndef ABEX_NO_MAIN
int main(int argc, char** argv) {
  std::signal(SIGPIPE, SIG_IGN);
  std::signal(SIGINT, handle_shutdown_signal);
  std::signal(SIGTERM, handle_shutdown_signal);

  OPENSSL_init_ssl(0, nullptr);

  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--role") == 0 || std::strcmp(argv[i], "--version") == 0) {
      std::printf("abex role=%s\n", current_role_name());
      return 0;
    }
  }

  abex::RoleConfig cfg{
      .argc = argc,
      .argv = argv,
      .stop_flag = &g_stop_requested,
  };

#if defined(ABEX_ROLE_GATEWAY)
  return abex::run_role_gateway(cfg);
#elif defined(ABEX_ROLE_OE_BINANCE)
  return abex::run_role_oe_binance(cfg);
#elif defined(ABEX_ROLE_OE_DERIBIT)
  return abex::run_role_oe_deribit(cfg);
#elif defined(ABEX_ROLE_LOGD)
  return abex::run_role_logd(cfg);
#endif
}
#endif  // ABEX_NO_MAIN
