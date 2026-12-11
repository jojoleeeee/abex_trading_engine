#include "core/app_role.h"

#include <spdlog/spdlog.h>

namespace abex {

int run_role_logd(const RoleConfig& cfg) {
  (void)cfg;
  spdlog::set_level(spdlog::level::info);
  return 0;
}

}  // namespace abex
