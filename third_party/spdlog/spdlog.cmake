# Vendored spdlog (header-only logging library; linked solely by abex_logd)
if(TARGET spdlog::spdlog)
  return()
endif()

get_filename_component(ABEX_SPDLOG_ROOT "${CMAKE_CURRENT_LIST_DIR}" ABSOLUTE)

add_library(abex_spdlog INTERFACE)
add_library(spdlog::spdlog ALIAS abex_spdlog)

target_include_directories(abex_spdlog SYSTEM INTERFACE "${ABEX_SPDLOG_ROOT}/include")
target_compile_definitions(abex_spdlog INTERFACE SPDLOG_HEADER_ONLY SPDLOG_USE_STD_FORMAT)
