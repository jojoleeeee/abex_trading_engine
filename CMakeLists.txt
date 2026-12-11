cmake_minimum_required(VERSION 3.24)
project(abex_trading_engine LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

# Strict compiler warnings for first-party ABEX targets
add_library(abex_warnings INTERFACE)
if(MSVC)
  target_compile_options(abex_warnings INTERFACE /W4)
else()
  target_compile_options(abex_warnings INTERFACE -Wall -Wextra -Wpedantic)
endif()

# Prefer Homebrew OpenSSL 3 on macOS when OPENSSL_ROOT_DIR is not explicitly provided
if(APPLE AND NOT DEFINED OPENSSL_ROOT_DIR AND EXISTS "/opt/homebrew/opt/openssl@3")
  set(OPENSSL_ROOT_DIR "/opt/homebrew/opt/openssl@3")
endif()

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
find_library(RT_LIB rt)

# Vendored offline dependencies
include("${CMAKE_CURRENT_SOURCE_DIR}/third_party/glaze/glaze.cmake")
include("${CMAKE_CURRENT_SOURCE_DIR}/third_party/spdlog/spdlog.cmake")
include("${CMAKE_CURRENT_SOURCE_DIR}/third_party/wslay/wslay.cmake")
include("${CMAKE_CURRENT_SOURCE_DIR}/third_party/llhttp/llhttp.cmake")
include("${CMAKE_CURRENT_SOURCE_DIR}/third_party/googletest/googletest.cmake")

# Helper for defining role binaries around the single unified entrypoint
function(abex_add_role_binary target_name role_macro)
  add_executable(${target_name}
    core/abex_main.cpp
    ${ARGN}
  )
  target_include_directories(${target_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
  target_compile_definitions(${target_name} PRIVATE ${role_macro})
  target_link_libraries(${target_name} PRIVATE
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
    abex_warnings
  )
  if(RT_LIB)
    target_link_libraries(${target_name} PRIVATE ${RT_LIB})
  endif()
endfunction()

abex_add_role_binary(abex_gw ABEX_ROLE_GATEWAY)

abex_add_role_binary(abex_oe_binance ABEX_ROLE_OE_BINANCE)

# Independent SHM Log & WAL persistence library (sole component linking spdlog)
add_library(abex_logd_lib STATIC
  logd/local_file_sink.cpp
  logd/remote_wal_sink.cpp
  logd/logd_app.cpp
)
target_include_directories(abex_logd_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(abex_logd_lib PUBLIC
  abex_common
  spdlog::spdlog
  abex_warnings
)

abex_add_role_binary(abex_logd ABEX_ROLE_LOGD)
target_link_libraries(abex_logd PRIVATE abex_logd_lib)

# Unified common library (no spdlog dependency)
add_library(abex_common STATIC
  common/decimal/fixed_decimal.cpp
  common/crypto/ed25519.cpp
  common/protocol/soupbintcp.cpp
  common/protocol/codec_registry.cpp
  common/config/config_loader.cpp
  common/logging/log.cpp
  common/logging/log_consumer.cpp
)
add_library(abex_common_models ALIAS abex_common)
target_include_directories(abex_common PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(abex_common PUBLIC
  glaze::glaze
  OpenSSL::Crypto
  Threads::Threads
  abex_warnings
)
if(RT_LIB)
  target_link_libraries(abex_common PUBLIC ${RT_LIB})
endif()

# Gateway OMS deterministic order state machine
add_library(abex_gw_oms_sm STATIC
  gateway/oms/state_machine.cpp
)
target_include_directories(abex_gw_oms_sm PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(abex_gw_oms_sm PUBLIC
  abex_common
  abex_warnings
)

# Gateway pre-trade risk engine
add_library(abex_gw_risk STATIC
  gateway/risk/risk_engine.cpp
)
target_include_directories(abex_gw_risk PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(abex_gw_risk PUBLIC
  abex_common
  abex_warnings
)

# Gateway Write-Ahead Log (WAL) persistence & torn-line replay
add_library(abex_gw_wal STATIC
  gateway/persistence/wal.cpp
)
target_include_directories(abex_gw_wal PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(abex_gw_wal PUBLIC
  abex_common
  abex_warnings
)

# Gateway OMS OrderManager & Startup/Reconnect Reconciler
add_library(abex_gw_oms STATIC
  gateway/oms/order_manager.cpp
  gateway/reconciler/reconciler.cpp
)
target_include_directories(abex_gw_oms PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(abex_gw_oms PUBLIC
  abex_gw_oms_sm
  abex_gw_risk
  abex_gw_wal
  abex_common
  abex_warnings
)

# Pure C++23 reactor networking layer (poller, reactor, TLS, TCP/HTTP/WS)
set(ABEX_NET_SOURCES
  net/reactor.cpp
  net/net_runtime.cpp
  net/tls.cpp
  net/tcp_connection.cpp
  net/tcp_server.cpp
  net/tcp_client.cpp
  net/http_server.cpp
  net/http_client.cpp
  net/ws_peer.cpp
  net/ws_client.cpp
  net/ws_server.cpp
)
if(APPLE)
  list(APPEND ABEX_NET_SOURCES net/poller_kqueue.cpp)
elseif(UNIX)
  list(APPEND ABEX_NET_SOURCES net/poller_epoll.cpp)
endif()

add_library(abex_net STATIC ${ABEX_NET_SOURCES})
target_include_directories(abex_net PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(abex_net PUBLIC
  abex_wslay
  abex_llhttp
  abex_common
  OpenSSL::SSL
  OpenSSL::Crypto
  Threads::Threads
  abex_warnings
)
if(RT_LIB)
  target_link_libraries(abex_net PUBLIC ${RT_LIB})
endif()

# Order Entry shared infrastructure (rate limiters & 5B SoupBinTCP server)
add_library(abex_oe_common STATIC
  order_entry/common/rate_limiter.cpp
  order_entry/common/oe_server.cpp
)
target_include_directories(abex_oe_common PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(abex_oe_common PUBLIC
  abex_net
  abex_common
  abex_warnings
)

# Binance Spot Demo Order Entry adapter & daemon library
add_library(abex_oe_binance_lib STATIC
  order_entry/binance/binance_oe.cpp
  order_entry/binance/binance_app.cpp
)
target_include_directories(abex_oe_binance_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(abex_oe_binance_lib PUBLIC
  abex_oe_common
  abex_net
  abex_common
  abex_warnings
)
target_link_libraries(abex_oe_binance PRIVATE abex_oe_binance_lib)

# Deribit Testnet Order Entry adapter & daemon library
add_library(abex_oe_deribit_lib STATIC
  order_entry/deribit/deribit_oe.cpp
  order_entry/deribit/deribit_app.cpp
)
target_include_directories(abex_oe_deribit_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(abex_oe_deribit_lib PUBLIC
  abex_oe_common
  abex_net
  abex_common
  abex_warnings
)

abex_add_role_binary(abex_oe_deribit ABEX_ROLE_OE_DERIBIT)
target_link_libraries(abex_oe_deribit PRIVATE abex_oe_deribit_lib)

# Gateway SoupBinTCP OE router, REST/WS APIs, and application wiring
add_library(abex_gw_app_lib STATIC
  gateway/router/oe_router.cpp
  gateway/api/rest_api.cpp
  gateway/api/ws_api.cpp
  gateway/gateway_app.cpp
)
target_include_directories(abex_gw_app_lib PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(abex_gw_app_lib PUBLIC
  abex_gw_oms
  abex_oe_common
  abex_net
  abex_common
  abex_warnings
)
target_link_libraries(abex_gw PRIVATE abex_gw_app_lib)

# Unit & property tests via GoogleTest + CTest
enable_testing()

add_executable(test_smoke tests/test_smoke.cpp)
target_include_directories(test_smoke PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_smoke PRIVATE
  gtest::gtest_main
  glaze::glaze
  OpenSSL::SSL
  OpenSSL::Crypto
  abex_wslay
  abex_llhttp
  abex_warnings
)
add_test(NAME smoke COMMAND test_smoke)

add_executable(test_buffers tests/test_buffers.cpp)
target_include_directories(test_buffers PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_buffers PRIVATE
  gtest::gtest_main
  Threads::Threads
  abex_warnings
)
if(RT_LIB)
  target_link_libraries(test_buffers PRIVATE ${RT_LIB})
endif()
add_test(NAME buffers COMMAND test_buffers)

add_executable(test_containers tests/test_containers.cpp)
target_include_directories(test_containers PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_containers PRIVATE
  gtest::gtest_main
  abex_warnings
)
add_test(NAME containers COMMAND test_containers)

add_executable(test_decimal_models tests/test_decimal_models.cpp)
target_include_directories(test_decimal_models PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_decimal_models PRIVATE
  abex_common_models
  gtest::gtest_main
  glaze::glaze
  OpenSSL::Crypto
  abex_warnings
)
add_test(NAME decimal_models COMMAND test_decimal_models)

add_executable(test_crypto_auth
  tests/test_crypto_auth.cpp
  common/crypto/ed25519.cpp
)
target_include_directories(test_crypto_auth PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_crypto_auth PRIVATE
  gtest::gtest_main
  OpenSSL::Crypto
  abex_warnings
)
add_test(NAME crypto_auth COMMAND test_crypto_auth)

add_executable(test_soupbintcp
  tests/test_soupbintcp.cpp
  common/protocol/soupbintcp.cpp
  common/protocol/codec_registry.cpp
)
target_include_directories(test_soupbintcp PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_soupbintcp PRIVATE
  gtest::gtest_main
  glaze::glaze
  abex_warnings
)
add_test(NAME soupbintcp COMMAND test_soupbintcp)

add_executable(test_config tests/test_config.cpp)
target_include_directories(test_config PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(test_config PRIVATE
  ABEX_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)
target_link_libraries(test_config PRIVATE
  abex_common
  gtest::gtest_main
  glaze::glaze
  abex_warnings
)
add_test(NAME config COMMAND test_config)

add_executable(test_shm_log tests/test_shm_log.cpp)
target_include_directories(test_shm_log PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_shm_log PRIVATE
  abex_common
  gtest::gtest_main
  Threads::Threads
  abex_warnings
)
if(RT_LIB)
  target_link_libraries(test_shm_log PRIVATE ${RT_LIB})
endif()
add_test(NAME shm_log COMMAND test_shm_log)

add_executable(test_state_machine tests/test_state_machine.cpp)
target_include_directories(test_state_machine PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_state_machine PRIVATE
  abex_gw_oms_sm
  gtest::gtest_main
  abex_warnings
)
add_test(NAME state_machine COMMAND test_state_machine)

add_executable(test_state_machine_prop tests/test_state_machine_prop.cpp)
target_include_directories(test_state_machine_prop PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_state_machine_prop PRIVATE
  abex_gw_oms_sm
  gtest::gtest_main
  abex_warnings
)
add_test(NAME state_machine_prop COMMAND test_state_machine_prop)

add_executable(test_net_tcp tests/test_net_tcp.cpp)
target_include_directories(test_net_tcp PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_net_tcp PRIVATE
  abex_net
  gtest::gtest_main
  abex_warnings
)
add_test(NAME net_tcp COMMAND test_net_tcp)

add_executable(test_logd tests/test_logd.cpp)
target_include_directories(test_logd PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_logd PRIVATE
  abex_logd_lib
  gtest::gtest_main
  Threads::Threads
  abex_warnings
)
if(RT_LIB)
  target_link_libraries(test_logd PRIVATE ${RT_LIB})
endif()
add_test(NAME logd COMMAND test_logd)

add_executable(test_risk tests/test_risk.cpp)
target_include_directories(test_risk PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(test_risk PRIVATE
  ABEX_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
)
target_link_libraries(test_risk PRIVATE
  abex_gw_risk
  gtest::gtest_main
  abex_warnings
)
add_test(NAME risk COMMAND test_risk)

add_executable(test_wal tests/test_wal.cpp)
target_include_directories(test_wal PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_wal PRIVATE
  abex_gw_wal
  gtest::gtest_main
  abex_warnings
)
add_test(NAME wal COMMAND test_wal)

add_executable(test_net_http_ws tests/test_net_http_ws.cpp)
target_include_directories(test_net_http_ws PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_net_http_ws PRIVATE
  abex_net
  gtest::gtest_main
  abex_warnings
)
add_test(NAME net_http_ws COMMAND test_net_http_ws)

add_executable(test_rate_limiter tests/test_rate_limiter.cpp)
target_include_directories(test_rate_limiter PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_rate_limiter PRIVATE
  abex_oe_common
  gtest::gtest_main
  abex_warnings
)
add_test(NAME rate_limiter COMMAND test_rate_limiter)

add_executable(test_oe_server tests/test_oe_server.cpp)
target_include_directories(test_oe_server PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_oe_server PRIVATE
  abex_oe_common
  gtest::gtest_main
  abex_warnings
)
add_test(NAME oe_server COMMAND test_oe_server)

add_executable(test_oms_integration tests/test_oms_integration.cpp)
target_include_directories(test_oms_integration PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_oms_integration PRIVATE
  abex_gw_oms
  gtest::gtest_main
  abex_warnings
)
add_test(NAME oms_integration COMMAND test_oms_integration)

add_executable(test_reconciler tests/test_reconciler.cpp)
target_include_directories(test_reconciler PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_reconciler PRIVATE
  abex_gw_oms
  gtest::gtest_main
  abex_warnings
)
add_test(NAME reconciler COMMAND test_reconciler)

add_executable(test_oe_deribit tests/test_oe_deribit.cpp)
target_include_directories(test_oe_deribit PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_oe_deribit PRIVATE
  abex_oe_deribit_lib
  abex_gw_oms_sm
  gtest::gtest_main
  abex_warnings
)
add_test(NAME oe_deribit COMMAND test_oe_deribit)

add_executable(test_oe_binance tests/test_oe_binance.cpp)
target_include_directories(test_oe_binance PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_oe_binance PRIVATE
  abex_oe_binance_lib
  abex_gw_app_lib
  gtest::gtest_main
  abex_warnings
)
add_test(NAME oe_binance COMMAND test_oe_binance)

add_executable(test_gw_api tests/test_gw_api.cpp)
target_include_directories(test_gw_api PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(test_gw_api PRIVATE
  abex_gw_app_lib
  gtest::gtest_main
  abex_warnings
)
add_test(NAME gw_api COMMAND test_gw_api)
