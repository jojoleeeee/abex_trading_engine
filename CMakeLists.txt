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

abex_add_role_binary(abex_gw ABEX_ROLE_GATEWAY
  gateway/gateway_app.cpp
)

abex_add_role_binary(abex_oe_binance ABEX_ROLE_OE_BINANCE
  order_entry/binance/binance_app.cpp
)

abex_add_role_binary(abex_oe_deribit ABEX_ROLE_OE_DERIBIT
  order_entry/deribit/deribit_app.cpp
)

abex_add_role_binary(abex_logd ABEX_ROLE_LOGD
  logd/logd_app.cpp
)
target_link_libraries(abex_logd PRIVATE spdlog::spdlog)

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
