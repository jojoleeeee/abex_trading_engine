# Vendored GoogleTest v1.15.2 (offline C++ unit testing framework)
if(TARGET gtest::gtest)
  return()
endif()

get_filename_component(ABEX_GTEST_ROOT "${CMAKE_CURRENT_LIST_DIR}" ABSOLUTE)

add_library(abex_gtest STATIC
  "${ABEX_GTEST_ROOT}/src/gtest-all.cc"
)
add_library(gtest::gtest ALIAS abex_gtest)

target_compile_features(abex_gtest PUBLIC cxx_std_23)
target_include_directories(abex_gtest
  SYSTEM PUBLIC "${ABEX_GTEST_ROOT}/include"
  PRIVATE       "${ABEX_GTEST_ROOT}"
)
target_link_libraries(abex_gtest PUBLIC Threads::Threads)

add_library(abex_gtest_main STATIC
  "${ABEX_GTEST_ROOT}/src/gtest_main.cc"
)
add_library(gtest::gtest_main ALIAS abex_gtest_main)

target_link_libraries(abex_gtest_main PUBLIC gtest::gtest)
