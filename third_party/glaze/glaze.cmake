# Vendored glaze (header-only C++23 JSON library)
if(TARGET glaze::glaze)
  return()
endif()

get_filename_component(ABEX_GLAZE_ROOT "${CMAKE_CURRENT_LIST_DIR}" ABSOLUTE)

add_library(abex_glaze INTERFACE)
add_library(glaze::glaze ALIAS abex_glaze)

target_compile_features(abex_glaze INTERFACE cxx_std_23)
target_include_directories(abex_glaze SYSTEM INTERFACE "${ABEX_GLAZE_ROOT}/include")

if(NOT MSVC)
  target_compile_options(abex_glaze INTERFACE "-Wno-missing-braces")
endif()
