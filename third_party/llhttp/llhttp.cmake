# Vendored llhttp (C99 HTTP/1.1 parser)
if(TARGET abex_llhttp)
  return()
endif()

get_filename_component(ABEX_LLHTTP_ROOT "${CMAKE_CURRENT_LIST_DIR}" ABSOLUTE)

add_library(abex_llhttp STATIC
  "${ABEX_LLHTTP_ROOT}/src/api.c"
  "${ABEX_LLHTTP_ROOT}/src/http.c"
  "${ABEX_LLHTTP_ROOT}/src/llhttp.c"
)

set_target_properties(abex_llhttp PROPERTIES
  C_STANDARD 99
  C_STANDARD_REQUIRED ON
  POSITION_INDEPENDENT_CODE ON
)
target_include_directories(abex_llhttp SYSTEM PUBLIC "${ABEX_LLHTTP_ROOT}/include")
