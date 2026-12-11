# Vendored wslay (C99 WebSocket framing library)
if(TARGET abex_wslay)
  return()
endif()

get_filename_component(ABEX_WSLAY_ROOT "${CMAKE_CURRENT_LIST_DIR}" ABSOLUTE)

add_library(abex_wslay STATIC
  "${ABEX_WSLAY_ROOT}/src/wslay_event.c"
  "${ABEX_WSLAY_ROOT}/src/wslay_frame.c"
  "${ABEX_WSLAY_ROOT}/src/wslay_net.c"
  "${ABEX_WSLAY_ROOT}/src/wslay_queue.c"
)

set_target_properties(abex_wslay PROPERTIES
  C_STANDARD 99
  C_STANDARD_REQUIRED ON
  POSITION_INDEPENDENT_CODE ON
)
target_compile_definitions(abex_wslay PRIVATE HAVE_CONFIG_H)
target_include_directories(abex_wslay
  SYSTEM PUBLIC "${ABEX_WSLAY_ROOT}/include"
  PRIVATE       "${ABEX_WSLAY_ROOT}/src"
)
