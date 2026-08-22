# FindAPR.cmake — adapts apr-1-config into CMake variables.
#
# Sets:
#   APR_FOUND          - true if apr-1-config + headers resolved
#   APR_CONFIG_EXECUTABLE
#   APR_INCLUDE_DIR    - $(apr-1-config --includedir)
#   APR_DEFINITIONS    - $(apr-1-config --cflags) split (e.g. LINUX _REENTRANT _GNU_SOURCE)
#   APR_LINK_LIBS      - $(apr-1-config --link-ld) + --libs
#   APRUTIL_LINK_LIBS  - libaprutil-1 (apr_sha1_* lives here)
#   APR_LIBRARY_DIR    - directory holding libapr-1

find_program(APR_CONFIG_EXECUTABLE apr-1-config)
mark_as_advanced(APR_CONFIG_EXECUTABLE)

if(NOT APR_CONFIG_EXECUTABLE)
  set(APR_FOUND FALSE)
  set(APR_FOUND_REASON "apr-1-config not found in PATH (install libapr1-dev / apr-devel)")
  return()
endif()

execute_process(
  COMMAND ${APR_CONFIG_EXECUTABLE} --includedir
  OUTPUT_VARIABLE APR_INCLUDE_DIR
  OUTPUT_STRIP_TRAILING_WHITESPACE)

execute_process(
  COMMAND ${APR_CONFIG_EXECUTABLE} --cflags
  OUTPUT_VARIABLE APR_CFLAGS
  OUTPUT_STRIP_TRAILING_WHITESPACE)

execute_process(
  COMMAND ${APR_CONFIG_EXECUTABLE} --link-ld
  OUTPUT_VARIABLE APR_LINK_LD
  OUTPUT_STRIP_TRAILING_WHITESPACE)
separate_arguments(APR_LINK_LIBS UNIX_COMMAND "${APR_LINK_LD}")

execute_process(
  COMMAND ${APR_CONFIG_EXECUTABLE} --prefix
  OUTPUT_VARIABLE APR_PREFIX
  OUTPUT_STRIP_TRAILING_WHITESPACE)

if(NOT EXISTS "${APR_INCLUDE_DIR}/apr.h")
  set(APR_FOUND FALSE)
  set(APR_FOUND_REASON "apr.h not found in ${APR_INCLUDE_DIR}")
  return()
endif()

# apr_sha1_* helpers live in libaprutil-1.
set(APR_LIBRARY_DIR "${APR_PREFIX}/lib")
separate_arguments(APRUTIL_LINK_LIBS UNIX_COMMAND
  "-L${APR_LIBRARY_DIR};-laprutil-1;-lapr-1")
# --cflags carries defensive macros (LINUX _REENTRANT _GNU_SOURCE).
separate_arguments(APR_C_FLAGS_LIST UNIX_COMMAND "${APR_CFLAGS}")
set(APR_DEFINITIONS)
foreach(_flag IN LISTS APR_C_FLAGS_LIST)
  if(_flag MATCHES "^-D")
    list(APPEND APR_DEFINITIONS "${_flag}")
  endif()
endforeach()

set(APR_FOUND TRUE)
