# FindAPACHE.cmake — adapts apxs (query-only) into CMake variables.
# Module built natively by CMake as a MODULE DSO; apxs never calls -c.
#
# Sets:
#   APACHE_FOUND      - true if apxs + headers resolved
#   APXS_EXECUTABLE   - path to apxs
#   APACHE_INCLUDE_DIR - $(apxs -q INCLUDEDIR)
#   APACHE_MODULE_DIR  - $(apxs -q LIBEXECDIR)
#   APACHE_DEFINITIONS - flags apxs wants (usually empty on Linux)
#   APACHE_CORE_LINK   - link flag so the DSO resolves httpd + APR symbols

find_program(APXS_EXECUTABLE apxs)
mark_as_advanced(APXS_EXECUTABLE)

if(NOT APXS_EXECUTABLE)
  set(APACHE_FOUND FALSE)
  set(APACHE_FOUND_REASON "apxs not found in PATH (install apache2-dev / httpd-devel)")
  return()
endif()

execute_process(
  COMMAND ${APXS_EXECUTABLE} -q INCLUDEDIR
  OUTPUT_VARIABLE APACHE_INCLUDE_DIR
  OUTPUT_STRIP_TRAILING_WHITESPACE
  ERROR_VARIABLE APACHE_ERR
  RESULT_VARIABLE APACHE_RESULT)
if(NOT APACHE_RESULT EQUAL 0)
  set(APACHE_FOUND FALSE)
  set(APACHE_FOUND_REASON "apxs -q INCLUDEDIR failed: ${APACHE_ERR}")
  return()
endif()

execute_process(
  COMMAND ${APXS_EXECUTABLE} -q LIBEXECDIR
  OUTPUT_VARIABLE APACHE_MODULE_DIR
  OUTPUT_STRIP_TRAILING_WHITESPACE)

if(NOT EXISTS "${APACHE_INCLUDE_DIR}/httpd.h")
  set(APACHE_FOUND FALSE)
  set(APACHE_FOUND_REASON "httpd.h not found in ${APACHE_INCLUDE_DIR}")
  return()
endif()

set(APACHE_DEFINITIONS)
# DSO resolves httpd + APR symbols from the module dir at load time.
set(APACHE_CORE_LINK "-L${APACHE_MODULE_DIR}")

set(APACHE_FOUND TRUE)
