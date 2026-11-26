cmake_minimum_required(VERSION 3.20)
project(mod_authn_totp VERSION 1.2.1 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
# clangd: emit build/compile_commands.json on every configure (re-runs when
# CMakeLists.txt changes, i.e. when a source file is added).
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/cmake)

find_package(APR REQUIRED)
find_package(APACHE REQUIRED)

# user-provision-script: distro-derived defaults (TOTP_DISTRO_FAMILY and the
# Apache user/group/data-dir/issuer/htpasswd-name cache vars).
# Reuses TOTP_FILENAME_MODE below; never declares it.
include(TotpDistroDefaults)

# user-filename-mode: the module's default per-user filename mode. Shared with
# the provisioning script; unset/unconfigured builds default to `raw`
# (byte-identical to 1.1.0). Anything else fails configure, naming the var.
set(TOTP_FILENAME_MODE "raw" CACHE STRING "Default per-user filename mode: raw|base32")
set_property(CACHE TOTP_FILENAME_MODE PROPERTY STRINGS raw base32)
if(NOT TOTP_FILENAME_MODE STREQUAL "raw" AND NOT TOTP_FILENAME_MODE STREQUAL "base32")
    message(FATAL_ERROR
        "TOTP_FILENAME_MODE must be 'raw' or 'base32' (got '${TOTP_FILENAME_MODE}')")
endif()
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/totp_defaults.h.in
    ${CMAKE_BINARY_DIR}/totp_defaults.h
    @ONLY)

# user-provision-script: the provisioning CLI, its distro-derived defaults
# injected at configure time. Same TOTP_FILENAME_MODE as the module default
# (declared above) -> the two cannot drift.
include(GNUInstallDirs)
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/provision-totp-user.pl.in
    ${CMAKE_BINARY_DIR}/provision-totp-user
    @ONLY)
install(PROGRAMS ${CMAKE_BINARY_DIR}/provision-totp-user
    DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})

# Pure core compiled ONCE, linked into both the module DSO and the unit binary.
add_library(totp_core OBJECT totp_core.c)
target_include_directories(totp_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_BINARY_DIR} ${APR_INCLUDE_DIR})
target_compile_definitions(totp_core PUBLIC ${APR_DEFINITIONS})

# Module DSO -> build/mod_authn_totp.so (PREFIX "" gives unversioned .so)
add_library(mod_authn_totp MODULE mod_authn_totp.c)
set_target_properties(mod_authn_totp PROPERTIES PREFIX "")
target_sources(mod_authn_totp PRIVATE $<TARGET_OBJECTS:totp_core>)
target_include_directories(mod_authn_totp PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_BINARY_DIR} ${APACHE_INCLUDE_DIR} ${APR_INCLUDE_DIR})
target_compile_definitions(mod_authn_totp PRIVATE
    ${APR_DEFINITIONS} ${APACHE_DEFINITIONS})
target_compile_definitions(mod_authn_totp PRIVATE LINUX _REENTRANT _GNU_SOURCE)
target_link_libraries(mod_authn_totp PRIVATE ${APACHE_CORE_LINK} ${APR_LINK_LIBS})

# Unit harness: ABTS main (test_units -> units) + run_units wrapper in SAME dir.
add_executable(test_units test/unit/test_units.c test/unit/abts/abts.c test/unit/stubs.c)
set_target_properties(test_units PROPERTIES OUTPUT_NAME units)
target_sources(test_units PRIVATE $<TARGET_OBJECTS:totp_core>)
target_include_directories(test_units PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_BINARY_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/test/unit/abts ${APR_INCLUDE_DIR})
target_compile_definitions(test_units PRIVATE
    ${APR_DEFINITIONS} LINUX _REENTRANT _GNU_SOURCE)
target_link_libraries(test_units PRIVATE ${APR_LINK_LIBS} ${APRUTIL_LINK_LIBS})

add_executable(run_units test/unit/run_units.c)
target_link_libraries(run_units PRIVATE ${APR_LINK_LIBS})
set_target_properties(test_units run_units PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})

# install-module: copy the built DSO into the httpd module dir (manual/sudo).
install(PROGRAMS $<TARGET_FILE:mod_authn_totp>
    DESTINATION ${APACHE_MODULE_DIR})
add_custom_target(install-module
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        $<TARGET_FILE:mod_authn_totp> ${APACHE_MODULE_DIR}/mod_authn_totp.so
    DEPENDS mod_authn_totp)

# CTest: unit runs run_units; integration runs test/integration/TEST (deploy/env-gated).
include(CTest)
# Default ON (dev workflow runs ALL suites). The Debian build (debian/rules)
# passes both OFF: a package build has no live httpd, and the harness image
# COPY-excludes test/packaging/ itself, so its two plain-Perl harness tests
# cannot run there. unit stays registered and dh_auto_test still FAILS the
# package build on unit failure.
option(TOTP_ENABLE_INTEGRATION_TESTS "Build the live-httpd integration suite" ON)
option(TOTP_ENABLE_PACKAGING_TESTS "Register the packaging doc/script harness tests (plain Perl)" ON)
if(BUILD_TESTING)
  add_test(NAME unit COMMAND run_units)
  if(TOTP_ENABLE_PACKAGING_TESTS)
    # run6-config-docs: docs-contract grep (README/AGENTS.md hardening) and
    # user-provision-script U5: behaviour of the generated
    # provision-totp-user. Both plain Perl — no build products, no httpd;
    # provision.t configures throwaway build dirs itself.
    add_test(NAME readme-doc-grep
        COMMAND perl ${CMAKE_CURRENT_SOURCE_DIR}/test/packaging/readme.t)
    add_test(NAME provision-totp-user
        COMMAND perl ${CMAKE_CURRENT_SOURCE_DIR}/test/packaging/provision.t)
  endif()
  if(TOTP_ENABLE_INTEGRATION_TESTS)
    add_test(NAME integration
        COMMAND perl ${CMAKE_CURRENT_SOURCE_DIR}/test/integration/TEST
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/test/integration)
    set_tests_properties(integration PROPERTIES DEPENDS unit)
  endif()
endif()
