# cmake/TotpDistroDefaults.cmake
# Distro-derived build defaults for the provisioning script.
#
# Reuses TOTP_FILENAME_MODE (declared in CMakeLists.txt by user-filename-mode);
# this file must never declare or reassign it.
#
# Switching TOTP_DISTRO_FAMILY on an existing build dir does not rewrite the
# cached TOTP_APACHE_USER/TOTP_APACHE_GROUP/TOTP_DATA_DIR values: use a fresh
# build dir (the tests do).

# totp_detect_distro_family(<out-var>)
#   Sets <out-var> to debian|rhel|suse|fallback from /etc/os-release (then
#   /usr/lib/os-release). Never fails: unreadable/unknown -> fallback.
function(totp_detect_distro_family out_var)
    set(_id "")
    set(_like "")
    foreach(_f /etc/os-release /usr/lib/os-release)
        if(EXISTS "${_f}")
            file(STRINGS "${_f}" _lines REGEX "^(ID|ID_LIKE)=")
            foreach(_l IN LISTS _lines)
                if(_l MATCHES "^ID=\"?([^\"\n]*)\"?$")
                    set(_id "${CMAKE_MATCH_1}")
                elseif(_l MATCHES "^ID_LIKE=\"?([^\"\n]*)\"?$")
                    set(_like "${CMAKE_MATCH_1}")
                endif()
            endforeach()
            if(NOT _id STREQUAL "")
                break()
            endif()
        endif()
    endforeach()
    string(TOLOWER "${_id} ${_like}" _probe)
    if(_probe MATCHES "(^| )(debian|ubuntu)( |$)")
        set(${out_var} debian PARENT_SCOPE)
    elseif(_probe MATCHES "(^| )(rhel|fedora|centos|rocky|almalinux|ol)( |$)")
        set(${out_var} rhel PARENT_SCOPE)
    elseif(_probe MATCHES "(^| )(opensuse[^ ]*|sles|sle-micro|suse)( |$)")
        set(${out_var} suse PARENT_SCOPE)
    else()
        set(${out_var} fallback PARENT_SCOPE)
    endif()
endfunction()

set(TOTP_DISTRO_FAMILY "auto" CACHE STRING
    "Distro family for injected defaults: auto|debian|rhel|suse|fallback")
set_property(CACHE TOTP_DISTRO_FAMILY PROPERTY STRINGS
    auto debian rhel suse fallback)
if(NOT TOTP_DISTRO_FAMILY MATCHES "^(auto|debian|rhel|suse|fallback)$")
    message(FATAL_ERROR
        "TOTP_DISTRO_FAMILY must be auto, debian, rhel, suse or fallback (got '${TOTP_DISTRO_FAMILY}')")
endif()

if(TOTP_DISTRO_FAMILY STREQUAL "auto")
    totp_detect_distro_family(_totp_detected_family)
else()
    set(_totp_detected_family "${TOTP_DISTRO_FAMILY}")
endif()
set(TOTP_RESOLVED_DISTRO_FAMILY "${_totp_detected_family}")

if(_totp_detected_family STREQUAL "rhel")
    set(_totp_apache_user "apache")
    set(_totp_apache_group "apache")
elseif(_totp_detected_family STREQUAL "suse")
    set(_totp_apache_user "wwwrun")
    set(_totp_apache_group "www")
else()
    # debian and fallback share the documented Debian sample layout
    set(_totp_apache_user "www-data")
    set(_totp_apache_group "www-data")
endif()

set(TOTP_DATA_DIR "/var/lib/totp" CACHE STRING
    "Parent of users/ and state/ for provision-totp-user")
set(TOTP_APACHE_USER "${_totp_apache_user}" CACHE STRING
    "Apache runtime user (credential-file group/owner)")
set(TOTP_APACHE_GROUP "${_totp_apache_group}" CACHE STRING
    "Apache runtime group")
set(TOTP_ISSUER "mod_authn_totp" CACHE STRING
    "Default otpauth issuer / label prefix")
set(TOTP_HTPASSWD_NAME "htpasswd" CACHE STRING
    "Second-factor htpasswd filename inside the users dir")

if(NOT IS_ABSOLUTE "${TOTP_DATA_DIR}")
    message(FATAL_ERROR "TOTP_DATA_DIR must be an absolute path (got '${TOTP_DATA_DIR}')")
endif()
if(TOTP_APACHE_USER STREQUAL "" OR TOTP_APACHE_GROUP STREQUAL "")
    message(FATAL_ERROR "TOTP_APACHE_USER and TOTP_APACHE_GROUP must be non-empty")
endif()
if(TOTP_ISSUER STREQUAL "")
    message(FATAL_ERROR "TOTP_ISSUER must be non-empty")
endif()
if(TOTP_HTPASSWD_NAME MATCHES "/")
    message(FATAL_ERROR "TOTP_HTPASSWD_NAME must be a bare filename (got '${TOTP_HTPASSWD_NAME}')")
endif()

# These values are interpolated into Perl single-quoted literals in
# provision-totp-user.pl.in, so a quote, backslash or newline would emit an
# unparseable script. Reject at configure time rather than shipping it.
foreach(_totp_str_var TOTP_DATA_DIR TOTP_APACHE_USER TOTP_APACHE_GROUP
                       TOTP_ISSUER TOTP_HTPASSWD_NAME)
    if("${${_totp_str_var}}" MATCHES "['\\\\\n\r]")
        message(FATAL_ERROR
            "${_totp_str_var} must not contain a quote, backslash or newline "
            "(it is embedded in a Perl string literal): got '${${_totp_str_var}}'")
    endif()
endforeach()

