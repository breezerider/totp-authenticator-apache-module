/* Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * Copyright 2011 Bradley K. Goodman
 * brad at bradgoodman dot com
 *
 * Portions Copyright 2010 Google Inc.
 * By Markus Gutschke
 *
 * This source code has been fixed for compiling error and other bugs by
 * Nicola Asuni - Fubra.com - 2011-12-07
 * This source code has been modified to be able to use an additional static password
 * joehil                   - 2017-06-30
 * Repurpose this module as a general TOTP authenticator by
 * Oleksandr Ostrenko
 */

#include <stdbool.h>            /* for bool */

#include "httpd.h"
#include "http_log.h"
#include "http_core.h"          /* for ap_auth_name */
#include "http_request.h"

#include "util_filter.h"        /* for ap_register_input_filter, ap_filter_t */

#include "ap_socache.h"         /* for the socache provider vtable */
#include "ap_provider.h"        /* for ap_lookup_provider */

#include "apr_buckets.h"        /* for apr_bucket_*, apr_brigade_* */

#include "apr_general.h"
#include "apr_time.h"           /* for apr_time_t */
#include "apr_lib.h"            /* for apr_isalnum, apr_isdigit */
#include "apr_strings.h"        /* string manipulation routines */
#include "apr_file_io.h"        /* file IO routines */
#include "apr_mmap.h"           /* for apr_mmap_t */
#include "apr_encode.h"         /* for apr_pdecode_base32 */
#include "apr_pools.h"          /* for apr_pool_t */
#include "apr_md5.h"            /* for APR_MD5_DIGESTSIZE */
#include "apr_sha1.h"           /* for APR_SHA1_DIGESTSIZE */

#include "mod_auth.h"
#include "mod_session.h"

#include "totp_core.h"

/* forward decl (defined at file bottom) so parse-time plumbing can use it */
module AP_MODULE_DECLARE_DATA authn_totp_module;

/* DI logging shim: one vsnprintf, then ap_log_rerror when a request is in
 * hand or ap_log_error at server scope (post_config passes log_ctx == NULL).
 * Pure-core levels map verbatim: TOTP_LOG_WARNING == APLOG_WARNING. */
static void
totp_log_apache(void *log_ctx, int level, apr_status_t status,
                const char *fmt, ...)
{
    char buf[1024];
    va_list va;
    va_start(va, fmt);
    vsnprintf(buf, sizeof(buf), fmt, va);
    va_end(va);
    if (log_ctx != NULL)
        ap_log_rerror(APLOG_MARK, level, status, (request_rec *) log_ctx,
                      "%s", buf);
    else
        ap_log_error(APLOG_MARK, level, status, NULL, "%s", buf);
}

static APR_OPTIONAL_FN_TYPE(ap_session_load) *ap_session_load_fn = NULL;
static APR_OPTIONAL_FN_TYPE(ap_session_get)  *ap_session_get_fn = NULL;
static APR_OPTIONAL_FN_TYPE(ap_session_set)  *ap_session_set_fn = NULL;

/* D6/F6: server-side session cache (ap_socache provider), resolved once at
 * post_config and reused by request handlers. */
static ap_socache_provider_t *totp_session_provider = NULL;
static ap_socache_instance_t *totp_session_instance   = NULL;

/* Second-factor side-cache filter recs (totp-second-factor). `filter_rec`
 * is the snapshot input filter installed on the body read; `parse_rec` is the
 * throwaway replay filter that serves the cached brigade to ap_parse_form_data.
 */
static ap_filter_rec_t *mfa_body_cache_filter_rec = NULL;
static ap_filter_rec_t *mfa_body_cache_parse_rec  = NULL;

/* Per-request MFA body side-cache holder (F-R3-1). Replaces the prior
 * `apr_bucket_brigade **` in request_config with the brigade plus a running
 * byte counter so the snapshot filter can cap the cache at conf->mfa_form_size
 * in O(1) per bucket instead of apr_brigade_length's O(n²). */
struct mfa_body_cache {
    apr_bucket_brigade *brigade;
    apr_off_t           cached;
};

/* Helper functions */

/* Module configuration */

typedef struct {
    char           *tokenDir;
    char           *stateDir;
    apr_time_t      expires;
    bool            disallow_reuse_default;
    unsigned int    default_rate_limit_count;
    apr_time_t      default_rate_limit_seconds;
    char           *session_cache_provider;
    const authn_provider *second_factor_provider; /* NULL when unset */
    char           *second_factor_password_field; /* default "httpd_password" */
    char           *second_factor_otp_field;      /* default "otp" */
    apr_size_t      mfa_form_size;               /* default 8192 */
    bool            second_factor_set;
    totp_filename_mode user_filename_mode;       /* default TOTP_DEFAULT_FILENAME_MODE */
} totp_auth_config_rec;

static void    *
create_authn_totp_config(apr_pool_t *p, char *d)
{
    (void) d;
    totp_auth_config_rec *conf = apr_palloc(p, sizeof(*conf));
    conf->tokenDir = NULL;
    conf->stateDir = NULL;
    conf->expires  = 3600; /* one hour */
    conf->disallow_reuse_default = true;
    conf->default_rate_limit_count = 5;
    conf->default_rate_limit_seconds = 300; /* plain seconds */
    conf->session_cache_provider = "shmcb";
    conf->second_factor_provider   = NULL;
    conf->second_factor_password_field = "httpd_password";
    conf->second_factor_otp_field       = "otp";
    conf->mfa_form_size            = 8192;
    conf->second_factor_set        = false;
    conf->user_filename_mode       = totp_default_filename_mode();

    return conf;
}

static void    *
create_authn_totp_server_config(apr_pool_t *p, server_rec *s)
{
    (void) s;
    /* Same struct reused as the server (RSRC_CONF) config for the socache
     * provider directive; defaults carry the per-dir values that matter. */
    return create_authn_totp_config(p, NULL);
}

/* TOTPAuthTokenDir: plain slot write (credentials, not swept). */
/* run-5 F1: shared mode-conflict registry entry for TOTPAuthTokenDir. The
 * sweep registry is stateDir-only; this one records both dir kinds with the
 * parse-time filename mode so two sections of different modes sharing a dir
 * become a configtest error instead of a live aliasing topology. The owner
 * key is this section's per-dir conf (cmd->context via ap_get_module_config);
 * server/vhost-context directives register with owner == NULL, which is
 * recorded but never conflict-checked. */
static const char *
register_dir_mode(cmd_parms *cmd, const char *resolved, const char *directive)
{
    const char           *conflict = NULL;
    void                 *mconfig = (cmd->context != NULL)
                                     ? ap_get_module_config(cmd->context,
                                                            &authn_totp_module)
                                     : NULL;
    totp_auth_config_rec *conf = (totp_auth_config_rec *) mconfig;
    apr_status_t          rv;

    rv = totp_dir_mode_register(cmd->server->process->pconf,
                                /* per-dir conf (owner); NULL at server ctx */
                                mconfig,
                                resolved,
                                conf ? conf->user_filename_mode
                                     /* server ctx: conf is the server rec,
                                      * mode still valid there */
                                      : ((totp_auth_config_rec *)
                                        ap_get_module_config(cmd->server->
                                                             module_config,
                                                             &authn_totp_module))
                                            ->user_filename_mode,
                                &conflict);
    if (rv == APR_EEXIST)
        return apr_psprintf(cmd->pool,
                            "%s: \"%s\" is already used by sections with a "
                            "different TOTPAuthUserFilenameMode (cross-mode "
                            "aliasing is refused by this module); use one mode "
                            "per shared directory, or separate directories",
                            directive, resolved);
    if (rv != APR_SUCCESS)
        return apr_psprintf(cmd->pool,
                            "%s: cannot register dir mode check: %d",
                            directive, rv);
    return NULL;
}

/* TOTPAuthTokenDir: plain slot write + run-5 F1 mode-conflict registration. */
static const char *
set_totp_auth_config_path(cmd_parms *cmd, void *offset, const char *path)
{
    const char *rv = ap_set_file_slot(cmd, offset, path);
    const char *resolved;

    if (rv != NULL)
        return rv;
    if (path == NULL
        || ap_state_query(AP_SQ_MAIN_STATE) == AP_SQ_MS_RUN_MPM)
        return NULL;
    resolved = ap_server_root_relative(cmd->pool, path);
    if (resolved == NULL)
        return "TOTPAuthTokenDir: cannot resolve path";
    return register_dir_mode(cmd, resolved, "TOTPAuthTokenDir");
}

/* TOTPAuthStateDir: slot write + register the resolved path for the
 * post_config sweep. Registration happens only during config parse; a
 * .htaccess parse (MPM already running) is skipped, so per-request state dirs
 * are never registered — matching the documented "not swept" caveat.  Also
 * registered in the run-5 F1 mode-conflict registry (stateDir + tokenDir both
 * participate in the mixed-mode aliasing topology). */
static const char *
set_totp_auth_state_dir(cmd_parms *cmd, void *offset, const char *path)
{
    const char  *rv = ap_set_file_slot(cmd, offset, path);
    const char  *resolved;

    if (rv != NULL)
        return rv;
    if (path == NULL || ap_state_query(AP_SQ_MAIN_STATE) == AP_SQ_MS_RUN_MPM)
        return NULL;
    resolved = ap_server_root_relative(cmd->pool, path);
    if (resolved == NULL)
        return "TOTPAuthStateDir: cannot resolve path";
    if (totp_state_dir_registry_add(cmd->server->process->pconf, resolved)
        != APR_SUCCESS)
        return "TOTPAuthStateDir: out of memory allocating registry";
    return register_dir_mode(cmd, resolved, "TOTPAuthStateDir");
}

static const char *
set_totp_auth_config_int(cmd_parms *cmd, void *offset, const char *value)
{
	return ap_set_int_slot(cmd, offset, value);
}

static const char *
set_totp_auth_config_disallow_reuse(cmd_parms *cmd, void *offset,
                                    const char *value)
{
    bool *flag = (bool *) ((char *) offset + (long) cmd->info);
    if (apr_strnatcasecmp(value, "on") == 0)
        *flag = true;
    else if (apr_strnatcasecmp(value, "off") == 0)
        *flag = false;
    else
        return "TOTPAuthDisallowReuse: expected on/off";
    return NULL;
}

static const char *
set_totp_auth_config_rate_limit(cmd_parms *cmd, void *offset,
                                const char *a, const char *b)
{
    unsigned int *count = (unsigned int *) ((char *) offset + (long) cmd->info);
    apr_time_t   *seconds = (apr_time_t *) ((char *) offset + (long) cmd->info
                                            + APR_OFFSETOF(totp_auth_config_rec, default_rate_limit_seconds)
                                            - APR_OFFSETOF(totp_auth_config_rec, default_rate_limit_count));
    if (!is_digit_str(a) || !is_digit_str(b))
        return "TOTPAuthRateLimitDefault: expected '<count> <seconds>'";
    *count = (unsigned int) apr_atoi64(a);
    *seconds = (apr_time_t) apr_atoi64(b); /* plain seconds */
    return NULL;
}

static const char *
set_totp_second_factor_provider(cmd_parms *cmd, void *mconfig, const char *name)
{
    totp_auth_config_rec *conf = (totp_auth_config_rec *) mconfig;
    conf->second_factor_provider =
        ap_lookup_provider(AUTHN_PROVIDER_GROUP, name, AUTHN_PROVIDER_VERSION);
    if (!conf->second_factor_provider)
        return apr_psprintf(cmd->pool,
            "TOTPAuthSecondFactorAuth: authn provider '%s' not loaded "
            "(load its module, e.g. mod_authn_file)", name);
    if (!ap_find_linked_module("mod_session_crypto.c"))
        return apr_psprintf(cmd->pool,
            "TOTPAuthSecondFactorAuth: mod_session_crypto is not loaded "
            "(MFA sessions are encrypted server-side; load mod_session_crypto)");
    conf->second_factor_set = true;
    return NULL;
}

static const char *
set_totp_auth_form_size(cmd_parms *cmd, void *offset, const char *value)
{
    if (!is_digit_str(value))
        return "TOTPAuthFormSize: expected a positive integer (bytes)";
    apr_size_t n = (apr_size_t) apr_atoi64(value);
    if (n == 0)
        return "TOTPAuthFormSize: expected a positive integer (bytes)";
    if (n > 1048576)
        return "TOTPAuthFormSize: value exceeds the 1 MB upper bound (1048576 bytes)";
    *(apr_size_t *) ((char *) offset + (long) cmd->info) = n;
    return NULL;
}

/* user-filename-mode: `raw` (1.1.0 names) or `base32` (RFC4648 basename,
 * discriminated on disk as `b32.<enc>` — run-5 F1). Case-insensitive,
 * matching set_totp_auth_config_disallow_reuse. Also re-checks every
 * directory this section has already registered (tokenDir/stateDir) against
 * the new mode, so directive order inside a <Directory> block cannot hide
 * the mixed-mode topology: whichever order mode/dir come in, the pairing is
 * validated at the END of the block and at configtest. */
static const char *
set_totp_user_filename_mode(cmd_parms *cmd, void *offset, const char *value)
{
    totp_filename_mode *mode =
        (totp_filename_mode *) ((char *) offset + (long) cmd->info);
    void       *mconfig = (cmd->context != NULL)
                           ? ap_get_module_config(cmd->context,
                                                  &authn_totp_module)
                           : NULL;
    const char *conflict = NULL;
    apr_status_t rv;

    if (apr_strnatcasecmp(value, "raw") == 0)
        *mode = TOTP_FILENAME_RAW;
    else if (apr_strnatcasecmp(value, "base32") == 0)
        *mode = TOTP_FILENAME_BASE32;
    else
        return "TOTPAuthUserFilenameMode: expected raw or base32";

    if (mconfig == NULL
        || ap_state_query(AP_SQ_MAIN_STATE) == AP_SQ_MS_RUN_MPM)
        return NULL;
    rv = totp_dir_mode_update(cmd->server->process->pconf, mconfig, *mode,
                              &conflict);
    if (rv == APR_EEXIST)
        return apr_psprintf(cmd->pool,
                            "TOTPAuthUserFilenameMode: \"%s\" is already "
                            "used by sections with a different "
                            "TOTPAuthUserFilenameMode (cross-mode aliasing "
                            "is refused by this module); use one mode per "
                            "shared directory, or separate directories",
                            conflict);
    if (rv != APR_SUCCESS)
        return apr_psprintf(cmd->pool,
                            "TOTPAuthUserFilenameMode: cannot re-check "
                            "registered directories: %d", rv);
    return NULL;
}

static const command_rec authn_totp_cmds[] = {
    AP_INIT_TAKE1("TOTPAuthTokenDir", set_totp_auth_config_path,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, tokenDir),
                  OR_AUTHCFG,
                  "Directory containing Google Authenticator credential files"),
    AP_INIT_TAKE1("TOTPAuthStateDir", set_totp_auth_state_dir,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, stateDir),
                  OR_AUTHCFG,
                  "Directory that contains TOTP key state information"),
    AP_INIT_TAKE1("TOTPAuthExpires", set_totp_auth_config_int,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, expires),
                  OR_AUTHCFG,
                  "Expiry time (in seconds) for TOTP authentication token"),
    AP_INIT_TAKE1("TOTPAuthDisallowReuse", set_totp_auth_config_disallow_reuse,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, disallow_reuse_default),
                  OR_AUTHCFG,
                  "TOTPAuthDisallowReuse on|off (default on)"),
    AP_INIT_TAKE2("TOTPAuthRateLimitDefault", set_totp_auth_config_rate_limit,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, default_rate_limit_count),
                  OR_AUTHCFG,
                  "TOTP default per-user rate limit '<count> <seconds>' (0 0 disables)"),
    AP_INIT_TAKE1("TOTPAuthUserFilenameMode", set_totp_user_filename_mode,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, user_filename_mode),
                  OR_AUTHCFG,
                  "Per-user filename mode: raw (default) or base32"),
    AP_INIT_TAKE1("TOTPAuthSessionCache", ap_set_string_slot,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, session_cache_provider),
                  RSRC_CONF,
                  "socache provider module (default shmcb)"),
    AP_INIT_TAKE1("TOTPAuthSecondFactorAuth", set_totp_second_factor_provider,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, second_factor_provider),
                  OR_AUTHCFG,
                  "Primary authn provider to AND-combine with TOTP"),
    AP_INIT_TAKE1("TOTPAuthFormPassword", ap_set_string_slot,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, second_factor_password_field),
                  OR_AUTHCFG,
                  "POST form field name carrying the second-factor password"),
    AP_INIT_TAKE1("TOTPAuthFormOTP", ap_set_string_slot,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, second_factor_otp_field),
                  OR_AUTHCFG,
                  "POST form field name carrying the TOTP/scratch code"),
    AP_INIT_TAKE1("TOTPAuthFormSize", set_totp_auth_form_size,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, mfa_form_size),
                  OR_AUTHCFG,
                  "Maximum MFA POST body size cached (bytes, default 8192)"),
    {NULL}
};

module AP_MODULE_DECLARE_DATA authn_totp_module;

/* Authentication Helpers */

/**
  * \brief read_user_config Read a user's TOTP configuration from configuration file
  * \param r Request
  * \param user User name
  * \param token_dir Directory contianing TOTP configuration
  * \return Pointer to structure containing TOTP configuration for given user on success, NULL otherwise
  * \note Thin wrapper: pure logic lives in read_user_config_pure (totp_core).
 **/
static totp_user_config *
read_user_config(request_rec *r, const char *user, const char *token_dir,
                 totp_filename_mode mode)
{
    const char *config_path =
        totp_user_filepath(r->pool, token_dir, TOTP_SUFFIX_TOKEN, user, mode);
    if (config_path == NULL) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "read_user_config: invalid user name for filename mode");
        return NULL;
    }
    return read_user_config_pure(r->pool, totp_log_apache, r, config_path);
}

/**
  * \brief get_user_config Based on the given username, get the users TOTP configuration
  * \param r Request
  * \param user User name
  * \return Pointer to structure containing TOTP configuration for given user on success, NULL otherwise
 **/
static totp_user_config *
get_user_config(request_rec *r, const char *user)
{
    totp_auth_config_rec *conf =
        ap_get_module_config(r->per_dir_config, &authn_totp_module);

    if (!conf->tokenDir) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "get_user_config: TOTPAuthTokenDir is not defined");
        return NULL;
    }

    return read_user_config(r, user, conf->tokenDir, conf->user_filename_mode);
}

/* user-filename-mode: resolve a per-user state file and its `.lock` sibling in
 * one validity check (both derive from the same user + mode, so one check
 * covers both). Fail-closed: logs with the caller's label and returns false
 * when the name is invalid for the configured mode. */
static bool
state_file_paths(request_rec *r, totp_auth_config_rec *conf, const char *user,
                 const char *suffix, const char *caller,
                 const char **filepath, const char **lock_filepath)
{
    const char *base = totp_user_filename(r->pool, user,
                                          conf->user_filename_mode);

    if (base == NULL) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "%s: invalid user name for filename mode", caller);
        return false;
    }
    /* One validity check, two paths: the lock sibling derives from the same
     * basename, so it cannot fail independently. */
    *filepath      = apr_psprintf(r->pool, "%s/%s%s", conf->stateDir, base, suffix);
    *lock_filepath = apr_psprintf(r->pool, "%s/%s%s", conf->stateDir, base,
                                  TOTP_SUFFIX_LOCK);
    return true;
}

/* fd-based lock impls (D1): open/close of the per-user `.lock` file lives in
 * the wrapper; these only apply/release apr_file_lock on the supplied fd. */
static apr_status_t
totp_real_lock(apr_file_t *fd, int mode, void *ctx)
{ (void) ctx; return apr_file_lock(fd, mode); }
static apr_status_t
totp_real_unlock(apr_file_t *fd, void *ctx)
{ (void) ctx; return apr_file_unlock(fd); }

/**
  * \brief check_n_update_file_helper Update file entries and apend new entry
  * \note Thin wrapper: pure logic lives in check_n_update_file_helper_pure (totp_core).
  * The caller passes an already-open per-user `.lock` fd + fd-based lock fns;
  * NULL lock_fd disables locking (historical no-lock fallback).
 **/
static          apr_status_t
check_n_update_file_helper(request_rec *r, const char *filepath,
                           const void *entry, apr_size_t entry_size,
                           totp_file_helper_cb cb_check,
                           totp_file_helper_cb_data *cb_data,
                           apr_file_t *lock_fd, totp_lock_fn lock_fn,
                           totp_unlock_fn unlock_fn, void *lock_ctx)
{
    return check_n_update_file_helper_pure(r->pool, totp_log_apache, r,
                                           filepath, entry, entry_size,
                                           cb_check, cb_data,
                                           lock_fd, lock_fn, unlock_fn, lock_ctx);
}

/* Authentication Helpers: Toekn Authentication */

/**
  * \brief generate_authn_token Generate an authentication token
  * \param r Request
  * \param timestamp Unix timestamp
  * \param totp_code TOTP code
  * \return Pointer to string containing the authentication token on success, NULL otherwise
  * \note Thin wrapper: pure logic lives in generate_authn_token_pure (totp_core).
 **/
static const char *
generate_authn_token(request_rec *r, apr_time_t timestamp, unsigned int totp_code,
                     const totp_user_config *totp_config)
{
    return generate_authn_token_pure(r->pool, totp_log_apache, r,
                                     timestamp, totp_code, totp_config);
}

/**
  * \brief parse_authn_token Parse an authentication token
  * \param r Request
  * \param token Pointer to string containing the authentication token
  * \param timestamp Either NULL or pointer to memory location to store the Unix timestamp
  * \param hash Either NULL or pointer to memory location that can hold the corresponding SHA1 hash digest
  * \return true on success, false otherwise
 **/
static bool
parse_authn_token(request_rec *r, const char *token,
                  apr_time_t *timestamp, unsigned char **hash)
{
    return parse_authn_token_pure(r->pool, totp_log_apache, r,
                                  token, timestamp, hash);
}

/* Session cookie support */

/**
  * \brief is_session_cookie_available Check if session cookie is available
  * \return true if all required function have been found, false otherwise
 **/
static bool
is_session_cookie_available()
{
    return ap_session_load_fn && ap_session_get_fn && ap_session_set_fn;
}

/**
  * \brief set_session_auth Store username, TOTP password and authentication
  *        token server-side; the cookie carries only the opaque session ID.
  * \param r Request
  * \param user Pointer to string containing the username
  * \param password Pointer to string containing the password
  * \param token Pointer to string containing the authentication token
  **/
static void
set_session_auth(request_rec *r, const char *user, const char *password,
                 const char *token)
{
    const char     *authname = ap_auth_name(r);
    totp_auth_config_rec *conf =
        ap_get_module_config(r->per_dir_config, &authn_totp_module);
    const char     *sid;
    const char     *serial;
    apr_size_t      plen;
    apr_status_t    status;
    apr_time_t      now = apr_time_now();
    session_rec    *z = NULL;

    if (!totp_session_provider || !totp_session_instance)
        return;

    /* opaque random session id: the socache key and the cookie value */
    sid = totp_generate_session_id(r->pool);
    if (!sid)
        return;

    /* module-local serialization of the auth data held server-side */
    serial = apr_pstrcat(r->pool, user, "|", password, "|", token, NULL);
    if (!serial)
        return;
    plen = (apr_size_t) strlen(serial);

    ap_session_load_fn(r, &z);
    if (!z)
        return;

    /* store the payload under the sid, expiring with conf->expires */
    status = totp_session_provider->store(totp_session_instance, r->server,
                                          (const unsigned char *) sid,
                                          (unsigned int) strlen(sid),
                                          now + apr_time_from_sec(conf->expires),
                                          (unsigned char *) serial, plen,
                                          r->pool);
    if (status != APR_SUCCESS)
        return;

    /* cookie carries only the opaque sid under a single key */
    ap_session_set_fn(r, z,
                      apr_psprintf(r->pool, "%s-tot-session-id", authname),
                      sid);
}

/**
  * \brief set_session_auth Get username, TOTP password and authentication token from the session cookie
  * \param r Request
  * \param user If not NULL, function returns pointer to a string containing the username
  * \param password If not NULL, function returns pointer to string containing the password
  * \param token If not NULL, function returns pointer to string containing the authentication token
 **/
static void
get_session_auth(request_rec *r, const char **user, const char **password,
                 const char **token)
{
    const char     *authname = ap_auth_name(r);
    session_rec    *z = NULL;
    const char     *sid = NULL;
    unsigned char   buf[4096];
    unsigned int    datalen = sizeof(buf);
    apr_status_t    status;
    const char     *end;
    char           *serial;

    if (user) *user = NULL;
    if (password) *password = NULL;
    if (token) *token = NULL;

    ap_session_load_fn(r, &z);
    if (!z)
        return;

    ap_session_get_fn(r, z,
                      apr_psprintf(r->pool, "%s-tot-session-id", authname),
                      &sid);
    if (!sid || !*sid)
        return;

    if (!totp_session_provider || !totp_session_instance)
        return;

    status = totp_session_provider->retrieve(totp_session_instance, r->server,
                                             (const unsigned char *) sid,
                                             (unsigned int) strlen(sid),
                                             buf, &datalen, r->pool);
    if (status != APR_SUCCESS)
        return;

    /* refuse a truncated/oversized payload: datalen == sizeof(buf) means
     * retrieve hit the cap, so a bare-buffer allocation would run one byte
     * past the terminator and silently drop the tail. */
    if (datalen >= sizeof(buf))
        return;

    /* terminate the serialized payload read back from socache.
     * apr_pstrndup allocates datalen+1 and NUL-terminates — the old manual
     * `serial[datalen]='\0'` after apr_pmemdup overwrote one byte past the
     * allocation when datalen % 8 == 0 (APR 8-byte pool alignment). */
    serial = apr_pstrndup(r->pool, (const char *) buf, datalen);

    /* deserialize user|password|token */
    end = strchr(serial, '|');
    if (end && user) {
        *user = apr_pstrndup(r->pool, serial, (apr_size_t)(end - serial));
        serial = (char *) end + 1;
    }
    end = serial ? strchr(serial, '|') : NULL;
    if (end && password) {
        *password = apr_pstrndup(r->pool, serial, (size_t)(end - serial));
        serial = (char *) end + 1;
    }
    if (serial && *serial && token)
        *token = apr_pstrdup(r->pool, serial);

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                  "get_session_auth: user \"%s\", password <redacted>, "
                  "token <redacted>", user && *user ? *user : "<null>");
}

/* Authentication Helpers: Disallow TOTP Code Reuse */

/**
  * \brief mark_code_invalid Mark a TOTP code invalid
  * \param r Request
  * \param timestamp Timestamp for login event
  * \param user Authenticating user name
  * \param totp_config Pointer to user's TOTP authentication settings
  * \param totp_code Authenticating TOTP code
  * \return true upon success, false otherwise
 **/
static bool
mark_code_invalid(request_rec *r, apr_time_t timestamp,
                  const char *user, totp_user_config *totp_config,
                  unsigned int totp_code)
{
    totp_auth_config_rec *conf =
        ap_get_module_config(r->per_dir_config, &authn_totp_module);
    const char     *code_filepath;
    const char     *lock_filepath;
    totp_login_rec  login_data;
    apr_status_t    status;
    totp_file_helper_cb_data cb_data;
    apr_file_t     *lock_fd = NULL;

    if (!conf->stateDir) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "mark_code_invalid: TOTPAuthStateDir is not defined");
        return false;
    }

    /* set code file path */
    if (!state_file_paths(r, conf, user, TOTP_SUFFIX_CODES, "mark_code_invalid",
                          &code_filepath, &lock_filepath))
        return false;

    /* per-user exclusive lock: separate `.lock` fd, outliving the target's
     * mmap cleanup; on open failure deny (fail-closed). */
    status = apr_file_open(&lock_fd, lock_filepath,
                           APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE,
                           APR_UREAD | APR_UWRITE | APR_GWRITE | APR_GREAD,
                           r->pool);
    if (status != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "mark_code_invalid: could not open lock file, denying authentication");
        return false;
    }

    /* initialize callback data */
    cb_data.conf = totp_config;
    cb_data.exp = conf->expires;
    cb_data.res = 0;

    /* current login entry */
    login_data.timestamp = timestamp;
    login_data.totp_code = totp_code;

    status = check_n_update_file_helper(r, code_filepath,
                                        &login_data, sizeof(totp_login_rec),
                                        cb_check_code, &cb_data,
                                        lock_fd, totp_real_lock, totp_real_unlock, NULL);
    if (lock_fd)
        apr_file_close(lock_fd);
    if (APR_SUCCESS != status) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "mark_code_invalid: could not update codes file \"%s\"",
                      code_filepath);
        return false;
    }

    return (cb_data.res == 0);
}

/* Authentication Helpers: Validate TOTP login */

/**
  * \brief verify_totp_code Verify TOTP login data
  * \param r Request
  * \param timestamp Timestamp for login event
  * \param user Authenticating user name
  * \param totp_config Pointer to user's TOTP authentication settings
  * \param totp_code Authenticating TOTP code
  * \param now Wall-clock anchor for the eviction delta
  * \return true upon success, false otherwise
 **/
static bool
verify_totp_code(request_rec *r, apr_time_t timestamp,
                  const char *user, totp_user_config *totp_config,
                  unsigned int totp_code, apr_time_t now)
{
    totp_auth_config_rec *conf =
        ap_get_module_config(r->per_dir_config, &authn_totp_module);
    const char     *code_filepath;
    const char     *lock_filepath;
    totp_login_rec  login_data;
    apr_status_t    status;
    totp_file_helper_cb_data cb_data;
    apr_file_t     *lock_fd = NULL;

    if (!conf->stateDir) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "verify_totp_code: TOTPAuthStateDir is not defined");
        return false;
    }

    /* set code file path */
    if (!state_file_paths(r, conf, user, TOTP_SUFFIX_CODES, "verify_totp_code",
                          &code_filepath, &lock_filepath))
        return false;

    /* per-user exclusive lock (create-on-first-use, never deleted); on open
     * failure deny (fail-closed). */
    status = apr_file_open(&lock_fd, lock_filepath,
                           APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE,
                           APR_UREAD | APR_UWRITE | APR_GWRITE | APR_GREAD,
                           r->pool);
    if (status != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "verify_totp_code: could not open lock file, denying authentication");
        return false;
    }

    /* initialize callback data */
    cb_data.conf = totp_config;
    cb_data.exp = conf->expires;
    cb_data.res = 0;
    cb_data.now = now;

    /* current login entry */
    login_data.timestamp = timestamp;
    login_data.totp_code = totp_code;

    status = check_n_update_file_helper(r, code_filepath,
                                        &login_data, sizeof(totp_login_rec),
                                        cb_verify_code, &cb_data,
                                        lock_fd, totp_real_lock, totp_real_unlock, NULL);
    if (lock_fd)
        apr_file_close(lock_fd);
    if (APR_SUCCESS != status) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "verify_totp_code: could not update codes file \"%s\"",
                      code_filepath);
        return false;
    }

    return (cb_data.res == 1);
}

/* Authentication Helpers: Rate Limiting User Logins */

/**
  * \brief check_rate_limit Check if a user's login attempt is still within the rate limit
  * \param r Request
  * \param timestamp Timestamp for login event
  * \param user Authenticating user name
  * \param totp_config Pointer to user's TOTP authentication settings
  * \param totp_code Authenticating TOTP code
  * \return true upon success, false otherwise
 **/
static bool
check_rate_limit(request_rec *r, apr_time_t timestamp,
                 const char *user, totp_user_config *totp_config)
{
    totp_auth_config_rec *conf =
        ap_get_module_config(r->per_dir_config, &authn_totp_module);
    apr_status_t    status;
    const char     *login_filepath;
    const char     *lock_filepath;
    totp_file_helper_cb_data cb_data;
    apr_file_t     *lock_fd = NULL;

    /* return immediately if no rate limit is defined */
    if (totp_config->rate_limit_count == 0)
        return true;

    if (!conf->stateDir) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "check_rate_limit: TOTPAuthStateDir is not defined");
        return false;
    }

    /* set code file path */
    if (!state_file_paths(r, conf, user, TOTP_SUFFIX_LOGINS, "check_rate_limit",
                          &login_filepath, &lock_filepath))
        return false;

    /* per-user exclusive lock (create-on-first-use); on open failure deny
     * (fail-closed). */
    status = apr_file_open(&lock_fd, lock_filepath,
                           APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE,
                           APR_UREAD | APR_UWRITE | APR_GWRITE | APR_GREAD,
                           r->pool);
    if (status != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "check_rate_limit: could not open lock file, denying authentication");
        return false;
    }

    /* initialize callback data */
    cb_data.conf = totp_config;
    cb_data.res = 0;

    status = check_n_update_file_helper(r, login_filepath,
                                        &timestamp, sizeof(apr_time_t),
                                        cb_rate_limit, &cb_data,
                                        lock_fd, totp_real_lock, totp_real_unlock, NULL);
    if (lock_fd)
        apr_file_close(lock_fd);
    if (APR_SUCCESS != status) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "check_rate_limit: could not update logins file \"%s\"",
                      login_filepath);
        return false;
    }

    return (cb_data.res < totp_config->rate_limit_count);
}

/* Authentication Helpers: Scratch-code permanent consumption */

/* D4 (F4): run the `cb_scratch_consumed` helper over the permanent per-user
 * `<stateDir>/<user>.scratch-consumed` file, under the same `.lock` as the
 * other three helper call sites. Append-only: the sole call shape is a
 * consume (`consume_scratch_code`). On success, `*res` receives the count of
 * stored entries that matched `code` (0 == not yet consumed). Returns FALSE
 * on any non-APR_SUCCESS helper result — callers treat that as fail-closed. */
static bool
run_scratch_op(request_rec *r, const char *user, totp_auth_config_rec *conf,
               totp_user_config *totp_config, unsigned int code, int *res)
{
    const char              *consumed_path;
    const char              *lock_filepath;
    totp_scratch_entry       e;
    totp_file_helper_cb_data cb;
    apr_file_t              *lock_fd = NULL;
    apr_status_t             status;

    if (!conf->stateDir) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "scratch consumption: TOTPAuthStateDir is not defined");
        return false;   /* no state dir: cannot verify or persist -> fail-closed */
    }

    if (!state_file_paths(r, conf, user, TOTP_SUFFIX_SCRATCH_CONSUMED,
                          "scratch consumption", &consumed_path, &lock_filepath))
        return false;

    status = apr_file_open(&lock_fd, lock_filepath,
                           APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE,
                           APR_UREAD | APR_UWRITE | APR_GWRITE | APR_GREAD,
                           r->pool);
    if (status != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "scratch_consumed: could not open lock file, denying authentication");
        return false;
    }

    memset(&cb, 0, sizeof(cb));
    cb.conf = totp_config;
    e.ts   = apr_time_now();
    e.code = code;

    status = check_n_update_file_helper(r, consumed_path, &e, sizeof(e),
                                        cb_scratch_consumed, &cb,
                                        lock_fd, totp_real_lock, totp_real_unlock, NULL);
    if (lock_fd)
        apr_file_close(lock_fd);
    if (res)
        *res = (int) cb.res;
    if (APR_SUCCESS != status)
        return false;   /* I/O failure: fail closed (cannot verify/persist) */
    return true;
}

static bool
consume_scratch_code(request_rec *r, const char *user, totp_auth_config_rec *conf,
                     totp_user_config *totp_config, unsigned int code)
{
    int res = 0;
    /* Return the semantic "newly persisted" result — succeed only when the
     * scratch code was durably recorded AND was not already present. I/O
     * failure (run_scratch_op -> false) is fail-closed -> false. */
    if (!run_scratch_op(r, user, conf, totp_config, code, &res))
        return false;
    return (res == 0);
}

/* Authentication Functions */

/* ---- Second-factor body side-cache filters (totp-second-factor). ----------
 * mod_auth_form reads the POST form via a subrequest (rr), which inherits the
 * main request's input_filters (make_sub_req, request.c:2056), then at
 * mod_auth_form.c:989 run_insert_filter(rr) installs per-location filters on
 * the subrequest, and get_form_auth (line 992) reads the body from
 * rr->input_filters. Our ap_hook_insert_filter callback therefore fires for
 * BOTH the main request and the mod_auth subrequest; we install the snapshot
 * filter on whichever request is about to be read. The proxy subrequest flows
 * forward the POST body through our snapshot filter even though its own method
 * is GET, so the self-gate must evaluate the ORIGINAL (main) request: config,
 * method, content-type all from r->main. The snapshot is stored in the MAIN
 * request's request_config slot (a separate slot from r->kept_body), so the
 * mod_auth kept_body overwrite (an EMPTY brigade at mod_auth_form.c:1016)
 * never destroys it. check_password then re-parses the form from that cached
 * brigade via mfa_replay_parse, NOT the stripped live chain. */

/* snapshot: reads the upstream body and copies raw bytes into the MAIN
 * request's request_config cache brigade; passes the brigade on untouched. */
static apr_status_t
mfa_body_cache_snapshot_filter(ap_filter_t *f, apr_bucket_brigade *b,
                               ap_input_mode_t mode, apr_read_type_e block,
                               apr_off_t readbytes)
{
    (void) block;
    apr_status_t rv;

    rv = ap_get_brigade(f->next, b, mode, block, readbytes);
    if (rv != APR_SUCCESS || mode != AP_MODE_READBYTES)
        return rv;

    request_rec *src = f->r->main ? f->r->main : f->r;

    /* lazily create the per-request cache on the MAIN request */
    struct mfa_body_cache **csp = ap_get_module_config(src->request_config,
                                                       &authn_totp_module);
    if (!csp) {
        csp = apr_pcalloc(src->pool, sizeof(*csp));
        *csp = apr_pcalloc(src->pool, sizeof(**csp));
        (*csp)->brigade = apr_brigade_create(src->pool,
                                             src->connection->bucket_alloc);
        ap_set_module_config(src->request_config, &authn_totp_module, csp);
    }
    struct mfa_body_cache *cs = *csp;
    if (!cs->brigade)
        return APR_ENOSPC;      /* rejected on a prior call; keep denying */

    totp_auth_config_rec *conf =
        ap_get_module_config(src->per_dir_config, &authn_totp_module);

    /* copy each non-metadata bucket's bytes into the cache, capped at
     * conf->mfa_form_size. Overflow destroys the cache and denies; the next
     * call re-denies via the !cs->brigade guard above. */
    apr_bucket *e;
    for (e = APR_BRIGADE_FIRST(b); e != APR_BRIGADE_SENTINEL(b);
         e = APR_BUCKET_NEXT(e)) {
        const char *data;
        apr_size_t  len;
        if (APR_BUCKET_IS_METADATA(e))
            continue;
        if (apr_bucket_read(e, &data, &len, APR_BLOCK_READ) != APR_SUCCESS)
            continue;
        if (cs->cached > conf->mfa_form_size ||
            cs->cached + (apr_off_t) len > conf->mfa_form_size) {
            apr_brigade_destroy(cs->brigade);
            cs->brigade = NULL;
            return APR_ENOSPC;
        }
        apr_status_t wrv =
            apr_brigade_write(cs->brigade, NULL, NULL, data, len);
        if (wrv != APR_SUCCESS) {
            apr_brigade_destroy(cs->brigade);
            cs->brigade = NULL;
            return wrv;
        }
        cs->cached += (apr_off_t) len;
    }
    return rv;
}

/* Replay filter op: serves the cached body bytes (f->ctx = cache brigade)
 * exactly once to ap_parse_form_data, then an EOS, so check_password can
 * re-parse the form from the side-cache WITHOUT touching the stripped live
 * body chain. never calls upstream (f->next is NULL). */
static apr_status_t
mfa_replay_parse(ap_filter_t *f, apr_bucket_brigade *b,
                 ap_input_mode_t mode, apr_read_type_e block,
                 apr_off_t readbytes)
{
    apr_bucket_brigade *cache = f->ctx;
    (void) mode; (void) block; (void) readbytes;

    apr_brigade_cleanup(b);
    if (cache) {
        /* move the cached body out of the cache brigade (consume once).
         * cache buckets already hold pool-stable data (snapshot wrote them via
         * apr_brigade_write), so a straight concat keeps them valid. */
        APR_BRIGADE_CONCAT(b, cache);
        f->ctx = NULL;
        return APR_SUCCESS;
    }
    APR_BRIGADE_INSERT_TAIL(b, apr_bucket_eos_create(b->bucket_alloc));
    return APR_SUCCESS;
}

/* ap_hook_insert_filter callback (C5/C6). Self-gates on POST + form-urlencoded
 * + second-factor configured, then installs the snapshot filter. Dedupes via
 * the cache-existence check on request_config. Does NOT gate on
 * ap_is_initial_req: the mod_auth subrequest needs our snapshot in its chain
 * (it inherits r->input_filters at make_sub_req, request.c:2056). Gate inputs
 * come from the MAIN (original) request — a subrequest is GET. */
static void
mfa_insert_filter(request_rec * r)
{
    request_rec *main = r->main ? r->main : r;
    int is_post;
    if (!(is_post = (main->method_number == M_POST))) {
        return;                                            /* fail early */
    }
    /* Dedup per-request (on r->request_config), NOT on main's: mod_auth_form
     * reads the POST body from a SUBREQUEST (mod_auth_form.c:983-995) that is
     * created before our hook runs, so the snapshot must be installed on the
     * subrequest's own chain too — otherwise the body read never passes
     * through it and the cache stays empty. Both main and subrequest write to
     * the shared main-request cache. */
    if (ap_get_module_config(r->request_config, &authn_totp_module))
        return;
    totp_auth_config_rec *conf =
        ap_get_module_config(main->per_dir_config, &authn_totp_module);
    if (!conf || !conf->second_factor_set)
        return;                                            /* C6: not installed */
    /* content_type is not yet parsed into main->content_type when the
     * insert_filter hook runs — read the Content-Type header directly. */
    const char *ct = apr_table_get(main->headers_in, "Content-Type");
    int form     = (ct &&
                    ap_cstr_casecmpn(ct,
                                     "application/x-www-form-urlencoded", 33) == 0) ? 1 : 0;
    if (!totp_sf_should_install(conf->second_factor_set, is_post, form))
        return;                                            /* C5 gate */
    /* pre-create the cache holder on the MAIN request -> it doubles as the
     * install sentinel (snapshot fills the brigade lazily, see its op). */
    struct mfa_body_cache **csp = ap_get_module_config(main->request_config,
                                                       &authn_totp_module);
    if (!csp) {
        csp = apr_pcalloc(main->pool, sizeof(*csp));
        *csp = apr_pcalloc(main->pool, sizeof(**csp));
        (*csp)->brigade = apr_brigade_create(main->pool,
                                             main->connection->bucket_alloc);
        ap_set_module_config(main->request_config, &authn_totp_module, csp);
    }
    /* install on THIS request (main or subrequest) so its body read is cached.
     * Pass r->connection (never NULL): add_any_filter_handle dereferences
     * c->input_filters when the request's input_filters aliases the
     * connection's, and a NULL c segfaults there (subrequests alias the
     * main's input_filters, so this path is hit). */
    ap_set_module_config(r->request_config, &authn_totp_module, csp);
    ap_add_input_filter_handle(mfa_body_cache_filter_rec, NULL, r, r->connection);
}

/* Second-factor AND-walk glue (totp-second-factor). The pw factor is checked
 * via the named provider; the OTP factor is already verified by the enclosing
 * TOTP block, so its predicate is the pass-through "already granted". */
struct mfa_pw_arg {
    request_rec *r;
    const authn_provider *prov;
    const char *user;
    const char *pw;
};

static int
mfa_provider_cb(const char *unused, const char *pw, void *v)
{
    struct mfa_pw_arg *a = v;
    (void) unused;
    (void) pw;
    return a->prov->check_password(a->r, a->user, a->pw); /* only the pw factor */
}

static int
mfa_otp_already_passed(const char *u, const char *c, void *v)
{ (void) u; (void) c; (void) v; return TOTP_AUTH_GRANTED; }

/* Returns 1 iff the AND-walk over the second-factor provider (AUTH_GRANTED)
 * passes. When `second_factor_set` is false, always grants (C1/C8). */
static bool
mfa_second_factor_grants(request_rec *r, const char *user,
                         totp_auth_config_rec *conf, const char *pw)
{
    if (!conf->second_factor_set || !conf->second_factor_provider)
        return true;
    struct mfa_pw_arg a = { r, conf->second_factor_provider, user, pw };
    int rc = totp_second_walk(user, mfa_provider_cb, &a,
                              mfa_otp_already_passed, NULL);
    return (rc == TOTP_AUTH_GRANTED);
}

static authn_status
authn_totp_check_password(request_rec *r, const char *user, const char *password)
{
    totp_auth_config_rec *conf =
        ap_get_module_config(r->per_dir_config, &authn_totp_module);
    totp_user_config *totp_config = NULL;
    unsigned int    password_len = strlen(password);
    apr_time_t      timestamp = apr_time_now();
    apr_time_t      totp_timestamp = to_totp_timestamp(timestamp);
    const char     *token, *tmp;
    unsigned int    totp_code = 0, user_code = 0;
    int             i;

    /* totp-second-factor: extract both credentials from the cached POST body
     * when a second factor is configured. Otherwise the call arg IS the OTP.
     * The live body chain was stripped by mod_auth_form (it set r->kept_body
     * to an EMPTY brigade), so we parse from the side-cache via a throwaway
     * filter whose op is mfa_replay_parse (serves the cached bytes once). */
    const char *mfa_pw  = NULL;
    const char *mfa_otp = NULL;
    if (conf->second_factor_set) {
        apr_array_header_t *pairs = NULL;
        int fc;
        struct mfa_body_cache **csp =
            ap_get_module_config(r->request_config, &authn_totp_module);
        if (!csp || !(*csp)->brigade)
            return AUTH_DENIED;              /* no cached body -> deny */
        apr_bucket_brigade *cache = (*csp)->brigade;

        /* throwaway filter: its op reads the cached brigade, never upstream */
        ap_filter_t pf;
        memset(&pf, 0, sizeof(pf));
        pf.frec  = mfa_body_cache_parse_rec;
        pf.ctx   = cache;
        pf.next  = NULL;
        pf.r     = r;
        pf.c     = r->connection;

        fc = ap_parse_form_data(r, &pf, &pairs, -1, conf->mfa_form_size);
        if (fc != OK)
            return AUTH_DENIED;
        int n = pairs ? pairs->nelts : 0;
        totp_form_pair *kv = apr_palloc(r->pool, n * sizeof(*kv));
        for (i = 0; i < n; ++i) {
            ap_form_pair_t *p = &APR_ARRAY_IDX(pairs, i, ap_form_pair_t);
            const char *v = NULL;
            if (p->value) {
                char *buf = NULL;
                apr_size_t blen = 0;
                if (apr_brigade_pflatten(p->value, &buf, &blen,
                                         r->pool) == APR_SUCCESS) {
                    char *s = apr_palloc(r->pool, blen + 1);
                    memcpy(s, buf, blen);
                    s[blen] = '\0';
                    v = s;
                }
            }
            kv[i].name  = p->name;
            kv[i].value = v;
        }
        mfa_pw  = totp_form_kv(kv, n, conf->second_factor_password_field); /* C3 */
        mfa_otp = totp_form_kv(kv, n, conf->second_factor_otp_field);      /* C4 */
        if (!mfa_pw || !mfa_otp)
            return AUTH_DENIED;                /* missing fields -> deny */
    }

    /* When a second factor is set, the OTP code (and its length) come from the
     * parsed form field, not the call arg. The call arg `password` semantics
     * are unchanged in the unset path (C1). */
    const char *otp_src = password;
    apr_size_t  otp_len = password_len;
    if (conf->second_factor_set) {
        otp_src = mfa_otp;
        otp_len = strlen(mfa_otp);
    }

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                  "TOTP BASIC AUTH at timestamp=%" APR_TIME_T_FMT " totp_timestamp=%"
                  APR_TIME_T_FMT, timestamp, totp_timestamp);

    /* validate user name */
    if (!is_valid_username_pure(user, conf->user_filename_mode)) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "user name is not valid for TOTPAuthUserFilenameMode");
        return AUTH_USER_NOT_FOUND;
    }

    /* validate the OTP credential (from the form field when a second factor is
     * set, else the call arg) */
    if ((otp_len == 6) || (otp_len == 8)) {
        if (!is_digit_str(otp_src)) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                          "password contains non-digit characters");
            return AUTH_DENIED;
        }
    } else {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "password is not recognized as a TOTP (6 digits) or a scratch code (8 digits)");
        return AUTH_DENIED;
    }

    totp_config = get_user_config(r, user);
    if (!totp_config) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "could not find TOTP configuration for user \"%s\"", user);
        return AUTH_USER_NOT_FOUND;
    }

    /* server defaults (D3): apply_defaults owns server-wins-when-set for both
     * disallow_reuse and rate_limit, emitting a single warning per trip. */
    {
        totp_defaults d = {
            .default_disallow_reuse = conf->disallow_reuse_default,
            .default_rate_limit_count = conf->default_rate_limit_count,
            .default_rate_limit_seconds = conf->default_rate_limit_seconds,
        };
        apply_defaults(totp_config, &d, totp_log_apache, r, user);
    }

    /* check if user login count is within the rate limit */
    if (!check_rate_limit(r, timestamp, user, totp_config)) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "login attemp for user \"%s\" exceeds rate limit", user);
        return AUTH_DENIED;
    }

    /* TOTP Authentication */
    user_code = (unsigned int) apr_atoi64(otp_src);
    /* TOTP codes */
    if (otp_len == 6) {
        for (i = -(totp_config->window_size); i <= (totp_config->window_size); ++i) {
            totp_code = generate_totp_code(totp_timestamp + i, totp_config);

            ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                          "validating code timestamp=%" APR_TIME_T_FMT, timestamp);

            if (totp_code == user_code) {
                /* second-factor AND-walk: named provider must also grant.
                 * Checked BEFORE invalidating the code so a wrong second-factor
                 * password does not burn the valid TOTP code for this window. */
                if (!mfa_second_factor_grants(r, user, conf, mfa_pw)) {
                    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                                  "second-factor auth failed for user \"%s\"", user);
                    return AUTH_DENIED;
                }
                if (mark_code_invalid(r, timestamp, user, totp_config, user_code)) {
                    if (is_session_cookie_available()) {
                        token =
                            generate_authn_token(r, timestamp, user_code,
                                                 totp_config);
                        tmp = apr_psprintf(r->pool, "%6.6u", user_code);
                        if (token && tmp)
                            set_session_auth(r, user, tmp, token);
                    }

                    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                                  "access granted for user \"%s\"", user);
                    return AUTH_GRANTED;
                } else
                    /* fail authentication attempt */
                    break;
            }

        }
    }
    /* Scratch codes */
    else {
        for (i = 0; i < totp_config->scratch_codes_count; ++i) {

            ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                          "validating scratch code");

            if (totp_config->scratch_codes[i] == user_code) {
                /* second-factor AND-walk: named provider must also grant.
                 * Checked BEFORE consuming so a wrong second-factor
                 * password does not burn the scratch code. */
                if (!mfa_second_factor_grants(r, user, conf, mfa_pw)) {
                    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                                  "second-factor auth failed for user \"%s\"", user);
                    return AUTH_DENIED;
                }
                /* D4 (F4): fail closed — grant only once the code is durably
                 * persisted. consume_scratch_code appends `.scratch-consumed`
                 * under the D1 `.lock` and returns "newly persisted"
                 * (status==APR_SUCCESS AND res==0); a pre-existing entry
                 * (reuse) or I/O failure yields false -> deny. */
                if (!consume_scratch_code(r, user, conf, totp_config, user_code)) {
                    ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                                  "scratch code for user \"%s\" could not be "
                                  "recorded as consumed; access denied",
                                  user);
                    return AUTH_DENIED;
                }
                if (is_session_cookie_available()) {
                    token =
                        generate_authn_token(r, timestamp, user_code,
                                             totp_config);
                    tmp = apr_psprintf(r->pool, "%8.8u", user_code);
                    if (token && tmp)
                        set_session_auth(r, user, tmp, token);
                }

                ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                              "access granted for user \"%s\" based on scratch code",
                              user);
                return AUTH_GRANTED;
            }
        }
    }

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                  "access denied for user \"%s\"", user);

    return AUTH_DENIED;
}

/**
 * Check user's TOTP authentication token
 */
static int
authn_totp_check_authn(request_rec *r)
{
    totp_auth_config_rec *conf =
        ap_get_module_config(r->per_dir_config, &authn_totp_module);

    totp_user_config *totp_config = NULL;
    const char     *sent_user = NULL, *sent_password = NULL,
                   *sent_token = NULL;
    unsigned char  *hash, *sent_hash;
    unsigned int    sent_totp_code;
    unsigned int    password_len;
    apr_time_t      sent_timestamp;

    /* check if session cookie support is available */
    if (!is_session_cookie_available())
        return DECLINED;

    /* check if authentication realm is set */
    if (!ap_auth_name(r)) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "authn_totp_check_authn: AuthName is not set");
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    /* get data from session cookie */
    get_session_auth(r, &sent_user, &sent_password, &sent_token);

    if (sent_user && sent_password && sent_token) {
        sent_hash = apr_palloc(r->pool, APR_SHA1_DIGESTSIZE);
        if (parse_authn_token(r, sent_token, &sent_timestamp, &sent_hash)) {

            /* validate username */
            if (!is_valid_username_pure(sent_user, conf->user_filename_mode)) {
                ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                              "authn_totp_check_authn: username is not valid for TOTPAuthUserFilenameMode");
                return DECLINED;
            }

            /* validate password */
            password_len = strlen(sent_password);
            if ((password_len == 6) || (password_len == 8)) {
                if (!is_digit_str(sent_password)) {
                    ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                                  "authn_totp_check_authn: password contains non-digit characters");
                    return DECLINED;
                }
            } else {
                ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                              "authn_totp_check_authn: password is not recognized as a TOTP (6 digits) or a scratch code (8 digits)");
                return DECLINED;
            }

            /* get the TOTP code sent by user */
            totp_config = get_user_config(r, sent_user);
            if (!totp_config) {
                ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                              "authn_totp_check_authn: could not find TOTP configuration for user \"%s\"",
                              sent_user);
                return DECLINED;
            }

            /* server defaults (D3): same apply_defaults seam on the session
             * snapshot path (disallow_reuse + rate_limit). */
            {
                totp_defaults d = {
                    .default_disallow_reuse = conf->disallow_reuse_default,
                    .default_rate_limit_count = conf->default_rate_limit_count,
                    .default_rate_limit_seconds = conf->default_rate_limit_seconds,
                };
                apply_defaults(totp_config, &d, totp_log_apache, r, sent_user);
            }

            /* get the TOTP code sent by user */
            sent_totp_code = (unsigned int) apr_atoi64(sent_password);

            /* generate expected TOTP code */
            hash =
                generate_token_hash(r->pool, sent_timestamp, sent_totp_code,
                                    totp_config);

            if (0 == ct_memcmp(hash, sent_hash, APR_SHA1_DIGESTSIZE)) {
                apr_time_t now = apr_time_now();
                /* server-side session expiry: the cookie's embedded timestamp is
                 * attacker-controlled; trust only wall-clock. A fresh cookie within
                 * the window passes; anything at/beyond expires is rejected and
                 * never compared (no replay window is widened by cfg window_size). */
                if (token_is_expired(sent_timestamp, now,
                                     (apr_time_t) conf->expires)) {
                    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                                  "authn_totp_check_authn: session token rejected (expired) user \"%s\"",
                                  sent_user);
                    return DECLINED;
                }
                if(verify_totp_code(r, sent_timestamp, sent_user, totp_config,
                                    sent_totp_code, now)) {
                    /* totp-second-factor: on session-resume re-verify the
                     * second-factor password via the named provider, reading
                     * the cleartext mod_auth_form stored in the session. */
                    if (conf->second_factor_set) {
                        const char *authname = ap_auth_name(r);
                        session_rec *z = NULL;
                        const char *pw = NULL;
                        ap_session_load_fn(r, &z);
                        if (!z)
                            return DECLINED;
                        ap_session_get_fn(r, z,
                            apr_psprintf(r->pool, "%s-pw", authname), &pw);
                        if (!pw || !*pw)
                            return DECLINED;   /* no stored pw / empty -> deny */
                        if (!mfa_second_factor_grants(r, sent_user, conf, pw)) {
                            ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                                "authn_totp_check_authn: second-factor re-check failed user \"%s\"",
                                sent_user);
                            return DECLINED;   /* C7 either-fails-deny */
                        }
                    }
                    if (sent_user) r->user = (char *) sent_user;   /* F10 */
                    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                                "authn_totp_check_authn: access granted to user \"%s\"",
                                sent_user);
                    return OK;
                }
                ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                              "authn_totp_check_authn: TOTP verification failed user \"%s\"",
                              sent_user);
            } else {
                ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                              "authn_totp_check_authn: hash mismatch for user \"%s\"",
                              sent_user);
            }
        }
    }

    /* pass on */
    return DECLINED;
}

static server_rec *totp_session_server = NULL;

static apr_status_t
totp_socache_cleanup(void *data)
{
    (void) data;
    if (totp_session_provider && totp_session_instance)
        totp_session_provider->destroy(totp_session_instance,
                                       totp_session_server);
    return APR_SUCCESS;
}

static int
authn_totp_post_config(apr_pool_t *pconf, apr_pool_t *plog,
                       apr_pool_t *ptemp, server_rec *s)
{
    totp_auth_config_rec *conf =
        ap_get_module_config(s->module_config, &authn_totp_module);
    const char *err;

    if (!is_session_cookie_available()) {
        ap_session_load_fn = APR_RETRIEVE_OPTIONAL_FN(ap_session_load);
        ap_session_get_fn = APR_RETRIEVE_OPTIONAL_FN(ap_session_get);
        ap_session_set_fn = APR_RETRIEVE_OPTIONAL_FN(ap_session_set);

        if (!is_session_cookie_available()) {
            ap_log_error(APLOG_MARK, APLOG_WARNING,
                         0, NULL,
                         "Failed to load mod_session: TOTP authentication will not be persistent");
        }
    }

    /* D6/R5: resolve + create + init the socache provider; refuse to start on
     * any failure (provider not loaded, create/init error) — no fallback. */
    totp_session_provider =
        ap_lookup_provider(AP_SOCACHE_PROVIDER_GROUP,
                           conf->session_cache_provider,
                           AP_SOCACHE_PROVIDER_VERSION);
    if (!totp_session_provider) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, NULL,
                     "TOTPAuthSessionCache: provider '%s' not found — load "
                     "mod_socache_%s_module", conf->session_cache_provider,
                     conf->session_cache_provider);
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    err = totp_session_provider->create(&totp_session_instance, NULL,
                                        ptemp, pconf);
    if (err != NULL) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, NULL,
                     "TOTPAuthSessionCache: create(%s) failed: %s",
                     conf->session_cache_provider, err);
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    if (totp_session_provider->init(totp_session_instance, "totp-sess",
                                    NULL, s, pconf) != APR_SUCCESS) {
        ap_log_error(APLOG_MARK, APLOG_ERR, 0, NULL,
                     "TOTPAuthSessionCache: init(%s) failed",
                     conf->session_cache_provider);
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    totp_session_server = s;
    apr_pool_cleanup_register(pconf, totp_session_instance,
                              totp_socache_cleanup, apr_pool_cleanup_null);

    /* state-dir-sweep: walk the parse-time stateDir registry and reap crash
     * orphans. post_config runs twice on a cold start (preflight + real
     * parse); gate on the real parse so it is one walk per load. The mode
     * comes from the config generation counter: <= 1 means no previous
     * generation's children exist, i.e. a cold start, so reap unconditionally;
     * a graceful re-read keeps recent tmps an old child may still rename. */
    if (ap_state_query(AP_SQ_MAIN_STATE) == AP_SQ_MS_CREATE_CONFIG) {
        apr_hash_t *reg = totp_state_dir_registry_get(pconf);
        if (reg != NULL) {
            apr_hash_index_t *hi;
            totp_sweep_mode   mode =
                totp_sweep_is_cold(ap_state_query(AP_SQ_CONFIG_GEN))
                ? TOTP_SWEEP_COLD : TOTP_SWEEP_GRACEFUL;
            for (hi = apr_hash_first(NULL, reg);
                 hi != NULL; hi = apr_hash_next(hi)) {
                totp_sweep_stats st = totp_sweep_state_dir(ptemp,
                    (const char *) apr_hash_this_key(hi), mode,
                    totp_log_apache, NULL);
                ap_log_error(APLOG_MARK, APLOG_INFO, 0, s,
                    "totp stateDir sweep (%s): reaped=%d kept_young=%d warned=%d",
                    mode == TOTP_SWEEP_COLD ? "cold" : "graceful",
                    st.reaped_total, st.kept_young_total, st.warned_total);
            }
        }
    }

    return OK;
}

/* Module Declaration */

static const authn_provider authn_totp_provider =
    { &authn_totp_check_password, NULL };

static void
register_hooks(apr_pool_t *p)
{
    ap_hook_check_authn(authn_totp_check_authn, NULL, NULL, APR_HOOK_FIRST,
                        AP_AUTH_INTERNAL_PER_CONF);

    ap_hook_post_config(authn_totp_post_config, NULL, NULL, APR_HOOK_MIDDLE);

    /* Second-factor body side-cache (C5/C6): register + install the snapshot
     * input filter at APR_HOOK_LAST so it runs after other insert_filter
     * hooks (mod_auth_form), catching the subrequest body read. */
    mfa_body_cache_filter_rec = ap_register_input_filter(
        "mfa_body_cache", mfa_body_cache_snapshot_filter,
        NULL, AP_FTYPE_RESOURCE);
    mfa_body_cache_parse_rec = ap_register_input_filter(
        "mfa_body_cache_parse", mfa_replay_parse,
        NULL, AP_FTYPE_RESOURCE);
    ap_hook_insert_filter(mfa_insert_filter, NULL, NULL, APR_HOOK_LAST);

    ap_register_auth_provider(p, AUTHN_PROVIDER_GROUP, "totp",
                              AUTHN_PROVIDER_VERSION, &authn_totp_provider,
                              AP_AUTH_INTERNAL_PER_CONF);
}

AP_DECLARE_MODULE(authn_totp) = {
    STANDARD20_MODULE_STUFF,
    create_authn_totp_config,   /* dir config creater */
    NULL,                       /* dir merger --- default is to override */
    create_authn_totp_server_config, /* server config */
    NULL,                       /* merge server config */
    authn_totp_cmds,            /* command apr_table_t */
    register_hooks              /* register hooks */
};
