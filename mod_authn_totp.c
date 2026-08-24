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

#include "ap_socache.h"         /* for the socache provider vtable */
#include "ap_provider.h"        /* for ap_lookup_provider */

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

/* DI logging shim: adapts Apache's ap_log_rerror to the pure totp_log_fn. */
static void
totp_log_apache(void *log_ctx, int level, apr_status_t status,
                const char *fmt, ...)
{
    request_rec *r = (request_rec *) log_ctx;
    char buf[1024];
    va_list va;
    va_start(va, fmt);
    vsnprintf(buf, sizeof(buf), fmt, va);
    va_end(va);
    ap_log_rerror(APLOG_MARK, level, status, r, "%s", buf);
}

static APR_OPTIONAL_FN_TYPE(ap_session_load) *ap_session_load_fn = NULL;
static APR_OPTIONAL_FN_TYPE(ap_session_get)  *ap_session_get_fn = NULL;
static APR_OPTIONAL_FN_TYPE(ap_session_set)  *ap_session_set_fn = NULL;

/* D6/F6: server-side session cache (ap_socache provider), resolved once at
 * post_config and reused by request handlers. */
static ap_socache_provider_t *totp_session_provider = NULL;
static ap_socache_instance_t *totp_session_instance   = NULL;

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

static const char *
set_totp_auth_config_path(cmd_parms *cmd, void *offset, const char *path)
{
    return ap_set_file_slot(cmd, offset, path);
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

static const command_rec authn_totp_cmds[] = {
    AP_INIT_TAKE1("TOTPAuthTokenDir", set_totp_auth_config_path,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, tokenDir),
                  OR_AUTHCFG,
                  "Directory containing Google Authenticator credential files"),
    AP_INIT_TAKE1("TOTPAuthStateDir", set_totp_auth_config_path,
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
    AP_INIT_TAKE1("TOTPAuthSessionCache", ap_set_string_slot,
                  (void *) APR_OFFSETOF(totp_auth_config_rec, session_cache_provider),
                  RSRC_CONF,
                  "socache provider module (default shmcb)"),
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
read_user_config(request_rec *r, const char *user, const char *token_dir)
{
    return read_user_config_pure(r->pool, totp_log_apache, r, user, token_dir);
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

    return read_user_config(r, user, conf->tokenDir);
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

    /* terminate the serialized payload read back from socache */
    serial = apr_pmemdup(r->pool, buf, datalen);
    serial[datalen] = '\0';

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
    char           *code_filepath;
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
    code_filepath = apr_psprintf(r->pool, "%s/%s.codes", conf->stateDir, user);

    /* per-user exclusive lock: separate `.lock` fd, outliving the target's
     * mmap cleanup; on open failure fall back to no-lock (non-fatal). */
    status = apr_file_open(&lock_fd,
                           apr_psprintf(r->pool, "%s/%s.lock", conf->stateDir, user),
                           APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE,
                           APR_UREAD | APR_UWRITE | APR_GWRITE | APR_GREAD,
                           r->pool);
    if (status != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "mark_code_invalid: could not open lock file, continuing without lock");
        lock_fd = NULL;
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
    char           *code_filepath;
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
    code_filepath = apr_psprintf(r->pool, "%s/%s.codes", conf->stateDir, user);

    /* per-user exclusive lock (create-on-first-use, never deleted); fall back
     * to no-lock (non-fatal) on open failure. */
    status = apr_file_open(&lock_fd,
                           apr_psprintf(r->pool, "%s/%s.lock", conf->stateDir, user),
                           APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE,
                           APR_UREAD | APR_UWRITE | APR_GWRITE | APR_GREAD,
                           r->pool);
    if (status != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "verify_totp_code: could not open lock file, continuing without lock");
        lock_fd = NULL;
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
    char           *login_filepath;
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
    login_filepath = apr_psprintf(r->pool, "%s/%s.logins", conf->stateDir, user);

    /* per-user exclusive lock (create-on-first-use); fall back to no-lock. */
    status = apr_file_open(&lock_fd,
                           apr_psprintf(r->pool, "%s/%s.lock", conf->stateDir, user),
                           APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE,
                           APR_UREAD | APR_UWRITE | APR_GWRITE | APR_GREAD,
                           r->pool);
    if (status != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "check_rate_limit: could not open lock file, continuing without lock");
        lock_fd = NULL;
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
 * other three helper call sites. `append=true` writes the consumed code
 * (consume_scratch_code); `append=false` is a read-only check
 * (is_scratch_consumed). On success, `*res` receives the count of stored
 * entries that matched `code` (0 == not yet consumed). Returns FALSE on any
 * non-APR_SUCCESS helper result — callers treat that as fail-closed. */
static bool
run_scratch_op(request_rec *r, const char *user, totp_auth_config_rec *conf,
               totp_user_config *totp_config, unsigned int code, bool append,
               int *res)
{
    char                    *consumed_path;
    totp_scratch_entry       e;
    totp_file_helper_cb_data cb;
    apr_file_t              *lock_fd = NULL;
    apr_status_t             status;

    if (!conf->stateDir) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "scratch consumption: TOTPAuthStateDir is not defined");
        return false;   /* no state dir: cannot verify or persist -> fail-closed */
    }

    consumed_path = apr_psprintf(r->pool, "%s/%s.scratch-consumed",
                                 conf->stateDir, user);

    status = apr_file_open(&lock_fd,
                           apr_psprintf(r->pool, "%s/%s.lock", conf->stateDir, user),
                           APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE,
                           APR_UREAD | APR_UWRITE | APR_GWRITE | APR_GREAD,
                           r->pool);
    if (status != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, status, r,
                      "scratch_consumed: could not open lock file, continuing without lock");
        lock_fd = NULL;
    }

    memset(&cb, 0, sizeof(cb));
    cb.conf = totp_config;
    cb.append_membership = append;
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
is_scratch_consumed(request_rec *r, const char *user, totp_auth_config_rec *conf,
                    totp_user_config *totp_config, unsigned int code)
{
    int res = 0;
    /* read-only check: any failure -> fail closed (treat as consumed) */
    if (!run_scratch_op(r, user, conf, totp_config, code, false, &res))
        return true;
    return (res != 0);
}

static bool
consume_scratch_code(request_rec *r, const char *user, totp_auth_config_rec *conf,
                     totp_user_config *totp_config, unsigned int code)
{
    int res = 0;
    /* Return the semantic "newly persisted" result — succeed only when the
     * scratch code was durably recorded AND was not already present. I/O
     * failure (run_scratch_op -> false) is fail-closed -> false. */
    if (!run_scratch_op(r, user, conf, totp_config, code, true, &res))
        return false;
    return (res == 0);
}

/* Authentication Functions */

static          authn_status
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

    ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                  "TOTP BASIC AUTH at timestamp=%" APR_TIME_T_FMT " totp_timestamp=%"
                  APR_TIME_T_FMT, timestamp, totp_timestamp);

    /* validate user name */
    if (!is_alnum_str(user)) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "user name contains non-alphanumeric characters");
        return AUTH_USER_NOT_FOUND;
    }

    /* validate password */
    if ((password_len == 6) || (password_len == 8)) {
        if (!is_digit_str(password)) {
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
    user_code = (unsigned int) apr_atoi64(password);
    /* TOTP codes */
    if (password_len == 6) {
        for (i = -(totp_config->window_size); i <= (totp_config->window_size); ++i) {
            totp_code = generate_totp_code(totp_timestamp + i, totp_config);

            ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                          "validating code timestamp=%" APR_TIME_T_FMT, timestamp);

            if (totp_code == user_code) {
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
        /* D4 (F4): deny a scratch code that has already been consumed */
        if (is_scratch_consumed(r, user, conf, totp_config, user_code)) {
            ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                          "scratch code already consumed for user \"%s\"", user);
            return AUTH_DENIED;
        }
        for (i = 0; i < totp_config->scratch_codes_count; ++i) {

            ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
                          "validating scratch code");

            if (totp_config->scratch_codes[i] == user_code) {
                if (mark_code_invalid(r, timestamp, user, totp_config, user_code)) {
                    /* D4 (F4): fail closed — a scratch grant is only valid once
                     * its permanent consumed record was durably persisted. A
                     * non-APR_SUCCESS consume (I/O failure, no state dir) denies
                     * rather than leave the code reusable. */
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
                } else
                    /* fail authentication attempt */
                    break;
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
            if (!is_alnum_str(sent_user)) {
                ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                              "authn_totp_check_authn: username contains non-alphanumeric characters");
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
