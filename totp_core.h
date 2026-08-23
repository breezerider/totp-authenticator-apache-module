/* Pure TOTP core logic extracted from mod_authn_totp.c for unit-testability.
 * Includes only APR. No httpd.h, no Apache request object.
 */
#ifndef TOTP_CORE_H
#define TOTP_CORE_H

#include <stdbool.h>
#include <stdarg.h>
#include "apr_time.h"
#include "apr_pools.h"

typedef struct {
    const char     *shared_key;
    apr_size_t      shared_key_len;
    bool            disallow_reuse;
    unsigned char   window_size;
    unsigned int    rate_limit_count;
    apr_time_t      rate_limit_seconds;
    unsigned int    scratch_codes[10];
    unsigned char   scratch_codes_count;
} totp_user_config;

typedef struct {
    apr_time_t      timestamp;
    unsigned int    totp_code;
} totp_login_rec;

typedef struct {
    totp_user_config *conf;
    apr_time_t      exp;
    unsigned int    res;
    apr_time_t      now;   /* wall-clock anchor for cb_verify_code (always set) */
} totp_file_helper_cb_data;

typedef bool (*totp_file_helper_cb)(const void *new_entry, const void *old_entry,
                                    totp_file_helper_cb_data *data);

typedef void (*totp_log_fn)(void *log_ctx, int level, apr_status_t status,
                            const char *fmt, ...);

/* Log levels, mirroring httpd's APLOG_ERR / APLOG_DEBUG numeric values so the
 * module's Apache log wrapper forwards them unchanged. */
#define TOTP_LOG_ERR    3
#define TOTP_LOG_DEBUG  7

/* Optional lock hook seam (additive, NULL-safe). When set, its acquire is
 * called once before the first target read in check_n_update_file_helper_pure,
 * the lock is held across the temporary-file rename, and release is called
 * exactly once on every path that frees the temp file. Default (no hook)
 * preserves the historical no-lock behavior. */
typedef void *(*totp_lock_acquire_fn)(const char *filepath, void *ctx);
typedef void  (*totp_lock_release_fn)(void *lock, void *ctx);
typedef struct {
    totp_lock_acquire_fn acquire;
    totp_lock_release_fn release;
    void                *ctx;
} totp_lock_hooks;
totp_lock_hooks totp_core_set_lock_hooks(totp_lock_hooks h);  /* returns old */

/* 9 pure statics, promoted */
bool            is_digit_str(const char *val);
bool            is_alnum_str(const char *val);
apr_time_t      to_totp_timestamp(apr_time_t ts);
void            hmac_sha1(const unsigned char *key, unsigned int keyLength,
                          const unsigned char *data, unsigned int dataLength,
                          unsigned char *result, unsigned int resultLength);
unsigned int    generate_totp_code(apr_time_t timestamp, const totp_user_config *cfg);
unsigned char  *generate_token_hash(apr_pool_t *pool, apr_time_t ts,
                                    unsigned int code, const totp_user_config *cfg);
bool            cb_check_code(const void *new_entry, const void *old_entry,
                              totp_file_helper_cb_data *data);
bool            cb_verify_code(const void *new_entry, const void *old_entry,
                               totp_file_helper_cb_data *data);
bool            cb_rate_limit(const void *new_entry, const void *old_entry,
                              totp_file_helper_cb_data *data);

/* Pure wall-clock expiry check (F2) and the fix-definition seam. Returns
 * whether the wall-clock window (now - sent) has exceeded expires_sec.
 * Boundary: (now - sent) == expires_sec is still valid (strict >). */
bool            token_is_expired(apr_time_t sent, apr_time_t now, apr_time_t expires_sec);

/* Guards the same seam across the module DSO and the unit binary. Defined here
 * (the root totp_core consumed by both CMake targets), it removes test/stubs.c
 * F2 stub so the F2 unit suite exercises this real implementation. */
#define TOTP_HAS_F2_FIX


/* Four Apache-only functions, pure variants (APR-only) */
totp_user_config *read_user_config_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                                        const char *user, const char *token_dir);
apr_status_t    check_n_update_file_helper_pure(apr_pool_t *pool, totp_log_fn log,
                                                void *log_ctx, const char *filepath,
                                                const void *entry, apr_size_t entry_size,
                                                totp_file_helper_cb cb_check,
                                                totp_file_helper_cb_data *cb_data);
const char     *generate_authn_token_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                                          apr_time_t timestamp, unsigned int totp_code,
                                          const totp_user_config *cfg);
bool            parse_authn_token_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                                       const char *token, apr_time_t *timestamp,
                                       unsigned char **hash);

#endif /* TOTP_CORE_H */
