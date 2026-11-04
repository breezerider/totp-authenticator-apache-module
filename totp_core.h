/* Pure TOTP core logic extracted from mod_authn_totp.c for unit-testability.
 * Includes only APR. No httpd.h, no Apache request object.
 */
#ifndef TOTP_CORE_H
#define TOTP_CORE_H

#include <stdbool.h>
#include <stdarg.h>
#include "apr_time.h"
#include "apr_pools.h"
#include "apr_file_io.h"
#include "apr_hash.h"
#include "totp_defaults.h"

typedef struct {
    const char     *shared_key;
    apr_size_t      shared_key_len;
    bool            disallow_reuse;
    bool            disallow_reuse_set;   /* D3-owner field; D1 backfills, read-only here */
    bool            rate_limit_set;        /* D3: user file carried RATE_LIMIT */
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

/* consumed scratch record: leading apr_time_t keeps the pure helper's
 * order + future-drop branches from ever evicting a stored code. sizeof == 16. */
typedef struct {
    apr_time_t   ts;    /* insertion wall-clock; monotonic within this user */
    unsigned int code;
} totp_scratch_entry;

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
#define TOTP_LOG_ERR     3
#define TOTP_LOG_WARNING 4
#define TOTP_LOG_DEBUG   7

/* fd-based lock seam (D1/R1). The caller opens the per-user `.lock`
 * file, passes its fd as `lock_fd`; lock_fn applies the lock, unlock_fn
 * releases it. NULL `lock_fd` (or NULL fn) preserves the historical no-lock
 * behavior. */
typedef apr_status_t (*totp_lock_fn)(apr_file_t *fd, int mode, void *ctx);
typedef apr_status_t (*totp_unlock_fn)(apr_file_t *fd, void *ctx);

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
bool            cb_scratch_consumed(const void *new_entry, const void *old_entry,
                                    totp_file_helper_cb_data *data);

/* Pure wall-clock expiry check (F2) and the fix-definition seam. Returns
 * whether the wall-clock window (now - sent) has exceeded expires_sec.
 * Boundary: (now - sent) == expires_sec is still valid (strict >). */
bool            token_is_expired(apr_time_t sent, apr_time_t now, apr_time_t expires_sec);

/* Guards the same seam across the module DSO and the unit binary. Defined here
 * (the root totp_core consumed by both CMake targets), it removes test/unit/stubs.c
 * F2 stub so the F2 unit suite exercises this real implementation. */
#define TOTP_HAS_F2_FIX

/* Constant-time byte compare (F8). XOR-accumulates across all `len` bytes;
 * runs in O(len) on every input (no early return on first mismatch). Returns
 * 0 iff buffers equal, non-zero otherwise. */
int  ct_memcmp(const void *a, const void *b, size_t len);
#define TOTP_HAS_F8_FIX

/* F5 (secret & log hygiene): full redaction helpers. Defined here so the F5
 * stub in test/unit/stubs.c drops out and the F5 unit suite exercises the real
 * implementations. */
#define TOTP_HAS_F5_FIX

const char     *totp_redact_secret(apr_pool_t *pool, const unsigned char *key,
                                   apr_size_t len);
const char     *totp_redact_code(apr_pool_t *pool, unsigned int code);
const char     *totp_redact_token(apr_pool_t *pool, const char *token);

/* F6 (session cookie content hardening): opaque server-side session handle.
 * Defined here so the F6 stub in test/unit/stubs.c drops out and the F6 unit suite
 * exercises the real implementations. */
#define TOTP_HAS_F6_FIX

const char     *totp_generate_session_id(apr_pool_t *pool);

/* D3 (F3+F7): server defaults struct + the enforcement seam. `apply_defaults`
 * owns server-wins-when-set for BOTH disallow_reuse and rate_limit, emitting
 * a single warning per trip. The module fills a `totp_defaults` from its
 * module-local `totp_auth_config_rec` at the call site; the unit binary
 * constructs one directly (no module-local type in the link). */
typedef struct {
    bool            default_disallow_reuse;
    unsigned int    default_rate_limit_count;   /* 0 == server off */
    apr_time_t      default_rate_limit_seconds;
} totp_defaults;

void apply_defaults(totp_user_config *cfg, const totp_defaults *d,
                    totp_log_fn log, void *log_ctx, const char *user);
#define TOTP_HAS_F3_FIX
#define TOTP_HAS_F7_FIX

/* D4 (F4): scratch codes permanently consumed. `cb_scratch_consumed` is the
 * keep/evict + append callback; the module helpers run it over the permanent
 * `<stateDir>/<user>.scratch-consumed` file with the D1 lock seam. Defined here
 * so the F4 stub drops out and the F4 unit suite exercises this real impl. */
#define TOTP_HAS_F4_FIX

/* Four Apache-only functions, pure variants (APR-only) */
totp_user_config *read_user_config_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                                        const char *config_path);
apr_status_t    check_n_update_file_helper_pure(apr_pool_t *pool, totp_log_fn log,
                                                void *log_ctx, const char *filepath,
                                                const void *entry, apr_size_t entry_size,
                                                totp_file_helper_cb cb_check,
                                                totp_file_helper_cb_data *cb_data,
                                                apr_file_t *lock_fd,
                                                totp_lock_fn lock_fn,
                                                totp_unlock_fn unlock_fn,
                                                void *lock_ctx);
const char     *generate_authn_token_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                                          apr_time_t timestamp, unsigned int totp_code,
                                          const totp_user_config *cfg);
bool            parse_authn_token_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                                       const char *token, apr_time_t *timestamp,
                                       unsigned char **hash);

/* ---- Second-factor AND-walk seam (totp-second-factor). --------------------
 * An "authn result" is an int so the module's authn_status maps directly
 * (AUTH_DENIED=0, AUTH_GRANTED=1, AUTH_USER_FOUND=2, AUTH_USER_NOT_FOUND=3,
 * AUTH_GENERAL_ERROR=4). The module passes Apache provider adapters; the unit
 * binary passes mocks. Defined here so mod_auth.h stays out of the APR-only
 * unit link set. */
#define TOTP_AUTH_DENIED         0
#define TOTP_AUTH_GRANTED        1
#define TOTP_AUTH_USER_FOUND     2
#define TOTP_AUTH_USER_NOT_FOUND 3
#define TOTP_AUTH_GENERAL_ERROR  4

typedef int (*totp_check_fn)(const char *user, const char *cred, void *ctx);

/* AND-walk: calls pw_check then otp_check, each exactly once. Returns
 * TOTP_AUTH_GRANTED only if BOTH return TOTP_AUTH_GRANTED; otherwise returns
 * the first non-grant status (C9 short-circuit). Always invokes both. */
int             totp_second_walk(const char *user,
                                 totp_check_fn pw_check, void *pw_ctx,
                                 totp_check_fn otp_check, void *otp_ctx);

/* Form key/value pair (form-field routing); linear scan of a pair array. */
typedef struct { const char *name; const char *value; } totp_form_pair;
const char     *totp_form_kv(const totp_form_pair *pairs, int n, const char *name);

/* Insert-filter self-gate predicate (C5/C6). true only when all three hold:
 * second factor set AND POST AND form-urlencoded. */
bool            totp_sf_should_install(bool second_factor_set, bool is_post,
                                        bool form_encoded);
#define TOTP_HAS_SF_FIX

/* state-dir-sweep (state-dir-sweep). Pure APR dir walk + mtime + remove. */
typedef enum {
    TOTP_SWEEP_COLD     = 0,
    TOTP_SWEEP_GRACEFUL = 1
} totp_sweep_mode;

/* One TOTP step: 30s (RFC 6238 / window_size default). The graceful-restart
 * mtime threshold is exactly one step — bounds the "young orphan a live old
 * child may still rename" race window. Aliased so the two cannot drift. */
#define TOTP_STEP_SECONDS        30
#define TOTP_SWEEP_GRACE_SECONDS TOTP_STEP_SECONDS

typedef struct {
    int reaped_total;
    int kept_young_total;
    int warned_total;
} totp_sweep_stats;

totp_sweep_stats totp_sweep_state_dir(apr_pool_t *pool, const char *dir,
                                      totp_sweep_mode mode,
                                      totp_log_fn log, void *log_ctx);

/* state-dir-sweep: registry is pool userdata on the caller's pool (httpd
 * pconf), so apr_pool_clear() drops it with the pool. Keys are copied into
 * that pool; add() dedups on the full path. */
#define TOTP_STATE_DIR_REGISTRY_KEY "totp_state_dir_registry"

apr_status_t totp_state_dir_registry_add(apr_pool_t *pool, const char *path);
apr_hash_t  *totp_state_dir_registry_get(apr_pool_t *pool);

/* Cold-start predicate: no previous-generation children exist when the config
 * generation is <= 1 (0 = preflight, 1 = first real parse of a new process). */
bool totp_sweep_is_cold(int config_generation);

/* ---- user-filename-mode: per-user on-disk basename ------------------------ */

/* The on-disk basename is the raw username (`RAW`, 1.1.0 behaviour) or its
 * RFC4648 base32 encoding (`BASE32`, APR_ENCODE_NOPADDING). */
typedef enum {
    TOTP_FILENAME_RAW    = 0,
    TOTP_FILENAME_BASE32 = 1
} totp_filename_mode;

/* Mode-dependent username length caps, measured on raw input bytes. */
#define TOTP_USERNAME_MAX_RAW    192
#define TOTP_USERNAME_MAX_BASE32 128

/* Per-user suffix constants (the single source of truth for on-disk names;
 * the leading dot is part of the constant, the token suffix is ""). The token
 * file carries no suffix; every state file carries its dotted one. */
#define TOTP_SUFFIX_TOKEN            ""
#define TOTP_SUFFIX_CODES            ".codes"
#define TOTP_SUFFIX_LOCK             ".lock"
#define TOTP_SUFFIX_LOGINS           ".logins"
#define TOTP_SUFFIX_SCRATCH_CONSUMED ".scratch-consumed"

/* Compile-time default token from the generated totp_defaults.h, mapped to the
 * enum. */
totp_filename_mode totp_filename_mode_from_token(const char *token);
totp_filename_mode totp_default_filename_mode(void);

/* Mode-dependent username gate: false for NULL/empty, mode whitelist, cap. */
bool            is_valid_username_pure(const char *val, totp_filename_mode mode);

/* Basename half: raw passthrough or base32-encoded username; NULL if invalid. */
const char     *totp_user_filename(apr_pool_t *pool, const char *username,
                                   totp_filename_mode mode);

/* Full path `<dir>/<basename><suffix>`; NULL if invalid username or NULL
 * dir/suffix. NULL is fail-closed at the caller. */
const char     *totp_user_filepath(apr_pool_t *pool, const char *dir,
                                   const char *suffix, const char *username,
                                   totp_filename_mode mode);

/* run-5 F1: mixed-mode shared-dir guard. A second parse-time registry
 * recording (path, per-dir section owner, filename mode) for every
 * TOTPAuthTokenDir / TOTPAuthStateDir resolved during config parse. Two
 * DIFFERENT owner sections naming the same path with diverging modes is the
 * cross-mode aliasing topology; register/update report it through
 * *conflict_path (= APR_EEXIST) so the directive handler turns it into a
 * configtest-visible error string. */
#define TOTP_MODE_REGISTRY_KEY "totp_dir_mode_registry"

typedef struct {
    void              *owner;   /* per-dir conf pointer; NULL = unchecked  */
    totp_filename_mode mode;
} totp_dir_mode_entry;

apr_status_t totp_dir_mode_register(apr_pool_t *pool, void *owner,
                                    const char *path,
                                    totp_filename_mode mode,
                                    const char **conflict_path);
apr_status_t totp_dir_mode_update(apr_pool_t *pool, void *owner,
                                  totp_filename_mode mode,
                                  const char **conflict_path);

#endif /* TOTP_CORE_H */
