/* Pure TOTP core logic extracted from mod_authn_totp.c.
 * Links only APR (-lapr-1). No httpd headers, no request_rec.
 */
#include "totp_core.h"

#include <string.h>
#include <stdlib.h>

#include "apr_lib.h"            /* for apr_isdigit, apr_isalnum */
#include "apr_strings.h"        /* string manipulation routines */
#include "apr_file_io.h"        /* file IO routines */
#include "apr_file_info.h"      /* for APR_FINFO_NAME / APR_FINFO_MTIME */
#include "apr_mmap.h"           /* for apr_mmap_t */
#include "apr_encode.h"         /* for apr_pdecode_base32 */
#include "apr_sha1.h"           /* for APR_SHA1_DIGESTSIZE */
#include "apr_general.h"        /* for apr_generate_random_bytes */

#define max(a,b)      (((a) > (b)) ? (a) : (b))
#define min(a,b)      (((a) < (b)) ? (a) : (b))
#define TOTP_LINE_MAX 8192   /* replaces httpd MAX_STRING_LEN (HUGE_STRING_LEN 8192) */

/* F6 (session cookie content hardening): opaque server-side session handle. */
#define TOTP_SESSION_ID_BYTES 16

const char *
totp_generate_session_id(apr_pool_t *pool)
{
    unsigned char raw[TOTP_SESSION_ID_BYTES];
    if (apr_generate_random_bytes(raw, sizeof(raw)) != APR_SUCCESS)
        return NULL;
    /* base32-encode 16 raw bytes -> 26-char NUL-free, cookie-safe string.
     * R7: encoding avoids NUL truncation inside httpd's string-aware layers. */
    return apr_pencode_base32_binary(pool, raw, sizeof(raw),
                                     APR_ENCODE_NOPADDING, NULL);
}

bool
is_digit_str(const char *val)
{
    if (!val)
        return false;
    const char     *tmp = val;
    for (; *tmp; ++tmp)
        if (!apr_isdigit(*tmp))
            return false;
    return true;
}

bool
is_alnum_str(const char *val)
{
    const char     *tmp = val;
    for (; *tmp; ++tmp)
        if (!apr_isalnum(*tmp))
            return false;
    return true;
}

/* user-filename-mode: base32-mode username alphabet is [A-Za-z0-9@._+-]. */
static bool
totp_user_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
        || (c >= '0' && c <= '9')
        || c == '@' || c == '.' || c == '_' || c == '+' || c == '-';
}

totp_filename_mode
totp_filename_mode_from_token(const char *token)
{
    if (token != NULL && apr_strnatcasecmp(token, "base32") == 0)
        return TOTP_FILENAME_BASE32;
    return TOTP_FILENAME_RAW;
}

totp_filename_mode
totp_default_filename_mode(void)
{
    return totp_filename_mode_from_token(TOTP_DEFAULT_FILENAME_MODE);
}

bool
is_valid_username_pure(const char *val, totp_filename_mode mode)
{
    const char *tmp;
    size_t      len;

    if (val == NULL || *val == '\0')
        return false;                       /* never the dir itself */
    len = strlen(val);
    if (mode == TOTP_FILENAME_RAW) {
        if (len > TOTP_USERNAME_MAX_RAW)
            return false;
        return is_alnum_str(val);           /* unchanged raw set */
    }
    if (len > TOTP_USERNAME_MAX_BASE32)
        return false;
    if (val[0] == '.')                      /* whole-name "." / ".." and any
                                             * leading dot */
        return false;
    /* The whitelist is ASCII-only, so it already rejects bytes >= 0x80,
     * whitespace/controls, and the separator set (`/`, `\`, `|`). */
    for (tmp = val; *tmp; ++tmp) {
        if (!totp_user_char((unsigned char) *tmp))
            return false;
    }
    return true;
}

const char *
totp_user_filename(apr_pool_t *pool, const char *username,
                   totp_filename_mode mode)
{
    if (!is_valid_username_pure(username, mode))
        return NULL;
    if (mode == TOTP_FILENAME_RAW)
        return apr_pstrdup(pool, username);
    /* run-5 F1 (cross-mode aliasing): namespace discriminator. The raw
     * alphabet is a strict superset of the base32 output alphabet, so a
     * bare base32 basename is ALSO a valid raw-mode username resolving to
     * byte-identical token/state paths when two sections with different
     * modes share tokenDir/stateDir. The "b32." prefix contains dots, and
     * dots are invalid in a raw-mode username, so no raw request can ever
     * reach a base32 file; within-mode base32 stays injective. */
    return apr_pstrcat(pool, "b32.",
                       apr_pencode_base32_binary(pool,
                                                 (const unsigned char *) username,
                                                 (apr_ssize_t) strlen(username),
                                                 APR_ENCODE_NOPADDING, NULL),
                       NULL);
}

const char *
totp_user_filepath(apr_pool_t *pool, const char *dir, const char *suffix,
                   const char *username, totp_filename_mode mode)
{
    const char *base;
    if (dir == NULL || suffix == NULL)
        return NULL;
    base = totp_user_filename(pool, username, mode);
    if (base == NULL)
        return NULL;
    return apr_psprintf(pool, "%s/%s%s", dir, base, suffix);
}

apr_time_t
to_totp_timestamp(apr_time_t ts)
{
    /* count number of TOTP step intervals */
    return apr_time_sec(ts) / TOTP_STEP_SECONDS;
}

void
hmac_sha1(const unsigned char *key, unsigned int keyLength,
          const unsigned char *data, unsigned int dataLength,
          unsigned char *result, unsigned int resultLength)
{
    int             i;
    apr_sha1_ctx_t  ctx;

    unsigned char   sha[APR_SHA1_DIGESTSIZE];
    unsigned char   tmp_key[64];
    unsigned char   hashed_key[APR_SHA1_DIGESTSIZE];

    if (keyLength > 64) {
        apr_sha1_init(&ctx);
        apr_sha1_update(&ctx, key, keyLength);
        apr_sha1_final(hashed_key, &ctx);
        key = hashed_key;
        keyLength = APR_SHA1_DIGESTSIZE;
    }

    for (i = 0; i < keyLength; ++i) {
        tmp_key[i] = key[i] ^ 0x36;
    }
    memset(tmp_key + keyLength, 0x36, 64 - keyLength);

    apr_sha1_init(&ctx);
    apr_sha1_update(&ctx, tmp_key, 64);
    apr_sha1_update(&ctx, data, dataLength);
    apr_sha1_final(sha, &ctx);

    for (i = 0; i < keyLength; ++i) {
        tmp_key[i] = key[i] ^ 0x5C;
    }
    memset(tmp_key + keyLength, 0x5C, 64 - keyLength);

    apr_sha1_init(&ctx);
    apr_sha1_update(&ctx, tmp_key, 64);
    apr_sha1_update(&ctx, sha, APR_SHA1_DIGESTSIZE);
    apr_sha1_final(sha, &ctx);

    memset(result, 0, resultLength);
    if (resultLength > APR_SHA1_DIGESTSIZE) {
        resultLength = APR_SHA1_DIGESTSIZE;
    }
    memcpy(result, sha, resultLength);

    memset(hashed_key, 0, sizeof(hashed_key));
    memset(sha, 0, sizeof(sha));
    memset(tmp_key, 0, sizeof(tmp_key));
}

unsigned int
generate_totp_code(apr_time_t timestamp, const totp_user_config *totp_config)
{
    unsigned char   hash[APR_SHA1_DIGESTSIZE];
    const size_t    challenge_size = sizeof(apr_time_t);
    unsigned char   challenge_data[sizeof(apr_time_t)];
    unsigned int    totp_code = 0;
    int             j, offset;

    for (j = challenge_size; j--; timestamp >>= 8)
        challenge_data[j] = timestamp;

    hmac_sha1(totp_config->shared_key,
              totp_config->shared_key_len,
              challenge_data, challenge_size, hash, APR_SHA1_DIGESTSIZE);
    offset = hash[APR_SHA1_DIGESTSIZE - 1] & 0xF;
    for (j = 0; j < 4; ++j) {
        totp_code <<= 8;
        totp_code |= hash[offset + j];
    }
    memset(hash, 0, sizeof(hash));
    totp_code &= 0x7FFFFFFF;
    totp_code %= 1000000;

    return totp_code;
}

unsigned char *
generate_token_hash(apr_pool_t *pool, apr_time_t timestamp, unsigned int totp_code,
                    const totp_user_config *totp_config)
{
    const apr_size_t challenge_len = sizeof(apr_time_t) + sizeof(unsigned int);
    unsigned char   challenge_data[challenge_len];
    unsigned char  *hash = apr_palloc(pool, APR_SHA1_DIGESTSIZE);

    memcpy(challenge_data, &totp_code, sizeof(unsigned int));
    memcpy(challenge_data + sizeof(unsigned int), &timestamp, sizeof(apr_time_t));

    hmac_sha1(totp_config->shared_key,
              totp_config->shared_key_len,
              challenge_data, challenge_len, hash, APR_SHA1_DIGESTSIZE);

    return hash;
}

bool
cb_check_code(const void *new, const void *old, totp_file_helper_cb_data *data)
{
    if (old) {
        const apr_time_t timedelta = apr_time_from_sec(data->exp);
        totp_login_rec *pNew = (totp_login_rec *) new;
        totp_login_rec *pOld = (totp_login_rec *) old;

        if ((pNew->timestamp - pOld->timestamp) <= timedelta) {
            if ((pNew->totp_code == pOld->totp_code) && data->conf->disallow_reuse)
                data->res++;
            return true;
        }
        return false;
    } else {
        return true;
    }
}

bool
token_is_expired(apr_time_t sent, apr_time_t now, apr_time_t expires_sec)
{
    return (now - sent) > apr_time_from_sec(expires_sec);
}

int
ct_memcmp(const void *a, const void *b, size_t len)
{
    const unsigned char *pa = a, *pb = b;
    int                  diff = 0;
    size_t               i;
    for (i = 0; i < len; i++)
        diff |= pa[i] ^ pb[i];
    return diff;
}

/* Full redaction: every credential becomes the literal "<redacted>". */
static const char *
redact_literal(apr_pool_t *pool)
{
    return apr_pstrdup(pool, "<redacted>");
}

const char *
totp_redact_secret(apr_pool_t *pool, const unsigned char *key, apr_size_t len)
{ (void) key; (void) len; return redact_literal(pool); }

const char *
totp_redact_code(apr_pool_t *pool, unsigned int code)
{ (void) code; return redact_literal(pool); }

const char *
totp_redact_token(apr_pool_t *pool, const char *token)
{ (void) token; return redact_literal(pool); }

bool
cb_rate_limit(const void *new, const void *old, totp_file_helper_cb_data *data)
{
    if (old) {
        apr_time_t      curr = *((apr_time_t *) new);
        apr_time_t      prev = *((apr_time_t *) old);

        if (curr > prev) {
            if ((curr - prev) <= apr_time_from_sec(data->conf->rate_limit_seconds)) {
                data->res++;
                return true;
            }
        }
        return false;
    } else {
        return true;
    }
}

/* D4 (F4): scratch-code permanent consumption, no-eviction. Returns whether the
 * entry is kept. Every old (pre-existing) entry is kept forever (returns true),
 * so the permanent `.scratch-consumed` file never evicts a consumed code. A
 * stored code matching the new one counts as consumed (res++). On the append
 * decision (old==NULL), append only when the current code is not already stored
 * (no duplicate), so a repeated consume never grows the bounded file. */
bool
cb_scratch_consumed(const void *new_entry, const void *old_entry,
                    totp_file_helper_cb_data *data)
{
    const totp_scratch_entry *n = new_entry;
    const totp_scratch_entry *o = old_entry;

    if (o) {
        if (n->code == o->code)
            data->res++;   /* this exact scratch code was consumed before */
        return true;       /* no-eviction: keep every old entry */
    }
    /* append-decision: append a not-yet-stored code; a re-consume of an
     * already-stored code dedups. */
    return data->res == 0;
}

totp_user_config *
read_user_config_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                      const char *config_path)
{
    const char     *psep = " ";
    char           *config_filename;
    char           *token, *last;
    char            line[TOTP_LINE_MAX];
    unsigned int    line_no = 0;
    apr_status_t    status;
    apr_file_t     *config_file;
    totp_user_config *user_config = NULL;

    config_filename = (char *) config_path;

    status = apr_file_open(&config_file, config_filename,
                           APR_FOPEN_READ | APR_FOPEN_BUFFERED,
                           APR_FPROT_OS_DEFAULT, pool);

    if (status != APR_SUCCESS) {
        log(log_ctx, TOTP_LOG_ERR, status,
            "read_user_config: could not open user configuration file \"%s\"",
            config_filename);
        return NULL;
    }

    user_config = apr_palloc(pool, sizeof(*user_config));
    memset(user_config, 0, sizeof(*user_config));

    while (apr_file_gets(line, sizeof(line), config_file) == APR_SUCCESS) {
        size_t len = strlen(line);
        while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r'))
            line[--len] = '\0';
        line_no++;
        if (!line[0])
            continue;
        if (line[0] == '"') {
            /* run6-parser-strict: fail-closed quoted-line parsing. Any option
             * line not matching the `" KEYWORD VALUE` shape, any unknown
             * keyword, or any missing/non-digit value is a hard error: the
             * config parse fails (NULL), auth for this user is denied until
             * the file is fixed. Log lines name the line number only — the
             * file may hold secrets on other lines, never echo raw content
             * beyond a keyword/value already in the shape. */
            if (len < 2 || line[1] != ' ') {
                log(log_ctx, TOTP_LOG_ERR, 0,
                    "read_user_config: malformed option line (expected \" KEYWORD VALUE shape) at line %d of \"%s\", denying auth until fixed",
                    line_no, config_filename);
                apr_file_close(config_file);
                return NULL;
            }
            token = apr_strtok(&line[2], psep, &last);
            if (token == NULL) {
                log(log_ctx, TOTP_LOG_ERR, 0,
                    "read_user_config: empty option line (no keyword after quote-space) at line %d of \"%s\", denying auth until fixed",
                    line_no, config_filename);
                apr_file_close(config_file);
                return NULL;
            }
            if (0 == apr_strnatcmp(token, "DISALLOW_REUSE")) {
                user_config->disallow_reuse = true;
                user_config->disallow_reuse_set = true;
            } else if (0 == apr_strnatcmp(token, "WINDOW_SIZE")) {
                token = apr_strtok(NULL, psep, &last);
                if (!token) {
                    log(log_ctx, TOTP_LOG_ERR, 0,
                        "read_user_config: missing value for WINDOW_SIZE at line %d of \"%s\", denying auth until fixed",
                        line_no, config_filename);
                    apr_file_close(config_file);
                    return NULL;
                }

                if (!is_digit_str(token)) {
                    log(log_ctx, TOTP_LOG_ERR, 0,
                        "read_user_config: window size value \"%s\" contains invalid characters at line %d of \"%s\", denying auth until fixed",
                        token, line_no, config_filename);
                    apr_file_close(config_file);
                    return NULL;
                }
                user_config->window_size =
                    max(0, min(apr_atoi64(token), 32));
            } else if (0 == apr_strnatcmp(token, "RATE_LIMIT")) {
                user_config->rate_limit_set = true;
                token = apr_strtok(NULL, psep, &last);
                if (!token) {
                    log(log_ctx, TOTP_LOG_ERR, 0,
                        "read_user_config: missing count for RATE_LIMIT at line %d of \"%s\", denying auth until fixed",
                        line_no, config_filename);
                    apr_file_close(config_file);
                    return NULL;
                }

                if (!is_digit_str(token)) {
                    log(log_ctx, TOTP_LOG_ERR, 0,
                        "read_user_config: rate limit count value \"%s\" contains invalid characters at line %d of \"%s\", denying auth until fixed",
                        token, line_no, config_filename);
                    apr_file_close(config_file);
                    return NULL;
                }
                user_config->rate_limit_count =
                    max(0, apr_atoi64(token));

                token = apr_strtok(NULL, psep, &last);
                if (!token) {
                    log(log_ctx, TOTP_LOG_ERR, 0,
                        "read_user_config: missing seconds for RATE_LIMIT at line %d of \"%s\", denying auth until fixed",
                        line_no, config_filename);
                    apr_file_close(config_file);
                    return NULL;
                }

                if (!is_digit_str(token)) {
                    log(log_ctx, TOTP_LOG_ERR, 0,
                        "read_user_config: rate limit seconds value \"%s\" contains invalid characters at line %d of \"%s\", denying auth until fixed",
                        token, line_no, config_filename);
                    apr_file_close(config_file);
                    return NULL;
                }
                user_config->rate_limit_seconds =
                    max(0, apr_atoi64(token));
            } else {
                log(log_ctx, TOTP_LOG_ERR, 0,
                    "read_user_config: unrecognized option keyword \"%s\" at line %d of \"%s\", denying auth until fixed",
                    token, line_no, config_filename);
                apr_file_close(config_file);
                return NULL;
            }
        }
        else if (!user_config->shared_key) {
            token = apr_pstrdup(pool, line);
            user_config->shared_key =
                apr_pdecode_base32(pool, token, strlen(token), APR_ENCODE_NONE,
                                   &user_config->shared_key_len);
            if (!user_config->shared_key) {
                log(log_ctx, TOTP_LOG_ERR, 0,
                    "read_user_config: could not find a valid BASE32 encoded secret at line %d",
                    line_no);
                apr_file_close(config_file);
                return NULL;
            }
        }
        else {
            token = apr_pstrdup(pool, line);
            if (!is_digit_str(token))
                log(log_ctx, TOTP_LOG_ERR, 0,
                    "read_user_config: scratch code \"%s\" contains invalid characters and was skipped at line %d",
                    line, line_no);
            else if (user_config->scratch_codes_count < 10)
                user_config->scratch_codes[user_config->scratch_codes_count++]
                    = apr_atoi64(token);
            else
                log(log_ctx, TOTP_LOG_ERR, 0,
                    "read_user_config: scratch code \"%s\" at line %d was skipped, only 10 scratch codes per user are supported",
                    line, line_no);
        }
    }

    apr_file_close(config_file);

    /* run6-parser-strict: no usable secret anywhere in the file is a parse
     * failure, not a silent empty-key config (mirror of the invalid-base32
     * precedent above). */
    if (!user_config->shared_key) {
        log(log_ctx, TOTP_LOG_ERR, 0,
            "read_user_config: no BASE32 encoded secret found in \"%s\", denying auth until a secret line is present",
            config_filename);
        return NULL;
    }

    return user_config;
}

/* D3 (F3+F7): server-wins-when-set enforcement seam. Called once after the
 * parser (check_authn) and once on the session snapshot path. Owns BOTH
 * disallow_reuse and rate_limit clamping so the D1 inline blocks are gone
 * (no double-fire). */
/* ponytail: naive per-request recompute, single global floor; per-user floors
 * if multi-tenancy needs distinct strictness. */
void
apply_defaults(totp_user_config *cfg, const totp_defaults *d,
               totp_log_fn log, void *log_ctx, const char *user)
{
    /* disallow_reuse: server-wins-when-set */
    if (d->default_disallow_reuse) {
        if (cfg->disallow_reuse_set)
            log(log_ctx, TOTP_LOG_ERR, 0,
                "DISALLOW_REUSE ignored: TOTPAuthDisallowReuse on (user %s)", user);
        cfg->disallow_reuse = true;
    }
    /* rate_limit: server floor vs off-cap */
    if (d->default_rate_limit_count == 0) {
        /* server off: cap-at-5 safety net only when the user file set it */
        if (cfg->rate_limit_set) {
            int capped = 0;
            if (cfg->rate_limit_count > 5) { cfg->rate_limit_count = 5; capped = 1; }
            if (cfg->rate_limit_seconds > 300) { cfg->rate_limit_seconds = 300; capped = 1; }
            if (capped)
                log(log_ctx, TOTP_LOG_ERR, 0,
                    "RATE_LIMIT capped at 5/300 (TOTPAuthRateLimitDefault 0 0) user %s", user);
        }
    } else if (!cfg->rate_limit_set) {
        /* server on, user silent: adopt server defaults */
        cfg->rate_limit_count = d->default_rate_limit_count;
        cfg->rate_limit_seconds = (unsigned int) d->default_rate_limit_seconds;
    } else {
        /* server on, user set: keep iff at least as strict as the server floor;
         * a faster-than-server rate is clamped up to the floor + warning. */
        unsigned int sc = d->default_rate_limit_count;
        unsigned int ss = (unsigned int) d->default_rate_limit_seconds;
        if ((apr_int64_t) cfg->rate_limit_count * ss >
            (apr_int64_t) sc * cfg->rate_limit_seconds) {
            cfg->rate_limit_count = sc;
            cfg->rate_limit_seconds = ss;
            log(log_ctx, TOTP_LOG_ERR, 0,
                "RATE_LIMIT clamped to server floor (TOTPAuthRateLimitDefault %u %u) user %s",
                sc, ss, user);
        }
    }
}

apr_status_t
check_n_update_file_helper_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                                const char *filepath, const void *entry,
                                apr_size_t entry_size, totp_file_helper_cb cb_check,
                                totp_file_helper_cb_data *cb_data,
                                apr_file_t *lock_fd, totp_lock_fn lock_fn,
                                totp_unlock_fn unlock_fn, void *lock_ctx)
{
    apr_status_t    status;
    const char     *tmp_filepath;
    apr_file_t     *tmp_file;
    apr_file_t     *target_file;
    apr_finfo_t     target_finfo;
    apr_mmap_t     *target_mmap;
    apr_size_t      bytes_written;
    apr_off_t       tmp_written = 0; /* bytes persisted into the tmp (0 = no-op) */
    apr_time_t      timestamp = *((apr_time_t *) entry);
    apr_size_t      entry_pos;
    apr_time_t      entry_time;
    const char     *file_data;
    unsigned char   rand_bytes[8];   /* tmp-name uniqueness: 8 random bytes */
    const char     *rand_hex;        /* 16 lowercase hex chars */

    /* tmp-name uniqueness (Decision-2 / tmp-collision-fix): 8 random bytes
     * -> 16 lowercase hex chars. NOT timestamp-based: concurrent requests
     * in the same 30s TOTP window compute the same timestamp and would all
     * race on the same `<target>.<ts>` tmp path -> EXCL|CREATE EEXIST
     * before the per-user .lock is reached, misattributed as auth Mismatch.
     * The 8 random bytes give 64 bits of entropy and cross-pid / cross-thread
     * / cross-restart uniqueness without a dir scan on the hot path. */
    status = apr_generate_random_bytes(rand_bytes, sizeof(rand_bytes));
    if (status != APR_SUCCESS) {
        log(log_ctx, TOTP_LOG_ERR, status,
            "totp_update_file_helper: could not generate random bytes for tmp name");
        return status;
    }
    rand_hex = apr_pencode_base16_binary(pool, rand_bytes,
                                         sizeof(rand_bytes),
                                         APR_ENCODE_LOWER, NULL);
    if (rand_hex == NULL) {
        log(log_ctx, TOTP_LOG_ERR, APR_ENOMEM,
            "totp_update_file_helper: could not hex-encode tmp name");
        return APR_ENOMEM;
    }
    tmp_filepath = apr_psprintf(pool, "%s.%s", filepath, rand_hex);

    status = apr_file_open(&tmp_file, tmp_filepath,
                           APR_FOPEN_EXCL |
                           APR_FOPEN_WRITE |
                           APR_FOPEN_CREATE |
                           APR_FOPEN_BUFFERED |
                           APR_FOPEN_TRUNCATE,
                           APR_UREAD | APR_UWRITE,
                           pool);
    if (APR_SUCCESS != status) {
        log(log_ctx, TOTP_LOG_ERR, status,
            "totp_update_file_helper: could not create temporary file \"%s\"",
            tmp_filepath);
        return status;
    }

    if (lock_fd && lock_fn) {
        status = lock_fn(lock_fd, APR_FLOCK_EXCLUSIVE, lock_ctx);
        if (APR_SUCCESS != status) {
            /* Lock-acquire failure is fail-closed (Decision-3 / lock-failclosed
             * sibling: open-failure was already fail-closed; the acquire path
             * discarded its return and ran read-modify-rename lockless — same
             * lock, same critical section). Deny the request, do not touch
             * the target file. Distinct log string from tmp-create so
             * operators can distinguish infra breakage from credential
             * failure (Decision-4 / error attribution). */
            log(log_ctx, TOTP_LOG_ERR, status,
                "totp_update_file_helper: could not acquire lock for \"%s\"",
                filepath);
            apr_file_close(tmp_file);
            return status;
        }
    }

    status = apr_file_open(&target_file, filepath,
                           APR_FOPEN_READ,
                           APR_FPROT_OS_DEFAULT,
                           pool);
    if ((APR_SUCCESS != status) && (APR_ENOENT != status)) {
        log(log_ctx, TOTP_LOG_ERR, status,
            "totp_update_file_helper: could not open target file \"%s\"",
            filepath);
        if (lock_fd && unlock_fn)
            unlock_fn(lock_fd, lock_ctx);
        apr_file_close(tmp_file);
        return status;
    }

    if (APR_ENOENT != status) {
        if ((status =
             apr_file_info_get(&target_finfo, APR_FINFO_SIZE,
                               target_file)) != APR_SUCCESS) {
            log(log_ctx, TOTP_LOG_ERR, status,
                "totp_update_file_helper: could not get target file \"%s\" size",
                filepath);
            if (lock_fd && unlock_fn)
                unlock_fn(lock_fd, lock_ctx);
            apr_file_close(tmp_file);
            return status;
        }
        if (target_finfo.size == 0) {
            /* first-use empty file (no prior records): skip the mmap+scan
             * (a 0-length mmap is an EINVAL/LATW error) and go straight to the
             * append decision. */
            apr_file_close(target_file);
        } else if ((status =
             apr_mmap_create(&target_mmap, target_file, 0, target_finfo.size,
                             APR_MMAP_READ, pool)) != APR_SUCCESS) {
            log(log_ctx, TOTP_LOG_ERR, status,
                "totp_update_file_helper: could not load target file \"%s\" into memory",
                filepath);
            if (lock_fd && unlock_fn)
                unlock_fn(lock_fd, lock_ctx);
            apr_file_close(tmp_file);
            return status;
        } else {
            apr_file_close(target_file);

            file_data = target_mmap->mm;
            for (entry_pos = 0; entry_pos < target_mmap->size;
                 entry_pos += entry_size, file_data += entry_size) {
                entry_time = *((apr_time_t *) file_data);

                if (timestamp >= entry_time) {
                    if ((*cb_check) (entry, file_data, cb_data)) {
                        log(log_ctx, TOTP_LOG_DEBUG, 0,
                            "totp_update_file_helper: entry %ld is kept, cb_data->res = %u",
                            entry_time, cb_data->res);
                        bytes_written = entry_size;
                        if (((status =
                              apr_file_write(tmp_file, file_data,
                                             &bytes_written)) != APR_SUCCESS)
                            || (bytes_written != entry_size)) {
                            log(log_ctx, TOTP_LOG_ERR, status,
                                "totp_update_file_helper: could not write to temporary file \"%s\"",
                                tmp_filepath);
                            if (lock_fd && unlock_fn)
                                unlock_fn(lock_fd, lock_ctx);
                            apr_mmap_delete(target_mmap);
                            apr_file_close(tmp_file);
                            return status;
                        }
                        tmp_written += bytes_written;
                    } else {
                        log(log_ctx, TOTP_LOG_DEBUG, 0,
                            "totp_update_file_helper: entry %ld is NOT kept, cb_data->res = %u",
                            entry_time, cb_data->res);
                    }
                } else {
                    log(log_ctx, TOTP_LOG_DEBUG, 0,
                        "totp_update_file_helper: entry %ld is in the future and will be dropped",
                        entry_time);
                }
            }

            apr_mmap_delete(target_mmap);
        }
    }

    if ((*cb_check) (entry, NULL, cb_data)) {
        log(log_ctx, TOTP_LOG_DEBUG, 0,
            "totp_update_file_helper: adding new entry %ld, cb_data->res = %u",
            timestamp, cb_data->res);
        bytes_written = entry_size;
        if (((status =
              apr_file_write(tmp_file, entry, &bytes_written)) != APR_SUCCESS)
            || (bytes_written != entry_size)) {
            log(log_ctx, TOTP_LOG_ERR, status,
                "totp_update_file_helper: could not write to temporary file \"%s\"",
                tmp_filepath);
            if (lock_fd && unlock_fn)
                unlock_fn(lock_fd, lock_ctx);
            apr_file_close(tmp_file);
            return status;
        }
        tmp_written += bytes_written;
    } else {
        log(log_ctx, TOTP_LOG_DEBUG, 0,
            "totp_update_file_helper: NOT adding new entry %ld, cb_data->res = %u",
            timestamp, cb_data->res);
    }

    apr_file_close(tmp_file);

    if (tmp_written == 0) {
        /* nothing was persisted (a consume on a missing or empty file where the
         * code was found already-stored, or any no-op): drop the empty tmp and
         * return without touching the target, so a consume never creates or
         * pollutes the state dir on dedup. */
        apr_file_remove(tmp_filepath, pool);
        if (lock_fd && unlock_fn)
            unlock_fn(lock_fd, lock_ctx);
        return APR_SUCCESS;
    }

    status = apr_file_rename(tmp_filepath, filepath, pool);
    if (APR_SUCCESS != status) {
        log(log_ctx, TOTP_LOG_ERR, status,
            "totp_update_file_helper: unable to move file \"%s\" to \"%s\"",
            tmp_filepath, filepath);
        if (lock_fd && unlock_fn)
            unlock_fn(lock_fd, lock_ctx);
        return status;
    }

    if (lock_fd && unlock_fn)
        unlock_fn(lock_fd, lock_ctx);
    return APR_SUCCESS;
}

const char *
generate_authn_token_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                          apr_time_t timestamp, unsigned int totp_code,
                          const totp_user_config *cfg)
{
    const char     *challenge;
    const char     *token;
    const char     *hash;

    hash = generate_token_hash(pool, timestamp, totp_code, cfg);

    token =
        apr_pencode_base64_binary(pool, hash, APR_SHA1_DIGESTSIZE,
                                  APR_ENCODE_NONE, NULL);
    challenge =
        apr_pencode_base64_binary(pool, (unsigned char *) &timestamp,
                                  sizeof(apr_time_t), APR_ENCODE_NONE, NULL);

    token = apr_pstrcat(pool, challenge, ".", token, NULL);

    log(log_ctx, TOTP_LOG_DEBUG, 0,
        "generate_authn_token: time %" APR_TIME_T_FMT
        ", TOTP code %s -> token %s",
        timestamp, totp_redact_code(pool, totp_code),
        totp_redact_token(pool, token));

    return token;
}

bool
parse_authn_token_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                       const char *token, apr_time_t *timestamp,
                       unsigned char **hash)
{
    char           *input = apr_pmemdup(pool, token, strlen(token) + 1);
    char           *value, *last;
    const char     *psep = ".";
    apr_size_t      len = 0;
    apr_status_t    status;

    log(log_ctx, TOTP_LOG_DEBUG, 0,
        "parse_authn_token: token parsed %s", totp_redact_token(pool, token));

    value = apr_strtok(input, psep, &last);
    if (value != NULL) {
        if (timestamp) {
            status =
                apr_decode_base64_binary(NULL, value, APR_ENCODE_STRING,
                                         APR_ENCODE_NONE, &len);
            if (len == sizeof(apr_time_t))
                status =
                    apr_decode_base64_binary((unsigned char *) timestamp, value,
                                             APR_ENCODE_STRING, APR_ENCODE_NONE,
                                             &len);

            if ((status != APR_SUCCESS) || (len != sizeof(apr_time_t))) {
                log(log_ctx, TOTP_LOG_ERR,
                    status,
                    "parse_authn_token: failed to decode the timestamp");
                return false;
            }
        }

        value = apr_strtok(NULL, psep, &last);
        if (!value) {
            log(log_ctx, TOTP_LOG_ERR,
                0, "parse_authn_token: hash string is absent");
            return false;
        } else if (hash) {
                status =
                    apr_decode_base64_binary(NULL, value, APR_ENCODE_STRING,
                                             APR_ENCODE_NONE, &len);
            if (len == APR_SHA1_DIGESTSIZE)
                status =
                    apr_decode_base64_binary(*hash, value, APR_ENCODE_STRING,
                                             APR_ENCODE_NONE, &len);

            if ((status != APR_SUCCESS) || (len != APR_SHA1_DIGESTSIZE)) {
                log(log_ctx, TOTP_LOG_ERR,
                    status,
                    "parse_authn_token: failed to decode the hash");
                return false;
            }
        }
    } else {
        log(log_ctx, TOTP_LOG_DEBUG, 0,
            "parse_authn_token: token could not be split");
        return false;
    }

    log(log_ctx, TOTP_LOG_DEBUG, 0,
        "parse_authn_token: token %s -> time %" APR_TIME_T_FMT
        ", hash %s", totp_redact_token(pool, token),
        timestamp ? *timestamp : 0L, hash ? "<redacted>" : "<NULL>");

    return true;
}

/* Second-factor AND-walk (totp-second-factor). Curried via function pointers
 * so the pure decision logic is unit-testable without httpd. Short-circuits on
 * the FIRST non-grant result, but always invokes both callbacks exactly once. */
int
totp_second_walk(const char *user,
                 totp_check_fn pw_check, void *pw_ctx,
                 totp_check_fn otp_check, void *otp_ctx)
{
    int pw_rc = TOTP_AUTH_GRANTED;
    int otp_rc = TOTP_AUTH_GRANTED;
    if (pw_check)
        pw_rc = pw_check(user, NULL, pw_ctx);
    if (otp_check)
        otp_rc = otp_check(user, NULL, otp_ctx);
    if (pw_rc != TOTP_AUTH_GRANTED)
        return pw_rc;
    if (otp_rc != TOTP_AUTH_GRANTED)
        return otp_rc;
    return TOTP_AUTH_GRANTED;
}

const char *
totp_form_kv(const totp_form_pair *pairs, int n, const char *name)
{
    int i;
    if (!pairs || !name)
        return NULL;
    for (i = 0; i < n; ++i) {
        if (pairs[i].name && strcmp(pairs[i].name, name) == 0)
            return pairs[i].value;
    }
    return NULL;
}

bool
totp_sf_should_install(bool second_factor_set, bool is_post, bool form_encoded)
{
    return second_factor_set && is_post && form_encoded;
}

/* state-dir-sweep (state-dir-sweep): pure-APR dir walk + mtime + remove. */
static void
totp_sweep_log_dummy(void *ctx, int level, apr_status_t status, const char *fmt, ...)
{
    (void) ctx; (void) level; (void) status; (void) fmt;
}

static bool
totp_sweep_match_orphan(const char *name)
{
    /* Match basenames of shape "<user>.codes.<something>" or
     * "<user>.logins.<something>" where <something> is at least one char.
     * Matches both pre-fix deterministic ("<user>.codes.<ts>") and post-fix
     * random ("<user>.codes.<ts>.<rand8>") orphan shapes. Live base files
     * lack the ".codes." / ".logins." substring; ".scratch-consumed" /
     * ".lock" siblings are explicitly safe. */
    const char *p;
    p = strstr(name, ".codes.");
    if (p != NULL && p[7] != '\0')
        return true;
    p = strstr(name, ".logins.");
    if (p != NULL && p[8] != '\0')
        return true;
    /* run-5 hardening note 1: crash/lock-failure orphans of the scratch
     * consumption path were never swept. Tmp shape is
     * "<user>.scratch-consumed.<16hex>"; the live ledger file is exactly
     * "<user>.scratch-consumed" (no trailing dot+chars), so demanding a
     * non-empty suffix after the trailing "." keeps the live file safe. */
    p = strstr(name, ".scratch-consumed.");
    if (p != NULL && p[18] != '\0')
        return true;
    return false;
}

totp_sweep_stats
totp_sweep_state_dir(apr_pool_t *pool, const char *dir, totp_sweep_mode mode,
                     totp_log_fn log, void *log_ctx)
{
    totp_sweep_stats st = {0, 0, 0};
    apr_dir_t        *d;
    apr_finfo_t       fi;
    apr_status_t      rv;
    apr_time_t        now = apr_time_now();
    apr_time_t        cutoff = now - apr_time_from_sec(TOTP_SWEEP_GRACE_SECONDS);

    if (log == NULL)
        log = totp_sweep_log_dummy;

    rv = apr_dir_open(&d, dir, pool);
    if (rv != APR_SUCCESS) {
        if (!APR_STATUS_IS_ENOENT(rv))
            log(log_ctx, TOTP_LOG_ERR, rv,
                "totp_sweep_state_dir: cannot open stateDir \"%s\"", dir);
        return st;
    }

    while (apr_dir_read(&fi, APR_FINFO_NAME | APR_FINFO_MTIME, d) == APR_SUCCESS) {
        const char *name;
        const char *fullpath;

        if (!(fi.valid & APR_FINFO_NAME))
            continue;
        name = fi.name;

        if (!totp_sweep_match_orphan(name))
            continue;

        fullpath = apr_pstrcat(pool, dir, "/", name, NULL);

        if (mode == TOTP_SWEEP_COLD) {
            rv = apr_file_remove(fullpath, pool);
            if (rv == APR_SUCCESS)
                st.reaped_total++;
            else
                log(log_ctx, TOTP_LOG_ERR, rv,
                    "totp_sweep_state_dir: remove failed for \"%s\"", fullpath);
            continue;
        }

        /* TOTP_SWEEP_GRACEFUL: mtime guard. */
        if (!(fi.valid & APR_FINFO_MTIME)) {
            st.kept_young_total++;
            log(log_ctx, TOTP_LOG_DEBUG, 0,
                "totp_sweep_state_dir: no mtime for \"%s\" — keeping",
                fullpath);
            continue;
        }
        if (fi.mtime <= cutoff) {
            rv = apr_file_remove(fullpath, pool);
            if (rv == APR_SUCCESS)
                st.reaped_total++;
            else
                log(log_ctx, TOTP_LOG_ERR, rv,
                    "totp_sweep_state_dir: remove failed for \"%s\"", fullpath);
        } else {
            st.kept_young_total++;
            st.warned_total++;
            log(log_ctx, TOTP_LOG_WARNING, 0,
                "totp_sweep_state_dir: keeping recent tmp \"%s\" "
                "(<%ds on graceful restart)", fullpath,
                TOTP_SWEEP_GRACE_SECONDS);
        }
    }
    apr_dir_close(d);
    return st;
}

/* state-dir-sweep: parse-time registry, stored as pool userdata on the
 * caller's pool (httpd `pconf`) so apr_pool_clear() drops it with the pool.
 * A module static allocated from `cmd->pool` would dangle across the
 * pconf reset that precedes every config re-read (and, under .htaccess,
 * would be per-request `r->pool` memory) — use-after-free either way. */
apr_status_t
totp_state_dir_registry_add(apr_pool_t *pool, const char *path)
{
    apr_hash_t  *h = NULL;
    apr_status_t rv;

    if (pool == NULL || path == NULL)
        return APR_EINVAL;

    apr_pool_userdata_get((void **) &h, TOTP_STATE_DIR_REGISTRY_KEY, pool);
    if (h == NULL) {
        h = apr_hash_make(pool);
        if (h == NULL)
            return APR_ENOMEM;
        /* copying variant, NOT setn: the key is a DSO string literal that a
         * module reload could invalidate. */
        rv = apr_pool_userdata_set(h, TOTP_STATE_DIR_REGISTRY_KEY, NULL, pool);
        if (rv != APR_SUCCESS)
            return rv;
    }
    if (apr_hash_get(h, path, APR_HASH_KEY_STRING) == NULL)
        apr_hash_set(h, apr_pstrdup(pool, path), APR_HASH_KEY_STRING,
                     (void *) "1");
    return APR_SUCCESS;
}

apr_hash_t *
totp_state_dir_registry_get(apr_pool_t *pool)
{
    apr_hash_t *h = NULL;
    if (pool == NULL)
        return NULL;
    apr_pool_userdata_get((void **) &h, TOTP_STATE_DIR_REGISTRY_KEY, pool);
    return h;
}

/* run-5 F1: mixed-mode shared-dir guard. Separate registry (the sweep one
 * is deliberately untouched: the sweep must never walk token dirs). Key is
 * the resolved path; the value is an array of {owner, mode} entries, one per
 * per-dir config section that named this path. A conflict is two DIFFERENT
 * owner sections holding different modes on the same path — exactly the
 * aliasing topology. NULL owners (server/vhost-level directives, unit
 * harness) are recorded but never conflict-checked. */
static apr_array_header_t *
totp_mode_reg_entries_for(apr_pool_t *pool, apr_hash_t *h, const char *path)
{
    apr_array_header_t *a = apr_hash_get(h, path, APR_HASH_KEY_STRING);
    if (a != NULL)
        return a;
    a = apr_array_make(pool, 2, sizeof(totp_dir_mode_entry));
    if (a == NULL)
        return NULL;
    /* key copied variant: the DSO string literal must survive module reload */
    apr_hash_set(h, apr_pstrdup(pool, path), APR_HASH_KEY_STRING, a);
    return a;
}

/* Final-state semantics: the path is conflicted iff, after all entries' modes
 * are set, it holds two DIFFERENT non-NULL owners with diverging modes. NULL
 * owners (server/vhost-level directives, unit harness) never participate.
 * This makes the check order-free: whichever of dir/mode directive comes
 * first in a section, the validation sees the completed block's intent. */
static bool
totp_mode_reg_conflicted(const apr_array_header_t *a)
{
    int i, j;
    const totp_dir_mode_entry *es = (const totp_dir_mode_entry *) a->elts;
    for (i = 0; i < a->nelts; ++i) {
        if (es[i].owner == NULL)
            continue;
        for (j = i + 1; j < a->nelts; ++j) {
            if (es[j].owner == NULL)
                continue;
            if (es[i].owner != es[j].owner && es[i].mode != es[j].mode)
                return true;
        }
    }
    return false;
}

apr_status_t
totp_dir_mode_register(apr_pool_t *pool, void *owner, const char *path,
                       totp_filename_mode mode, const char **conflict_path)
{
    apr_hash_t          *h = NULL;
    apr_array_header_t  *a;
    totp_dir_mode_entry *e;
    apr_status_t         rv;

    if (pool == NULL || path == NULL)
        return APR_EINVAL;
    if (conflict_path != NULL)
        *conflict_path = NULL;

    apr_pool_userdata_get((void **) &h, TOTP_MODE_REGISTRY_KEY, pool);
    if (h == NULL) {
        h = apr_hash_make(pool);
        if (h == NULL)
            return APR_ENOMEM;
        /* copying variant, NOT setn: same reason as the sweep registry */
        rv = apr_pool_userdata_set(h, TOTP_MODE_REGISTRY_KEY, NULL, pool);
        if (rv != APR_SUCCESS)
            return rv;
    }
    a = totp_mode_reg_entries_for(pool, h, path);
    if (a == NULL)
        return APR_ENOMEM;
    /* stage the candidate, then final-state-check (freeing on conflict) */
    e = (totp_dir_mode_entry *) apr_array_push(a);
    if (e == NULL)
        return APR_ENOMEM;
    e->owner = owner;
    e->mode  = mode;
    if (totp_mode_reg_conflicted(a)) {
        a->nelts--;                     /* roll back the staged candidate */
        if (conflict_path != NULL)
            *conflict_path = path;
        return APR_EEXIST;
    }
    return APR_SUCCESS;
}

/* Re-scan every registered path after an owner's re-registration: the owner's
 * entries take the new mode; any path now held by two different-owner entries
 * with diverging modes is reported through *conflict_path (first hit). */
apr_status_t
totp_dir_mode_update(apr_pool_t *pool, void *owner, totp_filename_mode mode,
                     const char **conflict_path)
{
    apr_hash_index_t *hi;
    apr_hash_t       *h = NULL;

    if (pool == NULL || owner == NULL)
        return APR_EINVAL;
    if (conflict_path != NULL)
        *conflict_path = NULL;

    apr_pool_userdata_get((void **) &h, TOTP_MODE_REGISTRY_KEY, pool);
    if (h == NULL)
        return APR_SUCCESS;   /* nothing registered yet: nothing to conflict */

    for (hi = apr_hash_first(pool, h); hi; hi = apr_hash_next(hi)) {
        const char         *path = apr_hash_this_key(hi);
        apr_array_header_t *a = (apr_array_header_t *) apr_hash_this_val(hi);
        totp_dir_mode_entry *es;
        int i;

        if (a == NULL)
            continue;
        es = (totp_dir_mode_entry *) a->elts;
        for (i = 0; i < a->nelts; ++i) {
            if (es[i].owner == owner)
                es[i].mode = mode;
        }
        if (totp_mode_reg_conflicted(a)) {
            if (conflict_path != NULL)
                *conflict_path = path;
            return APR_EEXIST;
        }
    }
    return APR_SUCCESS;
}

/* Cold start: no previous-generation children can exist. 0 = preflight pass,
 * 1 = first real parse of a new process; graceful re-reads config in the same
 * parent, so its generation is >= 2. */
bool
totp_sweep_is_cold(int config_generation)
{
    return config_generation <= 1;
}
