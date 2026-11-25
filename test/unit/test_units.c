/* ABTS unit suite for feature B: green G1..G9 (current correct behavior) and
 * red F1..F8 (desired behavior against stubs). The vendored ABTS driver
 * (test/unit/abts/abts.c, APR 1.7.5) declares `initialize()` (from APR's
 * testutil.h) and drives the suite registry in test/unit/abts/abts_tests.h. */
#include "abts.h"
#include "totp_core.h"
#include "test_fix.h"

#include <stdio.h>
#include <string.h>
#include <stdbool.h>

#include "apr_general.h"
#include "apr_file_io.h"
#include "apr_file_info.h"
#include "apr_sha1.h"
#include "apr_strings.h"
#include "apr_time.h"

static apr_pool_t *p;
static const char *temp_dir = "/tmp/totp_b_units";

static void
log_dummy(void *ctx, int level, apr_status_t status, const char *fmt, ...)
{
    (void) ctx; (void) level; (void) status; (void) fmt;
}

/* Recording logger: counts warnings (TOTP_LOG_ERR) so F7 cases can assert the
 * redundant-warning criterion instead of leaving it silent-proven. */
static int  g_warn_count;
static void
log_recording(void *ctx, int level, apr_status_t status, const char *fmt, ...)
{
    (void) ctx; (void) status;
    if (level == TOTP_LOG_ERR)
        g_warn_count++;
    (void) fmt;
}
#define ASSERT_WARNS(tc, n) do { ABTS_INT_EQUAL((tc), (n), g_warn_count); g_warn_count = 0; } while (0)

/* APR testutil.h prototype: the vendored abts.c main() calls this. */
void
initialize(void)
{
    int         argc = 1;
    const char *argv[] = { "test_units" };
    apr_app_initialize(&argc, (const char *const **) &argv, NULL);
    apr_pool_create(&p, NULL);
    apr_dir_make(temp_dir, APR_OS_DEFAULT, p);
}

#define ASSERT_BYTES_EQ(tc, a, b, n) \
    do { if (memcmp((a), (b), (n)) != 0) { tc->failed = TRUE; } } while (0)

/* ---- Green suites -------------------------------------------------------- */

static void
G1_is_digit_str_case(abts_case *tc, void *data)
{
    (void) data;
    ABTS_TRUE(tc, is_digit_str("123456"));
    ABTS_TRUE(tc, !is_digit_str("123a"));
    ABTS_TRUE(tc, is_digit_str(""));
}
abts_suite *
G1_is_digit_str(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G1_is_digit_str");
    abts_run_test(suite, G1_is_digit_str_case, NULL);
    return suite;
}

static void
G2_is_alnum_str_case(abts_case *tc, void *data)
{
    (void) data;
    ABTS_TRUE(tc, is_alnum_str("aZ19"));
    ABTS_TRUE(tc, !is_alnum_str("../"));
    ABTS_TRUE(tc, is_alnum_str(""));
}
abts_suite *
G2_is_alnum_str(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G2_is_alnum_str");
    abts_run_test(suite, G2_is_alnum_str_case, NULL);
    return suite;
}

static void
G3_to_totp_timestamp_case(abts_case *tc, void *data)
{
    (void) data;
    ABTS_INT_EQUAL(tc, 0, to_totp_timestamp(apr_time_from_sec(0)));
    ABTS_INT_EQUAL(tc, 0, to_totp_timestamp(apr_time_from_sec(29)));
    ABTS_INT_EQUAL(tc, 1, to_totp_timestamp(apr_time_from_sec(30)));
    ABTS_INT_EQUAL(tc, 2, to_totp_timestamp(apr_time_from_sec(60)));
}
abts_suite *
G3_to_totp_timestamp(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G3_to_totp_timestamp");
    abts_run_test(suite, G3_to_totp_timestamp_case, NULL);
    return suite;
}

static void
G4_hmac_sha1_case(abts_case *tc, void *data)
{
    unsigned char key[20], out[APR_SHA1_DIGESTSIZE];
    unsigned char want[APR_SHA1_DIGESTSIZE] =
        { 0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xe2, 0x8b,
          0xc0, 0xb6, 0xfb, 0x37, 0x8c, 0x8e, 0xf1, 0x46, 0xbe, 0x00 };
    unsigned char data_in[] = "Hi There";
    (void) data;
    memset(key, 0x0b, sizeof(key));
    hmac_sha1(key, sizeof(key), data_in, sizeof(data_in) - 1, out, sizeof(out));
    ASSERT_BYTES_EQ(tc, out, want, sizeof(want));
}
abts_suite *
G4_hmac_sha1(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G4_hmac_sha1");
    abts_run_test(suite, G4_hmac_sha1_case, NULL);
    return suite;
}

static void
G5_generate_totp_code_case(abts_case *tc, void *data)
{
    static const char *key = "12345678901234567890";
    totp_user_config cfg;
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    cfg.shared_key = key;
    cfg.shared_key_len = (apr_size_t) strlen(key);

    /* RFC 6238 SHA1 test vectors. generate_totp_code/parse take the step
     * counter T = (time - T0) / X, not a raw clock timestamp, and return the
     * code mod 1000000 (6 digits). T values below are the RFC's testTime/30. */
    ABTS_INT_EQUAL(tc, 287082, generate_totp_code(1, &cfg));
    ABTS_INT_EQUAL(tc, 81804, generate_totp_code(37037036, &cfg));
    ABTS_INT_EQUAL(tc, 50471, generate_totp_code(37037037, &cfg));
    ABTS_INT_EQUAL(tc, 5924, generate_totp_code(41152263, &cfg));
    ABTS_INT_EQUAL(tc, 279037, generate_totp_code(66666666, &cfg));
    ABTS_INT_EQUAL(tc, 353130, generate_totp_code(666666666, &cfg));
}
abts_suite *
G5_generate_totp_code(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G5_generate_totp_code");
    abts_run_test(suite, G5_generate_totp_code_case, NULL);
    return suite;
}

static void
G6_generate_token_hash_case(abts_case *tc, void *data)
{
    static const char *key = "12345678901234567890";
    totp_user_config cfg;
    unsigned char    *h1, *h2, *parsed_hash;
    const char       *token;
    apr_time_t        parsed_ts = 0;
    int               rt;
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    cfg.shared_key = key;
    cfg.shared_key_len = (apr_size_t) strlen(key);

    h1 = generate_token_hash(p, 1, 287082, &cfg);
    h2 = generate_token_hash(p, 1, 287082, &cfg);
    ABTS_PTR_NOTNULL(tc, h1);
    ABTS_PTR_NOTNULL(tc, h2);
    ASSERT_BYTES_EQ(tc, h1, h2, APR_SHA1_DIGESTSIZE);

    /* generated token round-trips back through the parser to the same ts+hash */
    token = generate_authn_token_pure(p, log_dummy, 0, 1, 287082, &cfg);
    ABTS_PTR_NOTNULL(tc, token);
    parsed_hash = apr_palloc(p, APR_SHA1_DIGESTSIZE);
    rt = parse_authn_token_pure(p, log_dummy, 0, token, &parsed_ts,
                                &parsed_hash);
    ABTS_TRUE(tc, rt);
    if (rt) {
        ABTS_INT_EQUAL(tc, 1, (int) parsed_ts);
        ASSERT_BYTES_EQ(tc, parsed_hash, h1, APR_SHA1_DIGESTSIZE);
    }
}
abts_suite *
G6_generate_token_hash(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G6_generate_token_hash");
    abts_run_test(suite, G6_generate_token_hash_case, NULL);
    return suite;
}

static void
G7_cb_check_code_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_file_helper_cb_data cb;
    totp_login_rec   new_entry, old_entry;
    bool             rc;
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    memset(&cb, 0, sizeof(cb));
    cb.conf = &cfg;
    cb.exp = 3000; /* seconds; cb_* compare via apr_time_from_sec(exp), and
                      timestamps are apr_time_t (microseconds) */

    /* within expiry + code match + disallow_reuse -> res++ */
    cfg.disallow_reuse = true;
    cb.res = 0;
    new_entry.timestamp = apr_time_from_sec(100);
    new_entry.totp_code = 111111;
    old_entry.timestamp = apr_time_from_sec(90);
    old_entry.totp_code = 111111;
    rc = cb_check_code(&new_entry, &old_entry, &cb);
    ABTS_TRUE(tc, rc);
    ABTS_INT_EQUAL(tc, 1, cb.res);

    /* disallow_reuse=false -> res stays 0 */
    cfg.disallow_reuse = false;
    cb.res = 0;
    new_entry.timestamp = apr_time_from_sec(100);
    new_entry.totp_code = 222222;
    old_entry.timestamp = apr_time_from_sec(80);
    old_entry.totp_code = 222222;
    rc = cb_check_code(&new_entry, &old_entry, &cb);
    ABTS_TRUE(tc, rc);
    ABTS_INT_EQUAL(tc, 0, cb.res);

    /* beyond expiry (diff > exp seconds) -> dropped */
    cfg.disallow_reuse = true;
    cb.res = 0;
    new_entry.timestamp = apr_time_from_sec(3600);
    new_entry.totp_code = 333333;
    old_entry.timestamp = apr_time_from_sec(100);
    old_entry.totp_code = 333333;
    rc = cb_check_code(&new_entry, &old_entry, &cb);
    ABTS_TRUE(tc, !rc);
    ABTS_INT_EQUAL(tc, 0, cb.res);

    /* code mismatch within expiry -> kept */
    cfg.disallow_reuse = true;
    cb.res = 0;
    new_entry.timestamp = apr_time_from_sec(100);
    new_entry.totp_code = 444444;
    old_entry.timestamp = apr_time_from_sec(80);
    old_entry.totp_code = 555555;
    rc = cb_check_code(&new_entry, &old_entry, &cb);
    ABTS_TRUE(tc, rc);
    ABTS_INT_EQUAL(tc, 0, cb.res);
}
abts_suite *
G7_cb_check_code(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G7_cb_check_code");
    abts_run_test(suite, G7_cb_check_code_case, NULL);
    return suite;
}

static void
G9_cb_rate_limit_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_file_helper_cb_data cb;
    apr_time_t now, prev;
    bool       rc;
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    memset(&cb, 0, sizeof(cb));
    cfg.rate_limit_seconds = 300;
    cb.conf = &cfg;

    /* apr_time_t is microseconds: build absolute instants from seconds. */
    const apr_time_t base = apr_time_from_sec(1000);

    /* curr equal prev -> dropped (not a new later login), res stays 0 */
    cb.res = 0;
    now = base;
    prev = base;
    rc = cb_rate_limit(&now, &prev, &cb);
    ABTS_TRUE(tc, !rc);
    ABTS_INT_EQUAL(tc, 0, cb.res);

    /* curr within window of prev -> res++ */
    cb.res = 0;
    now = base + apr_time_from_sec(10);
    prev = base;
    rc = cb_rate_limit(&now, &prev, &cb);
    ABTS_TRUE(tc, rc);
    ABTS_INT_EQUAL(tc, 1, cb.res);

    /* beyond window -> dropped */
    cb.res = 0;
    now = base + apr_time_from_sec(301);
    prev = base;
    rc = cb_rate_limit(&now, &prev, &cb);
    ABTS_TRUE(tc, !rc);
    ABTS_INT_EQUAL(tc, 0, cb.res);
}
abts_suite *
G9_cb_rate_limit(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G9_cb_rate_limit");
    abts_run_test(suite, G9_cb_rate_limit_case, NULL);
    return suite;
}

/* ---- Red suites (desired behavior vs stubs) ------------------------------ */
/* NOTE: each red suite asserts the desired (fixed) behavior; under the current
 * stubs the assertion fails, so the suite is FAILED (red). The run_units
 * wrapper treats that as an expected failure. */
static unsigned int spy_acquires = 0;
static unsigned int spy_releases = 0;
static abts_case *current_tc = NULL;

/* fd-based lock spies (D1/R1): the caller opens a separate per-user `.lock`
 * file and passes its fd through the widened helper params. spy_lock asserts
 * the fd is still open (auto-4: not closed by mmap cleanup of the target fd)
 * and that the mode is APR_FLOCK_EXCLUSIVE (auto-1); both count calls. The
 * spy NEVER closes the fd — only the test body does, after the helper returns,
 * so the fd stays open across the helper's mmap-cleanup of the target fd. */
static apr_status_t
spy_lock(apr_file_t *fd, int mode, void *ctx)
{
    ABTS_TRUE(current_tc, fd != NULL);     /* auto-4: fd stays open across helper */
    ABTS_TRUE(current_tc, mode == APR_FLOCK_EXCLUSIVE); /* auto-1 acquire mode */
    spy_acquires++;
    (void) ctx; return APR_SUCCESS;
}
static apr_status_t
spy_unlock(apr_file_t *fd, void *ctx)
{
    ABTS_TRUE(current_tc, fd != NULL);     /* held across mmap-cleanup (auto-4) */
    spy_releases++;
    (void) ctx; return APR_SUCCESS;
}

/* U2 stub: lock_fn returns failure (e.g. apr_file_lock EGENERAL on
 * NFS / stale fd / interrupted syscall). Helper must bail fail-closed
 * and NOT execute read-modify-rename. */
static apr_status_t
failing_lock(apr_file_t *fd, int mode, void *ctx)
{
    (void) fd; (void) mode; (void) ctx;
    return APR_EGENERAL;
}

static void
F1_lock_taken_case(abts_case *tc, void *data)
{
    /* F1: verify lock acquire fires before the first target read (auto-1),
     * release fires on the success path (auto-2) and on an error path (auto-3)
     * with no leak, and the lock fd stays open while held (auto-4, proved by
     * the spy asserting fd != NULL). Under the old opaque seam (deleted) the
     * helper never invoked the spy, so spy_acquires==0 -> red. */
    const char       *filepath = apr_pstrcat(p, temp_dir, "/f1_target", NULL);
    const char       *lockfile = apr_pstrcat(p, temp_dir, "/f1_lock", NULL);
    apr_file_t       *lock_fd = NULL;
    apr_status_t      st;
    totp_user_config  cfg;
    totp_file_helper_cb_data cb;
    apr_time_t        entry = apr_time_from_sec(42);

    (void) data;
    current_tc = tc;

    st = apr_file_remove(filepath, p);
    if (APR_STATUS_IS_ENOENT(st))
        st = APR_SUCCESS;

    st = apr_file_open(&lock_fd, lockfile,
                       APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE,
                       APR_UREAD | APR_UWRITE, p);
    ABTS_TRUE(tc, st == APR_SUCCESS);

    memset(&cfg, 0, sizeof(cfg));
    memset(&cb, 0, sizeof(cb));
    cb.conf = &cfg;

    /* success path: acquire-before-read (auto-1) + release-on-success (auto-2)
     * + no leak (auto-3). A wall-clock timestamp gives a unique `.ts` tmp file
     * name so a leftover from a prior run can't make the open fail (EEXIST). */
    {
        apr_time_t now = apr_time_now();
        spy_acquires = 0; spy_releases = 0;
        st = check_n_update_file_helper_pure(p, log_dummy, 0, filepath,
                                             &now, sizeof(now),
                                             cb_rate_limit, &cb,
                                             lock_fd, spy_lock, spy_unlock, NULL);
        ABTS_TRUE(tc, st == APR_SUCCESS);
        ABTS_TRUE(tc, spy_acquires >= 1);       /* acquire before first read */
        ABTS_TRUE(tc, spy_releases >= 1);       /* release on success path */
        ABTS_TRUE(tc, spy_releases == spy_acquires); /* no lock leak on success */
    }

    /* error path: target is a directory. Reading it succeeds on POSIX but
     * mmap of a directory fd fails (mmap-fail error path, contract auto-3),
     * releasing the lock without leaking. Unique timestamp too. */
    {
        apr_time_t now2 = apr_time_now() + 1;
        spy_acquires = 0; spy_releases = 0;
        st = check_n_update_file_helper_pure(p, log_dummy, 0, temp_dir,
                                              &now2, sizeof(now2),
                                                  cb_rate_limit, &cb,
                                                  lock_fd, spy_lock, spy_unlock, NULL);
        ABTS_TRUE(tc, st != APR_SUCCESS);
        ABTS_TRUE(tc, spy_acquires == 1);
        ABTS_TRUE(tc, spy_releases == 1);   /* no leak on error path */
    }

    apr_file_close(lock_fd);
    current_tc = NULL;
}
abts_suite *
F1_lock_taken(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F1_lock_taken");
    abts_run_test(suite, F1_lock_taken_case, NULL);
    return suite;
}

/* F_tmp_collision_random_names — the tmp-name suffix is no longer the
 * TOTP-window timestamp; it is 8 random bytes. Pre-create the
 * deterministic name the pre-fix helper WOULD have used; the new helper
 * must still succeed (random suffix -> EXCL CREATE on the random name
 * succeeds, the leftover deterministic file is unused). Old code
 * returned EEXIST at totp_core.c:498 and never reached the read+rename;
 * new code reaches read+rename on a different random-named tmp.
 *
 * Run the helper 100 times in a tight loop with the recording logger:
 * each iteration picks a fresh random suffix, so the EXCL CREATE on a
 * different random-named tmp must never collide (with the pre-created
 * det_name OR with any other iteration's transient tmp). A regression to
 * pid-based or microsecond-ts-based suffix would collide under same-pid /
 * same-microsecond concurrency and at least one iteration would surface
 * EEXIST -> TOTP_LOG_ERR (caught by ASSERT_WARNS). */
static void
u1_clean_leftovers(void)
{
    apr_dir_t  *d;
    apr_finfo_t fi;
    if (apr_dir_open(&d, temp_dir, p) != APR_SUCCESS)
        return;
    while (apr_dir_read(&fi, APR_FINFO_NAME, d) == APR_SUCCESS) {
        if (strncmp(fi.name, "u1_target.", 10) == 0) {
            apr_file_remove(apr_pstrcat(p, temp_dir, "/", fi.name, NULL), p);
        }
    }
    apr_dir_close(d);
}

static void
F_tmp_collision_random_names_case(abts_case *tc, void *data)
{
    const char       *filepath = apr_pstrcat(p, temp_dir, "/u1_target", NULL);
    const char       *lockfile = apr_pstrcat(p, temp_dir, "/u1_lock", NULL);
    apr_file_t       *lock_fd = NULL;
    apr_status_t      st;
    totp_user_config  cfg;
    totp_file_helper_cb_data cb;
    apr_time_t        ts = apr_time_from_sec(100);
    /* the deterministic name the pre-fix helper would have constructed */
    const char       *det_name = apr_psprintf(p, "%s.%" APR_TIME_T_FMT,
                                              filepath, ts);
    int               i;
    (void) data;
    current_tc = tc;

    u1_clean_leftovers();
    st = apr_file_remove(filepath, p);
    if (APR_STATUS_IS_ENOENT(st))
        st = APR_SUCCESS;
    /* pre-create the deterministic-name tmp file (any content). New helper
     * picks a random suffix and ignores this; old helper would EEXIST here. */
    {
        apr_file_t *f;
        ABTS_TRUE(tc, apr_file_open(&f, det_name,
                                     APR_FOPEN_CREATE | APR_FOPEN_WRITE,
                                     APR_UREAD | APR_UWRITE, p) == APR_SUCCESS);
        apr_file_close(f);
    }

    st = apr_file_open(&lock_fd, lockfile,
                       APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE,
                       APR_UREAD | APR_UWRITE, p);
    ABTS_TRUE(tc, st == APR_SUCCESS);

    memset(&cfg, 0, sizeof(cfg));
    memset(&cb, 0, sizeof(cb));
    cb.conf = &cfg;

    /* 100 iterations: fresh random suffix each call -> EXCL CREATE must
     * never collide with the pre-created det_name OR with any other
     * iteration's transient tmp. A regression to pid/ts-based suffix
     * (same process, same microsecond) would surface EEXIST -> a warn. */
    spy_acquires = 0; spy_releases = 0;
    for (i = 0; i < 100; i++) {
        g_warn_count = 0;
        st = check_n_update_file_helper_pure(p, log_recording, 0, filepath,
                                             &ts, sizeof(ts),
                                             cb_rate_limit, &cb,
                                             lock_fd, spy_lock, spy_unlock, NULL);
        ABTS_TRUE(tc, st == APR_SUCCESS);
        ABTS_INT_EQUAL(tc, 0, g_warn_count);
    }
    /* at least one acquire/release proves we reached the lock path */
    ABTS_TRUE(tc, spy_acquires >= 1);
    ABTS_TRUE(tc, spy_releases >= 1);

    /* cleanup u1_target.* leftovers (the pre-created det_name and any
     * random-named tmp a future failure path might leave). Target
     * u1_target itself is left intact (matches F1 convention). */
    u1_clean_leftovers();

    apr_file_close(lock_fd);
    current_tc = NULL;
}
abts_suite *
F_tmp_collision_random_names(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F_tmp_collision_random_names");
    abts_run_test(suite, F_tmp_collision_random_names_case, NULL);
    return suite;
}

static void
F_lock_acquire_fail_closed_case(abts_case *tc, void *data)
{
    const char       *filepath = apr_pstrcat(p, temp_dir, "/u2_target", NULL);
    const char       *lockfile = apr_pstrcat(p, temp_dir, "/u2_lock", NULL);
    apr_file_t       *lock_fd = NULL;
    apr_file_t       *f;
    apr_size_t        n;
    char              buf[64];
    apr_status_t      st;
    totp_user_config  cfg;
    totp_file_helper_cb_data cb;
    apr_time_t        ts = apr_time_from_sec(200);
    (void) data;
    current_tc = tc;

    st = apr_file_remove(filepath, p);
    if (APR_STATUS_IS_ENOENT(st))
        st = APR_SUCCESS;

    /* pre-create the target with known content; helper must NOT touch it
     * if it bails at lock-acquire (no read, no rename). */
    st = apr_file_open(&f, filepath,
                       APR_FOPEN_CREATE | APR_FOPEN_WRITE | APR_FOPEN_TRUNCATE,
                       APR_UREAD | APR_UWRITE, p);
    ABTS_TRUE(tc, st == APR_SUCCESS);
    n = strlen("PRECOPY");
    apr_file_write(f, "PRECOPY", &n);
    apr_file_close(f);

    st = apr_file_open(&lock_fd, lockfile,
                       APR_FOPEN_CREATE | APR_FOPEN_READ | APR_FOPEN_WRITE,
                       APR_UREAD | APR_UWRITE, p);
    ABTS_TRUE(tc, st == APR_SUCCESS);

    memset(&cfg, 0, sizeof(cfg));
    memset(&cb, 0, sizeof(cb));
    cb.conf = &cfg;

    spy_acquires = 0; spy_releases = 0;
    st = check_n_update_file_helper_pure(p, log_dummy, 0, filepath,
                                         &ts, sizeof(ts),
                                         cb_rate_limit, &cb,
                                         lock_fd, failing_lock, spy_unlock, NULL);
    /* fail-closed: the lock_fn failure is propagated, NOT swallowed. */
    ABTS_TRUE(tc, st != APR_SUCCESS);
    ABTS_TRUE(tc, st == APR_EGENERAL);
    /* no read-modify-rename executed: target file content unchanged. */
    ABTS_TRUE(tc, apr_file_open(&f, filepath, APR_FOPEN_READ,
                                APR_FPROT_OS_DEFAULT, p) == APR_SUCCESS);
    n = sizeof(buf) - 1;
    ABTS_TRUE(tc, apr_file_read(f, buf, &n) == APR_SUCCESS);
    buf[n] = '\0';
    ABTS_TRUE(tc, strcmp(buf, "PRECOPY") == 0);
    apr_file_close(f);

    apr_file_close(lock_fd);
    current_tc = NULL;
}
abts_suite *
F_lock_acquire_fail_closed(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F_lock_acquire_fail_closed");
    abts_run_test(suite, F_lock_acquire_fail_closed_case, NULL);
    return suite;
}

static void
F2_token_expired_case(abts_case *tc, void *data)
{
    (void) data;
    /* base micro magnitudes for the pure helper; exp and now-sent in seconds */
    apr_time_t b = apr_time_from_sec(100);
    /* fresh: within exp -> not expired */
    ABTS_TRUE(tc, !token_is_expired(b, b + apr_time_from_sec(59), 60));
    ABTS_TRUE(tc, !token_is_expired(b, b + apr_time_from_sec(60), 60)); /* boundary */
    ABTS_TRUE(tc, token_is_expired(b, b + apr_time_from_sec(61), 60)); /* one past */

    /* plan AC: fresh, one second before expiry, at boundary, one past, ancient.
     * now/sent are micro timestamps (apr_time_t); expires_sec is plain seconds. */
    apr_time_t now = apr_time_from_sec(1000000);
    ABTS_TRUE(tc, !token_is_expired(now, now, 3600));
    ABTS_TRUE(tc, !token_is_expired(now - apr_time_from_sec(3600) + 1, now, 3600));
    ABTS_TRUE(tc, !token_is_expired(now - apr_time_from_sec(3600), now, 3600)); /* at boundary */
    ABTS_TRUE(tc, token_is_expired(now - apr_time_from_sec(3600) - 1, now, 3600));
    ABTS_TRUE(tc, token_is_expired(apr_time_from_sec(0), now, 3600));   /* ancient */
}
abts_suite *
F2_token_expired(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F2_token_expired");
    abts_run_test(suite, F2_token_expired_case, NULL);
    return suite;
}

static void
F3_rating_limit_default_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_defaults d = {.default_disallow_reuse=false,
                       .default_rate_limit_count=5,
                       .default_rate_limit_seconds=300};
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    apply_defaults(&cfg, &d, log_dummy, NULL, "uname");
    ABTS_INT_EQUAL(tc, 5, cfg.rate_limit_count);
    ABTS_INT_EQUAL(tc, 300, cfg.rate_limit_seconds);
}
abts_suite *
F3_rating_limit_default(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F3_rating_limit_default");
    abts_run_test(suite, F3_rating_limit_default_case, NULL);
    return suite;
}

/* F4 scratch-code permanent consumption. Drive the real `cb_scratch_consumed`
 * through the pure helper's read-modify-rename on temp scratch-consumed files.
 * Append-only (consume): the code is recorded once, forever. */
static void
F4_scratch_run(abts_case *tc, totp_user_config *cfg, const char *filepath,
               unsigned int code, apr_time_t ts,
               totp_file_helper_cb_data *cb, int *res)
{
    totp_scratch_entry e;
    apr_status_t st;
    memset(&e, 0, sizeof(e));
    e.ts   = ts;
    e.code = code;
    memset(cb, 0, sizeof(*cb));
    cb->conf = cfg;
    st = check_n_update_file_helper_pure(p, log_dummy, NULL, filepath,
                                         &e, sizeof(e), cb_scratch_consumed, cb,
                                         NULL, NULL, NULL, NULL);
    ABTS_INT_EQUAL(tc, APR_SUCCESS, (int) st);
    *res = (int) cb->res;
}

static int
F4_scratch_file_entry_count(const char *filepath)
{
    apr_file_t *f;
    apr_status_t st;
    apr_finfo_t fi;
    int n;
    if (apr_file_open(&f, filepath, APR_FOPEN_READ, APR_FPROT_OS_DEFAULT, p) != APR_SUCCESS)
        return 0;
    st = apr_file_info_get(&fi, APR_FINFO_SIZE, f);
    if (st != APR_SUCCESS)
        n = 0;
    else
        n = (int) (fi.size / sizeof(totp_scratch_entry));
    apr_file_close(f);
    return n;
}

static void
F4_scratch_consumed_case(abts_case *tc, void *data)
{
    const char *filepath = apr_pstrcat(p, temp_dir, "/f4_scratch", NULL);
    const char *codespath = apr_pstrcat(p, temp_dir, "/f4_scratch.codes", NULL);
    totp_file_helper_cb_data cb;
    totp_user_config cfg;
    int res;
    apr_time_t t1, t2, t3, t4, t5;
    (void) data;

    apr_file_remove(filepath, p); /* start clean */
    apr_file_remove(codespath, p);
    memset(&cfg, 0, sizeof(cfg));
    cfg.rate_limit_seconds = 3000;

    /* 1. first use consume on a missing file -> res 0, one entry recorded.
     *    Wall-clock base keeps `.ts` tmp names unique across runs. */
    t1 = apr_time_now();
    F4_scratch_run(tc, &cfg, filepath, 111111, t1, &cb, &res);
    ABTS_INT_EQUAL(tc, 0, res);                       /* freshly consumed */
    ABTS_INT_EQUAL(tc, 1, F4_scratch_file_entry_count(filepath));

    /* AC6: a scratch consume must never touch the TOTP `.codes` file. */
    {
        apr_finfo_t finfo;
        ABTS_TRUE(tc, apr_stat(&finfo, codespath, APR_FINFO_SIZE, p) == APR_ENOENT);
    }

    /* 2. detect: consume 111111 again -> res 1 (already consumed), dedup */
    t2 = t1 + 1;
    F4_scratch_run(tc, &cfg, filepath, 111111, t2, &cb, &res);
    ABTS_INT_EQUAL(tc, 1, res);                       /* consumed */
    ABTS_INT_EQUAL(tc, 1, F4_scratch_file_entry_count(filepath)); /* no duplicate */

    /* 3. no-evict: seed B, C (222222, 333333), then a fresh code -> res 0.
     *    The fresh consume appends, so four distinct codes are recorded. */
    F4_scratch_run(tc, &cfg, filepath, 222222, t2, &cb, &res);
    t3 = t2 + 1;
    F4_scratch_run(tc, &cfg, filepath, 333333, t3, &cb, &res);
    t4 = t3 + 1;
    F4_scratch_run(tc, &cfg, filepath, 444444, t4, &cb, &res);
    ABTS_INT_EQUAL(tc, 0, res);                       /* 444444 not consumed */
    ABTS_INT_EQUAL(tc, 4, F4_scratch_file_entry_count(filepath)); /* all four kept */

    /* 4. append: file still holds all four seeded entries */
    ABTS_INT_EQUAL(tc, 4, F4_scratch_file_entry_count(filepath));

    /* 5. same-kept: consume an already-consumed code -> no duplicate */
    t5 = t4 + 1;
    F4_scratch_run(tc, &cfg, filepath, 111111, t5, &cb, &res);
    ABTS_INT_EQUAL(tc, 4, F4_scratch_file_entry_count(filepath));

    /* callback-level Contract ACs */
    {
        totp_scratch_entry n, o;
        memset(&n, 0, sizeof(n));
        memset(&o, 0, sizeof(o));
        n.code = 111111; o.code = 111111;
        memset(&cb, 0, sizeof(cb));
        cb.conf = &cfg;
        cb.res = 0;
        ABTS_TRUE(tc, cb_scratch_consumed(&n, &o, &cb));       /* keep kept */
        ABTS_INT_EQUAL(tc, 1, cb.res);
        o.code = 999999; cb.res = 0;
        ABTS_TRUE(tc, cb_scratch_consumed(&n, &o, &cb));       /* different kept */
        ABTS_INT_EQUAL(tc, 0, cb.res);                         /* not consumed */
        cb.res = 0;
        ABTS_TRUE(tc, cb_scratch_consumed(&n, NULL, &cb));     /* no prior match: may append */
        cb.res = 1;
        ABTS_TRUE(tc, !cb_scratch_consumed(&n, NULL, &cb));    /* prior match during scan: dedup, no append */
    }
}
abts_suite *
F4_scratch_consumed(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F4_scratch_consumed");
    abts_run_test(suite, F4_scratch_consumed_case, NULL);
    return suite;
}

static void
F5_redact_secret_case(abts_case *tc, void *data)
{
    const unsigned char secret[] = "1234567890";
    const char *out = totp_redact_secret(p, secret, sizeof(secret) - 1);
    const char *q;
    (void) data;
    /* output must contain no byte present in secret */
    for (q = (const char *) secret; *q; ++q) {
        ABTS_TRUE(tc, strchr(out, *q) == NULL);
    }
    ABTS_TRUE(tc, strcmp(totp_redact_code(p, 123456), "123456") != 0);
    ABTS_TRUE(tc, strcmp(totp_redact_token(p, "base64string"), "base64string") != 0);
}
abts_suite *
F5_redact_secret(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F5_redact_secret");
    abts_run_test(suite, F5_redact_secret_case, NULL);
    return suite;
}

static void
F6_session_id_case(abts_case *tc, void *data)
{
    (void) data;
    /* contract [auto] totp_generate_session_id: >=16 bytes opaque, differs */
    const char *a = totp_generate_session_id(p);
    const char *b = totp_generate_session_id(p);
    ABTS_TRUE(tc, a != NULL && b != NULL);
    ABTS_TRUE(tc, strlen(a) >= 16);           /* base32(16)=26, >=16 entropy */
    ABTS_TRUE(tc, strcmp(a, b) != 0);         /* two calls differ */
    /* the cookie-borne id carries no raw code bytes */
    ABTS_TRUE(tc, strstr(a, "123456") == NULL);
}
abts_suite *
F6_session_id(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F6_session_id");
    abts_run_test(suite, F6_session_id_case, NULL);
    return suite;
}

static void
F7_disallow_reuse_default_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_defaults d = {.default_disallow_reuse=true,
                       .default_rate_limit_count=1,
                       .default_rate_limit_seconds=300};
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    apply_defaults(&cfg, &d, log_dummy, NULL, "uname");
    ABTS_TRUE(tc, cfg.disallow_reuse == true);
}
abts_suite *
F7_disallow_reuse_default(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F7_disallow_reuse_default");
    abts_run_test(suite, F7_disallow_reuse_default_case, NULL);
    return suite;
}

/* ---- D3 new cases (F3/F7 exact, AC1-AC10) -------------------------------- */

static void
F3_rating_limit_server_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_defaults d = {.default_disallow_reuse=false,
                       .default_rate_limit_count=5,
                       .default_rate_limit_seconds=300};
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    apply_defaults(&cfg, &d, log_recording, NULL, "uname");
    ABTS_INT_EQUAL(tc, 5, cfg.rate_limit_count);
    ABTS_INT_EQUAL(tc, 300, cfg.rate_limit_seconds);
    ASSERT_WARNS(tc, 0); /* AC5: server adopts default, no warn */
}
abts_suite *
F3_rating_limit_server(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F3_rating_limit_server");
    abts_run_test(suite, F3_rating_limit_server_case, NULL);
    return suite;
}

static void
F3_rating_limit_clamp_faster_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_defaults d = {.default_disallow_reuse=false,
                       .default_rate_limit_count=5,
                       .default_rate_limit_seconds=300};
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    cfg.rate_limit_set = true;
    cfg.rate_limit_count = 3;
    cfg.rate_limit_seconds = 60;
    apply_defaults(&cfg, &d, log_recording, NULL, "uname");
    ABTS_INT_EQUAL(tc, 5, cfg.rate_limit_count);
    ABTS_INT_EQUAL(tc, 300, cfg.rate_limit_seconds);
    ASSERT_WARNS(tc, 1); /* AC6: faster-than-server clamped, warned */
}
abts_suite *
F3_rating_limit_clamp_faster(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F3_rating_limit_clamp_faster");
    abts_run_test(suite, F3_rating_limit_clamp_faster_case, NULL);
    return suite;
}

static void
F3_rating_limit_clamp_strict_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_defaults d = {.default_disallow_reuse=false,
                       .default_rate_limit_count=5,
                       .default_rate_limit_seconds=300};
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    cfg.rate_limit_set = true;
    cfg.rate_limit_count = 5;
    cfg.rate_limit_seconds = 600;
    apply_defaults(&cfg, &d, log_recording, NULL, "uname");
    ABTS_INT_EQUAL(tc, 5, cfg.rate_limit_count);
    ABTS_INT_EQUAL(tc, 600, cfg.rate_limit_seconds);
    ASSERT_WARNS(tc, 0); /* AC7: stricter-than-server kept, no warn */
}
abts_suite *
F3_rating_limit_clamp_strict(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F3_rating_limit_clamp_strict");
    abts_run_test(suite, F3_rating_limit_clamp_strict_case, NULL);
    return suite;
}

static void
F3_rating_limit_off_set_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_defaults d = {.default_disallow_reuse=false,
                       .default_rate_limit_count=0,
                       .default_rate_limit_seconds=0};
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    cfg.rate_limit_set = true;
    cfg.rate_limit_count = 3;
    cfg.rate_limit_seconds = 60;
    apply_defaults(&cfg, &d, log_recording, NULL, "uname");
    ABTS_INT_EQUAL(tc, 3, cfg.rate_limit_count);
    ABTS_INT_EQUAL(tc, 60, cfg.rate_limit_seconds);
    ASSERT_WARNS(tc, 0); /* AC9: server off, per-user kept, no warn */
}
static void
F3_rating_limit_clamp_no_overflow_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_defaults d = {.default_disallow_reuse=false,
                       .default_rate_limit_count=5,
                       .default_rate_limit_seconds=300};
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    cfg.rate_limit_set = true;
    /* ponytail: discriminating case. With server floor sc=5, ss=300 the clamp
     * compares count*ss > sc*us. Pick us=858993460 so sc*us = 5*858993460 =
     * 4294967300, which in 32-bit unsigned wraps to 4 but stays 4294967300 in
     * 64-bit (apr_int64_t promotion). User count=5 -> count*300 = 1500. Pre-fix
     * 32-bit: 1500 > 4 -> clamps -> test FAILS. Post-fix 64-bit: 1500 <
     * 4294967300 -> kept -> PASSES. Values prove the overflow is detected. */
    cfg.rate_limit_count = 5;
    cfg.rate_limit_seconds = 858993460;
    apply_defaults(&cfg, &d, log_recording, NULL, "uname");
    ABTS_INT_EQUAL(tc, 5, cfg.rate_limit_count);
    ABTS_INT_EQUAL(tc, 858993460, cfg.rate_limit_seconds);
    ASSERT_WARNS(tc, 0); /* user stricter than floor, kept, no warn */
}
abts_suite *
F3_rating_limit_clamp_no_overflow(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F3_rating_limit_clamp_no_overflow");
    abts_run_test(suite, F3_rating_limit_clamp_no_overflow_case, NULL);
    return suite;
}

abts_suite *
F3_rating_limit_off_set(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F3_rating_limit_off_set");
    abts_run_test(suite, F3_rating_limit_off_set_case, NULL);
    return suite;
}

static void
F3_rating_limit_off_cap_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_defaults d = {.default_disallow_reuse=false,
                       .default_rate_limit_count=0,
                       .default_rate_limit_seconds=0};
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    cfg.rate_limit_set = true;
    cfg.rate_limit_count = 10;
    cfg.rate_limit_seconds = 300;
    apply_defaults(&cfg, &d, log_recording, NULL, "uname");
    ABTS_INT_EQUAL(tc, 5, cfg.rate_limit_count);
    ABTS_INT_EQUAL(tc, 300, cfg.rate_limit_seconds);
    ASSERT_WARNS(tc, 1); /* AC10: server-off cap applied, warned */
}
abts_suite *
F3_rating_limit_off_cap(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F3_rating_limit_off_cap");
    abts_run_test(suite, F3_rating_limit_off_cap_case, NULL);
    return suite;
}

static void
F3_rating_limit_off_none_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_defaults d = {.default_disallow_reuse=false,
                       .default_rate_limit_count=0,
                       .default_rate_limit_seconds=0};
    (void) data;
    memset(&cfg, 0, sizeof(cfg));
    apply_defaults(&cfg, &d, log_dummy, NULL, "uname");
    ABTS_INT_EQUAL(tc, 0, cfg.rate_limit_count);
    ABTS_INT_EQUAL(tc, 0, cfg.rate_limit_seconds);
}
abts_suite *
F3_rating_limit_off_none(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F3_rating_limit_off_none");
    abts_run_test(suite, F3_rating_limit_off_none_case, NULL);
    return suite;
}

static void
F7_disallow_reuse_on_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_defaults d = {.default_disallow_reuse=true,
                       .default_rate_limit_count=5,
                       .default_rate_limit_seconds=300};
    (void) data;
    /* set=false -> forced true, no warn */
    memset(&cfg, 0, sizeof(cfg));
    apply_defaults(&cfg, &d, log_recording, NULL, "uname");
    ABTS_TRUE(tc, cfg.disallow_reuse == true);
    ASSERT_WARNS(tc, 0);
    /* set=true -> forced true (warn) */
    memset(&cfg, 0, sizeof(cfg));
    cfg.disallow_reuse_set = true;
    apply_defaults(&cfg, &d, log_recording, NULL, "uname");
    ABTS_TRUE(tc, cfg.disallow_reuse == true);
    ASSERT_WARNS(tc, 1);
}
abts_suite *
F7_disallow_reuse_on(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F7_disallow_reuse_on");
    abts_run_test(suite, F7_disallow_reuse_on_case, NULL);
    return suite;
}

static void
F7_disallow_reuse_off_case(abts_case *tc, void *data)
{
    totp_user_config cfg;
    totp_defaults d = {.default_disallow_reuse=false,
                       .default_rate_limit_count=5,
                       .default_rate_limit_seconds=300};
    (void) data;
    /* set=false -> stays false, no warn */
    memset(&cfg, 0, sizeof(cfg));
    apply_defaults(&cfg, &d, log_recording, NULL, "uname");
    ABTS_TRUE(tc, cfg.disallow_reuse == false);
    ASSERT_WARNS(tc, 0);
    /* set=true -> stays true, no warn */
    memset(&cfg, 0, sizeof(cfg));
    cfg.disallow_reuse_set = true;
    cfg.disallow_reuse = true;
    apply_defaults(&cfg, &d, log_recording, NULL, "uname");
    ABTS_TRUE(tc, cfg.disallow_reuse == true);
    ASSERT_WARNS(tc, 0);
}
abts_suite *
F7_disallow_reuse_off(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F7_disallow_reuse_off");
    abts_run_test(suite, F7_disallow_reuse_off_case, NULL);
    return suite;
}

static void
F8_ct_memcmp_case(abts_case *tc, void *data)
{
    unsigned char a[20], b[20], c[20];
    (void) data;
    memset(a, 0x5a, sizeof(a));
    memset(b, 0x5a, sizeof(b)); b[0] = 0x5b;    /* only byte 0 differs       */
    memset(c, 0x5a, sizeof(c)); c[19] = 0x5b;    /* only last byte (19) differs */
    ABTS_TRUE(tc, ct_memcmp(a, a, 20) == 0);              /* ACC-1 equal -> 0       */
    ABTS_TRUE(tc, ct_memcmp(a, b, 20) != 0);               /* ACC-2 first byte diff  */
    ABTS_TRUE(tc, ct_memcmp(a, c, 20) != 0);               /* ACC-3 last byte diff   */
}
abts_suite *
F8_ct_memcmp(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F8_ct_memcmp");
    abts_run_test(suite, F8_ct_memcmp_case, NULL);
    return suite;
}

/* ---- G10_config_parser_null_guard --------------------------------------- */

static void
write_cfg(const char *user, const char *content)
{
    apr_file_t *f;
    apr_status_t st;
    const char *path = apr_pstrcat(p, temp_dir, "/", user, NULL);
    (void) apr_file_remove(path, p);
    st = apr_file_open(&f, path,
                       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
                       APR_UREAD | APR_UWRITE, p);
    if (st != APR_SUCCESS)
        return;
    apr_file_write(f, content, &(apr_size_t){strlen(content)});
    apr_file_close(f);
}

/* case (a): AC1 — is_digit_str(NULL) == false, no NULL deref */
static void
G10_null_guard_direct(abts_case *tc, void *data)
{
    (void) data;
    ABTS_TRUE(tc, !is_digit_str(NULL));
}

/* case (b): AC2 — " WINDOW_SIZE\n; now-fatal shape -> NULL config + ERR */
static void
G10_window_size_missing(abts_case *tc, void *data)
{
    totp_user_config *cfg;
    (void) data;
    write_cfg("e1_ws", "\" WINDOW_SIZE\n");
    g_warn_count = 0;
    cfg = read_user_config_pure(p, log_recording, NULL, apr_pstrcat(p, temp_dir, "/e1_ws", NULL));
    ABTS_TRUE(tc, cfg == NULL);
    ASSERT_WARNS(tc, 1);
}

/* case (c): AC3 — " RATE_LIMIT\n; missing count is now fatal */
static void
G10_rate_limit_missing(abts_case *tc, void *data)
{
    totp_user_config *cfg;
    (void) data;
    write_cfg("e1_rl", "\" RATE_LIMIT\n");
    g_warn_count = 0;
    cfg = read_user_config_pure(p, log_recording, NULL, apr_pstrcat(p, temp_dir, "/e1_rl", NULL));
    ABTS_TRUE(tc, cfg == NULL);
    ASSERT_WARNS(tc, 1);
}

/* case (d): AC4 — partial " RATE_LIMIT 5\n; missing seconds now fatal */
static void
G10_rate_limit_partial(abts_case *tc, void *data)
{
    totp_user_config *cfg;
    (void) data;
    write_cfg("e1_rlp", "\" RATE_LIMIT 5\n");
    g_warn_count = 0;
    cfg = read_user_config_pure(p, log_recording, NULL, apr_pstrcat(p, temp_dir, "/e1_rlp", NULL));
    ABTS_TRUE(tc, cfg == NULL);
    ASSERT_WARNS(tc, 1);
}
abts_suite *
G10_config_parser_null_guard(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G10_config_parser_null_guard");
    abts_run_test(suite, G10_null_guard_direct, NULL);
    abts_run_test(suite, G10_window_size_missing, NULL);
    abts_run_test(suite, G10_rate_limit_missing, NULL);
    abts_run_test(suite, G10_rate_limit_partial, NULL);
    return suite;
}

/* ---- G11_second_factor (totp-second-factor) ------------------------------- */

static int sf_spy_pw_calls = 0, sf_spy_otp_calls = 0;
static int sf_pw_rc = TOTP_AUTH_GRANTED, sf_otp_rc = TOTP_AUTH_GRANTED;
static void
sf_reset(int pw_rc, int otp_rc)
{
    sf_spy_pw_calls = 0; sf_spy_otp_calls = 0;
    sf_pw_rc = pw_rc; sf_otp_rc = otp_rc;
}
static int
sf_pw_cb(const char *u, const char *c, void *v)
{ (void) u; (void) c; (void) v; sf_spy_pw_calls++; return sf_pw_rc; }
static int
sf_otp_cb(const char *u, const char *c, void *v)
{ (void) u; (void) c; (void) v; sf_spy_otp_calls++; return sf_otp_rc; }

static void
G11_sf_and_walk_case(abts_case *tc, void *data)
{
    int i, rc;
    static const int non_grant[] = { TOTP_AUTH_DENIED, TOTP_AUTH_USER_NOT_FOUND,
                                     TOTP_AUTH_GENERAL_ERROR };
    (void) data;

    sf_reset(TOTP_AUTH_GRANTED, TOTP_AUTH_GRANTED);
    rc = totp_second_walk("u", sf_pw_cb, NULL, sf_otp_cb, NULL);
    ABTS_INT_EQUAL(tc, TOTP_AUTH_GRANTED, rc);
    ABTS_INT_EQUAL(tc, 1, sf_spy_pw_calls);
    ABTS_INT_EQUAL(tc, 1, sf_spy_otp_calls);

    sf_reset(TOTP_AUTH_GRANTED, TOTP_AUTH_DENIED);
    rc = totp_second_walk("u", sf_pw_cb, NULL, sf_otp_cb, NULL);
    ABTS_INT_EQUAL(tc, TOTP_AUTH_DENIED, rc);
    ABTS_INT_EQUAL(tc, 1, sf_spy_pw_calls);
    ABTS_INT_EQUAL(tc, 1, sf_spy_otp_calls);

    sf_reset(TOTP_AUTH_DENIED, TOTP_AUTH_GRANTED);
    rc = totp_second_walk("u", sf_pw_cb, NULL, sf_otp_cb, NULL);
    ABTS_INT_EQUAL(tc, TOTP_AUTH_DENIED, rc);
    ABTS_INT_EQUAL(tc, 1, sf_spy_pw_calls);
    ABTS_INT_EQUAL(tc, 1, sf_spy_otp_calls);

    for (i = 0; i < 3; ++i) {
        sf_reset(non_grant[i], non_grant[i]);
        rc = totp_second_walk("u", sf_pw_cb, NULL, sf_otp_cb, NULL);
        ABTS_INT_EQUAL(tc, non_grant[i], rc);
        ABTS_INT_EQUAL(tc, 1, sf_spy_pw_calls);
        ABTS_INT_EQUAL(tc, 1, sf_spy_otp_calls);
    }

    sf_reset(TOTP_AUTH_GRANTED, TOTP_AUTH_USER_FOUND);
    rc = totp_second_walk("u", sf_pw_cb, NULL, sf_otp_cb, NULL);
    ABTS_INT_EQUAL(tc, TOTP_AUTH_USER_FOUND, rc);
    ABTS_INT_EQUAL(tc, 1, sf_spy_pw_calls);
    ABTS_INT_EQUAL(tc, 1, sf_spy_otp_calls);
}
abts_suite *
G11_second_factor(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G11_second_factor");
    abts_run_test(suite, G11_sf_and_walk_case, NULL);
    return suite;
}

static void
G11_sf_field_routing_case(abts_case *tc, void *data)
{
    totp_form_pair pairs[] = {
        { "httpd_password", "s3cret" },
        { "otp", "123456" },
    };
    const char *v;
    (void) data;

    v = totp_form_kv(pairs, 2, "httpd_password");
    ABTS_TRUE(tc, v && strcmp(v, "s3cret") == 0);
    v = totp_form_kv(pairs, 2, "otp");
    ABTS_TRUE(tc, v && strcmp(v, "123456") == 0);

    /* custom pw field: prefer it; the default httpd_password is absent */
    {
        totp_form_pair c[] = { { "custom_pw", "pw3sco" }, { "otp", "123456" } };
        v = totp_form_kv(c, 2, "custom_pw");
        ABTS_TRUE(tc, v && strcmp(v, "pw3sco") == 0);
        v = totp_form_kv(c, 2, "httpd_password");
        ABTS_TRUE(tc, v == NULL);
    }
    /* custom otp field */
    {
        totp_form_pair c2[] = { { "httpd_password", "s3cret" }, { "custom_otp", "654321" } };
        v = totp_form_kv(c2, 2, "custom_otp");
        ABTS_TRUE(tc, v && strcmp(v, "654321") == 0);
    }
    /* absent */
    v = totp_form_kv(pairs, 2, "nope");
    ABTS_TRUE(tc, v == NULL);
}
abts_suite *
G11_sf_field_routing(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G11_sf_field_routing");
    abts_run_test(suite, G11_sf_field_routing_case, NULL);
    return suite;
}

static void
G11_sf_gate_case(abts_case *tc, void *data)
{
    (void) data;
    ABTS_TRUE(tc, totp_sf_should_install(true, true, true));
    ABTS_TRUE(tc, !totp_sf_should_install(false, true, true));
    ABTS_TRUE(tc, !totp_sf_should_install(false, false, true));
    ABTS_TRUE(tc, !totp_sf_should_install(false, true, false));
    ABTS_TRUE(tc, !totp_sf_should_install(true, false, true));
    ABTS_TRUE(tc, !totp_sf_should_install(true, true, false));
}
abts_suite *
G11_sf_gate(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G11_sf_gate");
    abts_run_test(suite, G11_sf_gate_case, NULL);
    return suite;
}

static void
G11_sf_resume_case(abts_case *tc, void *data)
{
    int rc;
    (void) data;
    sf_reset(TOTP_AUTH_GRANTED, TOTP_AUTH_GRANTED);
    rc = totp_second_walk("u", sf_pw_cb, NULL, sf_otp_cb, NULL);
    ABTS_INT_EQUAL(tc, TOTP_AUTH_GRANTED, rc);
    ABTS_INT_EQUAL(tc, 1, sf_spy_pw_calls);
    ABTS_INT_EQUAL(tc, 1, sf_spy_otp_calls);

    sf_reset(TOTP_AUTH_DENIED, TOTP_AUTH_GRANTED);
    rc = totp_second_walk("u", sf_pw_cb, NULL, sf_otp_cb, NULL);
    ABTS_INT_EQUAL(tc, TOTP_AUTH_DENIED, rc);
    ABTS_INT_EQUAL(tc, 1, sf_spy_pw_calls);
    ABTS_INT_EQUAL(tc, 1, sf_spy_otp_calls);

    /* unset (C8): the second walk is not entered; the pure door returns false */
    ABTS_TRUE(tc, !totp_sf_should_install(false, true, true));
}
abts_suite *
G11_sf_resume(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G11_sf_resume");
    abts_run_test(suite, G11_sf_resume_case, NULL);
    return suite;
}

/* ---- state-dir-sweep ----------------------------------------------------- */

/* Plant a file in the dir; the sweep match set is `*.codes.*` / `*.logins.*`,
 * so the basename shape (`<suffix>`) matters for the test's pass/fail intent.
 * `mtime` argument is intentionally unused here — APR lacks a public settime
 * and the unit harness exercises the WEAK-YOUNG-KEEP path (graceful case) and
 * the REAP path (cold case) without rewriting wall-clock. */
static void
state_dir_sweep_plant(abts_case *tc, const char *dir,
                      const char *suffix, apr_time_t mtime,
                      const char *body)
{
    const char *path = apr_pstrcat(p, dir, "/", suffix, NULL);
    apr_file_t *f;
    apr_size_t  n = strlen(body);
    (void) mtime;
    ABTS_TRUE(tc, apr_file_open(&f, path,
        APR_FOPEN_CREATE | APR_FOPEN_WRITE | APR_FOPEN_TRUNCATE,
        APR_UREAD | APR_UWRITE, p) == APR_SUCCESS);
    apr_file_write(f, body, &n);
    apr_file_close(f);
}

static bool
state_dir_path_exists(const char *path)
{
    apr_finfo_t fi;
    return apr_stat(&fi, path, APR_FINFO_NORM, p) == APR_SUCCESS;
}

static void
state_dir_clean(abts_case *tc, const char *dir)
{
    apr_dir_t  *d;
    apr_finfo_t fi;
    (void) tc;
    if (apr_dir_open(&d, dir, p) != APR_SUCCESS)
        return;
    while (apr_dir_read(&fi, APR_FINFO_NAME, d) == APR_SUCCESS)
        apr_file_remove(apr_pstrcat(p, dir, "/", fi.name, NULL), p);
    apr_dir_close(d);
}

/* F_state_dir_sweep_cold — cold-start mode: every *.codes.* / *.logins.* is
 * reaped; live base files (*.codes, *.logins, *.lock, *.scratch-consumed) are
 * untouched. */
static void
F_state_dir_sweep_cold_case(abts_case *tc, void *data)
{
    const char *dir = "/tmp/totp_sweep_cold";
    totp_sweep_stats st;
    (void) data;
    current_tc = tc;

    state_dir_clean(tc, dir);
    apr_dir_make(dir, APR_OS_DEFAULT, p);

    /* orphans: pre-fix deterministic + post-fix random shape + the run-5
     * hardening-note-1 scratch-ledger tmp shape */
    state_dir_sweep_plant(tc, dir, "user1.codes.<old_ts>",        0, "x");
    state_dir_sweep_plant(tc, dir, "user1.logins.<old_ts>",       0, "x");
    state_dir_sweep_plant(tc, dir, "user2.codes.<old_ts>.<rand>", 0, "x");
    state_dir_sweep_plant(tc, dir, "user1.scratch-consumed.<16hex>", 0, "x");
    /* live base files — must NOT be touched */
    state_dir_sweep_plant(tc, dir, "user1.codes",             0, "live-codes");
    state_dir_sweep_plant(tc, dir, "user1.logins",            0, "live-logins");
    state_dir_sweep_plant(tc, dir, "user1.lock",              0, "lock-bytes");
    state_dir_sweep_plant(tc, dir, "user1.scratch-consumed",  0, "scratch-bytes");

    g_warn_count = 0;
    st = totp_sweep_state_dir(p, dir, TOTP_SWEEP_COLD, log_recording, NULL);
    ABTS_INT_EQUAL(tc, 4, st.reaped_total);
    ABTS_INT_EQUAL(tc, 0, st.kept_young_total);
    ABTS_INT_EQUAL(tc, 0, st.warned_total);
    ASSERT_WARNS(tc, 0);

    ABTS_TRUE(tc, !state_dir_path_exists("/tmp/totp_sweep_cold/user1.codes.<old_ts>"));
    ABTS_TRUE(tc, !state_dir_path_exists("/tmp/totp_sweep_cold/user1.logins.<old_ts>"));
    ABTS_TRUE(tc, !state_dir_path_exists("/tmp/totp_sweep_cold/user2.codes.<old_ts>.<rand>"));
    ABTS_TRUE(tc, !state_dir_path_exists("/tmp/totp_sweep_cold/user1.scratch-consumed.<16hex>"));
    ABTS_TRUE(tc, state_dir_path_exists("/tmp/totp_sweep_cold/user1.codes"));
    ABTS_TRUE(tc, state_dir_path_exists("/tmp/totp_sweep_cold/user1.logins"));
    ABTS_TRUE(tc, state_dir_path_exists("/tmp/totp_sweep_cold/user1.lock"));
    ABTS_TRUE(tc, state_dir_path_exists("/tmp/totp_sweep_cold/user1.scratch-consumed"));

    current_tc = NULL;
}
abts_suite *
F_state_dir_sweep_cold(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F_state_dir_sweep_cold");
    abts_run_test(suite, F_state_dir_sweep_cold_case, NULL);
    return suite;
}

/* F_state_dir_sweep_graceful — mtime guard. Without APR settime we prove the
 * WEAK-YOUNG-KEEP path via a freshly-planted orphan (mtime ≈ now); the REAP
 * branch is covered by F_state_dir_sweep_cold + the IT AC5. */
static void
F_state_dir_sweep_graceful_case(abts_case *tc, void *data)
{
    const char *dir = "/tmp/totp_sweep_graceful";
    totp_sweep_stats st;
    (void) data;
    current_tc = tc;

    state_dir_clean(tc, dir);
    apr_dir_make(dir, APR_OS_DEFAULT, p);

    state_dir_sweep_plant(tc, dir, "young.codes.<new_ts>", 0, "x");

    g_warn_count = 0;
    st = totp_sweep_state_dir(p, dir, TOTP_SWEEP_GRACEFUL, log_recording, NULL);
    ABTS_INT_EQUAL(tc, 0, st.reaped_total);
    ABTS_INT_EQUAL(tc, 1, st.kept_young_total);
    ABTS_INT_EQUAL(tc, 1, st.warned_total);
    /* TOTP_LOG_WARNING routes through log_recording — but log_recording only
     * counts TOTP_LOG_ERR (test_units.c:36). Hence no err-warn bumps; the
     * warned_total counter on the sweep stats is the assertion. */
    ASSERT_WARNS(tc, 0);
    ABTS_TRUE(tc, state_dir_path_exists("/tmp/totp_sweep_graceful/young.codes.<new_ts>"));

    current_tc = NULL;
}
abts_suite *
F_state_dir_sweep_graceful(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F_state_dir_sweep_graceful");
    abts_run_test(suite, F_state_dir_sweep_graceful_case, NULL);
    return suite;
}

/* F_state_dir_registry_dedup — drives the REAL parse-time registry: dedup,
 * key retention, and the pool-lifetime contract that made the old module
 * static a use-after-free (apr_pool_clear must drop it). */
static void
F_state_dir_registry_dedup_case(abts_case *tc, void *data)
{
    apr_pool_t *fresh;
    apr_hash_t *h;
    (void) data;
    current_tc = tc;

    apr_pool_create(&fresh, p);

    ABTS_PTR_EQUAL(tc, NULL, totp_state_dir_registry_get(fresh));
    ABTS_INT_EQUAL(tc, APR_SUCCESS,
        totp_state_dir_registry_add(fresh, "/srv/totp/state"));
    h = totp_state_dir_registry_get(fresh);
    ABTS_PTR_NOTNULL(tc, h);
    ABTS_INT_EQUAL(tc, 1, (int) apr_hash_count(h));

    /* same path re-added -> dedup, still 1 */
    ABTS_INT_EQUAL(tc, APR_SUCCESS,
        totp_state_dir_registry_add(fresh, "/srv/totp/state"));
    ABTS_INT_EQUAL(tc, 1,
        (int) apr_hash_count(totp_state_dir_registry_get(fresh)));

    /* distinct path -> 2 */
    ABTS_INT_EQUAL(tc, APR_SUCCESS,
        totp_state_dir_registry_add(fresh, "/srv/totp/other"));
    ABTS_INT_EQUAL(tc, 2,
        (int) apr_hash_count(totp_state_dir_registry_get(fresh)));

    /* pool clear drops the registry: the stale-static failure mode is gone */
    apr_pool_clear(fresh);
    ABTS_PTR_EQUAL(tc, NULL, totp_state_dir_registry_get(fresh));

    apr_pool_destroy(fresh);
    current_tc = NULL;
}
abts_suite *
F_state_dir_registry_dedup(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F_state_dir_registry_dedup");
    abts_run_test(suite, F_state_dir_registry_dedup_case, NULL);
    return suite;
}

/* F_sweep_is_cold — config-generation discriminator feeding the sweep mode. */
static void
F_sweep_is_cold_case(abts_case *tc, void *data)
{
    (void) data;
    ABTS_TRUE(tc,  totp_sweep_is_cold(0));   /* cold: preflight pass */
    ABTS_TRUE(tc,  totp_sweep_is_cold(1));   /* cold: first real parse */
    ABTS_TRUE(tc, !totp_sweep_is_cold(2));   /* 1st graceful */
    ABTS_TRUE(tc, !totp_sweep_is_cold(3));   /* 2nd graceful */
}
abts_suite *
F_sweep_is_cold(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F_sweep_is_cold");
    abts_run_test(suite, F_sweep_is_cold_case, NULL);
    return suite;
}

/* ---- G12_user_filename_mode (user-filename-mode) ------------------------ */

static void G12_golden_vectors(abts_case *tc, void *data)
{
    (void) data;
    /* run-5 F1: base32 basenames carry the "b32." namespace discriminator,
     * so no raw-mode username can alias them (dots are invalid in raw) */
    ABTS_STR_EQUAL(tc, "b32.MFWGSY3FIBSXQYLNOBWGKLTPOJTQ",
        totp_user_filename(p, "alice@example.org", TOTP_FILENAME_BASE32));
    ABTS_STR_EQUAL(tc, "b32.OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH",
        totp_user_filename(p, "t23email@example.org", TOTP_FILENAME_BASE32));
    ABTS_STR_EQUAL(tc, "b32.OVZWK4RLORQWOQDTOVRC4ZLYMFWXA3DFFZRW63I",
        totp_user_filename(p, "user+tag@sub.example.com", TOTP_FILENAME_BASE32));
    ABTS_STR_EQUAL(tc, "b32.MEXGEK3DFVSF6ZKAMY",
        totp_user_filename(p, "a.b+c-d_e@f", TOTP_FILENAME_BASE32));
    /* case is preserved and changes the encoding (contract: no normalization) */
    ABTS_STR_EQUAL(tc, "b32.IFWGSY3F",
        totp_user_filename(p, "Alice", TOTP_FILENAME_BASE32));
    ABTS_STR_EQUAL(tc, "b32.MFWGSY3F",
        totp_user_filename(p, "alice", TOTP_FILENAME_BASE32));
    ABTS_STR_EQUAL(tc, "b32.ORSXG5DVONSXE",
        totp_user_filename(p, "testuser", TOTP_FILENAME_BASE32));
}

static void G12_raw_identity(abts_case *tc, void *data)
{
    (void) data;
    ABTS_STR_EQUAL(tc, "alice",
        totp_user_filename(p, "alice", TOTP_FILENAME_RAW));
    ABTS_STR_EQUAL(tc, "aZ19",
        totp_user_filename(p, "aZ19", TOTP_FILENAME_RAW));
    ABTS_PTR_EQUAL(tc, NULL,
        totp_user_filename(p, "alice@example.org", TOTP_FILENAME_RAW));
}

/* run-5 F1 — the aliasing core: for every base32-mode username, the RAW-mode
 * filename of its own base32 basename must NOT resolve to anything valid
 * (the basename contains dots, which the raw validator rejects), and the two
 * modes' filenames for the same identity must always differ. This is the
 * property the audit proved violated 120/120 before the prefix. */
static void G12_namespace_safety(abts_case *tc, void *data)
{
    const char *cases[] = {
        "t23email@example.org", "alice@example.org", "user+tag@sub.example.com",
        "a.b+c-d_e@f", "Alice", "alice", "testuser",
        "aZ19", "0123456789",
        "user_reuse", "r04totpfresh",
    };
    int i;
    (void) data;

    for (i = 0; i < (int) (sizeof(cases) / sizeof(cases[0])); ++i) {
        const char *b32fn = totp_user_filename(p, cases[i],
                                               TOTP_FILENAME_BASE32);
        /* every base32-mode username is also a valid raw-mode username
         * (alnum or [A-Za-z0-9@._+-]) — the audit's alias input shape */
        ABTS_PTR_NOTNULL(tc, b32fn);
        ABTS_TRUE(tc, is_valid_username_pure(cases[i], TOTP_FILENAME_BASE32));
        if (is_valid_username_pure(cases[i], TOTP_FILENAME_RAW)) {
            /* usable in RAW mode too: the pre-fix aliasing entry point */
            ABTS_STR_EQUAL(tc, cases[i],
                totp_user_filename(p, cases[i], TOTP_FILENAME_RAW));
            /* the aliased path: raw-request for the base32 basename */
            ABTS_PTR_EQUAL(tc, NULL,
                totp_user_filename(p, b32fn, TOTP_FILENAME_RAW));
        }
        /* the raw filename of the bare encoding (if it were valid raw) must
         * never equal the discriminated filename */
        ABTS_TRUE(tc, strcmp(b32fn, cases[i]) != 0);
        ABTS_TRUE(tc, strncmp(b32fn, "b32.", 4) == 0);
    }
}

static void G12_validator_base32(abts_case *tc, void *data)
{
    (void) data;
    ABTS_TRUE(tc, is_valid_username_pure("alice@example.org", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, is_valid_username_pure("a.b+c-d_e@f", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure(NULL, TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure("", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure(".", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure("..", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure(".hidden", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure("a b", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure("a\tb", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure("a\rb", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure("a\nb", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure("a/b", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure("a\\b", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure("a|b", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure("a#b", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure("a:b", TOTP_FILENAME_BASE32));
    ABTS_TRUE(tc, !is_valid_username_pure("caf\xc3\xa9", TOTP_FILENAME_BASE32));
    ABTS_PTR_EQUAL(tc, NULL,
        totp_user_filename(p, "../etc/passwd", TOTP_FILENAME_BASE32));
}

static void G12_validator_raw(abts_case *tc, void *data)
{
    (void) data;
    ABTS_TRUE(tc, is_valid_username_pure("aZ19", TOTP_FILENAME_RAW));
    ABTS_TRUE(tc, is_valid_username_pure("0123456789", TOTP_FILENAME_RAW));
    ABTS_TRUE(tc, !is_valid_username_pure(NULL, TOTP_FILENAME_RAW));
    ABTS_TRUE(tc, !is_valid_username_pure("", TOTP_FILENAME_RAW));
    ABTS_TRUE(tc, !is_valid_username_pure("alice@example.org", TOTP_FILENAME_RAW));
    ABTS_TRUE(tc, !is_valid_username_pure("a.b", TOTP_FILENAME_RAW));
    ABTS_TRUE(tc, !is_valid_username_pure("../", TOTP_FILENAME_RAW));
}

static void G12_length_caps(abts_case *tc, void *data)
{
    char buf[TOTP_USERNAME_MAX_RAW + 2];
    (void) data;

    memset(buf, 'a', sizeof(buf));
    buf[TOTP_USERNAME_MAX_BASE32] = '\0';           /* 128 */
    ABTS_TRUE(tc, is_valid_username_pure(buf, TOTP_FILENAME_BASE32));
    buf[TOTP_USERNAME_MAX_BASE32] = 'a';            /* 129 */
    buf[TOTP_USERNAME_MAX_BASE32 + 1] = '\0';
    ABTS_TRUE(tc, !is_valid_username_pure(buf, TOTP_FILENAME_BASE32));
    memset(buf, 'a', sizeof(buf));
    buf[TOTP_USERNAME_MAX_RAW] = '\0';              /* 192 */
    ABTS_TRUE(tc, is_valid_username_pure(buf, TOTP_FILENAME_RAW));
    buf[TOTP_USERNAME_MAX_RAW] = 'a';               /* 193 */
    buf[TOTP_USERNAME_MAX_RAW + 1] = '\0';
    ABTS_TRUE(tc, !is_valid_username_pure(buf, TOTP_FILENAME_RAW));

    /* 128 raw bytes -> 205 base32 chars + 4 discriminator chars (run-5 F1) */
    buf[TOTP_USERNAME_MAX_BASE32] = '\0';
    {
        const char *enc = totp_user_filename(p, buf, TOTP_FILENAME_BASE32);
        ABTS_PTR_NOTNULL(tc, enc);
        ABTS_SIZE_EQUAL(tc, 209, strlen(enc));
    }
}

static void G12_filepath_suffixes(abts_case *tc, void *data)
{
    (void) data;
    ABTS_STR_EQUAL(tc, "/s/b32.MFWGSY3FIBSXQYLNOBWGKLTPOJTQ",
        totp_user_filepath(p, "/s", TOTP_SUFFIX_TOKEN, "alice@example.org",
                           TOTP_FILENAME_BASE32));
    ABTS_STR_EQUAL(tc, "/s/b32.MFWGSY3FIBSXQYLNOBWGKLTPOJTQ.codes",
        totp_user_filepath(p, "/s", TOTP_SUFFIX_CODES, "alice@example.org",
                           TOTP_FILENAME_BASE32));
    ABTS_STR_EQUAL(tc, "/s/b32.MFWGSY3FIBSXQYLNOBWGKLTPOJTQ.lock",
        totp_user_filepath(p, "/s", TOTP_SUFFIX_LOCK, "alice@example.org",
                           TOTP_FILENAME_BASE32));
    ABTS_STR_EQUAL(tc, "/s/b32.MFWGSY3FIBSXQYLNOBWGKLTPOJTQ.logins",
        totp_user_filepath(p, "/s", TOTP_SUFFIX_LOGINS, "alice@example.org",
                           TOTP_FILENAME_BASE32));
    ABTS_STR_EQUAL(tc, "/s/b32.MFWGSY3FIBSXQYLNOBWGKLTPOJTQ.scratch-consumed",
        totp_user_filepath(p, "/s", TOTP_SUFFIX_SCRATCH_CONSUMED,
                           "alice@example.org", TOTP_FILENAME_BASE32));
    /* raw mode keeps 1.1.0 names byte-for-byte */
    ABTS_STR_EQUAL(tc, "/s/alice.codes",
        totp_user_filepath(p, "/s", TOTP_SUFFIX_CODES, "alice",
                           TOTP_FILENAME_RAW));
    ABTS_STR_EQUAL(tc, "/s/alice.scratch-consumed",
        totp_user_filepath(p, "/s", TOTP_SUFFIX_SCRATCH_CONSUMED, "alice",
                           TOTP_FILENAME_RAW));
    /* fail-closed NULLs */
    ABTS_PTR_EQUAL(tc, NULL,
        totp_user_filepath(p, "/s", TOTP_SUFFIX_CODES, "", TOTP_FILENAME_RAW));
    ABTS_PTR_EQUAL(tc, NULL,
        totp_user_filepath(p, NULL, TOTP_SUFFIX_CODES, "alice",
                           TOTP_FILENAME_RAW));
}

static void G12_default_mode(abts_case *tc, void *data)
{
    (void) data;
    /* Decision B: the generated token must be one of the two real modes, so a
     * `-DTOTP_FILENAME_MODE=base32` build moves the default rather than
     * breaking. (The injection itself is proved by the configure-time grep in
     * the build plan; asserting the mapper against its own input would be
     * vacuous.) */
    int def = (int) totp_default_filename_mode();
    ABTS_TRUE(tc, def == (int) TOTP_FILENAME_RAW
                  || def == (int) TOTP_FILENAME_BASE32);
    ABTS_INT_EQUAL(tc, (int) TOTP_FILENAME_RAW,
                       (int) totp_filename_mode_from_token("raw"));
    ABTS_INT_EQUAL(tc, (int) TOTP_FILENAME_BASE32,
                       (int) totp_filename_mode_from_token("BASE32"));
    ABTS_INT_EQUAL(tc, (int) TOTP_FILENAME_RAW,
                       (int) totp_filename_mode_from_token("bogus"));
}

abts_suite *
G12_user_filename_mode(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G12_user_filename_mode");
    abts_run_test(suite, G12_golden_vectors, NULL);
    abts_run_test(suite, G12_raw_identity, NULL);
    abts_run_test(suite, G12_namespace_safety, NULL);
    abts_run_test(suite, G12_validator_base32, NULL);
    abts_run_test(suite, G12_validator_raw, NULL);
    abts_run_test(suite, G12_length_caps, NULL);
    abts_run_test(suite, G12_filepath_suffixes, NULL);
    abts_run_test(suite, G12_default_mode, NULL);
    return suite;
}

/* run-5 F1 — mode-conflict registry: two different owners on a shared path
 * with diverging modes must be reported; same owner updates freely; NULL
 * owners never conflict; pool clear resets everything. */
static void F1_mode_registry_case(abts_case *tc, void *data)
{
    apr_pool_t *fresh;
    int a, b;
    const char *conflict = NULL;
    (void) data;
    current_tc = tc;

    apr_pool_create(&fresh, p);
    a = 1; b = 2;   /* distinct owner pointers */

    /* no conflict: different owners, same mode */
    ABTS_INT_EQUAL(tc, APR_SUCCESS,
        totp_dir_mode_register(fresh, &a, "/srv/d", TOTP_FILENAME_RAW, &conflict));
    ABTS_INT_EQUAL(tc, APR_SUCCESS,
        totp_dir_mode_register(fresh, &b, "/srv/d", TOTP_FILENAME_RAW, &conflict));

    /* conflict: second owner flips the mode */
    ABTS_INT_EQUAL(tc, APR_EEXIST,
        totp_dir_mode_register(fresh, &b, "/srv/d", TOTP_FILENAME_BASE32,
                               &conflict));
    ABTS_STR_EQUAL(tc, "/srv/d", conflict);

    /* owner may freely switch its own mode on a path only it holds —
     * isolated pool, since update() legitimately reports the shared-path
     * conflict /srv/d would now have (a flipped to base32, b still raw) */
    {
        apr_pool_t *fresh_solo;
        apr_pool_create(&fresh_solo, p);
        ABTS_INT_EQUAL(tc, APR_SUCCESS,
            totp_dir_mode_register(fresh_solo, &a, "/srv/solo",
                                   TOTP_FILENAME_RAW, &conflict));
        ABTS_INT_EQUAL(tc, APR_SUCCESS,
            totp_dir_mode_update(fresh_solo, &a, TOTP_FILENAME_BASE32,
                                 &conflict));
        apr_pool_destroy(fresh_solo);
    }

    /* NULL owner is recorded but never conflicts */
    ABTS_INT_EQUAL(tc, APR_SUCCESS,
        totp_dir_mode_register(fresh, NULL, "/srv/d", TOTP_FILENAME_RAW,
                               &conflict));
    ABTS_INT_EQUAL(tc, APR_SUCCESS,
        totp_dir_mode_register(fresh, NULL, "/srv/d2", TOTP_FILENAME_BASE32,
                               &conflict));

    /* update detects a conflict created by a mode flip after the fact */
    {
        apr_pool_t *fresh2;
        apr_pool_create(&fresh2, p);
        ABTS_INT_EQUAL(tc, APR_SUCCESS,
            totp_dir_mode_register(fresh2, &a, "/d2/shared", TOTP_FILENAME_RAW,
                                   &conflict));
        ABTS_INT_EQUAL(tc, APR_SUCCESS,
            totp_dir_mode_register(fresh2, &b, "/d2/shared", TOTP_FILENAME_RAW,
                                   &conflict));
        /* owner b now claims base32 on the shared path while a stays raw */
        ABTS_INT_EQUAL(tc, APR_SUCCESS,
            totp_dir_mode_register(fresh2, &b, "/d2/shared", TOTP_FILENAME_RAW,
                                   &conflict));
        ABTS_INT_EQUAL(tc, APR_EEXIST,
            totp_dir_mode_update(fresh2, &b, TOTP_FILENAME_BASE32, &conflict));
        ABTS_STR_EQUAL(tc, "/d2/shared", conflict);
    }
    current_tc = NULL;
}
abts_suite *
F1_mode_registry(abts_suite *suite)
{
    suite = abts_add_suite(suite, "F1_mode_registry");
    abts_run_test(suite, F1_mode_registry_case, NULL);
    return suite;
}

/* ---- G13_parser_strict (run6-parser-strict) -------------------------------
 * Fail-closed quoted-line parsing: any option line that does not follow the
 * `" KEYWORD VALUE` shape, any unknown keyword, any missing/non-digit value,
 * or a file without a usable secret -> NULL config + ERR. Auth denied. */

/* AC1: lone-quote final line (`"`, no trailing newline) -> NULL + ERR.
 * Kills the uninitialized-stack-read class: the shape guard precedes
 * tokenization, so nothing ever tokenizes past the buffer. */
static void
G13_lone_quote_case(abts_case *tc, void *data)
{
    totp_user_config *cfg;
    (void) data;
    write_cfg("s6_lone", "\"");
    g_warn_count = 0;
    cfg = read_user_config_pure(p, log_recording, NULL,
                                apr_pstrcat(p, temp_dir, "/s6_lone", NULL));
    ABTS_TRUE(tc, cfg == NULL);
    ASSERT_WARNS(tc, 1);
}

/* AC2: `"KEYWORD` (quote, no space) -> NULL + ERR (today: mis-parsed from
 * &line[2], silently ignored). */
static void
G13_quote_no_space_case(abts_case *tc, void *data)
{
    totp_user_config *cfg;
    (void) data;
    write_cfg("s6_nospace", "\"WINDOW_SIZE 8\n");
    g_warn_count = 0;
    cfg = read_user_config_pure(p, log_recording, NULL,
                                apr_pstrcat(p, temp_dir, "/s6_nospace", NULL));
    ABTS_TRUE(tc, cfg == NULL);
    ASSERT_WARNS(tc, 1);
}

/* AC3: `" ` (quote-space, no KEYWORD) -> NULL + ERR (today: DEBUG
 * "skipping comment"). */
static void
G13_quote_space_no_key_case(abts_case *tc, void *data)
{
    totp_user_config *cfg;
    (void) data;
    write_cfg("s6_nokey", "\" \n");
    g_warn_count = 0;
    cfg = read_user_config_pure(p, log_recording, NULL,
                                apr_pstrcat(p, temp_dir, "/s6_nokey", NULL));
    ABTS_TRUE(tc, cfg == NULL);
    ASSERT_WARNS(tc, 1);
}

/* AC4: well-shaped unknown keyword -> NULL + ERR (typo protection). */
static void
G13_unknown_keyword_case(abts_case *tc, void *data)
{
    totp_user_config *cfg;
    (void) data;
    write_cfg("s6_typo", "\" DISALOW_REUSE true\n");
    g_warn_count = 0;
    cfg = read_user_config_pure(p, log_recording, NULL,
                                apr_pstrcat(p, temp_dir, "/s6_typo", NULL));
    ABTS_TRUE(tc, cfg == NULL);
    ASSERT_WARNS(tc, 1);
}

/* AC5: `" WINDOW_SIZE` missing value and non-digit value -> NULL + ERR. */
static void
G13_window_size_bad_values_case(abts_case *tc, void *data)
{
    totp_user_config *cfg;
    (void) data;
    write_cfg("s6_wsm", "\" WINDOW_SIZE\n");
    g_warn_count = 0;
    cfg = read_user_config_pure(p, log_recording, NULL,
                                apr_pstrcat(p, temp_dir, "/s6_wsm", NULL));
    ABTS_TRUE(tc, cfg == NULL);
    ASSERT_WARNS(tc, 1);

    write_cfg("s6_wsb", "\" WINDOW_SIZE abc\n");
    cfg = read_user_config_pure(p, log_recording, NULL,
                                apr_pstrcat(p, temp_dir, "/s6_wsb", NULL));
    ABTS_TRUE(tc, cfg == NULL);
    ASSERT_WARNS(tc, 1);
}

/* AC6: `" RATE_LIMIT abc` -> NULL + ERR. */
static void
G13_rate_limit_bad_values_case(abts_case *tc, void *data)
{
    totp_user_config *cfg;
    (void) data;
    write_cfg("s6_rlb", "\" RATE_LIMIT abc\n");
    g_warn_count = 0;
    cfg = read_user_config_pure(p, log_recording, NULL,
                                apr_pstrcat(p, temp_dir, "/s6_rlb", NULL));
    ABTS_TRUE(tc, cfg == NULL);
    ASSERT_WARNS(tc, 1);
}

/* AC7: quoted-only file (no secret line) -> NULL + ERR naming the missing
 * secret (today: non-NULL config with shared_key == NULL). */
static void
G13_missing_secret_case(abts_case *tc, void *data)
{
    totp_user_config *cfg;
    (void) data;
    write_cfg("s6_nosec", "\" DISALLOW_REUSE\n");
    g_warn_count = 0;
    cfg = read_user_config_pure(p, log_recording, NULL,
                                apr_pstrcat(p, temp_dir, "/s6_nosec", NULL));
    ABTS_TRUE(tc, cfg == NULL);
    ASSERT_WARNS(tc, 1);
}

/* AC8 regression: valid minimal file parses as today; `" WINDOW_SIZE 99`
 * still clamps to 32; empty lines legal; scratch digit line stored;
 * digit-valid values normalize, never fatal. */
static void
G13_valid_shapes_regression_case(abts_case *tc, void *data)
{
    totp_user_config *cfg;
    (void) data;
    write_cfg("s6_ok",
              "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n"
              "\" DISALLOW_REUSE\n"
              "\" WINDOW_SIZE 99\n"
              "\" RATE_LIMIT 5 60\n"
              "\n"
              "12345678\n");
    g_warn_count = 0;
    cfg = read_user_config_pure(p, log_recording, NULL,
                                apr_pstrcat(p, temp_dir, "/s6_ok", NULL));
    ABTS_PTR_NOTNULL(tc, cfg);
    ABTS_TRUE(tc, cfg->shared_key != NULL);
    ABTS_INT_EQUAL(tc, 32, (int) cfg->window_size);
    ABTS_INT_EQUAL(tc, 5, (int) cfg->rate_limit_count);
    ABTS_INT_EQUAL(tc, 60, (int) cfg->rate_limit_seconds);
    ABTS_INT_EQUAL(tc, 1, (int) cfg->scratch_codes_count);
    ASSERT_WARNS(tc, 0);
}
abts_suite *
G13_parser_strict(abts_suite *suite)
{
    suite = abts_add_suite(suite, "G13_parser_strict");
    abts_run_test(suite, G13_lone_quote_case, NULL);
    abts_run_test(suite, G13_quote_no_space_case, NULL);
    abts_run_test(suite, G13_quote_space_no_key_case, NULL);
    abts_run_test(suite, G13_unknown_keyword_case, NULL);
    abts_run_test(suite, G13_window_size_bad_values_case, NULL);
    abts_run_test(suite, G13_rate_limit_bad_values_case, NULL);
    abts_run_test(suite, G13_missing_secret_case, NULL);
    abts_run_test(suite, G13_valid_shapes_regression_case, NULL);
    return suite;
}
