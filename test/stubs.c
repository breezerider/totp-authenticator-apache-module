/* Stub implementations of the 8 fix-seam helpers. Each stub is compiled only
 * while `TOTP_HAS_Fn_FIX` is NOT defined (test-owned seam). When the
 * corresponding audit-fix feature lands, it defines its guard (e.g.
 * TOTP_HAS_F1_FIX) and this stub drops out, so the fix's own implementation is
 * exercised and the red suite turns green. */
#include "test_fix.h"

#include <string.h>

#ifndef TOTP_HAS_F2_FIX
bool
token_is_expired(apr_time_t sent, apr_time_t now, apr_time_t exp)
{
    (void) sent; (void) now; (void) exp;
    return false;
}
#endif

#ifndef TOTP_HAS_F3_FIX
void
apply_defaults(totp_user_config *cfg, bool srv_disallow_reuse,
               unsigned int srv_rate_limit_count,
               unsigned int srv_rate_limit_seconds,
               totp_log_fn log, void *log_ctx)
{
    (void) srv_disallow_reuse;
    (void) srv_rate_limit_count;
    (void) srv_rate_limit_seconds;
    (void) log; (void) log_ctx;
    /* no-op: leaves fields as-is (0/rate 0) */
    (void) cfg;
}
#endif

#ifndef TOTP_HAS_F4_FIX
bool
cb_check_scratch_consumed(unsigned int code, const unsigned int *consumed,
                          unsigned int n)
{
    (void) code; (void) consumed; (void) n;
    return false;
}
#endif

#ifndef TOTP_HAS_F5_FIX
char *
totp_redact_secret(apr_pool_t *p, const char *secret)
{
    /* buggy: returns the secret unchanged as a hex string -> leaks */
    const char hex[] = "0123456789abcdef";
    char       *out = apr_palloc(p, 1);
    (void) secret;
    *out = hex[0];
    return out;
}
#endif

#ifndef TOTP_HAS_F6_FIX
const char *
session_stored_value(apr_pool_t *p, const char *raw)
{
    (void) p; (void) raw;
    return "123456";
}
#endif

#ifndef TOTP_HAS_F7_FIX
/* apply_defaults also gate-guarded under F3/F7 via shared definition above;
 * F7 is same seam, defined in F3 block. This marker keeps suite honest. */
#endif

#ifndef TOTP_HAS_F8_FIX
int
ct_memcmp(const char *a, const char *b, size_t n)
{
    return memcmp(a, b, n);
}
#endif
