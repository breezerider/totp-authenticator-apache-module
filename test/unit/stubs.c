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
cb_scratch_consumed(const void *new_entry, const void *old_entry,
                    totp_file_helper_cb_data *data)
{
    (void) new_entry; (void) old_entry; (void) data;
    return false;   /* stub: cannot verify, denies everything -> red */
}
#endif

#ifndef TOTP_HAS_F6_FIX
const char *
totp_generate_session_id(apr_pool_t *pool)
{
    (void) pool;
    return "12345678"; /* not >=16 bytes, no real entropy -> red */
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
