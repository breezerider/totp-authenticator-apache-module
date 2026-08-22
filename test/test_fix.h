/* Test-owned fix-seam helpers shared by test_units.c and stubs.c.
 * Each is implemented in test/stubs.c behind `#if !defined(TOTP_HAS_Fn_FIX)`;
 * the corresponding audit-fix feature defines TOTP_HAS_Fn_FIX, removing the
 * stub and keeping the suite honest. prototype declarations are stable so the
 * tests (test_units.c) never change when a fix lands. */
#ifndef TOTP_TEST_FIX_H
#define TOTP_TEST_FIX_H

#include "totp_core.h"

bool            token_is_expired(apr_time_t sent, apr_time_t now, apr_time_t exp);
void            apply_defaults(totp_user_config *cfg, bool srv_disallow_reuse,
                               unsigned int srv_rate_limit_count,
                               unsigned int srv_rate_limit_seconds,
                               totp_log_fn log, void *log_ctx);
bool            cb_check_scratch_consumed(unsigned int code,
                                          const unsigned int *consumed,
                                          unsigned int n);
char           *totp_redact_secret(apr_pool_t *p, const char *secret);
const char     *session_stored_value(apr_pool_t *p, const char *raw);
int             ct_memcmp(const char *a, const char *b, size_t n);

#endif /* TOTP_TEST_FIX_H */
