/* Standalone smoke for totp_core (criterion 2: compiles with apr only, no httpd).
 * Asserts a known to_totp_timestamp mapping.
 */
#include "totp_core.h"
#include <assert.h>
#include <stdio.h>

int main(void)
{
    /* 30000000 us = 30 s => one complete 30-second interval. */
    assert(to_totp_timestamp(30000000) == 1);
    assert(to_totp_timestamp(0) == 0);
    assert(to_totp_timestamp(89999999) == 2);
    printf("static_A_totp_smoke: OK\n");
    return 0;
}
