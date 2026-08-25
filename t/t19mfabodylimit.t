# T19 — F-R3-1 MFA body-cache cap (criterion AC8, [human]).
# Requires a privileged env via the IT helper
# (`./t/scripts/it-run.py './t/TEST ./t/t19mfabodylimit.t'`).
# /protected/mfa/bodylimit sets TOTPAuthFormSize 256. The module side-caches the
# POST body and rejects a body over the cap with 413 (APR_ENOSPC ->
# ap_map_http_request_error -> HTTP_REQUEST_ENTITY_TOO_LARGE).
# Subtests:
#   1. valid POST under the cap -> 200
#   2. oversized POST (~363 B) -> 413
#   3. body one byte under the cap (255) -> NOT 413 (allowed)
#   4. body exactly at the cap (256) -> NOT 413 (strict `>`)

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 4;

# build a fresh body of exactly $total bytes. Every POST uses a fresh TOTP
# code so each body is a first use in the shared window.
sub m_body {
    my ($total) = @_;
    my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));
    my $base = 'httpd_username=mfa'
             . '&httpd_password=correct-password'
             . "&otp=$code";
    # pad target is the TOTAL body, so subtract the base AND the `&pad=` glue.
    my $pad = $total - length($base) - length('&pad=');
    die "target $total < base " . length($base) if $pad < 0;
    return $base . '&pad=' . ('x' x $pad);
}

# 1. comfortably under the cap -> 200
my $ok = POST '/protected/mfa/bodylimit/',
    content => m_body(200),
    content_type => 'application/x-www-form-urlencoded';
ok $ok->code == 200, "valid POST under cap -> 2xx";

# 2. oversized -> 413
my $big = POST '/protected/mfa/bodylimit/',
    content => m_body(363),
    content_type => 'application/x-www-form-urlencoded';
ok $big->code == 413, "oversized POST (~363 B) -> 413";

# 3. one byte under the cap -> not 413
my $under = POST '/protected/mfa/bodylimit/',
    content => m_body(255),
    content_type => 'application/x-www-form-urlencoded';
ok $under->code != 413, "body one byte under cap (255) -> not 413";

# 4. at the cap boundary -> not 413 (strict `>`)
my $at = POST '/protected/mfa/bodylimit/',
    content => m_body(256),
    content_type => 'application/x-www-form-urlencoded';
ok $at->code != 413, "body at cap boundary (256) -> not 413";
