# T15 — F10: unverified request does not populate r->user (empty).
# Validate a real session first (valid cookie -> server-side sid exists), then
# re-present that sid on a request that fails verification so the module takes
# a DECLINED (never-OK) path. Post-F10, r->user stays NULL and the username is
# not recorded as an "access granted" in error_log.

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 3;
Apache::TestRequest::user_agent( reset => 1, cookie_jar => {} );
my $ua   = Apache::TestRequest::user_agent();
my $code = TOTP::code(undef, int(time() / 30));

# 1) establish a session: valid Basic auth sets the server-side session + cookie.
my $first = GET '/protected/', username => 'cookiefresh', password => $code;
ok( $first->code == 200, "establish a valid session cookie" );

# Snapshot error_log size after step 1: the valid login legitimately logged an
# "access granted to user \"cookiefresh\"" line. Only inspect the bytes step 2
# appends, so the replay's non-recording is a meaningful absence check.
my $cfg = Apache::Test::config();
my $log = $cfg->error_log;
my $pos = -s $log;

# 2) re-present the cookie with no Basic auth inside the same TOTP window.
#    Under TOTPAuthDisallowReuse On the 2nd verification of the same code fails,
#    so the module takes a DECLINED path (never OK). Post-F10, r->user stays NULL.
$ua->default_header( 'Authorization' => '' );
my $second = GET '/protected/';
ok( $second->code == 401, "unverified replay (same code) -> 401" );

# ACC-4: assert r->user is not recorded for the unverified request. Read only
# the bytes step 2 appended to error_log (step 1's legit "access granted" line
# predates $pos and must not fail this check).
open my $fh, '<', $log or die "cannot open error_log $log: $!";
seek $fh, $pos, 0;
my $data = do { local $/; <$fh> };
close $fh;
ok( $data !~ /access granted to user "cookiefresh"/,
    "no access-granted for unverified (r->user empty)" );
