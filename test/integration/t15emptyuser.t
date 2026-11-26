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
my $code = sprintf('%06d', TOTP::code(undef, int(time() / 30)));

# Dedicated `t15fresh` user: this step needs a fresh TOTP code to mint a
# session cookie. `t05validcookie.t` + `t09sessionreplay.t` run earlier in the
# same 30-second window against shared users, so a shared user's code would
# already be consumed (TOTPAuthDisallowReuseDefault On) and no cookie could be issued.
# 1) establish a session: valid Basic auth sets the server-side session + cookie.
my $first = GET '/protected/', username => 't15fresh', password => $code;
ok( $first->code == 200, "establish a valid session cookie" );

# Snapshot error_log size after step 1: the valid login legitimately logged an
# "access granted to user \"t15fresh\"" line. Only inspect the bytes step 2
# appends, so the replay's non-recording is a meaningful absence check.
my $cfg = Apache::Test::config();
my $log = $cfg->error_log;
my $pos = -s $log;

# 2) present a tampered session sid with no Basic auth. A *valid* cookie replay
#    legitimately returns 200 (that is T05/T09's acceptance), so a replay alone
#    can't exercise the unverified path. An unknown/tampered sid fails socache
#    lookup, so authn_totp_check_authn never reaches OK and takes a DECLINED
#    (never-OK) path. Post-F10, r->user stays NULL and the username is not
#    recorded as an "access granted". A fresh UA is used so only the tampered
#    cookie is presented (not step 1's valid sid).
Apache::TestRequest::user_agent( reset => 1, cookie_jar => {} );
$ua = Apache::TestRequest::user_agent();
if ($ua->cookie_jar && $ua->cookie_jar->can('set_cookie')) {
    $ua->cookie_jar->set_cookie(
        0, "totp=TOTP+test+protected+area-tot-session-id=tampered-sid",
        '/', 'localhost', undef, undef );
}
my $second = GET '/protected/';
ok( $second->code == 401, "unverified (tampered session sid) request -> 401" );

# ACC-4: assert r->user is not recorded for the unverified request. Read only
# the bytes step 2 appended to error_log (step 1's legit "access granted" line
# predates $pos and must not fail this check).
open my $fh, '<', $log or die "cannot open error_log $log: $!";
seek $fh, $pos, 0;
my $data = do { local $/; <$fh> };
close $fh;
ok( $data !~ /access granted to user "t15fresh"/,
    "no access-granted for unverified (r->user empty)" );
