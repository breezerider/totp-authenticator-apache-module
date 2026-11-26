# T05 — valid session cookie -> 200 without Basic header (green, current behavior).
# The TOTP authentication path stores a session cookie on a successful Basic
# auth; a subsequent request presenting just that cookie should pass.

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 2;

my $code = sprintf('%06d', TOTP::code(undef, int(time() / 30)));

# Dedicated `t05cookiefresh` fixture: the suite runs serially inside ONE 30-second
# TOTP window sharing test/integration/state/. Under server-wide TOTPAuthDisallowReuseDefault On, a
# `testuser` already consumed by an earlier test would be replay-rejected and
# no session cookie would be issued. A dedicated user keeps "first Basic with
# a fresh code sets a cookie" honest.
# obtain a session cookie via a successful Basic login
Apache::TestRequest::user_agent( reset => 1, cookie_jar => {} );
my $ua    = Apache::TestRequest::user_agent();
my $first = GET '/protected/',
    username => 't05cookiefresh',
    password => $code;
ok $first->code == 200, "first Basic auth with valid TOTP -> 200";

# keep the SAME UA + cookie jar (no reset) so the session cookie persists;
# clear the Authorization header only, then resend without Basic creds
$ua->default_header('Authorization' => '');
my $second = GET '/protected/';
ok $second->code == 200, "valid session cookie (no Basic) -> 2xx";
