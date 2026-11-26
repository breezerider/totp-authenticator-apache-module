# D6/T09 — session cookie replay after the socache move (IT helper).
# Same server cookie replay -> 2xx (loaded from the server-side socache).
# Requires extra.conf to carry TOTPAuthSessionCache shmcb (it does) and the
# socache_shmcb_module loaded (httpd.conf). Needs the live module DSO, so this
# runs via the IT helper; it is env-separated and never referenced by the unit
# suite.

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 4;

# 1) valid session cookie replayed on same server -> 2xx (socache-served)
# Dedicated `t09fresh` user: `t05validcookie.t` runs earlier in the same
# 30-second window against the shared `t05cookiefresh` user, consuming its TOTP
# code (TOTPAuthDisallowReuseDefault On). This test needs a fresh code to mint a
# session cookie, so it uses its own user.
my $code = sprintf('%06d', TOTP::code(undef, int(time() / 30)));
Apache::TestRequest::user_agent(reset => 1, cookie_jar => {});
my $ua    = Apache::TestRequest::user_agent();
my $first = GET '/protected/',
    username => 't09fresh',
    password => $code;
ok $first->code == 200, "first Basic auth with valid TOTP -> 200";

# cookie must carry only the opaque session id, never the raw 6-digit code
my $ck = $first->header('Set-Cookie') || '';
ok $ck =~ /totp=/, "session cookie set after socache install";
ok $ck !~ /\Q$code\E/, "cookie body contains no raw code ($code)";

$ua->default_header('Authorization' => '');
my $second = GET '/protected/';
ok $second->code == 200, "replay same-server cookie (socache-loaded) -> 2xx";
