# R02 — F2: session cookie replayed after `expires` -> 401 (green).
# Uses the per-Directory short-expiry override (TOTPAuthExpires 3 in
# extra.conf.in's /protected/shortexpiry) so the wall-clock wait is 4s,
# not 361s. The semantic is unchanged: a cookie older than the Directory's
# expires is rejected with 401.
use strict;
use warnings FATAL => 'all';
use Apache::TestRequest; use File::Basename qw(dirname); use lib dirname(__FILE__).'/lib';
use TOTP; use Test::More; plan tests => 2;

my $code = sprintf '%06d', TOTP::code(undef, int(time()/30));
Apache::TestRequest::user_agent( reset => 1, cookie_jar => {} );
my $ua    = Apache::TestRequest::user_agent();
my $first = GET '/protected/shortexpiry/', username => 'testuser', password => $code;
ok $first->code == 200, 'valid Basic auth sets a session cookie';

$ua->default_header('Authorization' => '');
sleep 4;                            # TOTPAuthExpires is 3 in the shortexpiry Directory
my $second = GET '/protected/shortexpiry/';
ok $second->code == 401, 'replayed session cookie after expiry rejected';
