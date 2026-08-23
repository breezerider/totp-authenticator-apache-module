# R02 — F2: session cookie replayed after `expires` -> 401 (green).
use strict;
use warnings FATAL => 'all';
use Apache::TestRequest; use File::Basename qw(dirname); use lib dirname(__FILE__).'/lib';
use TOTP; use Test::More; plan tests => 2;

my $code = sprintf '%06d', TOTP::code(undef, int(time()/30));
Apache::TestRequest::user_agent( reset => 1, cookie_jar => {} );
my $ua    = Apache::TestRequest::user_agent();
my $first = GET '/protected/', username => 'testuser', password => $code;
ok $first->code == 200, 'valid Basic auth sets a session cookie';

$ua->default_header('Authorization' => '');
sleep 361;                       # TOTPExpires is 360 in extra.conf
my $second = GET '/protected/';
ok $second->code == 401, 'replayed session cookie after expiry rejected';
