# T08 — rate limit (contract "login attempts are rate-limited"). Dedicated
# `ratelimit` user carries RATE_LIMIT 1 300 (1 login per 300s). Hammering the
# same valid TOTP code in one window lets the first in, then the login file
# counts prior attempts and the next is denied with 401.
use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 3;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

my $r1 = GET '/protected/', username => 'ratelimit', password => $code;
ok $r1->code == 200, 'first login within rate limit accepted';

# second login within the window
my $r2 = GET '/protected/', username => 'ratelimit', password => $code;
ok $r2->code == 200, 'second login within limit still accepted';

# third within the same 300s window: RATE_LIMIT 1 300 has been exceeded
my $r3 = GET '/protected/', username => 'ratelimit', password => $code;
ok $r3->code == 401, 'third login exceeds rate limit -> 401';
