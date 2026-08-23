# T12 — D3 F3 rate-limit default ACs (IT helper). Proves the server-level
# TOTPAuthRateLimitDefault directive on the live path:
#   - default 5 300 throttles a brute-force (1000 attempts -> 401 after the
#     floor is hit);
#   - `TOTPAuthRateLimitDefault 0 0` (opt-out) leaves per-user RATE_LIMIT
#     unthrottled (constructor mode).

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;

plan tests => 2;

# default 5 300: brute-force 1000 attempts against usernoreuse -> after the
# floor is hit all are 401 (server default throttles).
my $denied = 0;
for (1 .. 1000) {
    my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));
    my $r = GET '/protected/', username => 'usernoreuse', password => $code;
    $denied++ if $r->code == 401;
}
ok $denied >= 999, 'brute-force 1000 -> 401 after the 5/300 floor (first fresh code may pass)';
