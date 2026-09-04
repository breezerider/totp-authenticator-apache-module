# T12 — D3 F3 rate-limit default ACs (IT helper). Proves the server-level
# TOTPAuthRateLimitDefault directive on the live path:
#   - default 5 300 throttles a brute-force (1000 attempts -> 401 after the
#     floor is hit);
#   - `TOTPAuthRateLimitDefault 0 0` (opt-out, /protected/ratelimitoff/) leaves
#     the user unthrottled: even after many failed attempts a correct fresh
#     code is still granted.
#
# Users `t12fresh` (default-on) and `t12off` (opt-out) are dedicated per-test:
# brute-forcing a shared user would poison its login count for the other
# tests sharing the same 30-second window.

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;

plan tests => 2;

# default 5 300 (/protected/): brute-force 1000 distinct invalid codes against
# t12fresh -> after the 5/300 floor is hit all are 401. Codes are distinct and
# never equal the live code so none is a replay (DisallowReuse On would otherwise
# mask a disabled floor); only the rate-limit floor can produce the 401s.
my $real = sprintf '%06d', TOTP::code(undef, int(time() / 30));
my %seen;
my $denied = 0;
for (1 .. 1000) {
    my $bad;
    do { $bad = sprintf '%06d', int(rand(1000000)) } until ($bad ne $real && !$seen{$bad}++);
    my $r = GET '/protected/', username => 't12fresh', password => $bad;
    $denied++ if $r->code == 401;
}
ok $denied >= 999, 'brute-force 1000 distinct -> 401 after the 5/300 floor (default-on)';

# opt-out (/protected/ratelimitoff/): TOTPAuthRateLimitDefault 0 0 leaves the
# user unthrottled. Fire 100 distinctly-invalid 6-digit codes (none equal the
# live code, so none consume/replay a valid code), then the correct live code
# must still be granted. Under a 5/300 floor the invalid onslaught would trip
# the rate limit and the correct code would be rejected 401; under opt-out it
# is accepted 200. This isolates rate-limit behavior from disallow-reuse, which
# only rejects a matching code already stored.
for (1 .. 100) {
    my $bad;
    do { $bad = sprintf '%06d', int(rand(1000000)) } until ($bad ne $real);
    my $r = GET '/protected/ratelimitoff/',
        username => 't12off', password => $bad;
    $r->code == 401 or die "opt-out invalid attempt not cleanly 401\n";
}
my $g = GET '/protected/ratelimitoff/', username => 't12off', password => $real;
ok $g->code == 200, 'opt-out (0 0): correct live code granted after 100 attempts (unthrottled)';
