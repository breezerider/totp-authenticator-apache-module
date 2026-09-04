# T11 — AC7/AC8: RATE_LIMIT 1 300 on a dedicated `t11ratelimitrace` user. Strict
# `res < rate_limit_count` -> first attempt passes (prior=0<1), the other 49
# each see prior >= 1 and are denied -> exactly 1x200 / 49x401. The burst uses
# a VALID TOTP code so the passing request is a genuine 2xx (a random code can
# never 200, so it could never split 1/49). The dedicated per-test user keeps
# the window free of earlier-suite consumption. The concurrent burst producing
# exactly 49 non-2xx out of 50 already asserts the lock serializes cleanly; the
# follow-up verifies no lock leaks (a leaked lock would deadlock these).
use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 2;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));
my $out = `ab -n 50 -c 20 -A t11ratelimitrace:$code http://127.0.0.1:18080/protected/ 2>&1`;
ok($out =~ /Non-2xx responses:\s+49\s*/ && $out =~ /Complete requests:\s+50\s*/,
   'ratelimit 50x20 valid code: strictly 1 pass / 49 denied');

# Follow-up: no deadlock after the burst. Every request completes promptly
# with a real auth outcome (rate-limit 401 after the window's single pass, or
# a 2xx) — a leaked lock would hang, not return a bounded status.
my $all_bounded = 1;
for (1 .. 50) {
    my $c = GET '/protected/', username => 't11ratelimitrace', password => $code;
    $all_bounded = 0 unless $c->is_success || $c->code == 401;
}
ok $all_bounded, 'follow-up requests all complete under rate-limit lock (no deadlock)';
