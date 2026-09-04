# T22 — tmp-collision-fix IT reproducer: 20 concurrent clients all send
# the SAME valid TOTP code against a dedicated DISALLOW_REUSE-off user
# (`t22reuseoffconcur`). The pre-fix deterministic tmp-name EEXIST under
# concurrent same-code requests surfaced as a spurious `password Mismatch`
# / 401 (49 of 50); with random tmp names every concurrent caller reaches
# the per-user .lock and the read-modify-rename, so every request gets the
# fresh-code 200 -> `Complete requests: 50` + no `Non-2xx responses: [1-9]`
# line (ApacheBench 2.3 OMITS the `Non-2xx responses:` line entirely when
# all responses are 2xx). Runs under both prefork AND worker/event MPMs
# (plan Decision 1). Follow-up: 50 sequential same-code GETs all return
# promptly (no deadlock from a leaked lock on the new lock-acquire
# fail-closed path).
use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 2;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));
my $url = 'http://127.0.0.1:18080/protected/reuseoffconcur/';
my $cmd = "ab -n 50 -c 20 -A t22reuseoffconcur:$code $url";
my $out = `$cmd 2>&1`;

# ApacheBench OMITS the "Non-2xx responses:" line entirely when all
# responses are 2xx (verified against ab 2.3). The fix landed: with
# random tmp names + the per-user lock, every concurrent same-code
# caller reaches the read-modify-rename and the helper returns the
# single valid-code success -> every request gets 200. So we assert
# 50 complete AND no non-2xx line (which can either be absent or
# explicitly "0").
ok($out =~ /Complete requests:\s+50\s*/ && $out !~ /Non-2xx responses:\s+[1-9]/,
   't22reuseoffconcur 50x20 same code: all 50x200 (random tmp names + lock)');

# Follow-up: every request must return promptly (200 for the fresh
# window code; 401 if the window rolled — both bounded). A leaked lock
# would deadlock any of these, so each must complete with a bounded,
# valid auth response (no hang -> no leaked lock).
my $all_bounded = 1;
for (1 .. 50) {
    my $c = GET '/protected/reuseoffconcur/', username => 't22reuseoffconcur', password => $code;
    $all_bounded = 0 unless $c->is_success || $c->code == 401;
}
ok $all_bounded, 'follow-up requests all complete under lock (no deadlock)';
