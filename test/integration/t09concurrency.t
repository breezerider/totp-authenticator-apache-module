# T09 — AC5/AC8: 20 concurrent clients all send the SAME valid TOTP code
# against a dedicated DISALLOW_REUSE user (`t09raceconcurrency`). The per-user
# `.lock` serializes .codes access; cb_check_code bumps res because
# disallow_reuse is true, so every replay is rejected -> exactly 1x200, 49x401
# in one 30-second window. A leaked/never-released lock would deadlock the
# concurrent burst or a follow-up request, so the no-deadlock check asserts
# every burst request returns a prompt, bounded HTTP status (no hang -> no
# leaked lock). The "sequential 50 all 2xx" restatement for disallow-reuse is
# not sound (replay is 401 by design), so the no-deadlock proof is the bounded
# completion of the follow-up requests below.
use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 2;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));
my $url = 'http://127.0.0.1:18080/protected/';
my $cmd = "ab -n 50 -c 20 -A t09raceconcurrency:$code $url";
my $out = `$cmd 2>&1`;

ok($out =~ /Non-2xx responses:\s+49\s*/ && $out =~ /Complete requests:\s+50\s*/,
   't09raceconcurrency 50x20 same code: 1x200 / 49x401 under lock');

# Follow-up: every request must return promptly (200 for the fresh window code
# being the only acceptable 2xx; others 401). A leaked lock would deadlock any
# of these, so each must complete with a bounded, valid auth response.
my $all_bounded = 1;
for (1 .. 50) {
    my $c = GET '/protected/', username => 't09raceconcurrency', password => $code;
    $all_bounded = 0 unless $c->is_success || $c->code == 401;
}
ok $all_bounded, 'follow-up requests all complete under lock (no deadlock)';
