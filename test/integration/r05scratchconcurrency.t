# R05 — E2 run-2 F2: consume_scratch_code returns the "newly persisted" semantic
# (res==0), not the I/O status, so N concurrent same-scratch requests under
# TOTPAuthDisallowReuseDefault off yield exactly 1x200 + (N-1)x401 instead of Nx200.

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;

plan tests => 4;

my $code1 = '12345678';   # first-use scratch for fixture user 'r05scratchreuse'
my $code2 = '87654321';   # different unused scratch for the same user
my $url   = 'http://127.0.0.1:18080/protected/reuseoffscratch/';

# 1: 50 concurrent same scratch, 20 at a time -> 1x200 + 49x401, no 5xx.
my $out = `ab -n 50 -c 20 -v 2 -A r05scratchreuse:$code1 $url 2>&1`;
my $non2 = ($out =~ /Non-2xx responses:\s+(\d+)/) ? $1 : '0';
# Complete requests == 50 counts 2xx + 4xx + 5xx, so it binds the burst to 50
# handled responses; -v 2 emits the per-response code lines ab sees, whose
# absence of 5\d\d proves no 5xx occurred (ab lumps 401+500 under Non-2xx).
ok $non2 == 49 && $out =~ /Complete requests:\s+50\s*/,
   "scratch 50x20 same code: 49 non-2xx and all 50 completed (got $non2)";

ok $out !~ /Response code not 2xx \(\s*5\d\d\s*\)/,
   'no 5xx in the 50 concurrent burst (401 only, never a 500/crash)';

# 3. follow-up: same scratch code (now permanently consumed) -> 401.
my $re = GET "$url", username => 'r05scratchreuse', password => $code1;
ok $re->code == 401, 'same scratch code sequential follow-up -> 401';

# 4. different unused scratch code -> 200.
my $other = GET '/protected/reuseoffscratch/',
                username => 'r05scratchreuse', password => $code2;
ok $other->code == 200, 'different unused scratch code -> 200';
