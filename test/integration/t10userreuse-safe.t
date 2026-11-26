# T10 — AC6: `t10userreuse` (no DISALLOW_REUSE) + server default
# TOTPAuthDisallowReuseDefault On forces disallow_reuse server-wide, so replay is
# rejected -> 1x200/49x401 and the concurrent burst produces no 5xx, no
# deadlock, no crash.
use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 1;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));
my $out = `ab -n 50 -c 20 -v 2 -A t10userreuse:$code http://127.0.0.1:18080/protected/ 2>&1`;

ok($out =~ /Non-2xx responses:\s+49\s*/
   && $out !~ /Response code not 2xx \(\s*5\d\d\s*\)/,
   't10userreuse 50x20 same code: server default On rejects replay (49x401), no 5xx');
