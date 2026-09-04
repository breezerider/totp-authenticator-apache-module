# T08 — rate limit (contract "login attempts are rate-limited"). Dedicated
# `t08ratelimit` user carries RATE_LIMIT 1 300 (1 login per 300s). Spec
# (FILEFORMAT.md): "at most n logins within each m second interval" → n=1
# means the first login passes, the second within the same 300s window is
# denied. Pre-D1 code used `res <= count` (off-by-one, granted n+1=2); D1
# fixes the bound to `res < count`, so this test asserts the spec-correct
# 1 pass / 2nd 401, not the old 2 pass / 3rd 401.
use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 2;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

my $r1 = GET '/protected/', username => 't08ratelimit', password => $code;
ok $r1->code == 200, 'first login within rate limit accepted';

# second login within the same 300s window: RATE_LIMIT 1 300 means at most
# 1 login per window, so the second is denied with 401.
my $r2 = GET '/protected/', username => 't08ratelimit', password => $code;
ok $r2->code == 401, 'second login within window exceeds rate limit -> 401';
