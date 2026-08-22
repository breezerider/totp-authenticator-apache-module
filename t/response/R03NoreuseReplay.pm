# R03 — red-TODO (contract F7): same code replayed within the window under the
# user_noreuse fixture (DISALLOW_REUSE) must be 401; today it authenticates 200.
package R03NoreuseReplay;

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/../lib';

use TOTP;
use Test::More ();

local $Test::More::TODO = 'F7: DISALLOW_REUSE must reject same-code replay within window';

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

my $first = GET '/protected/', username => 'user_noreuse', password => $code;
ok $first->code == 200, 'fresh code authenticates (user_noreuse)';

my $second = GET '/protected/', username => 'user_noreuse', password => $code;
ok $second->code == 401, 'replayed same code within window rejected (red today)';
