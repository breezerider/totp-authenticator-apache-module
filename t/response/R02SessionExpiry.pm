# R02 — red-TODO (contract F2): a session cookie replayed after `expires`
# should be rejected 401; today the server lacks expiry, so replay across the
# window still 200. Desired red confirmed on a real clock window boundary.
package R02SessionExpiry;

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/../lib';

use TOTP;
use Test::More ();

local $Test::More::TODO = 'F2: session token must carry server-side expiry (replay denied)';

# perform a successful Basic auth which issues a session cookie
my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));
Apache::TestRequest::user_agent( reset => 1, cookie_jar => {} );
my $ua    = Apache::TestRequest::user_agent();
my $first = GET '/protected/', username => 'testuser', password => $code;
ok $first->code == 200, 'valid Basic auth sets a session cookie';

# REPLAY the SAME cookie (no fresh Basic): after the expiry window has passed
# the session must be rejected 401. SAME jar is retained so the cookie persists.
$ua->default_header('Authorization' => '');
my $second = GET '/protected/';
ok $second->code == 401, 'replayed session cookie after expiry rejected (red today)';
