# R04 — red-TODO (contract F5): the DEBUG_TOTP_AUTH log line must NOT contain
# the shared secret. Today the module logs the secret hex; desired clean.
# Grabbed from the isolated httpd error_log after a debug-level request.
package R04DebugSecret;

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;
use Apache::TestConfig;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/../lib';

use TOTP;
use Test::More ();

local $Test::More::TODO = 'F5: debug log must not leak the shared secret';

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));
GET '/protected/', username => 'testuser', password => $code;
Apache::TestRequest::user_agent( reset => 1 );

my $cfg  = Apache::Test::config();
my $log  = $cfg->error_log;
my $body = do { local (@ARGV, $/) = ($log); my $x = <>; $x };

ok defined($body), 'error_log readable';
ok $body !~ /secret key is/, 'no "secret key is" debug line leaked the secret (red today)';
