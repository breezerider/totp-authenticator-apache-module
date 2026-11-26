# T13 — D3 F7 opt-out: `TOTPAuthDisallowReuseDefault off` allows a valid TOTP code to
# be replayed within the window -> second use is 2xx (under the server default
# On it would be 401). Dedicated `t13reuseoff` user + /protected/reuseoff/ Directory
# so no other test's replay state collides in the shared 30s window.
use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';
use TOTP;
use Test::More; plan tests => 2;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

my $first = GET '/protected/reuseoff/', username => 't13reuseoff', password => $code;
ok $first->code == 200, 'first valid code -> 2xx (reuseoff Directory)';

my $second = GET '/protected/reuseoff/', username => 't13reuseoff', password => $code;
ok $second->code == 200, 'TOTPAuthDisallowReuseDefault off: replayed same code within window -> 2xx';
