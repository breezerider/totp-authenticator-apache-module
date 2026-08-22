# T07 — contract crit 14: authenticated but the Directory's Require denies
# every user -> 403 (green, current behavior). Valid TOTP credentials succeed
# authn, but the deny Directory's `Require user someoneelse` blocks them.
package T07RequireDeny;

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/../lib';

use TOTP;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

my $response = GET '/protected/deny/',
    username => 'user_noreuse',
    password => $code;
ok $response->code == 403, "authenticated but Require denies GET /protected/deny/ -> 403";
