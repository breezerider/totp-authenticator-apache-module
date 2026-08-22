# T05 — valid session cookie -> 200 without Basic header (green, current behavior).
# The TOTP authentication path stores a session cookie on a successful Basic
# auth; a subsequent request presenting just that cookie should pass.
package T05ValidCookie;

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/../lib';

use TOTP;

my $code = TOTP::code(undef, int(time() / 30));

# obtain a session cookie via a successful Basic login
Apache::TestRequest::user_agent( reset => 1, cookie_jar => {} );
my $ua    = Apache::TestRequest::user_agent();
my $first = GET '/protected/',
    username => 'testuser',
    password => $code;
ok $first->code == 200, "first Basic auth with valid TOTP -> 200";

# keep the SAME UA + cookie jar (no reset) so the session cookie persists;
# clear the Authorization header only, then resend without Basic creds
$ua->default_header('Authorization' => '');
my $second = GET '/protected/';
ok $second->code == 200, "valid session cookie (no Basic) -> 2xx";
