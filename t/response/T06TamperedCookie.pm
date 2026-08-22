# T06 — tampered cookie -> 401 (green, current behavior).
# Garbage session cookie must be rejected.
package T06TamperedCookie;

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;

Apache::TestRequest::user_agent( reset => 1, cookie_jar => {} );
my $ua = Apache::TestRequest::user_agent();
$ua->cookie_jar->set_cookie( 0, "TOTP-Auth=tampered", '/',
    'localhost', undef, undef ) if $ua->cookie_jar && $ua->cookie_jar->can('set_cookie');

my $response = GET '/protected/';
ok $response->code == 401, "tampered session cookie -> 401";
