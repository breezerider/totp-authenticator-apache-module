# T02 — invalid 6-digit code -> 401 (green, current behavior).
package T02InvalidCode;

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;

my $response = GET "/protected/", username => 'testuser', password => '000000';
ok $response->code == 401, "wrong 6-digit code GET /protected/ should be 401";
