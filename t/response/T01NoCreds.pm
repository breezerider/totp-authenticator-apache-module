# T01 — no credentials -> 401 (green, current behavior).
# Deploy/env-gated: needs live httpd + installed DSO.
package T01NoCreds;

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;

my $response = GET "/protected/";
ok $response->code == 401, "no credentials GET /protected/ should be 401";
