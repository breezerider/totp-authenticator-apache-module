package TestSmoke;

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;

my $response = GET "/protected/";
ok $response->code == 401, "unauthenticated GET /protected/ should be 401";
