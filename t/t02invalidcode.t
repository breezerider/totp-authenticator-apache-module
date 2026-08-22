# T02 — invalid 6-digit code -> 401 (green, current behavior).

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;
plan tests => 1;

my $response = GET "/protected/", username => 'testuser', password => '000000';
ok $response->code == 401, "wrong 6-digit code GET /protected/ should be 401";
