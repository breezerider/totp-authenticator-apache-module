# T04 — valid scratch code -> 2xx (green, current behavior).

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;
plan tests => 1;

my $response = GET '/protected/',
    username => 'testuser',
    password => '12345678'; # 8-digit scratch code from testuser fixture
ok $response->code == 200, "valid scratch code GET /protected/ should be 2xx";
