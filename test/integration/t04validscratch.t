# T04 — valid scratch code -> 2xx (green, current behavior).

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
plan tests => 1;

# Dedicated `t04scratch` fixture. The shared `testuser` is hit repeatedly by
# earlier tests in the same run (r01/r02 scratch+session, t02 invalid, r04
# secret-hygiene), so its login attempts trip the D3 server-default 5/300
# rate limit before t04 runs — a 401 rate-limit rejection would be conflated
# with scratch acceptance. A fresh scratch code in `t04scratch` proves the
# scratch-code path honestly.
my $response = GET '/protected/',
    username => 't04scratch',
    password => '12345678'; # 8-digit scratch code from t04scratch fixture
ok $response->code == 200, "valid scratch code GET /protected/ should be 2xx";
