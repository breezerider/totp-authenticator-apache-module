# T03 — valid current TOTP code -> 2xx (green, current behavior).
# Computes the live TOTP code for the fixture secret at request time.
package T03ValidTotp;

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/../lib';

use TOTP;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

my $response = GET '/protected/',
    username => 'testuser',
    password => $code;
ok $response->code == 200, "valid current TOTP code GET /protected/ should be 2xx";
