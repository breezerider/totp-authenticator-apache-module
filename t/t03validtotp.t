# T03 — valid current TOTP code -> 2xx (green, current behavior).
# Computes the live TOTP code for the fixture secret at request time.

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 1;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

# Dedicated `totpfresh` fixture: the whole IT suite runs serially inside ONE
# 30-second TOTP window sharing t/state/. Under server-wide TOTPAuthDisallowReuse
# On the replay record is per-user, so a `testuser` already consumed by an
# earlier test in this window would be rejected as replay. A dedicated user
# keeps this "fresh code -> 2xx" acceptance honest.
my $response = GET '/protected/',
    username => 'totpfresh',
    password => $code;
ok $response->code == 200, "valid current TOTP code GET /protected/ should be 2xx";
