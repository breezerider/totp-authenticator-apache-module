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

# Dedicated `t03fresh` fixture: the whole IT suite runs serially inside ONE
# 30-second TOTP window sharing test/integration/state/. Under server-wide TOTPAuthDisallowReuseDefault
# On the replay record is per-user, so a user already consumed by an earlier
# test in this window would be rejected as replay. `r04debugsecret.t` runs first
# and uses `r04totpfresh`, so this "fresh code -> 2xx" acceptance needs its own
# `t03fresh` user.
my $response = GET '/protected/',
    username => 't03fresh',
    password => $code;
ok $response->code == 200, "valid current TOTP code GET /protected/ should be 2xx";
