# T20 — F-R3-2 aligned-payload deserialize guard (criterion AC9, [human]).
# Requires a privileged env via the IT helper
# (`./t/scripts/it-run.py './t/TEST ./t/t20mfabodyalign.t'`).
# Path-coverage guard (D5): `alignusr` is an 8-char username, so the socache
# payload is user(8)|password|token = 8+2+48+... = 56 bytes, 56 % 8 == 0 — the
# exact APR 8-byte alignment boundary where the old apr_pmemdup + manual
# `serial[datalen]='\0'` overflowed one byte. Without ASAN the old bug was
# silently clobbered by the next allocation; this test exercises the code at
# the boundary so a regression there is observable.
# Subtests:
#   1. Basic login as `alignusr` with a valid TOTP -> 200
#   2. GET resume with only the session cookie (no Basic) -> 200

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 2;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

# clean cookie jar so a single login's session is the only one carried
Apache::TestRequest::user_agent( reset => 1, cookie_jar => {} );
my $ua    = Apache::TestRequest::user_agent();
my $login = GET '/protected/',
    username => 'alignusr',
    password => $code;
ok $login->code == 200, "Basic login as 8-char user at alignment boundary -> 2xx";

# keep the same UA + cookie jar so the session cookie persists; clear the
# Authorization header only, then resend without Basic creds
$ua->default_header('Authorization' => '');
my $resume = GET '/protected/';
ok $resume->code == 200, "resume with session cookie (no Basic) -> 2xx";
