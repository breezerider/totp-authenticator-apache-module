# T17 — totp-second-factor live session-resume (criterion H2, [human]).
# Requires a privileged env via the IT helper. After a successful MFA login
# (same cookie jar), GET /protected/mfa/ with the session cookie -> 2xx without
# re-prompt; both factors re-verified (OTP via socache, password via
# mod_authn_file from the mod_session pw field).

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

my $login = POST '/protected/mfa/',
    content => 'httpd_username=mfa'
             . '&httpd_password=correct-password'
             . "&otp=$code",
    content_type => 'application/x-www-form-urlencoded';
ok $login->code == 200, "MFA login grants 2xx";

# the POST above consumed the fresh code; the session cookie now carries the
# (still-valid) previously stored otp, so resume must not re-POST a new code.
my $resume = GET '/protected/mfa/';
ok $resume->code == 200, "GET with session cookie resumes without re-prompt";
