# T16 — totp-second-factor live form-login MFA (criterion H1, [human]).
# Requires a privileged env (real httpd + mod_auth_form + mod_session +
# mod_authn_file + mod_session_crypto) via the IT helper. Runs by
# ./t/scripts/it-run.py './t/TEST ./t/t16mfaformlogin.t'.
# POST httpd_username+httpd_password+otp -> 2xx when both valid; 401 when
# either wrong.

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 3;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

# valid password + valid otp -> 200
my $ok = POST '/protected/mfa/',
    content => 'httpd_username=mfa'
             . '&httpd_password=correct-password'
             . "&otp=$code",
    content_type => 'application/x-www-form-urlencoded';
ok $ok->code == 200, "valid second-factor password + valid otp -> 2xx";

# wrong second-factor password + valid otp -> 401
my $badpw = POST '/protected/mfa/',
    content => 'httpd_username=mfa'
             . '&httpd_password=wrong-password'
             . "&otp=$code",
    content_type => 'application/x-www-form-urlencoded';
ok $badpw->code == 401, "wrong second-factor password -> 401";

# valid password + wrong otp -> 401
my $badotp = sprintf '%06d', (($code + 1) % 1000000);
$badotp = '000000' if $badotp =~ /^0+$/;  # avoid leading-zero 5-digit literal
my $badcode = POST '/protected/mfa/',
    content => 'httpd_username=mfa'
             . '&httpd_password=correct-password'
             . "&otp=$badotp",
    content_type => 'application/x-www-form-urlencoded';
ok $badcode->code == 401, "wrong otp -> 401";
