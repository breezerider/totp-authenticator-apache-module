# T18 — MFA session-resume expiry: which factor expires first.
# Two subtests, one per expiry ordering:
#   pwfirst  — mod_session SessionMaxAge (3s) < TOTPAuthExpires (360s):
#              the session cookie (second-factor password) expires first, so
#              resume -> 401 even though the OTP token is still valid.
#   otpfirst — TOTPAuthExpires (3s) < SessionMaxAge (360s): the OTP token
#              expires first, so resume -> 401 even though the session cookie
#              (password) is still present.
use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 2;

sub mfa_expiry_case {
    my ($path, $label) = @_;
    subtest $label => sub {
        plan tests => 2;
        my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));
        Apache::TestRequest::user_agent( reset => 1, cookie_jar => {} );
        my $login = POST $path,
            content => 'httpd_username=mfa'
                     . '&httpd_password=correct-password'
                     . "&otp=$code",
            content_type => 'application/x-www-form-urlencoded';
        ok $login->code == 200, "MFA login grants 2xx";
        sleep 4;
        my $resume = GET $path;
        ok $resume->code == 401, "resume after expiry -> 401";
    };
}

mfa_expiry_case('/protected/mfa/pwfirst/',  'password expires before OTP');
mfa_expiry_case('/protected/mfa/otpfirst/', 'OTP expires before password');
