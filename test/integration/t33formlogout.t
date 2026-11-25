# T33 — run6-resume-mint F-B fix: form logout revokes the TOTP-only session.
# TOTP-only form section (/protected/formlogout/, AuthFormProvider totp, no
# second factor). Login -> 200 + session cookie; first cookie request -> 200
# (module resume); form-logout handler -> logout page; the victim's
# post-logout re-issued (user-less) cookie -> 401.
#
# Mechanism (plan ruling a′): mod_auth_form stores `<AuthName>-user` in the
# session at login and clears it at logout, while `<AuthName>-tot-session-id`
# survives both. The module's resume path therefore requires that entry on
# form sections (ap_auth_type == form) — the logout handler's key clearing
# becomes a real revocation of the socache-backed session.
#
# Recorded residual (plan Decisions): only the post-logout re-issued blob is
# revoked. A cookie stolen BEFORE logout still carries `<AuthName>-user` and
# the module has no socache remove site, so it resumes post-logout until
# wall-clock expiry (min(TOTPAuthExpires, socache TTL), default 3600 s).
# This test replays the post-logout re-issued cookie ($post_ck), never the
# stolen pre-logout one ($login_ck).
use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 6;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

# capture the raw Set-Cookie value ("totp=<blob>") instead of relying on a
# cookie jar: the replay steps need exact control over which blob is sent.
sub capture_cookie {
    my ($res) = @_;
    my $sc = $res->header('Set-Cookie');
    return undef unless defined $sc;
    $sc =~ s/;.*$//;
    return ($sc =~ /^totp=(.*)$/s) ? $1 : undef;
}

Apache::TestRequest::user_agent( reset => 1 );
Apache::TestRequest::user_agent()->max_redirect(0);

# 1. form login (no second factor: the OTP rides the httpd_password field)
my $login = POST '/protected/formlogout/',
    content => "httpd_username=r08logoutusr&httpd_password=$code",
    content_type => 'application/x-www-form-urlencoded';
ok $login->code == 200, 'form login -> 200';
my $login_ck = capture_cookie($login);
ok defined $login_ck && length $login_ck, 'login minted a session cookie';

# 2. first cookie request -> module resume grants
my $first = GET '/protected/formlogout/', Cookie => "totp=$login_ck";
ok $first->code == 200, 'first cookie request -> 200';

# 3. logout handler -> logout page, and the session blob is rewritten
my $out = GET '/protected/formlogout/logout', Cookie => "totp=$login_ck";
ok(($out->is_redirect || $out->code == 200)
    && ($out->header('Location') || '') =~ /loggedout\.html/,
    'logout handler -> logout page');
my $post_ck = capture_cookie($out);
ok defined $post_ck && $post_ck ne $login_ck,
    'logout response rewrote the session cookie';

# 4. victim's post-logout re-issued cookie ($post_ck, user-less) -> 401
# (a′: no <AuthName>-user in session). Pre-fix this is 200: the module
# resumed purely on the surviving -tot-session-id + the burnt .codes entry
# (the F-B finding). The stolen pre-logout blob ($login_ck) resuming
# post-logout is the accepted residual recorded in the plan Decisions —
# deliberately not asserted here.
my $again = GET '/protected/formlogout/', Cookie => "totp=$post_ck";
ok $again->code == 401, 'post-logout cookie replay -> 401';
