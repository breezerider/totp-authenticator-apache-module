# R04 — F5: debug log must not leak credentials (secret, code, token, password).
# Covers both secret-exposing paths:
#   - password auth (authn_totp_check_password): logs TOTP code, password.
#   - session-cookie path (authn_totp_check_authn -> generate/parse_authn_token_pure)
#     which logs the base64 session token. A successful Basic auth mints a
#     session token (generate_authn_token_pure runs); replaying the cookie with
#     no Basic header exercises parse_authn_token_pure. Both must be clean.
use strict;
use warnings FATAL => 'all';
use Apache::Test ();
use Apache::TestRequest;
use Apache::TestConfig;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';
use TOTP;
use Test::More;
plan tests => 10;

# valid auth -> "access granted", no secret/code (AC4)
# Dedicated `r04totpfresh` for the fresh code; see test/integration/TEST — the suite shares one
# 30-second window but each freshness test needs its own user so an earlier
# test does not consume the code (TOTPAuthDisallowReuseDefault On).
#
# Scan scoping: test/integration/TEST resets only test/integration/state/, NOT the error_log, so the log
# accumulates lines from every past run. Read only the bytes this test appends
# (snapshot the size before the requests) so cross-run entries and Apache's
# own microsecond timestamps (e.g. "...:59.654321") can't false-positive the
# leak checks below.
my $cfg_snapshot = Apache::Test::config();
my $log          = $cfg_snapshot->error_log;
my $pos          = -s $log;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));
Apache::TestRequest::user_agent( reset => 1, cookie_jar => {} );
my $ua    = Apache::TestRequest::user_agent();
my $first = GET '/protected/', username => 'r04totpfresh', password => $code;
ok $first->code == 200, 'valid TOTP code -> 2xx';

# keep the SAME UA + cookie jar (no reset): the session cookie minted above
# persists. Clear Authorization only -> session-token path
# (authn_totp_check_authn -> parse_authn_token_pure runs and logs the token).
$ua->default_header('Authorization' => '');
my $cookie = GET '/protected/';
ok $cookie->code == 200, 'session cookie (no Basic) -> 2xx';

# failed auth -> "access denied", no password/code (AC5)
Apache::TestRequest::user_agent( reset => 1 );
my $bad = GET '/protected/', username => 'testuser', password => '654321';
ok $bad->code == 401, 'invalid code -> 401';

my $cfg  = Apache::Test::config();
my $body = "";
if (-f $log) {
    open my $fh, '<', $log or die "cannot open error_log $log: $!";
    seek $fh, $pos, 0;
    $body = do { local $/; <$fh> };
    close $fh;
}

ok defined($body), 'error_log readable';
ok $body =~ /access granted/, 'valid auth logged "access granted"';
ok $body =~ /access denied/, 'failed auth logged "access denied"';
ok $body !~ /secret key is/, 'no "secret key is" debug line leaked the secret (AC6)';
ok $body !~ /$code/, 'no raw TOTP code in error_log (AC4)';
ok $body !~ /654321/, 'no raw password/code in error_log (AC5)';
# a leaked session token is base64(base64(timestamp)).base64(sha1): the first
# chunk is 8 timestamp bytes -> >= 8 base64 chars, the hash chunk >= 20.
ok $body !~ /[A-Za-z0-9+\/]{8,}\.[A-Za-z0-9+\/]{20,}/, 'no base64-encoded session token in error_log (AC7)';
