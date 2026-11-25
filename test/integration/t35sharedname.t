# T35 — run6-resume-mint: cross-mode shared-AuthName fail-close (ruled).
# A Basic-minted session cookie replayed on the form section of the SAME
# AuthName must fail close (401): form sections require the
# `<AuthName>-user` session entry on resume, and Basic login never writes
# one. Pre-fix the Basic-minted .codes entry (reuse-on mint) let the form
# section resume the cookie -> 200.
use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 2;

sub capture_cookie {
    my ($res) = @_;
    my $sc = $res->header('Set-Cookie');
    return undef unless defined $sc;
    $sc =~ s/;.*$//;
    return ($sc =~ /^totp=(.*)$/s) ? $1 : undef;
}

Apache::TestRequest::user_agent( reset => 1 );

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

# 1. Basic login on the Basic half of the shared-AuthName pair
my $login = GET '/protected/sharedname/basic/',
    username => 'r08sharedname', password => $code;
ok $login->code == 200, 'Basic login on shared-AuthName basic half -> 200';
my $ck = capture_cookie($login);

# 2. replay on the form half of the SAME AuthName -> 401 (fail-close)
my $replay = GET '/protected/sharedname/form/', Cookie => "totp=$ck";
ok $replay->code == 401, 'Basic-minted cookie on form half -> 401';
