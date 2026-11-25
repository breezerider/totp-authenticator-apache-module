# T34 — run6-resume-mint F-C fix: scratch-code sessions resume.
# Scratch login (Basic, 8-digit scratch code) on a session-cookie section
# mints a session cookie; the first cookie-bearing request previously 401'd
# because the resume path consulted `<user>.codes`, which the scratch branch
# never writes. After the resume-walk removal the socache payload is the
# authoritative session store and the scratch session resumes.
use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 3;

sub capture_cookie {
    my ($res) = @_;
    my $sc = $res->header('Set-Cookie');
    return undef unless defined $sc;
    $sc =~ s/;.*$//;
    return ($sc =~ /^totp=(.*)$/s) ? $1 : undef;
}

Apache::TestRequest::user_agent( reset => 1 );

# 1. scratch login -> 200 + minted cookie (dedicated r08scratchsess fixture:
#    one 8-digit scratch code, consumed once and never again needed)
my $login = GET '/protected/reuseoffscratch/',
    username => 'r08scratchsess', password => '87654321';
ok $login->code == 200, 'scratch login -> 200';
my $ck = capture_cookie($login);
ok defined $ck && length $ck, 'scratch login minted a session cookie';

# 2. first cookie request -> 200 (F-C: the audit's named coverage gap)
my $first = GET '/protected/reuseoffscratch/', Cookie => "totp=$ck";
ok $first->code == 200, 'scratch session resumes on first cookie request';
