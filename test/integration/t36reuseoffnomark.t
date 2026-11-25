# T36 — run6-resume-mint mint delta: reuse-off login writes NO `.codes`.
# Under an effective per-user disallow_reuse == off the mint path must skip
# the mark_code_invalid walk+append entirely: `<stateDir>/<user>.codes` stays
# absent after a granted login (no state dependency at login by design).
use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Apache::Test ();
use Test::More;
use File::Basename qw(dirname);
use File::Spec;
use lib dirname(__FILE__) . '/lib';

use TOTP;
plan tests => 2;

my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

Apache::TestRequest::user_agent( reset => 1 );

# 1. login grants on the reuse-off section (dedicated r08nomark fixture)
my $login = GET '/protected/reuseoff/',
    username => 'r08nomark', password => $code;
ok $login->code == 200, 'reuse-off login -> 200';

# 2. no `.codes` file for the user after the granted request
my $vars   = Apache::Test::config()->{vars};
my $codes  = File::Spec->catfile($vars->{serverroot}, 'state', 'r08nomark.codes');
ok !-e $codes, 'reuse-off login left no <user>.codes in the stateDir';
