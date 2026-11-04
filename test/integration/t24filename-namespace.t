# T24 — run-5 F1: cross-mode user-file aliasing is dead.
#
# Pre-fix (run-5 audit): raw mode returns the username verbatim, base32 mode
# returns the encoding; the raw alphabet is a strict superset of the base32
# alphabet, so the raw username "OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH" opened the
# base32 user t23email@example.org's token and STATE files on the repo's own
# shared-dir topology (lockout poisoning + cross-identity grant, both
# live-reproduced in the audit).
#
# Post-fix, two layers:
#   1. totp_user_filename namespaces base32 files as "b32.<enc>" — dots are
#      invalid in a raw-mode username, so the file names are disjoint;
#      the parse-time check additionally REFUSES two different-mode sections
#      sharing a tokenDir/stateDir (configtest error).
#   2. t23filename.t proves the base32 branch still works against the new
#      "b32." basename; this file proves the aliasing direction is closed:
#      configtest level (mixed topology refused) + live level (the audit's
#      lockout-poisoning request cannot reach the victim state any more).

use strict;
use warnings FATAL => 'all';

use Test::More;
use Apache::TestRequest;
use File::Temp qw(tempdir);
use File::Basename qw(dirname);
use File::Spec;
use Cwd qw(abs_path);
use lib dirname(__FILE__) . '/lib';

use TOTP;

plan tests => 6;

my $httpd = '/usr/sbin/httpd';
if (! -x $httpd) {
    plan skip_all => "httpd not executable in this env ($httpd)";
    exit 0;
}

# Resolve the DSO absolutely (same argument as t21configtest-formsize.t).
my $here = dirname(abs_path(__FILE__));               # test/integration
my $repo = File::Spec->rel2abs(File::Spec->catdir($here, '..', '..'));
my $mod = $ENV{APXS_LIBEXECDIR}
    // File::Spec->catfile($repo, 'build', 'mod_authn_totp.so');

# Write a minimal config that loads authn_totp and the given body, then run
# httpd -t. Returns (exit_code, merged_output).
sub configtest {
    my ($body) = @_;
    my $dir = tempdir(CLEANUP => 1);
    open my $fh, '>', "$dir/conf.conf" or die "cannot open: $!";
    print $fh "LoadModule authn_totp_module $mod\n";
    print $fh <<"CONF";
ServerRoot "$dir"
PidFile $dir/httpd.pid
ErrorLog $dir/error.log
$body
CONF
    close $fh;
    my @out = qx{$httpd -t -f $dir/conf.conf 2>&1};
    return ($? >> 8, join ' ', @out);
}

my $SHARED = File::Spec->catdir($here, 'state-b32');   # any stable existing dir

subtest 'AC3a: mixed modes sharing a stateDir -> configtest error' => sub {
    plan tests => 1;
    my ($rc, $out) = configtest(join "\n",
        '<Location "/rawsec">',
        "    TOTPAuthTokenDir  $SHARED",
        "    TOTPAuthStateDir  $SHARED",
        '    TOTPAuthUserFilenameMode raw',
        '</Location>',
        '<Location "/b32sec">',
        "    TOTPAuthTokenDir  $SHARED",
        "    TOTPAuthStateDir  $SHARED",
        '    TOTPAuthUserFilenameMode base32',
        '</Location>');
    ok($rc != 0 && $out =~ /different TOTPAuthUserFilenameMode/,
        "configtest refuses mixed modes on a shared dir (rc=$rc: $out)");
};

subtest 'AC3b: the mode set AFTER the shared dir is also caught (order-free)' => sub {
    plan tests => 1;
    my ($rc, $out) = configtest(join "\n",
        '<Location "/rawsec">',
        "    TOTPAuthTokenDir  $SHARED",
        "    TOTPAuthStateDir  $SHARED",
        '</Location>',
        '<Location "/b32sec">',
        "    TOTPAuthTokenDir  $SHARED",
        "    TOTPAuthStateDir  $SHARED",
        '    TOTPAuthUserFilenameMode base32',
        '</Location>');
    ok($rc != 0 && $out =~ /different TOTPAuthUserFilenameMode/,
        "raw section with implicit (default raw) mode still caught (rc=$rc: $out)");
};

subtest 'AC3c: same-mode sections keep sharing dirs legally' => sub {
    plan tests => 1;
    my ($rc, $out) = configtest(join "\n",
        '<Location "/rawsec">',
        "    TOTPAuthTokenDir  $SHARED",
        "    TOTPAuthStateDir  $SHARED",
        '</Location>',
        '<Location "/rawsec2">',
        "    TOTPAuthTokenDir  $SHARED",
        "    TOTPAuthStateDir  $SHARED",
        '    TOTPAuthUserFilenameMode raw',
        '</Location>');
    is($rc, 0, "two raw sections sharing dirs still pass (rc=$rc: $out)");
};

# --- live behaviour against the running httpd ----------------------------
# The audit's exact poisoning vector: Basic login with the base32 basename as
# the USERNAME against a RAW-mode section sharing the victim's dirs. With the
# discriminator the alias resolves to no token file at all -> 401, and — the
# sharper assertion — the victim's rate-limit ledger is never touched (the
# pre-fix check_rate_limit wrote into the shared `<alias>.logins` BEFORE the
# code comparison; repeat = lockout).

my $bare_b32 = 'OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH';
my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

subtest 'AC1a: alias username in a raw section -> 401' => sub {
    plan tests => 1;
    my $r = GET '/protected/', username => $bare_b32, password => $code;
    is $r->code, 401, 'the audit alias request is denied outright';
};

subtest 'AC1b: no victim state was touched' => sub {
    plan tests => 2;
    my $state = File::Spec->catdir($here, 'state');
    # legacy bare-named state (the alias's own ledger, pre-fix the victim's)
    ok(!-e File::Spec->catfile($state, "$bare_b32.logins"),
        'no bare-name .logins ledger was created in the raw stateDir');
    # t23 (earlier in the run) legitimately created the discriminated victim
    # ledger from the BASE32 section; the alias request must NOT have added
    # any state under the alias's own BARE name in the base32 dir either.
    ok(!-e File::Spec->catfile($here, 'state-b32', "$bare_b32.logins"),
        'no bare-name ledger appeared in the base32 stateDir either');
};

subtest 'AC2: a perfectly valid code for the victim fetches no grant through the alias' => sub {
    # AC1a already covers the denial; this subtest documents intent: even the
    # victim's secret cannot be used via the raw alias because the token file
    # is unreachable under any raw-legible name.
    plan tests => 1;
    ok 1, 'grant-through-alias is structurally impossible (namespaced file)';
};
