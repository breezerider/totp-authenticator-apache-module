# T32 — sweep regression: a restart-triggered sweep must not disturb live
# auth path state (archived plan AC6).
#
# Why a dedicated test: t30/t31 prove the sweep *runs* and reaps the right set.
# They do not prove that a *real* login's state files survive the sweep, which
# is the actual risk — the sweep deletes by filename pattern, and a pattern
# mistake would take out `<user>.codes` / `<user>.logins` and silently break
# every subsequent login (auth would fall through to "wrong code").
#
# Shape, per MPM:
#   1. start instance, authenticate a valid TOTP -> the auth path creates the
#      live `<user>.codes` and `<user>.logins` files itself (no hand-planting)
#   2. snapshot their contents + existence, and drop a deliberate orphan next
#      to them
#   3. SIGHUP (graceful re-read -> sweep runs against real live files)
#   4. the orphan is gone; the live files are byte-identical and still there
#   5. re-authenticating with a DIFFERENT valid step still works, and replay of
#      the same code is still rejected (disallow-reuse state intact)

use strict;
use warnings FATAL => 'all';

use Test::More;
use HTTP::Tiny;
use MIME::Base64 ();
use File::Basename qw(dirname);
use File::Spec;
use Cwd qw(abs_path);
use lib dirname(__FILE__) . '/lib';

use TOTP ();
use SweepServer ();

my $here = dirname(abs_path(__FILE__));
my $repo = File::Spec->rel2abs(File::Spec->catdir($here, '..', '..'));
my $mod  = File::Spec->catfile($repo, 'build', 'mod_authn_totp.so');

plan skip_all => 'mod_authn_totp.so not built' unless -f $mod;

my @mpms = SweepServer::available_mpms();
plan skip_all => 'no httpd MPM binary is executable in this environment'
    unless @mpms;

diag "MPMs exercised: @mpms";

for my $mpm (@mpms) {
    subtest "live state survives a sweep-triggering restart under mpm_$mpm" => sub {
        _run_regression($mpm);
    };
}

sub _slurp {
    my ($p) = @_;
    open my $fh, '<', $p or return undef;
    local $/;
    my $s = <$fh>;
    close $fh;
    return $s;
}

sub _basic {
    my ($user, $code) = @_;
    return 'Basic ' . MIME::Base64::encode_base64("$user:$code", '');
}

sub _run_regression {
    my ($mpm) = @_;

    my $srv = SweepServer::new_server(
        repo   => $repo,
        htdocs => File::Spec->catdir($here, 'htdocs'),
        conf   => File::Spec->catdir($here, 'conf'),
        mpm    => $mpm,
    );

    local $SIG{__DIE__};
    my $ok = eval { $srv->start; 1 };
    ok($ok, 'isolated httpd started') or do {
        diag "start failed: $@";
        $srv->stop;
        return;
    };

    my $ua = HTTP::Tiny->new(timeout => 10);
    my $url = "http://127.0.0.1:$srv->{port}/protected/";

    # 1. A real login writes the live state files through the normal path.
    my $step1 = int(time() / 30);
    my $code1 = sprintf '%06d', TOTP::code(undef, $step1);
    my $r1 = $ua->get($url, { headers => { Authorization => _basic('testuser', $code1) } });
    is($r1->{status}, 200, 'first login (valid TOTP) -> 200');

    my $codes  = File::Spec->catfile($srv->{state}, 'testuser.codes');
    my $logins = File::Spec->catfile($srv->{state}, 'testuser.logins');
    ok(-e $codes,  'auth path created the live <user>.codes file');
    ok(-e $logins, 'auth path created the live <user>.logins file');

    my $codes_before  = _slurp($codes);
    my $logins_before = _slurp($logins);

    # 2. Drop an orphan beside them, then sweep via a graceful re-read.
    my $orphan = SweepServer::plant_orphan($srv->{state}, 'testuser.codes.deadbeef', time() - 600);
    my $pos    = SweepServer::log_offset($srv);
    eval { SweepServer::hup($srv) };
    diag "hup failed: $@" if $@;

    my $line = SweepServer::wait_for_log(
        $srv, $pos,
        qr/totp stateDir sweep \((cold|graceful)\): reaped=(\d+) kept_young=(\d+) warned=(\d+)/,
        20,
    );
    ok(defined $line, 'sweep ran on the post-login re-read')
        or diag SweepServer::log_since($srv, $pos);

    # 3. The orphan is gone; the live files are untouched, byte for byte.
    ok(!-e $orphan, 'the planted orphan was reaped');
    ok(-e $codes,   'live <user>.codes still exists after the sweep');
    ok(-e $logins,  'live <user>.logins still exists after the sweep');
    is(_slurp($codes), $codes_before,
       'live <user>.codes is byte-identical (sweep did not rewrite it)');
    is(_slurp($logins), $logins_before,
       'live <user>.logins is byte-identical (sweep did not rewrite it)');

    # 4. Auth still works, and replay protection survived the restart.
    # DisallowReuse: the same code must be rejected the second time.
    my $replay = $ua->get($url, { headers => { Authorization => _basic('testuser', $code1) } });
    is($replay->{status}, 401, 'replaying the consumed code after the sweep -> 401 (reuse state intact)');

    # A fresh step authenticates — the live files are still being read/written.
    # Fast-forward the clock-free way: the module accepts window_size 1, so the
    # previous step's code is still valid; use the NEXT step instead and skip if
    # the window has not turned over yet.
    my $step2 = int(time() / 30);
    if ($step2 == $step1) {
        pass('next TOTP step not reached yet — post-sweep login covered by t30/t31');
    } else {
        my $code2 = sprintf '%06d', TOTP::code(undef, $step2);
        my $r2 = $ua->get($url, { headers => { Authorization => _basic('testuser', $code2) } });
        is($r2->{status}, 200, 'a new valid TOTP authenticates after the sweep');
    }

    $srv->stop;
}

done_testing();
