# T30 — state-dir-sweep, COLD START (archived plan AC4), every MPM.
#
# Proves the load-time sweep actually runs on a cold start and reaps
# crash-orphaned tmp files while leaving every live state file alone.
#
# Why this test exists: the sweep was dead code for the whole life of the
# feature. `set_totp_auth_config_path` compared the directive's mconfig pointer
# against `(void *) APR_OFFSETOF(...)` (an integer), which is always false, so
# the registry was never populated and post_config swept nothing. Unit tests
# could never see it (they call the walker directly). Only a live server can.
#
# Shape: boot an isolated httpd with a tempdir stateDir, with orphans already
# on disk, assert they are gone once the server is up, and that live files
# survive. Then authenticate a valid TOTP against that same instance to prove
# the sweep did not damage the live state files it must not touch.
#
# Cold-start detection is `ap_state_query(AP_SQ_CONFIG_GEN) <= 1`. A freshly
# started process is gen 1 at post_config, so this instance takes the cold path
# (unconditional reap, no mtime guard) regardless of the orphans' ages — the
# mtime guard is t31's job.
#
# AC6 MPM coverage: the whole scenario runs once per MPM whose binary and
# module directory are installed (prefork / worker / event). Each MPM gets its
# own isolated instance, so a per-MPM difference cannot leak between runs.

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
    subtest "cold sweep under mpm_$mpm" => sub {
        _run_cold($mpm);
    };
}

sub _run_cold {
    my ($mpm) = @_;

    my $srv = SweepServer::new_server(
        repo   => $repo,
        htdocs => File::Spec->catdir($here, 'htdocs'),
        conf   => File::Spec->catdir($here, 'conf'),
        mpm    => $mpm,
    );

    # Plant BEFORE the server starts: a cold start must reap these
    # unconditionally, so they must exist when post_config runs.
    my $old = time() - 3600;
    my $orphan_codes  = SweepServer::plant_orphan($srv->{state}, 'testuser.codes.1234567890',  $old);
    my $orphan_logins = SweepServer::plant_orphan($srv->{state}, 'testuser.logins.1234567890', $old);
    my $orphan_rand   = SweepServer::plant_orphan($srv->{state}, 'user2.codes.1234567890.abcd1234', $old);

    # Live files: match the "*.codes"/"*.logins" base set, plus the .lock and
    # .scratch-consumed siblings. None may be touched by the sweep.
    my $live_codes   = SweepServer::plant_live($srv->{state}, 'testuser.codes',   "0000000000\t111111\n");
    my $live_logins  = SweepServer::plant_live($srv->{state}, 'testuser.logins',  "0000000000\n");
    my $live_lock    = SweepServer::plant_live($srv->{state}, 'testuser.lock',    '');
    my $live_scratch = SweepServer::plant_live($srv->{state}, 'testuser.scratch-consumed', '');

    my $logpos = SweepServer::log_offset($srv);

    local $SIG{__DIE__};
    my $ok = eval { $srv->start; 1 };
    ok($ok, 'isolated httpd started') or do {
        diag "start failed: $@";
        $srv->stop;
        return;
    };

    # --- 1. the sweep ran, on the cold path ---------------------------------
    my $sweep_line = SweepServer::wait_for_log($srv, $logpos,
        qr/totp stateDir sweep \((cold|graceful)\): reaped=(\d+) kept_young=(\d+) warned=(\d+)/, 15);
    ok(defined $sweep_line, 'post_config logged a stateDir sweep')
        or diag SweepServer::log_since($srv, $logpos);
    like($sweep_line // '', qr/\(cold\)/, 'mode is (cold) on a freshly started process');

    # --- 2. orphans are gone, live files survive ----------------------------
    ok(!-e $orphan_codes,  'cold sweep reaped <user>.codes.<ts>');
    ok(!-e $orphan_logins, 'cold sweep reaped <user>.logins.<ts>');
    ok(!-e $orphan_rand,   'cold sweep reaped <user>.codes.<ts>.<rand> (post-random shape)');
    ok(-e $live_codes,   'live <user>.codes untouched');
    ok(-e $live_logins,  'live <user>.logins untouched');
    ok(-e $live_lock,    'live <user>.lock untouched');
    ok(-e $live_scratch, 'live <user>.scratch-consumed untouched');

    # --- 3. the surviving live files still work -----------------------------
    # A valid TOTP against the same stateDir proves the sweep did not corrupt
    # the files the auth path depends on.
    my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));
    my $ua = HTTP::Tiny->new(timeout => 10);
    my $res = $ua->get(
        "http://127.0.0.1:$srv->{port}/protected/",
        { headers => {
            Authorization => 'Basic ' . MIME::Base64::encode_base64("testuser:$code", ''),
        } },
    );
    is($res->{status}, 200, 'valid TOTP still authenticates after the cold sweep');

    $srv->stop;
}

done_testing();
