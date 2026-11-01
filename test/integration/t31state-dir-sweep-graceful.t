# T31 — state-dir-sweep, GRACEFUL RESTART (archived plan AC5), every MPM.
#
# Proves the mtime guard on a graceful re-read:
#   - an orphan older than the TOTP step window (30s) is reaped,
#   - an orphan younger than 30s is KEPT and warned about (an old child may
#     still be mid-rename),
#   - live files are untouched,
#   - the log line says (graceful), not (cold).
#
# Why this test exists: the graceful branch was never exercised end-to-end.
# `totp_sweep_is_cold()` decides the mode from `ap_state_query(AP_SQ_CONFIG_GEN)`;
# only a real SIGHUP re-read (same parent process, generation increments) proves
# the discriminator flips. Unit tests cover the walker, not the wiring.
#
# Cold vs graceful in this file: the instance is started once, so its first
# post_config is cold. We plant the orphans AFTER that, then SIGHUP. The second
# post_config sees generation 2 -> graceful. That ordering is the whole point:
# the orphans must not be reaped by the cold pass.
#
# AC6 MPM coverage: runs once per installed MPM (prefork / worker / event).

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
    subtest "graceful sweep under mpm_$mpm" => sub {
        _run_graceful($mpm);
    };
}

sub _run_graceful {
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

    # Let the cold pass finish so its sweep line cannot be mistaken for the
    # graceful one, and so the orphans we plant next are definitely not
    # cold-reaped. One re-read first gets us onto the graceful path.
    my $cold_pos = SweepServer::log_offset($srv);
    eval { SweepServer::hup($srv) };
    diag "first hup failed: $@" if $@;
    SweepServer::wait_for_log($srv, $cold_pos, qr/totp stateDir sweep \(graceful\)/, 15)
        or diag 'first re-read did not log a graceful sweep';

    # Now the real fixture: plant young + old orphans, then re-read again.
    my $young = time() - 5;      # < 30s: must be kept + warned
    my $old   = time() - 300;    # > 30s: must be reaped
    my $o_young_codes  = SweepServer::plant_orphan($srv->{state}, 'testuser.codes.young111', $young);
    my $o_young_logins = SweepServer::plant_orphan($srv->{state}, 'testuser.logins.young111', $young);
    my $o_old_codes    = SweepServer::plant_orphan($srv->{state}, 'testuser.codes.old999', $old);
    my $o_old_logins   = SweepServer::plant_orphan($srv->{state}, 'testuser.logins.old999', $old);

    my $live_codes = SweepServer::plant_live($srv->{state}, 'testuser.codes', "0\t1\n");
    my $live_lock  = SweepServer::plant_live($srv->{state}, 'testuser.lock', '');

    my $pos = SweepServer::log_offset($srv);
    eval { SweepServer::hup($srv) };
    diag "second hup failed: $@" if $@;

    my $line = SweepServer::wait_for_log(
        $srv, $pos,
        qr/totp stateDir sweep \((cold|graceful)\): reaped=(\d+) kept_young=(\d+) warned=(\d+)/,
        20,
    );
    ok(defined $line, 'graceful re-read logged a stateDir sweep')
        or diag SweepServer::log_since($srv, $pos);
    like($line // '', qr/\(graceful\)/, 'mode is (graceful) on a re-read of a running parent');
    like($line // '', qr/warned=[1-9]/, 'at least one young orphan was warned about');

    # Old orphans (mtime > 30s ago) are reaped.
    ok(!-e $o_old_codes,  'graceful sweep reaped the OLD <user>.codes.<ts> orphan');
    ok(!-e $o_old_logins, 'graceful sweep reaped the OLD <user>.logins.<ts> orphan');

    # Young orphans (mtime < 30s ago) are kept: an old child may still rename them.
    ok(-e $o_young_codes,  'graceful sweep KEPT the young <user>.codes.<ts> orphan');
    ok(-e $o_young_logins, 'graceful sweep KEPT the young <user>.logins.<ts> orphan');

    # Live files are never touched, in either mode.
    ok(-e $live_codes, 'live <user>.codes untouched by the graceful sweep');
    ok(-e $live_lock,  'live <user>.lock untouched by the graceful sweep');

    # The per-file warning names the young tmp (the operator-facing message).
    my $body = SweepServer::log_since($srv, $pos);
    like($body, qr/keeping recent tmp .*young111.*<30s on graceful restart/,
         'warning names the kept young tmp and the 30s window');

    # And the server is still healthy after two re-reads.
    my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));
    my $ua = HTTP::Tiny->new(timeout => 10);
    my $res = $ua->get(
        "http://127.0.0.1:$srv->{port}/protected/",
        { headers => { Authorization => 'Basic ' . MIME::Base64::encode_base64("testuser:$code", '') } },
    );
    is($res->{status}, 200, 'valid TOTP authenticates after the graceful sweep');

    $srv->stop;
}

done_testing();
