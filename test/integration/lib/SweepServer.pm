# SweepServer.pm — boot an ISOLATED httpd instance for the state-dir-sweep IT
# (t30 cold / t31 graceful).
#
# Why a second instance: the sweep fires once at post_config, so a test must be
# able to (a) plant orphans BEFORE the server parses config (cold), and
# (b) send SIGHUP to force a config re-read (graceful). The Apache::Test harness
# owns the shared server on 18080 and exposes no graceful hook, and killing it
# would take the rest of the suite with it. So each test starts its own httpd on
# its own port, with its own stateDir, and tears it down again.
#
# The instance loads only what the auth path touches: our module, the socache
# provider it requires at post_config, and the authn/authz modules for Basic
# auth. MPM + mod_unixd are compiled in on this distro (proven by
# t21configtest-formsize.t, which boots a bare config).

package SweepServer;

use strict;
use warnings;

use File::Spec;
use File::Temp qw(tempdir);
use IO::Socket::INET;
use Time::HiRes qw(sleep time);

our @EXPORT_OK = qw(
    new_server start stop hup
    plant_orphan plant_live touch_mtime
    log_offset log_since wait_for_port wait_for_log
    available_mpms
);

use Exporter 'import';

# One module set + binary per MPM. The MPM itself is compiled into the binary
# (no mod_mpm_*.so on this distro), so selecting an MPM means selecting both a
# binary and its matching module directory.
my %MPM = (
    prefork => { httpd => '/usr/sbin/httpd-prefork', moddir => '/usr/lib64/apache2-prefork' },
    worker  => { httpd => '/usr/sbin/httpd-worker',  moddir => '/usr/lib64/apache2-worker'  },
    event   => { httpd => '/usr/sbin/httpd-event',   moddir => '/usr/lib64/apache2-event'   },
);

# MPMs whose binary + module dir are both present in this environment.
sub available_mpms {
    return grep { -x $MPM{$_}{httpd} && -d $MPM{$_}{moddir} } sort keys %MPM;
}

# new_server(%opts) -> object with the tempdir, config path and state dir laid
# out but NOT started. opts: repo (required), htdocs (required),
# conf (token dir, required), port (optional).
sub new_server {
    my (%o) = @_;
    die "SweepServer: repo required"   unless $o{repo};
    die "SweepServer: htdocs required" unless $o{htdocs};
    die "SweepServer: conf required"   unless $o{conf};

    my $dir   = tempdir('sweep-it-XXXXXX', TMPDIR => 1, CLEANUP => 1);
    my $state = File::Spec->catdir($dir, 'state');
    mkdir $state or die "cannot mkdir $state: $!";

    my $mod = File::Spec->catfile($o{repo}, 'build', 'mod_authn_totp.so');
    die "SweepServer: module not built at $mod" unless -f $mod;

    my $mpm  = $o{mpm} // 'prefork';
    die "SweepServer: unknown mpm '$mpm'"
        unless $MPM{$mpm};
    die "SweepServer: mpm '$mpm' not installed here ($MPM{$mpm}{httpd})"
        unless -x $MPM{$mpm}{httpd};

    my $port = $o{port} // _free_port();
    my $conf = File::Spec->catfile($dir, 'httpd.conf');

    my $self = {
        dir   => $dir,
        state => $state,
        conf  => $conf,
        port  => $port,
        log   => File::Spec->catfile($dir, 'error.log'),
        pid   => File::Spec->catfile($dir, 'httpd.pid'),
        mpm    => $mpm,
        moddir => $MPM{$mpm}{moddir},
        httpd  => $MPM{$mpm}{httpd},
        htdocs => $o{htdocs},
        tokendir => $o{conf},
        mod   => $mod,
        started => 0,
    };
    _write_config($self);
    return bless $self, __PACKAGE__;
}

sub _free_port {
    my $s = IO::Socket::INET->new(
        LocalAddr => '127.0.0.1', LocalPort => 0,
        Proto => 'tcp', Listen => 1, ReuseAddr => 1,
    ) or die "SweepServer: cannot allocate a free port: $!";
    my $port = $s->sockport;
    close $s;
    return $port;
}

sub _write_config {
    my ($s) = @_;
    my $d = $s->{dir};
    open my $fh, '>', $s->{conf} or die "cannot write $s->{conf}: $!";
    print $fh <<"CONF";
ServerRoot "$d"
Listen 127.0.0.1:$s->{port}
PidFile $s->{pid}
ErrorLog $s->{log}
LogLevel info
DocumentRoot "$s->{htdocs}"

# Our module (CMake-built DSO) + the socache provider it demands at post_config.
LoadModule authn_totp_module $s->{mod}
LoadModule socache_shmcb_module $s->{moddir}/mod_socache_shmcb.so

# Basic-auth stack for the post-sweep authentication probe.
LoadModule auth_basic_module  $s->{moddir}/mod_auth_basic.so
LoadModule authn_core_module  $s->{moddir}/mod_authn_core.so
LoadModule authz_core_module  $s->{moddir}/mod_authz_core.so
LoadModule authz_user_module  $s->{moddir}/mod_authz_user.so
# /protected/ is a directory request: mod_dir resolves the DirectoryIndex.
LoadModule dir_module         $s->{moddir}/mod_dir.so
LoadModule mime_module        $s->{moddir}/mod_mime.so

DirectoryIndex index.html

TOTPAuthSessionCache shmcb

<Directory "$s->{htdocs}/protected">
    AuthType Basic
    AuthName "sweep IT area"
    AuthBasicProvider totp
    TOTPAuthTokenDir $s->{tokendir}
    TOTPAuthStateDir $s->{state}
    TOTPAuthExpires 360
    TOTPAuthDisallowReuseDefault On
    Require valid-user
</Directory>
CONF
    close $fh;
}

sub start {
    my ($s) = @_;
    my $rc = system($s->{httpd}, '-f', $s->{conf}, '-k', 'start') >> 8;
    die "SweepServer: httpd -k start failed (rc=$rc) — see $s->{log}"
        unless $rc == 0;
    $s->{started} = 1;
    wait_for_port($s->{port}, 15)
        or die "SweepServer: server never listened on $s->{port} — see $s->{log}";
    return $s;
}

sub stop {
    my ($s) = @_;
    return unless $s->{started};
    system($s->{httpd}, '-f', $s->{conf}, '-k', 'stop');
    # Wait for the pid file to go away; best-effort, never fatal.
    for (1 .. 100) {
        last unless -e $s->{pid};
        sleep 0.1;
    }
    $s->{started} = 0;
}

sub hup {
    my ($s) = @_;
    open my $fh, '<', $s->{pid} or die "SweepServer: no pid file at $s->{pid}: $!";
    my $pid = <$fh>;
    close $fh;
    chomp $pid;
    die "SweepServer: empty pid file" unless $pid && $pid =~ /^\d+$/;
    kill 'HUP', $pid or die "SweepServer: kill HUP $pid failed: $!";
    return $pid;
}

# --- filesystem helpers -----------------------------------------------------

# plant_orphan($state, $name, $mtime_epoch, $content) -> full path
sub plant_orphan {
    my ($state, $name, $mtime, $content) = @_;
    my $path = File::Spec->catfile($state, $name);
    _write($path, $content // "orphan\n");
    touch_mtime($path, $mtime) if defined $mtime;
    return $path;
}

sub plant_live {
    my ($state, $name, $content) = @_;
    my $path = File::Spec->catfile($state, $name);
    _write($path, $content // "live\n");
    return $path;
}

sub _write {
    my ($path, $content) = @_;
    open my $fh, '>', $path or die "cannot write $path: $!";
    print $fh $content;
    close $fh;
}

sub touch_mtime {
    my ($path, $mtime) = @_;
    my $atime = $mtime;
    utime $atime, $mtime, $path or die "cannot utime $path: $!";
}

# --- log helpers ------------------------------------------------------------

sub log_offset {
    my ($s) = @_;
    return -e $s->{log} ? (-s $s->{log} || 0) : 0;
}

sub log_since {
    my ($s, $pos) = @_;
    return '' unless -e $s->{log};
    open my $fh, '<', $s->{log} or return '';
    seek $fh, $pos, 0;
    my $body = do { local $/; <$fh> };
    close $fh;
    return defined $body ? $body : '';
}

# wait_for_log($s, $pos, qr/.../, $timeout) -> matched line string|undef
sub wait_for_log {
    my ($s, $pos, $re, $timeout) = @_;
    $timeout //= 15;
    my $deadline = time + $timeout;
    while (time < $deadline) {
        my $body = log_since($s, $pos);
        if ($body =~ /^(.*$re.*)$/m) {
            return $1;                  # the whole matching log line
        }
        sleep 0.2;
    }
    return undef;
}

sub wait_for_port {
    my ($port, $timeout) = @_;
    $timeout //= 10;
    my $deadline = time + $timeout;
    while (time < $deadline) {
        my $c = IO::Socket::INET->new(
            PeerAddr => '127.0.0.1', PeerPort => $port,
            Proto => 'tcp', Timeout => 0.5,
        );
        return 1 if $c;
        sleep 0.2;
    }
    return 0;
}

1;
