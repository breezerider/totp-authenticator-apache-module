#!/usr/bin/perl
# test/packaging/provision.t — behaviour of the generated provision-totp-user.
#
# Standalone Test::More (no httpd, no Apache::Test, no root). Every assertion
# configures the project into a throwaway build dir and drives the generated
# CLI; nothing under the repo or the system is modified except inside
# File::Temp dirs.
use strict;
use warnings;

use Test::More;
use File::Temp ();
use File::Basename qw(dirname);
use File::Spec;
use Cwd qw(abs_path);

my $HERE = dirname(abs_path(__FILE__));
my $ROOT = abs_path("$HERE/../..");              # test/packaging -> repo root

sub slurp {
    my ($path) = @_;
    open my $fh, '<', $path or return undef;
    local $/;
    my $s = <$fh>;
    close $fh;
    return $s;
}

sub printable {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s =~ s/([^\x20-\x7e])/sprintf('<%02x>', ord $1)/ge;
    return $s;
}

# POSIX single-quote quoting: safe for spaces, CR/LF, backslashes and bytes.
sub shquote {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s =~ s/'/'"'"'/g;
    return "'$s'";
}

# The generated script path, set once by make_script() below.
my ($SCRIPT_DIR, $SCRIPT);

# Run the generated CLI, capturing stdout+stderr and the real exit status.
# $ENV{FILENAME_MODE} is whatever the caller set (local-ised by the caller).
sub run_script {
    my (@args) = @_;
    my $cmd = join ' ', map { shquote($_) } ($SCRIPT, @args);
    my $out = qx{$cmd 2>&1};
    return ($out // '', $? >> 8);
}

my $EXPECTED_VERSION = do {
    my $cm = slurp("$ROOT/CMakeLists.txt") // '';
    $cm =~ /project\s*\(\s*mod_authn_totp\s+VERSION\s+([0-9][0-9.]*)/ ? $1 : 'unknown';
};

# One configure, reused for every behavioural assertion. The result is cached
# in-process, so the few sub-configure dirs below stay the only extra
# configures.
sub make_script {
    return ($SCRIPT_DIR, $SCRIPT) if $SCRIPT;
    my %opt = @_;
    $SCRIPT_DIR = File::Temp->newdir(CLEANUP => 1);
    my @cmd = ('cmake', '-S', $ROOT, '-B', "$SCRIPT_DIR/build",
               '-DTOTP_ENABLE_INTEGRATION_TESTS=OFF');
    push @cmd, map { "-D$_=$opt{$_}" } sort keys %opt;
    qx{@cmd >"$SCRIPT_DIR/configure.log" 2>&1};
    $SCRIPT = "$SCRIPT_DIR/build/provision-totp-user";
    return ($SCRIPT_DIR, $SCRIPT);
}

sub configure_script {
    my (%opt) = @_;
    my $dir = File::Temp->newdir(CLEANUP => 1);
    my @cmd = ('cmake', '-S', $ROOT, '-B', "$dir/build",
               '-DTOTP_ENABLE_INTEGRATION_TESTS=OFF');
    push @cmd, map { "-D$_=$opt{$_}" } sort keys %opt;
    my $out = qx{@cmd 2>&1};
    return ($dir, "$dir/build/provision-totp-user", $? >> 8, $out);
}

# =========================================================================
# 1. build: configure_file produces a runnable script (+ D1 guard)
# =========================================================================
make_script();
ok -f $SCRIPT, 'build tree contains provision-totp-user';
ok -x $SCRIPT, 'the generated script is executable';

my $src = slurp($SCRIPT) // '';
unlike $src, qr/\@[A-Z][A-Z0-9_]*\@/, 'no unsubstituted @PLACEHOLDER@ remains';

my $syntax = qx{$^X -c $SCRIPT 2>&1};
is $? >> 8, 0, 'generated script passes perl -c';

my ($version, $vrc) = run_script('--version');
is $vrc, 0, '--version exits 0';
like $version, qr/^provision-totp-user \Q$EXPECTED_VERSION\E /m,
    '--version reports the project version';

{
    my $broken = "$SCRIPT_DIR/broken-provision";
    my $text = $src;
    $text =~ s/FILENAME_MODE_CFG\s*=>\s*'raw'/FILENAME_MODE_CFG => 'bogus'/;
    open my $fh, '>', $broken or die $!;
    print {$fh} $text;
    close $fh;
    chmod 0755, $broken;
    my $out = qx{$broken --version 2>&1};
    is $? >> 8, 2, 'a broken injected FILENAME_MODE_CFG makes the script exit 2';
    like $out, qr/FILENAME_MODE_CFG/, 'the guard names the broken constant';
}

# =========================================================================
# 2. family table: injected user/group/data-dir per TOTP_DISTRO_FAMILY
# =========================================================================
my $runs = {
    debian => { user => 'www-data', group => 'www-data', data => '/var/lib/totp' },
    rhel   => { user => 'apache',   group => 'apache',   data => '/var/lib/totp' },
    suse   => { user => 'wwwrun',   group => 'www',      data => '/var/lib/totp' },
};
for my $fam (sort keys %$runs) {
    my ($dir, $script, $rc) = configure_script(TOTP_DISTRO_FAMILY => $fam);
    is $rc, 0, "configure -DTOTP_DISTRO_FAMILY=$fam succeeds";
    my $s = slurp($script) // '';
    like $s, qr/use constant\s+DISTRO_FAMILY_CFG\s*=>\s*'\Q$fam\E'/,
        "$fam: generated script pins the resolved family";
    like $s, qr/use constant\s+APACHE_USER_CFG\s*=>\s*'\Q$runs->{$fam}{user}\E'/,
        "$fam: injected Apache user";
    like $s, qr/use constant\s+APACHE_GROUP_CFG\s*=>\s*'\Q$runs->{$fam}{group}\E'/,
        "$fam: injected Apache group";
    like $s, qr/use constant\s+DATA_DIR_CFG\s*=>\s*'\Q$runs->{$fam}{data}\E'/,
        "$fam: injected data dir";
}

# =========================================================================
# 3. unknown family fails naming the var; auto-detect resolves a known family
# =========================================================================
{
    my $dir = File::Temp->newdir(CLEANUP => 1);
    my $out = qx{cmake -S $ROOT -B "$dir/b" -DTOTP_DISTRO_FAMILY=bogus 2>&1};
    isnt $? >> 8, 0, 'unknown TOTP_DISTRO_FAMILY fails configure';
    like $out, qr/TOTP_DISTRO_FAMILY must be auto, debian, rhel, suse or fallback/,
        'configure names TOTP_DISTRO_FAMILY';
}
{
    my ($dir, $script, $rc) = configure_script();   # no family override
    is $rc, 0, 'auto detection configure succeeds';
    like slurp($script) // '',
        qr/use constant\s+DISTRO_FAMILY_CFG\s*=>\s*'(debian|rhel|suse|fallback)'/,
        'auto detection resolves a known family without failing';
}

# =========================================================================
# 4. shared default: one TOTP_FILENAME_MODE drives script + totp_defaults.h
# =========================================================================
{
    my ($dir, $script, $rc) =
        configure_script(TOTP_FILENAME_MODE => 'base32');
    is $rc, 0, 'configure with -DTOTP_FILENAME_MODE=base32 succeeds';
    like slurp($script) // '',
        qr/use constant\s+FILENAME_MODE_CFG\s*=>\s*'base32'/,
        'script default is base32';
    like slurp("$dir/build/totp_defaults.h") // '',
        qr/#define\s+TOTP_DEFAULT_FILENAME_MODE\s+"base32"/,
        'module compile-time default is base32';
}
{
    my ($dir, $script, $rc) = configure_script();      # default configure
    is $rc, 0, 'default configure succeeds';
    like slurp($script) // '',
        qr/use constant\s+FILENAME_MODE_CFG\s*=>\s*'raw'/,
        'default configure leaves the script default raw';
    like slurp("$dir/build/totp_defaults.h") // '',
        qr/#define\s+TOTP_DEFAULT_FILENAME_MODE\s+"raw"/,
        'default configure leaves the module default raw';
}

# =========================================================================
# 5. install destination
# =========================================================================
{
    my $dir = File::Temp->newdir(CLEANUP => 1);
    my $out = qx{cmake -S $ROOT -B "$dir/b" -DCMAKE_INSTALL_PREFIX=/usr -DTOTP_ENABLE_INTEGRATION_TESTS=OFF 2>&1};
    is $? >> 8, 0, 'configure with a scratch install prefix succeeds';
    qx{cmake --build "$dir/b" -j --target mod_authn_totp 2>&1};
    # DESTDIR stages the absolute Apache module dir too, so the whole install
    # tree lands under $dir without root.
    local $ENV{DESTDIR} = $dir;
    qx{cmake --install "$dir/b" 2>&1};
    is $? >> 8, 0, 'cmake --install succeeds';
    ok -f "$dir/usr/libexec/provision-totp-user",
        'installs to <prefix>/libexec/provision-totp-user';
    ok -x "$dir/usr/libexec/provision-totp-user",
        'installed script is executable';
}

# =========================================================================
# 6. golden vectors — the module's G12 basenames
# =========================================================================
my @vec = (
    ['alice@example.org',        'base32', 'b32.MFWGSY3FIBSXQYLNOBWGKLTPOJTQ'],
    ['t23email@example.org',     'base32', 'b32.OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH'],
    ['user+tag@sub.example.com', 'base32', 'b32.OVZWK4RLORQWOQDTOVRC4ZLYMFWXA3DFFZRW63I'],
    ['a.b+c-d_e@f',              'base32', 'b32.MEXGEK3DFVSF6ZKAMY'],
    ['Alice',                    'base32', 'b32.IFWGSY3F'],
    ['testuser',                 'base32', 'b32.ORSXG5DVONSXE'],
    ['alice',                    'raw',    'alice'],
);
for my $v (@vec) {
    my ($u, $mode, $want) = @$v;
    my ($out, $rc) = run_script('--dry-run', "--username=$u", "--filename-mode=$mode");
    is $rc, 0, "$mode:" . printable($u) . ' accepted';
    like $out, qr/^  basename      : \Q$want\E$/m,
        "$mode:" . printable($u) . " -> $want (matches the module's G12 vector)";
}

# =========================================================================
# 7. validator table
# =========================================================================
my @bad = (
    ['raw',    'alice@example.org'],
    ['raw',    'a.b'],
    ['raw',    'a' x 193],
    ['base32', '.hidden'],
    ['base32', 'a/b'],
    ['base32', 'a\\b'],
    ['base32', 'a|b'],
    ['base32', "a\rb"],
    ['base32', "a\nb"],
    ['base32', "a\tb"],
    ['base32', 'a b'],
    # Punctuation outside the whitelist. These specifically catch the
    # numeric-vs-string drift: a byte compared as a NUMBER matches [0-9] via
    # its decimal stringification, so 'a#b' (0x23 -> "35") would slip through.
    ['base32', 'a!b'],
    ['base32', 'a"b'],
    ['base32', 'a#b'],
    ['base32', 'a$b'],
    ['base32', 'a%b'],
    ['base32', 'a&b'],
    ['base32', "a'b"],
    ['base32', 'a(b'],
    ['base32', 'a)b'],
    ['base32', 'a*b'],
    ['base32', 'a,b'],
    ['base32', 'a:b'],
    ['base32', 'a;b'],
    ['base32', 'a<b'],
    ['base32', 'a=b'],
    ['base32', 'a>b'],
    ['base32', 'a?b'],
    ['base32', 'a[b'],
    ['base32', 'a]b'],
    ['base32', 'a^b'],
    ['base32', 'a`b'],
    ['base32', 'a{b'],
    ['base32', 'a}b'],
    ['base32', 'a~b'],
    # ...then the remaining reject classes: high bytes, over-length, dot-only.
    ['base32', 'caf' . "\xc3\xa9"],
    ['base32', 'a' x 129],
    ['base32', '..'],
    ['base32', '.'],
);
for my $v (@bad) {
    my ($mode, $u) = @$v;
    my ($out, $rc) = run_script('--dry-run', "--username=$u", "--filename-mode=$mode");
    isnt $rc, 0, "$mode: refuses " . printable($u);
}
for my $v (['raw', 'a' x 192], ['base32', 'a' x 128],
           ['base32', 'a.b+c-d_e@f'], ['base32', 'A9']) {
    my ($mode, $u) = @$v;
    my ($out, $rc) = run_script('--dry-run', "--username=$u", "--filename-mode=$mode");
    is $rc, 0, "$mode: accepts length/charset boundary " . printable($u);
}

# =========================================================================
# 8. --dry-run writes nothing
# =========================================================================
my $work = File::Temp->newdir(CLEANUP => 1);
my ($out, $rc) = run_script('--dry-run', '--username=alice', "--data-dir=$work/d");
is $rc, 0, '--dry-run exits 0';
like $out, qr/^  token file    : \Q$work\E\/d\/users\/alice/m,
    '--dry-run prints the resolved token path';
like $out, qr/<generated:20 random bytes>/, '--dry-run does not print a secret';
ok !-e "$work/d", '--dry-run created no directory';
ok !-e "$work/d/users/alice", '--dry-run wrote no token file';

# =========================================================================
# 9. real run: exact token-file shape and modes
# =========================================================================
my $tok = "$work/real/users/alice";
($out, $rc) = run_script('--username=alice', "--data-dir=$work/real",
    '--secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', '--scratch', '2');
is $rc, 0, 'real run exits 0';
my $body = slurp($tok);
my @lines = split /\n/, $body;
is $lines[0], 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 'line 1 is the base32 secret';
is $lines[1], '" RATE_LIMIT 5 300', 'line 2 is the rate-limit option';
is $lines[2], '" WINDOW_SIZE 1', 'line 3 is the window option';
like $lines[3], qr/^\d{8}$/, 'line 4 is an 8-digit scratch code';
like $lines[4], qr/^\d{8}$/, 'line 5 is an 8-digit scratch code';
is scalar @lines, 5, 'exactly five lines, no trailing blank';
ok $body =~ /\n\z/, 'file ends with a newline';
is((stat $tok)[2] & 07777, 0640, 'token file mode is 0640');
ok -d "$work/real/state", 'the state dir was created';
is((stat "$work/real/state")[2] & 07777, 0750, 'state dir mode is 0750');

# =========================================================================
# 10. refuses overwrite; --force writes .bak
# =========================================================================
($out, $rc) = run_script('--username=alice', "--data-dir=$work/real",
    '--secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
is $rc, 2, 'second run without --force exits 2';
like $out, qr/exists; pass --force/, 'the refusal names --force';
is slurp($tok), $body, 'refused run left the token file untouched';
ok !-e "$tok.bak", 'refused run wrote no .bak';

($out, $rc) = run_script('--username=alice', "--data-dir=$work/real",
    '--secret=JBSWY3DPEHPK3PXP', '--force');
is $rc, 0, '--force run exits 0';
is slurp("$tok.bak"), $body, '.bak holds the pre-existing bytes';
like slurp($tok), qr/^JBSWY3DPEHPK3PXP$/m, 'the token file now holds the new secret';

# =========================================================================
# 11. otpauth URI
# =========================================================================
($out, $rc) = run_script('--dry-run', '--username=alice@example.org',
    '--filename-mode=base32', '--issuer=My App');
like $out,
    qr{^  otpauth uri   : otpauth://totp/My%20App%3Aalice%40example\.org\?secret=.*&issuer=My%20App&algorithm=SHA1&digits=6&period=30$}m,
    'URI: encoded label, configured issuer, explicit algorithm/digits/period';

# =========================================================================
# 12. FILENAME_MODE precedence
# =========================================================================
($out, $rc) = run_script('--dry-run', '--username=alice');
like $out, qr/^  filename mode : raw   \(source: configured default\)$/m,
    'no flag, no env -> configured default';
{
    local $ENV{FILENAME_MODE} = 'base32';
    ($out, $rc) = run_script('--dry-run', '--username=alice');
}
like $out, qr/^  filename mode : base32   \(source: FILENAME_MODE\)$/m,
    'env beats the configured default';
{
    local $ENV{FILENAME_MODE} = 'base32';
    ($out, $rc) = run_script('--dry-run', '--username=alice', '--filename-mode=raw');
}
like $out, qr/^  filename mode : raw   \(source: --filename-mode\)$/m,
    '--filename-mode beats the env';
($out, $rc) = run_script('--dry-run', '--username=alice', '--filename-mode=Base32');
is $rc, 0, '--filename-mode is case-insensitive (Base32 accepted)';
($out, $rc) = run_script('--dry-run', '--username=alice', '--filename-mode=bogus');
isnt $rc, 0, '--filename-mode=bogus is refused';
like $out, qr/raw\|base32/, 'the refusal names the accepted values';

# =========================================================================
# 13. secret validation and scratch range
# =========================================================================
for my $bad ('ABC1', 'aaaaaaaaaaaaaaaa', 'AAAAAAAAA') {
    ($out, $rc) = run_script('--dry-run', '--username=alice', "--secret=$bad");
    isnt $rc, 0, "invalid --secret refused: $bad";
}
($out, $rc) = run_script('--dry-run', '--username=alice', '--secret=ABCDEFG');
is $rc, 0, 'a valid 7-char secret is accepted (RFC4648 length class)';
($out, $rc) = run_script('--dry-run', '--username=alice', '--scratch', '11');
isnt $rc, 0, '--scratch 11 is refused (module cap 10)';

# =========================================================================
# 14. htpasswd opt-in
# =========================================================================
($out, $rc) = run_script('--dry-run', '--username=alice', '--password=s3cret');
like $out, qr/^  htpasswd      : .*htpasswd   \(add-or-update alice\)$/m,
    '--password implies the htpasswd step';
($out, $rc) = run_script('--dry-run', '--username=alice', '--password=s3cret', '--no-htpasswd');
isnt $rc, 0, '--password with --no-htpasswd is a usage error';

SKIP: {
    skip 'htpasswd not installed', 3
        unless $ENV{PATH} && grep { -x "$_/htpasswd" } split /:/, $ENV{PATH};
    my $hd = File::Temp->newdir(CLEANUP => 1);
    my ($o, $r) = run_script('--username=alice', "--data-dir=$hd/d", '--password=s3cret');
    is $r, 0, 'run with --password exits 0';
    ok -f "$hd/d/users/htpasswd", 'htpasswd file created inside the users dir';
    like slurp("$hd/d/users/htpasswd") // '', qr/^alice:\S+/,
        'htpasswd carries the user record';
}

# =========================================================================
# 15. packaging manifest
# =========================================================================
my $install = slurp("$ROOT/debian/libapache2-mod-authn-totp.install") // '';
unlike $install, qr{usr/libexec/provision-totp-user},
    '.install manifest must NOT list the generated script — dh_auto_install '
    . 'places it via the single-binary destdir, and a row makes dh_install '
    . 'hunt debian/tmp and abort the package build';
like slurp("$ROOT/debian/rules") // '', qr/-DTOTP_DISTRO_FAMILY=debian/,
    'debian/rules pins the Debian family';
like slurp("$ROOT/debian/control") // '', qr/^Recommends: apache2-utils$/m,
    'the binary package recommends apache2-utils for --htpasswd';

# =========================================================================
# 16. deploy-totp-debian.sh delegation (static)
# =========================================================================
my $deploy = slurp("$ROOT/test/packaging/deploy-totp-debian.sh") // '';
like $deploy, qr{^PROVISION_TOTP_USER="\$\{PROVISION_TOTP_USER:-/usr/libexec/provision-totp-user\}"$}m,
    'deploy script defines the provisioner path with the libexec default';
like $deploy, qr{--filename-mode "\$FILENAME_MODE"},
    'deploy script passes the filename mode through';
like $deploy, qr{^\s*TOTPAuthUserFilenameMode \$\{?FILENAME_MODE\}?$}m,
    'deploy script emits the matching module directive';
like $deploy, qr{FILENAME_MODE="\$\{FILENAME_MODE:-raw\}"},
    'deploy script defaults the mode to raw';

unlike $deploy, qr{\bprintf\b[^\n]*RATE_LIMIT[^\n]*>\s*"\$TOKEN_FILE"},
    'inline token-file write is gone';
unlike $deploy, qr{\bTOTP_SECRET=}, 'inline secret generation is gone';
unlike $deploy, qr{\bBASE32=}, 'inline base32 secret alphabet is gone';
unlike $deploy, qr{\bhtpasswd\s+-bc},
    'inline htpasswd creation is gone (delegated via --htpasswd)';

# =========================================================================
# 17. gen_password: rejection sampling, not modulo bias
# =========================================================================
# `% 62` on a full 0..255 byte over-weights the first 8 symbols ('a'..'h') by
# ~25%. Assert the property that matters — no single symbol is favoured — by
# sampling the generator many times and checking the observed spread is within
# what uniform sampling produces. This is a statistical test with a wide
# margin, so it cannot flake on true uniform output; modulo bias (a 25% skew on
# 8 of 62 symbols) is far outside the margin.
{
    my $script_src = slurp($SCRIPT) // '';
    like $script_src, qr/next if \$b >= 248;/,
        'gen_password discards the 8 values that would bias `% 62`';

    # Drive the generated script's own generator in-process.
    my $probe = qx{$^X -e '
        my \$src = do { local \$/; open my \$fh, "<", q{$SCRIPT} or die; <\$fh> };
        # Pull out just gen_password + read_urandom and eval them.
        my (\$ru) = \$src =~ /(sub read_urandom \{.*?\n\})/s;
        my (\$gp) = \$src =~ /(sub gen_password \{.*?\n\})/s;
        die "extract failed" unless \$ru && \$gp;
        eval \$ru; die \$@ if \$@;
        eval \$gp; die \$@ if \$@;
        my %h;
        for (1 .. 4000) { \$h{\$_}++ for split //, gen_password() }
        print join(" ", map { \$h{\$_} // 0 } sort keys %h);
    ' 2>/dev/null};

    my @counts = split ' ', $probe;
    if (@counts != 62) {
        fail "password symbol histogram has 62 buckets (got " . scalar(@counts) . ")";
    } else {
        my $total = 0;
        $total += $_ for @counts;
        my $expected = $total / 62;
        my $max_dev  = 0;
        for my $c (@counts) {
            my $d = abs($c - $expected) / $expected;
            $max_dev = $d if $d > $max_dev;
        }
        # Uniform sampling over 4000*16 draws: per-symbol sigma is ~sqrt(npq)
        # ~ 32, i.e. ~5% of the mean. Modulo bias would put 8 symbols at
        # +25%. A 15% ceiling separates the two by a wide margin.
        ok $max_dev < 0.15,
            sprintf('all 62 symbols within 15%% of the mean (max deviation %.1f%%)',
                    $max_dev * 100);
        my $min = (sort { $a <=> $b } @counts)[0];
        ok $min > 0, 'every symbol actually appears';
    }
}

# =========================================================================
# 18. run-5 F8: gen_scratch uses rejection sampling — no modulo bias
# =========================================================================
# The audit measured the OLD raw `% 100_000_000` at P(code >= 94,967,296) =
# 0.049196 against uniform 0.050327 (z = -23). Statistical power over that
# 0.001 gap needs ~10^6 draws, so the probe replicates the script's exact
# generator math (rejection at words >= 42e8, then % 10^8 — the one-liner
# grep above pins the script to that math) over 10^7 words and chi^2-tests
# the 100-bucket histogram against uniform. Under the biased model the
# chi^2 explodes (~2x df over 100 buckets at 39k bucket samples); under
# uniform it is chi^2_100 ~ 100 +- 14.
# (A in-process extraction of gen_scratch cannot reach this power: it re-opens
# /dev/urandom per 4-byte draw.)
{
    like slurp($SCRIPT) // '', qr/next if \$w >= 4_200_000_000;/,
        'gen_scratch rejects surplus words above the last multiple of 1e8';

    # Probe: replicate the script's generator math at high power (the
    # in-process extraction cannot: read_urandom re-opens /dev/urandom per
    # 4-byte draw). 10^7 words -> ~3.9e6 accepted codes -> ~39k/bucket.
    my ($probe_fh, $probe_path) =
        File::Temp::tempfile(TEMPLATE => "probXXXXXX",
                             DIR => File::Spec->tmpdir(), SUFFIX => '.pl');
    print $probe_fh <<'PROBE';
open my $u, '<:raw', '/dev/urandom' or die;
my $buf;
read($u, $buf, 40_000_000) or die;
my @w = unpack 'N*', $buf;
my %b;
my $n = 0;
for my $v (@w) {
    next if $v >= 4_200_000_000;
    $b{ int(($v % 100_000_000) / 1_000_000) }++;
    $n++;
}
my $chi2 = 0;
my $exp = $n / 100;
for my $k (0 .. 99) {
    my $d = ($b{$k} // 0) - $exp;
    $chi2 += $d * $d / $exp;
}
printf "%.1f", $chi2;
PROBE
    close $probe_fh;
    my $probe = qx{$^X $probe_path 2>/dev/null};
    unlink $probe_path;

    if ($probe !~ /^\d+\.?\d*$/) {
        fail "gen_scratch chi2 probe ran (got: " . printable($probe) . ")";
    } else {
        # chi^2 under uniform: ~100 +- 14; biased reproduces ~204 +- 14.
        cmp_ok $probe, '<', 160,
            "gen_scratch 100-bucket chi2 = $probe is uniform (biased yields ~200)";
    }
}

# =========================================================================
# 19. run-5 F9: b32_valid pad cap matches the module decoder (max 6 pads)
# =========================================================================
for my $acc ('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',   # no pads
             'GEZDGNBVGY==',                        # 2 pads
             'GEZDGNBVGY======',                    # 6 pads (decoder max)
) {
    my ($out, $rc) = run_script('--dry-run', '--username=alice', "--secret=$acc");
    is $rc, 0, "secret with <=6 pads accepted: $acc";
}
for my $ref ('GEZDGNBVGY=======',      # 7 pads — module decoder rejects
             'GEZDGNBVGY========')     # 8 pads — also decoder-impossible
{
    my ($out, $rc) = run_script('--dry-run', '--username=alice', "--secret=$ref");
    isnt $rc, 0, "secret with 7+ pads refused: $ref";
    like $out, qr/not valid base32/, 'the refusal names base32 validation';
}

# =========================================================================
# 20. run-5 F2: symlink-unsafe file operations now refused
# =========================================================================
{
    # 20a. plaintext-supplied hostile dir: group/world-writable users dir
    my $t20 = File::Temp->newdir(CLEANUP => 1);
    mkdir "$t20/users", 0777;
    chmod 0777, "$t20/users";   # beat the 022 umask mkdir applies
    my ($o, $r) = run_script('--username=alice', "--data-dir=$t20/d",
        '--users-dir', "$t20/users",
        '--secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    isnt $r, 0, 'pre-existing 0777 users dir is refused (run-5 F2)';
    like $o, qr/writable-by-others/, 'the refusal names the world-writable dir';

    # 20b. symlinked users dir
    my $tokdir = "$t20/realusers";
    mkdir $tokdir, 0750;
    symlink $tokdir, "$t20/users-link";
    ($o, $r) = run_script('--username=alice', "--data-dir=$t20/d",
        '--users-dir', "$t20/users-link",
        '--secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    isnt $r, 0, 'symlinked users dir is refused (run-5 F2)';
    like $o, qr/is a symlink/, 'the refusal names the symlinked dir';

    # 20c. tmp-symlink attack: plant the OLD tmp shape everywhere a $$.tmp
    # guesser could land it. The fixed tmp name carries 64 random bits, so a
    # planted link is unadoptable — the assertion is that the attack DOES
    # NOT exfiltrate the secret into the attacker drop file.
    my $t20c = File::Temp->newdir(CLEANUP => 1);
    my $drop = "$t20c/attacker-drop";
    mkdir "$t20c/users", 0750;
    for my $pid (100 .. 700) {
        symlink $drop, "$t20c/users/alice.tmp.$pid";
    }
    ($o, $r) = run_script('--username=alice', "--data-dir=$t20c/d",
        '--users-dir', "$t20c/users",
        '--secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    is $r, 0, 'run succeeds despite 600 planted $$.tmp-name links';
    ok !-l "$t20c/users/alice", 'the token file is not a symlink';
    my $tok20c = slurp("$t20c/users/alice") // '';
    is $tok20c, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n"
              . "\x22 RATE_LIMIT 5 300\n\x22 WINDOW_SIZE 1\n",
        'the token file holds the real secret (not attacker content)';
    # the attacker drop was never written through any of the planted links
    ok !-e $drop || -z $drop, 'attacker drop file contains no token content';

    # 20d. dangling .bak symlink on a --force run: the old -e guard missed
    # the dangling link and File::Copy wrote the PREVIOUS secret through it.
    my $t20d = File::Temp->newdir(CLEANUP => 1);
    my $dropbak = "$t20d/dropbak";
    my $tokd = "$t20d/d/users/alice";
    ($o, $r) = run_script('--username=alice', "--data-dir=$t20d/d",
        '--secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
    is $r, 0, 'first provisioning succeeds (20d setup)';
    symlink $dropbak, "$tokd.bak";
    ($o, $r) = run_script('--username=alice', "--data-dir=$t20d/d",
        '--secret=JBSWY3DPEHPK3PXP', '--force');
    isnt $r, 0, '--force with a dangling .bak symlink is refused';
    like $o, qr/is a symlink/, 'the refusal names the .bak symlink';
    my $body20d = slurp($tokd) // '';
    like $body20d, qr/GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ/,
        'the old secret is still in the token file (no .bak exfil run started)';
    # the attacker drop was NOT written with the pre-existing secret
    ok !-e $dropbak, 'the drop target does not hold the previous secret';
}

# =========================================================================
# 21. run-5 F3: QR PNG is pre-created at 0640 (no umask window)
# =========================================================================
{
    my $qr_bin = grep { -x "$_/qrencode" } split /:/, $ENV{PATH};
    SKIP: {
        skip 'qrencode not installed', 3 unless $qr_bin;
        my $t21 = File::Temp->newdir(CLEANUP => 1);
        my ($o, $r) = run_script('--username=alice', "--data-dir=$t21/d",
            '--secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
            '--qr-out', "$t21/qr.png");
        is $r, 0, 'a --qr-out run exits 0';
        is((stat "$t21/qr.png")[2] & 07777, 0640, 'the PNG lands at 0640');
        ok !-l "$t21/qr.png", 'the PNG is a regular file';
        # static proof: the sysopen pre-create happens BEFORE the qrencode
        # system() call in the generated script (the pre-create is the
        # window-closure; source order is the checkable artifact without an
        # inotify racer).
        my $src = slurp($SCRIPT) // '';
        my $pre   = index($src, 'cannot pre-create');
        my $qrsys = index($src, "qrencode could not write");
        ok $pre >= 0 && $qrsys >= 0 && $pre < $qrsys,
            'the 0640 pre-create precedes the qrencode write (F3 order)';
    }
}

# =========================================================================
# 22. run-5 F4/F5: dry-run redaction + de-argv secret supply
# =========================================================================
{
    my $SEC = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
    my ($o, $r) = run_script('--dry-run', '--username=alice', "--secret=$SEC");
    is $r, 0, 'dry-run with an operator secret exits 0';
    unlike $o, qr/\Q$SEC\E/,
        'run-5 F4: a dry-run report carries zero secret characters';
    like $o, qr/secret=<redacted>/, 'the URI secret is marked <redacted>';

    # wet run keeps the scannable URI (the point of --qr/screen entry)
    my $t22 = File::Temp->newdir(CLEANUP => 1);
    ($o, $r) = run_script('--username=alice', "--data-dir=$t22/d", "--secret=$SEC");
    is $r, 0, 'wet run exits 0';
    like $o, qr/\Q$SEC\E/, 'the wet run still prints the scannable URI';

    # --secret-env: same secret, but not on argv
    {
        local $ENV{TOTP_TEST_SECRET} = $SEC;
        ($o, $r) = run_script('--dry-run', '--username=alice',
                              '--secret-env=TOTP_TEST_SECRET');
    }
    is $r, 0, '--secret-env resolves the secret from the environment';
    like $o, qr/secret=<redacted>/, '--secret-env dry-run is redacted too';
    ($o, $r) = run_script('--dry-run', '--username=alice',
                          '--secret-env=TOTP_TEST_UNSET_VAR');
    isnt $r, 0, 'an unset --secret-env variable is a usage error';
}

done_testing;
