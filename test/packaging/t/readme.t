# run6-config-docs — README/AGENTS.md doc-contract proof (plain Test::More,
# no build, no httpd). Proves the F-A A3 docs hardening + the ACCESS_CONF
# convention line by grep over the committed files:
#   - README MFA section marks SessionCryptoPassphrase as MUST
#   - every SessionCookieName example line in README carries HttpOnly, and
#     Secure appears on the TLS-assumed example while the plain-HTTP reason
#     is stated (README + IT extra.conf.in)
#   - the Debian example tree (conf/example.conf, examples README.md,
#     deploy-totp-debian.sh heredoc) carries the same cookie hardening
#     (HttpOnly; no Secure is fine because the vhost is plain HTTP, but the
#     reason must be stated)
#   - the upgrade note names all five ACCESS_CONF-downgraded directives
#   - the effective-lifetime line: min(minting, serving TOTPAuthExpires),
#     wall-clock from login, tighten-only
#   - the stateDir NAME_MAX >= 226 note
#   - AGENTS.md carries the ACCESS_CONF directive-context exception

use strict;
use warnings FATAL => 'all';
use File::Basename qw(dirname);
use File::Find;
use File::Spec;
use Test::More;

# __FILE__ is RELATIVE under the Apache::Test harness — abs it first.
my $repo = dirname(dirname(dirname(dirname(File::Spec->rel2abs(__FILE__)))));
# Dynamic count (per-cookie-line tests) — no numeric plan.

sub slurp { my ($p) = @_; open my $fh, '<', $p or die "cannot open $p: $!"; local $/; my $s = <$fh>; close $fh; return $s; }

my $readme   = slurp("$repo/README.md");
my $agents   = slurp("$repo/AGENTS.md");
my $extra_in = slurp("$repo/test/integration/conf/extra.conf.in");

# 1: MFA section marks SessionCryptoPassphrase as MUST (same line carries both).
ok $readme =~ /SessionCryptoPassphrase[^\n]*\bMUST\b|\bMUST\b[^\n]*SessionCryptoPassphrase/,
   'README: SessionCryptoPassphrase marked MUST';

# 2: every SessionCookieName example line in README carries HttpOnly.
my @cookie_lines = $readme =~ /^[^\n#]*SessionCookieName\s+\S+[^\n]*/mg;
ok @cookie_lines > 0, 'README: has SessionCookieName example lines';
for my $l (@cookie_lines) {
    like $l, qr/HttpOnly/, "README cookie example carries HttpOnly: $l";
}

# 3: Secure on the TLS-assumed example; plain-HTTP reason stated in README
#    AND in the IT extra.conf.in.
ok $readme =~ /SessionCookieName\s+\S+[^\n]*HttpOnly[^\n]*Secure|SessionCookieName\s+\S+[^\n]*Secure[^\n]*HttpOnly/,
   'README: TLS-assumed example carries Secure';
ok $readme =~ /Secure[^\n]*(?:plain.?HTTP|not sent over|would not be sent)|(?:plain.?HTTP)[^\n]*Secure/i,
   'README: plain-HTTP reason for omitting Secure stated';
ok $extra_in =~ /plain HTTP/i && $extra_in =~ /Secure/,
   'extra.conf.in: plain-HTTP harness reason for no Secure stated';

# 4: upgrade note names all five downgraded directives — anchored INSIDE the
#    "### Upgrading:" section block. The old proof-by-proxy alternative
#    \Q$d\E[^\n]*(?:ACCESS_CONF|htaccess) is satisfied by every row of the
#    directive-context table, so the note could lose all five names and stay
#    green.
my ($upgrade) = $readme =~ /^(### Upgrading:.*?)(?=^## |\z)/ms;
ok defined($upgrade) && $upgrade =~ /break on upgrade/,
   'README: Upgrading section present';
for my $d (qw(TOTPAuthTokenDir TOTPAuthStateDir TOTPAuthUserFilenameMode
              TOTPAuthDisallowReuseDefault TOTPAuthRateLimitDefault))
{
    ok defined($upgrade) && $upgrade =~ /\b\Q$d\E\b/,
       "README: upgrade note names $d";
}

# 5: effective-lifetime line: min(minting, serving TOTPAuthExpires),
#    wall-clock from login, tighten-only.
ok $readme =~ /min\((?:[^()]*TOTPAuthExpires[^()]*)\)/s,
   'README: effective lifetime is min(minting, serving TOTPAuthExpires)';
ok $readme =~ /wall.?clock/i && $readme =~ /tighten/i,
   'README: wall-clock basis + tighten-only stated';

# 6: stateDir NAME_MAX >= 226 note.
ok $readme =~ /NAME_MAX[^\n]*226|226[^\n]*NAME_MAX/,
   'README: NAME_MAX >= 226 stateDir note';

# 7: AGENTS.md convention line carries the ACCESS_CONF exception (grep-able).
#    Landed (was pending-human: the ristretto house-rule hook forbids an
#    agent writing AGENTS.md while a run is armed; the user asked for the
#    stale-ref sweep, which unblocked it). Line carries "ACCESS_CONF" +
#    ".htaccess" (plus the five directive names).
ok $agents =~ /ACCESS_CONF[^\n]*\.htaccess|\.htaccess[^\n]*ACCESS_CONF/,
   'AGENTS.md: ACCESS_CONF .htaccess exception line present';
for my $d (qw(TOTPAuthTokenDir TOTPAuthStateDir TOTPAuthUserFilenameMode
              TOTPAuthDisallowReuseDefault TOTPAuthRateLimitDefault))
{
    ok $agents =~ /\b\Q$d\E\b/,
       "AGENTS.md: context-mask line names $d";
}

# 8: the Debian example tree carries the same cookie hardening. Every
#    SessionCookieName line in the shipped example (conf/example.conf,
#    examples README.md code block, deploy-totp-debian.sh heredoc) must
#    carry HttpOnly; Secure may be dropped (plain-HTTP vhost) but the
#    plain-HTTP reason must be stated in the same file.
my %debian_example = (
    'conf/example.conf'       => "$repo/docs/examples/debian/conf/example.conf",
    'examples README.md'      => "$repo/docs/examples/debian/README.md",
    'deploy-totp-debian.sh'   => "$repo/test/packaging/deploy-totp-debian.sh",
);
for my $name (sort keys %debian_example) {
    my $txt = slurp($debian_example{$name});
    my @lines = $txt =~ /^[^\n#]*SessionCookieName\s+\S+[^\n]*/mg;
    ok @lines > 0, "$name: has SessionCookieName example lines";
    for my $l (@lines) {
        like $l, qr/HttpOnly/, "$name cookie example carries HttpOnly: $l";
    }
    ok $txt =~ /plain[^\n]*HTTP|HTTP[^\n]*plain/i,
       "$name: plain-HTTP reason for omitting Secure stated";
}

# 9: disallow-reuse-default-rename. The old directive name is retired from
#    every living surface; its ONLY sanctioned home is the README
#    "### Upgrading:" rename note (the breaking-change channel). The probe
#    string is assembled from halves so this file carries no literal and
#    the sweep below can cover readme.t itself.
my $old_dr = join('', 'TOTPAuthDisallow', 'Reuse');
my $new_dr = 'TOTPAuthDisallowReuseDefault';

# 9a: the Upgrading note carries the old name's retirement (§4 already
#     pins the five new names into the same block — not repeated here).
my ($up_pre, $up_blk) = ('', '');
if ($readme =~ /\A(.*?)(^### Upgrading:.*?)(?=^## |\z)/ms) {
    ($up_pre, $up_blk) = ($1, $2);
}
my $up_post = substr($readme, length($up_pre) + length($up_blk));
ok $up_blk =~ /\b\Q$old_dr\E\b/,
   'README: Upgrading note carries the rename (old name -> new name)';

# 9b: zero old-name occurrences in the living surfaces — src, test harness,
#     README body outside the Upgrading note, AGENTS.md, examples trees,
#     deploy heredoc. Historical/generated trees are not swept (not roots):
#     docs/ristretto, docs/security-audit stay as written per plan
#     Decisions; test/integration/conf/extra.conf is generated from
#     extra.conf.in at TEST time; logs/ and state dirs are runtime output.
my @viol;
find({ no_chdir => 1, wanted => sub {
    my $path = $_;
    return unless -f $path;
    return if -s $path > 4_000_000;    # bulky artifacts only, keep it fast
    (my $rel = $File::Find::name) =~ s/^\Q$repo\E\///;
    return if $rel =~ m{^(?:test/integration/(?:logs|state|state-b32)(?:/|$))};
    return if $rel eq 'test/integration/conf/extra.conf';
    open my $fh, '<', $path or return;
    my $ln = 0;
    while (my $line = <$fh>) {
        $ln++;
        push @viol, "$rel:$ln: $line" if $line =~ /\b\Q$old_dr\E\b/;
    }
    close $fh;
} }, grep { -e $_ } map { "$repo/$_" } qw(
    mod_authn_totp.c totp_core.c totp_core.h CMakeLists.txt AGENTS.md
    cmake debian test docs/examples docs/FILEFORMAT.md
));
for my $part (['README body (pre-Upgrading)',  $up_pre],
              ['README body (post-Upgrading)', $up_post]) {
    my ($tag, $txt) = @$part;
    my $ln = 0;
    for my $line (split /\n/, $txt) {
        $ln++;
        push @viol, "$tag:$ln: $line" if $line =~ /\b\Q$old_dr\E\b/;
    }
}
ok !@viol, 'old directive name retired from every living surface'
    or diag join("\n", @viol);

# 9c: the rename REACHED the operator-facing example surfaces (renamed, not
#     dropped) — the conf/README/deploy copies have no runtime proof, so a
#     presence grep is the honest cheapest check.
for my $p (qw(
    docs/examples/basic/README.md
    docs/examples/basic/conf/totp-authn.conf
    docs/examples/debian/README.md
    docs/examples/debian/conf/example.conf
    test/packaging/deploy-totp-debian.sh
)) {
    ok slurp("$repo/$p") =~ /\b\Q$new_dr\E\b/, "$p: carries the renamed directive";
}

done_testing();
