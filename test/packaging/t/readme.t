# run6-config-docs — README/AGENTS.md doc-contract proof (plain Test::More,
# no build, no httpd). Proves the F-A A3 docs hardening + the ACCESS_CONF
# convention line by grep over the committed files:
#   - README MFA section marks SessionCryptoPassphrase as MUST
#   - every SessionCookieName example line in README carries HttpOnly, and
#     Secure appears on the TLS-assumed example while the plain-HTTP reason
#     is stated (README + IT extra.conf.in)
#   - the upgrade note names all five ACCESS_CONF-downgraded directives
#   - the effective-lifetime line: min(minting, serving TOTPAuthExpires),
#     wall-clock from login, tighten-only
#   - the stateDir NAME_MAX >= 226 note
#   - AGENTS.md carries the ACCESS_CONF directive-context exception

use strict;
use warnings FATAL => 'all';
use File::Basename qw(dirname);
use File::Spec;
use Test::More;

# __FILE__ is RELATIVE under the Apache::Test harness — abs it first.
my $repo = dirname(dirname(dirname(dirname(File::Spec->rel2abs(__FILE__)))));
# Dynamic count (per-cookie-line tests + the pending-human SKIP) — no numeric plan.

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

# 4: upgrade note names all five downgraded directives.
for my $d (qw(TOTPAuthTokenDir TOTPAuthStateDir TOTPAuthUserFilenameMode
              TOTPAuthDisallowReuse TOTPAuthRateLimitDefault))
{
    ok $readme =~ /^\s*\Q$d\E,?\s*$/m || $readme =~ /\Q$d\E[^\n]*(?:ACCESS_CONF|htaccess)/,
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
# PENDING HUMAN: ristretto's house-rule hook forbids an agent writing
# AGENTS.md while a ristretto run is armed — the user lands the line; this
# skip names what unblocks it. Desired line carries "ACCESS_CONF" + the
# five directive names + ".htaccess".
SKIP: {
    skip 'pending human: user must land the AGENTS.md ACCESS_CONF directive-context convention line (hook forbids ristretto writing AGENTS.md while armed)', 1;
    ok $agents =~ /ACCESS_CONF[^\n]*\.htaccess|\.htaccess[^\n]*ACCESS_CONF/,
       'AGENTS.md: ACCESS_CONF .htaccess exception line present';
}

done_testing();
