# R09 — run6-config-docs: ACCESS_CONF context-downgrade proof.
#
# Five directives must be refused from `.htaccess` (context mask ACCESS_CONF:
# `<Directory>`/`<Location>` in .conf only):
#   TOTPAuthTokenDir, TOTPAuthStateDir, TOTPAuthUserFilenameMode,
#   TOTPAuthDisallowReuseDefault, TOTPAuthRateLimitDefault
#
# Mechanism: httpd aborts an .htaccess at its FIRST disallowed directive, so
# one file carrying all five would prove only the first. The harness therefore
# hosts five fixture dirs under htdocs/htx/<case>/ (extra.conf.in wires
# AccessFileName .htaccess + AllowOverride AuthConfig for the subtree), each
# carrying exactly ONE of the five directives in a single-directive .htaccess.
# A GET to each dir must fail with 500 and the error_log delta must carry the
# `[core:alert]` line `<directive> not allowed here`.
#
# Pre-fix (OR_AUTHCFG) these parse fine under AllowOverride AuthConfig, so
# this test is red on the old masks (no 500, no alert line) and green after
# the downgrade. Directory-set usage stays legal: every other IT section sets
# these directives in <Directory>/<Location> .conf blocks and configtest
# would fail on any accidental mask breakage.

use strict;
use warnings FATAL => 'all';
use Apache::Test ();
use Apache::TestRequest;
use Apache::TestConfig;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';
use Test::More;

plan tests => 10;

my @cases = qw(tokendir statedir filenamemode disallowreuse ratelimitdefault);
my %directive = (
    tokendir         => 'TOTPAuthTokenDir',
    statedir         => 'TOTPAuthStateDir',
    filenamemode     => 'TOTPAuthUserFilenameMode',
    disallowreuse    => 'TOTPAuthDisallowReuseDefault',
    ratelimitdefault => 'TOTPAuthRateLimitDefault',
);

# Snapshot the error_log size BEFORE the requests so earlier lines (other
# tests, harness chatter) cannot false-positive the greps below.
my $cfg = Apache::Test::config();
my $log = $cfg->error_log;
my $pos = -s $log;

# 1: each single-directive .htaccess must abort the request with 500.
for my $c (@cases) {
    my $r = GET "/htx/$c/";
    ok $r->code == 500,
       "htx/$c: .htaccess with $directive{$c} -> 500, not allowed (got "
       . $r->code . ")";
}

# 2: the error_log delta must name EACH directive with the core alert string.
my $body = '';
if (-f $log) {
    open my $fh, '<', $log or die "cannot open error_log $log: $!";
    seek $fh, $pos, 0;
    $body = do { local $/; <$fh> };
    close $fh;
}
for my $c (@cases) {
    my $d = $directive{$c};
    ok $body =~ /\Q$d\E not allowed here/,
       "htx/$c: error_log carries \"$d not allowed here\"";
}
