# R06 — H1 fail-closed: `<stateDir>/<user>.lock` open failure must deny (401)
# + APLOG_ERR naming the user, not 2xx-with-log-noise (the run-1 F1 lost-update
# race). Privileged env (root chmod) required; skip-pending via it-run socket.

use strict;
use warnings FATAL => 'all';
use Apache::Test ();
use Apache::TestRequest;
use Apache::TestConfig;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';
use TOTP;
use Test::More;

plan tests => 3;

my $root = dirname(__FILE__);
my $state = "$root/state";
my $lock  = "$state/lockfail.lock";
my $code  = sprintf '%06d', TOTP::code(undef, int(time() / 30));

# seed the .lock so chmod 0000 targets an existing file (apr_file_open CREATE
# also works; make the file exist so the 0000 perm is authoritative).
system("touch $lock");

# snapshot the error_log size before the requests so cross-run lines can't
# false-positive the log grep below.
my $cfg = Apache::Test::config();
my $log = $cfg->error_log;
my $pos = -s $log;

# 1: chmod 0000 the .lock -> valid code must be denied 401.
system("chmod 0000 $lock");
{
    local $TODO = 'H1: lock open failure must deny (401), not 2xx-with-log-noise';
    my $denied = GET '/protected/lockfail/', username => 'lockfail', password => $code;
    ok $denied->code == 401, "lock open failure (chmod 0000 .lock) -> 401 not 2xx";
}

# 2: APLOG_ERR names the user + lock-open failure.
my $body = "";
if (-f $log) {
    open my $fh, '<', $log or die "cannot open error_log $log: $!";
    seek $fh, $pos, 0;
    $body = do { local $/; <$fh> };
    close $fh;
}
ok $body =~ /could not open lock file/ && $body =~ /lockfail/,
   'APLOG_ERR "could not open lock file" naming user lockfail logged';

# 3: restore perms -> next valid code succeeds (deny was lock-open, not burn).
system("chmod 0666 $lock");
my $ok = GET '/protected/lockfail/', username => 'lockfail', password => $code;
ok $ok->code == 200, "restored perms: valid code -> 2xx (fail-closed was lock-open specific)";
