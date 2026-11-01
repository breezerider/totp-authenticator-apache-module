# R07 — tmp-create failure isolation (AC-5 IT proof): a request whose
# helper can't create the tmp file must deny (401) AND log
# `could not create temporary file` — NOT `could not open lock file`
# (the lock-open path must remain open even when tmp-create is blocked).
#
# Mechanism (verified empirically against `openat(2)` semantics):
#   - pre-create `<stateDir>/r07tmpcreatefail.lock` as a regular file with
#     mode 0666 (world rw). Opening an EXISTING file with O_RDWR succeeds
#     even when the parent directory is r-x-only — file perms are
#     consulted, not parent perms.
#   - chmod `<stateDir>` to 0555 (r-x, no write). Creating a NEW file in a
#     r-x-only directory fails with EACCES — the helper's
#     `apr_file_open(<stateDir>/<user>.codes.<randomhex>, EXCL|CREATE)`
#     gets EACCES, logs `could not create temporary file`, returns the
#     status.
#
#   1. apr_file_open(<stateDir>/<user>.lock, CREATE|READ|WRITE, 0666)
#      → lock file exists, file is 0666 (world rw), parent is 0555 (search OK):
#        O_RDWR on existing world-rw file → SUCCEEDS.
#   2. apr_file_open(<stateDir>/<user>.codes.<randomhex>, EXCL|CREATE, 0644)
#      → parent is 0555 (no write): O_CREAT in r-x-only dir → EACCES →
#        helper logs `could not create temporary file` and returns.
#
# Lock-open isolation proof: the lock file's perms are untouched by the
# test (only stateDir perm changes), and after the request the lock file
# is still openable (grep asserts it).
#
# Pattern follows `r06lockfailclosed.t` (H1 sibling) — this test is
# LIVE GREEN (no TODO wrapper) because the AC-5 mechanism is implemented
# in `totp_core.c` (random tmp names at line 487-507, distinct log
# strings at lines 519 / 535).

use strict;
use warnings FATAL => 'all';
use Apache::Test ();
use Apache::TestRequest;
use Apache::TestConfig;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';
use TOTP;
use Test::More;

plan tests => 4;

my $root  = dirname(__FILE__);
my $state = "$root/state";
my $lock  = "$state/r07tmpcreatefail.lock";
my $code  = sprintf '%06d', TOTP::code(undef, int(time() / 30));

# Snapshot the error_log size BEFORE the request so cross-run lines can't
# false-positive the log grep below.
my $cfg = Apache::Test::config();
my $log = $cfg->error_log;
my $pos = -s $log;

# Lock-open path needs O_RDWR on the existing lock file; under stateDir
# 0555 the open succeeds iff the file itself has world rw (file perms,
# not parent perms, govern O_RDWR on an existing fd). 0666 is the only
# mode that survives the parent-perm clamp.
#
# The chmod operations target files owned by the same uid the httpd
# child runs under (the priv-env IT driver runs as the stateDir owner),
# so root is NOT required — matching the r06 sibling.
system("touch $lock") == 0
    or die "r07 setup: touch $lock failed: $?";
system("chmod 0666 $lock") == 0
    or die "r07 setup: chmod 0666 $lock failed: $?";

# Operative fail point: stateDir 0555 makes EVERY new-file create
# EACCES. The lock-open at <stateDir>/<user>.lock still works because
# the file pre-exists and has world rw. Tmp-create at
# <stateDir>/<user>.codes.<randomhex> fails with EACCES — log line
# `could not create temporary file` from check_n_update_file_helper_pure
# (totp_core.c; referenced by symbol so line drift can't rot this note).
chmod 0555, $state
    or die "r07 setup: chmod 0555 $state failed: $!";

my $denied = GET '/protected/r07tmpcreatefail/',
              username => 'r07tmpcreatefail', password => $code;
ok $denied->code == 401,
   "tmp-create failure (stateDir 0555) -> 401 not 2xx";

# 2: error_log carries `could not create temporary file` naming
# r07tmpcreatefail AND does NOT carry `could not open lock file`
# (lock-open was untouched — the lock file pre-exists and has world
# rw, so O_RDWR on it succeeded despite the parent dir being r-x).
my $body = "";
if (-f $log) {
    open my $fh, '<', $log or die "cannot open error_log $log: $!";
    seek $fh, $pos, 0;
    $body = do { local $/; <$fh> };
    close $fh;
}
ok $body =~ /could not create temporary file/
   && $body =~ /r07tmpcreatefail/,
   'APLOG_ERR "could not create temporary file" naming user r07tmpcreatefail logged';
ok $body !~ /could not open lock file/,
   'APLOG_ERR does NOT carry "could not open lock file" (lock-open path isolated)';

# 3: the lock file's own perms are unchanged (still 0666, world rw)
# — proves the lock-open path wasn't collateral damage from the
# stateDir chmod.
my $lock_mode = (stat $lock)[2] & 07777;
ok $lock_mode == 0666,
   "lock file perms untouched ($lock_mode, want 0666) — lock-open path not collateral damage";

# Cleanup (runs at script exit, even on die): restore stateDir perms,
# unlink lock. Critical — without this, subsequent tests in the same
# IT run would fail (stateDir 0555 blocks their lock-file creation).
END {
    chmod 0755, $state if -d $state;
    unlink $lock       if -e $lock;
}