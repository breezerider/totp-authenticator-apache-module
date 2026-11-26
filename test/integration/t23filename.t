# T23 — user-filename-mode: base32 on-disk basename, raw REMOTE_USER.
# run-5 F1: the basename is now namespace-discriminated as "b32.<enc>" so no
# raw-mode username can alias it.
# Proves contract criteria:
#   - email-named user authenticates a valid TOTP -> 200
#   - REMOTE_USER equals the raw email (whoami.cgi echoes $ENV{REMOTE_USER})
#   - a session cookie from that login resumes -> 200
#   - usernames containing '/' and '|' still -> 401 under base32 mode
#
# The fixture token file is on disk under its namespace-discriminated base32
# basename (conf/b32.OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH) — the module maps
# "t23email@example.org" -> base32 + "b32." prefix before opening it.

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
use File::Basename qw(dirname);
use File::Spec;
use lib dirname(__FILE__) . '/lib';

use TOTP;

plan tests => 7;

my $user = 't23email@example.org';
my $b32  = 'b32.OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH';
my $url  = '/protected/filename/whoami.cgi';
my $code = sprintf '%06d', TOTP::code(undef, int(time() / 30));

# Dedicated t23email user: the suite shares one 30s TOTP window and one stateDir
# under TOTPAuthDisallowReuseDefault On, so a fresh user keeps "first code -> 200" honest.
Apache::TestRequest::user_agent( reset => 1, cookie_jar => {} );
my $ua = Apache::TestRequest::user_agent();

# 1) email username + valid TOTP in base32 mode -> 200, REMOTE_USER is raw email.
my $first = GET $url, username => $user, password => $code;
ok $first->code == 200, "email username in base32 mode -> 200";
like $first->content, qr/^\Q$user\E$/m,
    "REMOTE_USER equals the raw email (not the base32 basename)";

# 2) same UA + cookie jar, Authorization cleared -> session cookie resumes -> 200.
$ua->default_header('Authorization' => '');
my $second = GET $url;
ok $second->code == 200, "session cookie from base32 login resumes -> 200";
like $second->content, qr/^\Q$user\E$/m,
    "resumed request still reports the raw email as REMOTE_USER";

# 3) path-hostile usernames are still rejected under base32.
Apache::TestRequest::user_agent( reset => 1 );
my $slash = GET $url, username => 'evil/slash', password => $code;
ok $slash->code == 401, "username containing '/' -> 401 under base32";

my $pipe = GET $url, username => 'evil|pipe', password => $code;
ok $pipe->code == 401, "username containing '|' -> 401 under base32";

# 4) State files are keyed by the namespace-discriminated base32 basename too,
# not the raw username. A call site passing the wrong mode would still
# authenticate, so assert the artefact: the code-reuse record written by the
# login above must exist under the discriminated name (in the dedicated
# state-b32 dir this section configures) and MUST NOT exist under the raw
# email.
my $cfg   = Apache::Test::config();
my $here2 = dirname(__FILE__);
my $state = $cfg->{vars}->{t_state} // "$here2/state";
my $sdir  = "$here2/state-b32";
my $codes = File::Spec->catfile($sdir, "$b32.codes");
my $raw   = File::Spec->catfile($sdir, "$user.codes");
my $raw_oldstate = File::Spec->catfile($state, $user . '.codes');
ok((-e $codes && !-e $raw),
   "state files land under the base32 basename ($b32.codes), not the raw username");
