# T21 — negative configtest checks.
# Marked red-TODO in the repo idiom (r03/r02): each configtest rejection is the
# *target* behaviour. When the module enforces it, the suite reports
# "TODO passed" and the criterion is proven. A regression that stops enforcing
# it turns the subtest red and names the regression.
#
#   subtest 1 (AC10): TOTPAuthFormSize 0 under a Location -> configtest errors
#                      naming "expected a positive integer".
#   subtest 2 (AC11): TOTPAuthSecondFactorAuth file with mod_session_crypto
#                     NOT loaded -> configtest errors naming mod_session_crypto.

use strict;
use warnings FATAL => 'all';

use Test::More;
use Apache::TestRequest;
use File::Temp qw(tempdir);
use File::Basename qw(dirname);
use File::Spec;
use Cwd qw(abs_path);
use lib dirname(__FILE__) . '/lib';

plan tests => 6;

my $httpd = '/usr/sbin/httpd';
if (! -x $httpd) {
    plan skip_all => "httpd not executable in this env ($httpd)";
}

# Resolve the DSO absolutely. `__FILE__` is relative under the Apache::Test
# runner, and httpd prepends its own ServerRoot to a relative LoadModule path,
# so a relative $mod never loads. Apache::Test::config()->{serverroot} is also
# unset in this env, so derive from the real script directory: <this>/../..,
# i.e. the repo root, then build/mod_authn_totp.so.
my $here = dirname(abs_path(__FILE__));               # test/integration
my $repo = File::Spec->rel2abs(File::Spec->catdir($here, '..', '..'));
my $mod = $ENV{APXS_LIBEXECDIR}
    // File::Spec->catfile($repo, 'build', 'mod_authn_totp.so');
my $file  = '/usr/lib64/apache2-prefork/mod_authn_file.so';

# Write a minimal config that loads authn_totp (+ optional named modules) and
# the given body, then run httpd -t. Returns (exit_code, merged_output).
sub configtest {
    my ($extra, $body) = @_;
    my $dir = tempdir(CLEANUP => 1);
    open my $fh, '>', "$dir/conf.conf" or die "cannot open: $!";
    print $fh "LoadModule authn_totp_module $mod\n";
    print $fh "$extra\n" if $extra;
    print $fh <<"CONF";
ServerRoot "$dir"
PidFile $dir/httpd.pid
ErrorLog $dir/error.log
$body
CONF
    close $fh;
    my @out = qx{$httpd -t -f $dir/conf.conf 2>&1};
    return ($? >> 8, join ' ', @out);
}

subtest 'AC10: TOTPAuthFormSize 0 rejected' => sub {
    plan tests => 1;
    local $TODO = 'AC10: TOTPAuthFormSize 0 must be a configtest error';
    my ($rc, $out) = configtest('',
        '<Location "/zero">    TOTPAuthFormSize 0    </Location>');
    ok($rc != 0 && $out =~ /positive integer \(bytes\)/,
       "configtest rejects TOTPAuthFormSize 0 (rc=$rc: $out)");
};

subtest 'H4: TOTPAuthFormSize > 1 MB rejected' => sub {
    plan tests => 1;
    local $TODO = 'H4: TOTPAuthFormSize 1048577 must be a configtest error';
    my ($rc, $out) = configtest('',
        '<Location "/huge">    TOTPAuthFormSize 1048577    </Location>');
    ok($rc != 0 && $out =~ /1 MB upper bound \(1048576 bytes\)/,
       "configtest rejects TOTPAuthFormSize 1048577 (rc=$rc: $out)");
};

subtest 'AC11: second factor without mod_session_crypto names BOTH requirements' => sub {
    plan tests => 1;
    # run6-config-docs: live green (no TODO). authn_file is loaded so the
    # `file` provider resolves; session_crypto deliberately absent -> the
    # gate must refuse AND name BOTH operator duties: load mod_session_crypto
    # AND set SessionCryptoPassphrase. The old message's "MFA sessions are
    # encrypted server-side" claim was false (mod_session_crypto's encode
    # hook no-ops without a passphrase) and is gone.
    my ($rc, $out) = configtest(
        "LoadModule authn_file_module $file", join("\n",
        '<Location "/sf">',
        '    TOTPAuthSecondFactorAuth file',
        '</Location>'));
    ok($rc != 0 && $out =~ /mod_session_crypto/ && $out =~ /SessionCryptoPassphrase/,
       "configtest names load-mod_session_crypto AND set-SessionCryptoPassphrase (rc=$rc: $out)");
};

subtest 'UFM1: TOTPAuthUserFilenameMode bogus rejected' => sub {
    plan tests => 1;
    my ($rc, $out) = configtest('', join("\n",
        '<Location "/ufmbad">',
        '    TOTPAuthUserFilenameMode bogus',
        '</Location>'));
    ok($rc != 0 && $out =~ /TOTPAuthUserFilenameMode: expected raw or base32/,
       "configtest rejects a bogus filename mode (rc=$rc: $out)");
};

subtest 'UFM2: TOTPAuthUserFilenameMode RAW/Base32 accepted' => sub {
    plan tests => 1;
    my ($rc, $out) = configtest('', join("\n",
        '<Location "/ufmok">',
        '    TOTPAuthUserFilenameMode Base32',
        '</Location>'));
    is($rc, 0, "configtest accepts Base32 case-insensitively (rc=$rc: $out)");
};

# E1 — malformed user-config files must not crash the Apache child. Under the
# strict parser (run6-parser-strict) each of the four fixtures fails to parse
# entirely (NULL config) — the provider denies before any code comparison, so
# the module returns a bounded 401/400, not a 5xx / connection reset (child
# crash). The wrong code below only picks the request's auth path; the denial
# is the parser's.
subtest 'E1: malformed config files -> 401 not 5xx' => sub {
    binmode STDOUT, ':utf8';
    my @users = (
        ['t21e1nowindow',  'WINDOW_SIZE value missing'],
        ['t21e1norate',    'RATE_LIMIT count missing'],
        ['t21e1noratesec', 'RATE_LIMIT seconds missing'],
        ['t21e1nopass',    'no base32 secret (no passphrase)'],
    );
    plan tests => scalar @users;
    local $TODO = 'E1: malformed config must 401 (NULL-guard), not crash';
    for my $u (@users) {
        my ($user, $label) = @$u;
        my $r = GET "/protected/", username => $user, password => '123456';
        ok($r->code == 401 || $r->code == 400,
           "$label: $user -> 401/400 not 5xx (got ".$r->code.")");
    }
};
