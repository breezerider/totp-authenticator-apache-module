# SessionCookie.pm — shared integration-test helper (run6-resume-mint): pull
# the raw module session cookie ("totp=<blob>") out of an Apache::Test
# response. The replay steps in t33/t34/t35 need exact control over WHICH
# blob is sent back, so the attributes are stripped and the bare value
# returned — no cookie jar involved.
#
# Repo precedent: SweepServer.pm (@EXPORT_OK + Exporter 'import').

package SessionCookie;

use strict;
use warnings FATAL => 'all';

use Exporter 'import';
our @EXPORT_OK = qw(capture_cookie);

sub capture_cookie {
    my ($res) = @_;
    my $sc = $res->header('Set-Cookie');
    return undef unless defined $sc;
    $sc =~ s/;.*$//;
    return ($sc =~ /^totp=(.*)$/s) ? $1 : undef;
}

1;
