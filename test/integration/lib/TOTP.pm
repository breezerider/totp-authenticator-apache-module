# TOTP.pm — RFC 6238 SHA1 code generator used by the test/integration/TEST integration
# harness. Single amber source of codes for green + red-TODO modules;
# cross-checked against the C generate_totp_code via G5 KAT vectors in
# test/integration/00-cross-check.t.
#
# Deps: only Digest::HMAC_SHA1 (core-adjacent) + a tiny inline base32 decode.
# No CPAN-only dep. Secret is the RFC 6238 reference key unless overridden.
#
# The C reference key is the ASCII octets "12345678901234567890", base32 =
# GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ (matches test/integration/conf/testuser, user_reuse,
# user_noreuse). TOTP::code(secret, T) takes the step counter T (not a UNIX
# clock timestamp), matching generate_totp_code().
package TOTP;

use strict;
use warnings;

use Digest::HMAC_SHA1 qw(hmac_sha1);

use constant SECRET_BASE32 => 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

my @B32 = map { split // } ('A'..'Z', '2'..'7');

# Decode a standard base32 string to raw octets.
sub _b32decode {
    my ($s) = @_;
    my $bits = '';
    my @chars = split(//, uc $s);
    for my $c (@chars) {
        my $v = 0;
        for (my $i = 0; $i < @B32; $i++) { if ($B32[$i] eq $c) { $v = $i; last; } }
        $bits .= sprintf("%05b", $v);
    }
    $bits =~ s/=//g;
    return pack('B*', $bits);
}

# RFC 6238 counter mode: dynamic truncation of HMAC-SHA1.
sub _dynamic_truncate {
    my ($hmac) = @_;
    my $off = unpack('C', substr($hmac, -1)) & 0x0f;
    my $binary = unpack('N', substr($hmac, $off, 4)) & 0x7fffffff;
    return $binary % 1000000;
}

# Code for secret (raw octets) at counter step T.
sub raw_code {
    my ($key, $t) = @_;
    # 8-byte big-endian counter, truncated to 64 bits like C (apr_time_t).
    my $counter = pack('N2', ($t >> 32) & 0xffffffff, $t & 0xffffffff);
    my $hmac    = hmac_sha1($counter, $key);
    return _dynamic_truncate($hmac);
}

# Code for the fixture secret (base32 string) at counter step T.
sub code {
    my ($secret, $t) = @_;
    $secret = SECRET_BASE32 unless defined $secret;
    return raw_code(_b32decode($secret), $t);
}

1;
