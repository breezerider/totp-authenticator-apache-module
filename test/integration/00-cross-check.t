#!/usr/bin/perl

# test/integration/00-cross-check.t — proves test/integration/lib/TOTP.pm agrees with the C G5 KAT vectors
# (test/unit/test_units.c G5_generate_totp_code_case). Independent harness: does
# not require httpd; runs on any env with Perl + Digest::HMAC_SHA1.
#
# The integration t/response/*.pm modules use TOTP::code() to mint codes; this
# seam asserts those codes equal what the C core generates, so red/green TODO
# independence holds on the real module.
use strict;
use warnings;

use Test::More;
use File::Basename qw(dirname);
use lib dirname(__FILE__) . '/lib';

use TOTP;

# C G5 KAT: key = ASCII "12345678901234567890", generate_totp_code(T).
my @kat = (
    [1,       287082],
    [37037036, 81804],
    [37037037, 50471],
    [41152263,  5924],
    [66666666, 279037],
    [666666666, 353130],
);

my $key = "12345678901234567890";

plan tests => scalar @kat;

for my $v (@kat) {
    my ($t, $want) = @$v;
    is TOTP::raw_code($key, $t), $want, "TOTP::code(secret, $t) == C G5 value $want";
}
