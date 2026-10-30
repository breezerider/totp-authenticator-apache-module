#!/usr/bin/perl
# user-filename-mode (t23): print the identity Apache authenticated so the .t can
# assert REMOTE_USER equals the RAW email even though the on-disk basename is
# base32. Test-only.
use strict;
use warnings;
print "Content-Type: text/plain\n\n";
print(defined $ENV{REMOTE_USER} ? $ENV{REMOTE_USER} : "", "\n");
