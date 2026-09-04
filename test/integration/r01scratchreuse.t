# R01 — F4 scratch-code permanent consumption: a scratch code authenticates on
# first use (200) and is denied on immediate reuse (401). Semicolon-free.

use strict;
use warnings FATAL => 'all';

use Apache::TestRequest;
use Test::More;
plan tests => 2;

# first use is valid (scratch code not yet consumed)
my $first = GET '/protected/', username => 'testuser', password => '87654321';
ok $first->code == 200, 'scratch code authenticates on first use';

# same scratch code must NOT authenticate again (permanently consumed)
my $second = GET '/protected/', username => 'testuser', password => '87654321';
ok $second->code == 401, 'same scratch code reused should be 401';
