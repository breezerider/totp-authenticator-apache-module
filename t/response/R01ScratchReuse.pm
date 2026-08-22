# R01 — red-TODO (contract F4): scratch code reused within the window should be
# 401, today authenticates 200. The buggy behavior keeps the FIRST use working;
# a second use of the same scratch code currently SUCCEEDS. Semicolon-free.
package R01ScratchReuse;

use strict;
use warnings FATAL => 'all';

use Apache::Test;
use Apache::TestRequest;
use Test::More ();

local $Test::More::TODO = 'F4: scratch code must be permanently consumed (reuse denied)';

# first use is valid (stub-gated scratch consumption not applied)
my $first = GET '/protected/', username => 'testuser', password => '12345678';
ok $first->code == 200, 'scratch code authenticates on first use';

# same scratch code must NOT authenticate again (desired, red today)
my $second = GET '/protected/', username => 'testuser', password => '12345678';
ok $second->code == 401, 'same scratch code reused should be 401';
