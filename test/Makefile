# Feature B throwaway test build (replaced by CMake in feature C).
# Mirrors scripts/check-A-standalone.sh: APR-only, no httpd, no apxs.
CC      ?= gcc
APRCFG   = apr-1-config
CFLAGS   = $(shell $(APRCFG) --cflags) -I$(CURDIR)/.. -I$(CURDIR)/abts \
           -I$(shell $(APRCFG) --includedir)
LIBS     = $(shell $(APRCFG) --link-ld) -L/usr/lib64 -laprutil-1
CORE     = ../totp_core.c
ABTS     = abts/abts.c

.PHONY: all units run clean
all: units run_units

# Both binaries share totp_core.c + the vendored ABTS driver + stubs.
COMMON = $(CORE) $(ABTS) stubs.c abts/abts_tests.h abts/testutil.h

units: test_units.c $(COMMON)
	$(CC) $(CFLAGS) -o units test_units.c $(CORE) $(ABTS) stubs.c $(LIBS)

run_units: run_units.c units
	$(CC) $(CFLAGS) -o run_units run_units.c $(LIBS)

# Manual dependency check (criterion human): helpful error if Apache::Test
# is missing, naming the CPAN distribution.
check-apache-test:
	@perl -MApache::Test -e 1 2>/dev/null \
	  && echo "Apache::Test present" \
	  || { echo "error: Apache::Test (CPAN dist Apache-Test) missing - install via 'cpan Apache-Test'"; exit 1; }

clean:
	rm -f units run_units
