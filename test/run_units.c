/* Expected-fail wrapper for the ABTS unit binary. Runs test_units (quiet, so
 * each suite prints a foreground name line then SUCCESS/FAILED), parses the
 * per-suite lines, and compares the actual failure set against the
 * compile-time expected-fail set.
 *
 * Exit codes:
 *   0  actual failures are a subset of the expected set (known reds OK)
 *   1  an actual failure is NOT in the expected set (new regression)
 *   2  an expected-fail suite PASSED (stale expected list)
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <limits.h>

/* Expected-fail suites while the fix stubs are in place. F8 has no genuine
 * runtime red signal (the stub ct_memcmp passes the equality asserts), so it
 * is tracked separately and kept OUT of the strict subset check (plan §5).
 * As each audit-fix feature lands it removes its stub and this list must be
 * shrunk in the same change - the "passed expected" check keeps it honest. */
static const char *expected_fail[] = {
    "F1_",
    "F2_",
    "F3_",
    "F4_",
    "F5_",
    "F6_",
    "F7_",
    NULL
};

#define EXPECTED_MAX (sizeof(expected_fail) / sizeof(expected_fail[0]) - 1)

static int
in_expected(const char *name)
{
    size_t i;
    for (i = 0; expected_fail[i]; ++i) {
        if (strncmp(name, expected_fail[i], strlen(expected_fail[i])) == 0)
            return 1;
    }
    return 0;
}

int
main(int argc, char **argv)
{
    char   *line = NULL;
    size_t  cap = 0;
    FILE   *pipe;
    int     unexpected = 0;
    int     stale = 0;
    int     rancount = 0;
    char    cmd[PATH_MAX];

    /* quiet keeps the vendor ABTS spinner off and prints one name-status line
     * per suite. Locate the units binary relative to run_units so the root
     * gate can invoke it from repo root. */
    {
        char self[PATH_MAX];
        char *slash;
        strncpy(self, argv[0], sizeof(self) - 1);
        self[sizeof(self) - 1] = '\0';
        slash = strrchr(self, '/');
        if (slash)
            *slash = '\0';
        snprintf(cmd, sizeof(cmd), "%s/units -q 2>&1",
                 (slash != NULL) ? self : ".");
    }
    pipe = popen(cmd, "r");
    if (!pipe) {
        fprintf(stderr, "could not run ./units\n");
        return 1;
    }

    while (getline(&line, &cap, pipe) != -1) {
        /* abts per-suite line (quiet): "<name>:  <SUCCESS|FAILED n of m>" */
        char *colon = strstr(line, ":  ");
        char  name[64];
        size_t namelen;

        if (!colon)
            continue;
        namelen = (size_t) (colon - line);
        if (namelen == 0 || namelen >= sizeof(name))
            continue;
        memcpy(name, line, namelen);
        name[namelen] = '\0';

        rancount++;
        if (strstr(colon, "SUCCESS")) {
            if (in_expected(name))
                stale = 1; /* an expected-fail suite passed */
        } else if (strstr(colon, "FAILED")) {
            if (!in_expected(name))
                unexpected = 1; /* failure outside expected set */
        }
    }
    pclose(pipe);
    free(line);

    if (rancount == 0) {
        fprintf(stderr, "no suite output parsed - test binary broken?\n");
        return 1;
    }

    if (stale) {
        fprintf(stderr,
                "error: an expected-fail suite passed - shrink the "
                "expected_fail list in run_units.c\n");
        return 2;
    }
    if (unexpected) {
        fprintf(stderr, "error: a suite failed that is not in the expected-fail list\n");
        return 1;
    }
    return 0;
}
