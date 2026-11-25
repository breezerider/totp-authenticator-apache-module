# Google Authenticator user-file format

This document describes the per-user configuration file that this module reads
(`TOTPAuthTokenDir/<user>`, or under `base32` filename mode
`TOTPAuthTokenDir/b32.<base32(username)>`). The `b32.` prefix is a namespace
discriminator so no raw-mode username can alias the file. The file's
*contents* are unchanged; only its name changes with
`TOTPAuthUserFilenameMode`. It is derived from the upstream format documented
by
[google/google-authenticator-libpam](https://github.com/google/google-authenticator-libpam/blob/master/FILEFORMAT)
(used here under the Apache License, Version 2.0). This module uses a TOTP
subset of the format: the base32 secret on the first line, quoted option
lines, and 8-digit scratch codes. Differences from upstream are
documented in the final section.

---

All configuration data and state is kept in `~/.google_authenticator`

The file is all ASCII, but is kept in a very simple-to-parse and rigid
file format.

The file size is currently limited to 1kB. This should be generous even
when using a very large list of scratch codes.

The first line is the base32 encoded secret. It uses characters in the range
A..Z2..7. The secret is used after first trying any one-time scratch codes.

HOTP mode is used only if HOTP_COUNTER is present.
TOTP mode is used only if TOTP_AUTH is present *and* HOTP_COUNTER is
not present.

The following lines are optional. They all start with a double quote character,
followed by a space character. Followed by an option name. Option names are
all upper-case and must include an underscore. This ensures that they cannot
accidentally appear anywhere else in the file.

Options can be followed by option-specific parameters.

Currently, the following options are recognized:

  DISALLOW_REUSE
    if present, this signals that a time-based token can be used
    at most once. Any attempt to log in using the same token will be denied.
    This means that users can typically not log in faster than once every
    ~30 seconds.

    The option is followed by a space-separated list of time stamps that
    have previously been used for login attempts.

    This option has no effect when HOTP_COUNTER is present.

  RATE_LIMIT n m ...
    this optional parameter restricts the number of logins to at most "n"
    within each "m" second interval. Additional parameters in this line are
    undocumented; they are used internally to keep track of state.

  TOTP_AUTH
    the presence of this option indicates that the secret can be used to
    authenticate users with a time-based token.

  STEP_SIZE n
    the number of seconds in each time step during which a TOTP code is valid.
    The default is that a code is valid for 30 seconds.

  HOTP_COUNTER n
    the presence of this option indicates that the secret can be used to
    authenticate users with a counter-based token.  The argument "n"
    represents which counter value the token will accept next.  It should
    be initialized to 1.

  WINDOW_SIZE n
    "n" is the one-sided offset of the time-based login window. The module
    accepts TOTP codes for steps −n through +n relative to the current step
    (each step is 30 seconds). WINDOW_SIZE n therefore yields 2n+1 valid
    steps: n*30s of codes before the current step, the current step, and
    n*30s of codes after.

    The default when this line is absent is 0: only the current step's code
    is accepted (1 valid code).

    In counter-based mode, this option is the number of valid tokens after
    the currently active one.  The default is almost certainly too restrictive
    for most users as invalid login attempts and generated-but-not-used
    tokens both contribute to synchronization problems.

Any all-numeric sequence of eight-digit numbers are randomly generated
one-time scratch code tokens. The user can enter any arbitrary
one-time code to log into his account. The code will then be removed
from the file.


## Deviations from the upstream format

- Strict fail-closed parsing: any quoted option line that does not follow the
  `" KEYWORD VALUE` shape (missing space after the quote, empty keyword,
  malformed line), any option keyword this module does not recognize
  (this module knows only `DISALLOW_REUSE`, `RATE_LIMIT`, and `WINDOW_SIZE`),
  any missing or non-digit value for `RATE_LIMIT` or `WINDOW_SIZE`, or a file
  without a usable base32 secret line is a hard error: authentication for
  that user fails (logged as an error in the httpd log) until the file is
  fixed. Upstream tolerates and skips such lines; this module deliberately
  does not, so a typo like `DISALOW_REUSE` can never silently disable a
  policy the operator believes is set. Digit-valid values are still
  normalized as before (e.g. `WINDOW_SIZE` is clamped to at most 32); only
  missing/non-digit values are fatal. Scratch-code lines with non-digit
  content keep the historic behavior (logged error, skipped, never fatal).
- `WINDOW_SIZE`: the upstream document states the default window size is 3
  and that `WINDOW_SIZE n` sets the total window size to `n`. This module
  treats `n` as a one-sided offset and accepts `2n+1` valid TOTP steps
  (steps `−n` through `+n`). The default when `WINDOW_SIZE` is absent is
  `0`, meaning only the current 30s step's code is accepted (1 valid code).
