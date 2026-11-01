# Apache2 Module implementing Two-Factor-Authentication using TOTP codes

Implementation follows the [Google Authenticator open source standard](https://github.com/google/google-authenticator).

Per-user config files use the [Google Authenticator file format](docs/FILEFORMAT.md)
(derived from google-authenticator-libpam, Apache-2.0 — see FILEFORMAT.md for the deviations).

## Features

1. Authentication using TOTP codes and scratch codes
2. Invalidate codes and scratch codes after use
3. Rate limit login attemps
4. Authentication using session tokens using [mod_seesion_cookie](https://github.com/apache/httpd/blob/trunk/modules/session/mod_session_cookie.c)
5. Per user configuration in Google Authenticator file format

## Build

The module is built with [CMake](https://cmake.org/) (out-of-source, into
`build/`). `apxs` is used query-only (`-q INCLUDEDIR/LIBEXECDIR`) and
`apr-1-config` for APR flags — see `cmake/FindAPACHE.cmake` and
`cmake/FindAPR.cmake`.

### Dependencies

- `apache2-dev` (provides `apxs`) — Debian/Ubuntu
- `libapr1-dev` (provides `apr-1-config`) and APR util — Debian/Ubuntu
- `cmake` and a C compiler
- For the integration suite (`test/integration/TEST`): a running `httpd`, `Apache::Test`
  (CPAN dist `Apache-Test`), and `Digest::HMAC_SHA1`.

### Build the module shared object

```
rm -rf build && cmake -S . -B build
cmake --build build -j --target mod_authn_totp
```

This produces `build/mod_authn_totp.so` (unversioned, `PREFIX ""`). The pure
core (`totp_core.c`) is compiled once as an OBJECT library and linked into
both the module DSO and the unit test binaries.

### Install the module

```
sudo cmake --build build --target install-module
```

copies `mod_authn_totp.so` to `$(apxs -q LIBEXECDIR)` (e.g. `/usr/lib64/apache2`).

### Run the tests

The unit suite is gated by CTest:

```
cmake --build build -j --target test_units run_units
ctest --test-dir build -R '^unit$' --output-on-failure
```

The `unit` test runs `run_units`, which reproduces the module's guarantee:
every registered suite passes, and a compile-time expected-fail list
(`test/unit/run_units.c`) may name known-red suites — exit 0 only if nothing
outside that set fails, exit 2 if a listed suite has started passing (the list
is stale and must shrink). The list is currently empty, so every suite must be
green.

### Session persistence (server-side socache)

When the session-cookie path is enabled (`Session In` + `SessionCookieName`),
the module stores the authenticated session state **server-side** in an
[`ap_socache`](https://httpd.apache.org/docs/current/mod/mod_socache.html)
cache rather than in the browser cookie. The cookie carries only an opaque
session ID.

- **Required `LoadModule`**: the socache provider module matching the
  `TOTPAuthSessionCache` value must be loaded. The module **refuses to start**
  (`HTTP_INTERNAL_SERVER_ERROR` + an error log line naming the provider) if it
  is not.
- **Directive** (server level, default `shmcb`):
  ```
  LoadModule socache_shmcb_module /usr/lib64/apache2/mod_socache_shmcb.so
  TOTPAuthSessionCache shmcb
  ```
  Set a different provider + `LoadModule mod_socache_<provider>_module` to
  switch.
- **On restart**: the socache is re-populated from its backing store if it
  persisted (e.g. shmcb's file); if the file is absent, sessions are lost and
  users re-authenticate — acceptable.

The full HTTP integration suite boots an isolated Apache on the test port and
covers 7 green (401 invalid / tamper / no-creds, 2xx valid TOTP / scratch /
cookie) plus 4 red-TODO (F2 expiry, F4 scratch-reuse, F7 noreuse-replay, F5
secret-log) cases:

```
ctest --test-dir build -R '^integration$' --output-on-failure   # needs live httpd
```

`test/integration/00-cross-check.t` proves the Perl TOTP code generator used by the
integration suite agrees with the C core (RFC 6238 KAT vectors):

```
prove -I test/integration/lib test/integration/00-cross-check.t
```

4. Extend you existing site configuration with setting for basic authentication:

```
<VirtualHost ...>

<Directory "/path/to/protected/content/">
...
# TOTP authentication using basic authentication
AuthType Basic
AuthName "My Test" 
AuthBasicProvider "totp"

# TOTP authenticator settings
Require valid-user 
TOTPAuthTokenDir "/path/to/google_autheticator" # must readable to user running Apache service
TOTPAuthStateDir "/path/to/state" # must readable and writable to user running Apache service
# if the per-user <stateDir>/<user>.lock cannot be opened, authentication is
# denied rather than proceeding without locking (fail-closed)
# consumed scratch codes persist in <stateDir>/<user>.scratch-consumed,
# TOTPAuthExpires-independent, never cleaned, bounded ~160 B/user (10 x 16 B)
# Scratch codes are not written to <stateDir>/<user>.codes; pre-refactor
# entries there age out via the normal TOTP expiry window on the next TOTP
# auth for that user. .scratch-consumed is the single permanent record.
TOTPAuthExpires 360 # optional, default 3600
TOTPAuthDisallowReuse on # optional, default on; off lets per-user DISALLOW_REUSE take effect
TOTPAuthRateLimitDefault 5 300 # optional, default 5 300; '0 0' disables the server floor
# Per-user on-disk filename mode. `raw` (default) files the token as
# <tokenDir>/<user> and state as <stateDir>/<user>.*; `base32` files them as
# the RFC4648 base32 of the username (standard alphabet, no padding), which
# lets email / path-hostile usernames authenticate. REMOTE_USER and all log
# lines keep the raw username. Does NOT inherit into nested sections (no dir
# merger): repeat it wherever it applies.
TOTPAuthUserFilenameMode base32 # optional, default raw

</Directory>

</VirtualHost>
```

### totp-second-factor (form login AND-walk)

Optional second-factor authentication AND-combines a primary credential
provider (e.g. `mod_authn_file`) with TOTP verification via three directives.
When the primary is set, a successful login requires **both** the provider's
credential and a valid TOTP code.

| Directive | Args | Default | Purpose |
|-----------|------|---------|---------|
| `TOTPAuthSecondFactorAuth` | `<provider>` | unset (disabled) | AND-combine this authn provider (e.g. `file`) with TOTP. Resolved at config-parse time; config fails if the provider module or `mod_session_crypto` is not loaded. |
| `TOTPAuthFormPassword` | `<field>` | `httpd_password` | POST form field carrying the second-factor password. |
| `TOTPAuthFormOTP` | `<field>` | `otp` | POST form field carrying the TOTP/scratch code. |
| `TOTPAuthFormSize` | `<bytes>` | `8192` | Maximum MFA POST body the module side-caches (bytes). A body at or over the cap is rejected with **413** (`APR_ENOSPC` → `HTTP_REQUEST_ENTITY_TOO_LARGE`). Must be a positive integer; `0` is a config error. |

`AuthType` must be `form` (mod_auth_form) so the browser presents a login
form POSTing `httpd_username`, `httpd_password` and `otp` to the handler.
`mod_auth_form` + `mod_session` + `mod_session_crypto` + the named provider
module (e.g. `mod_authn_file`) are **required when a second factor is set**;
the module is fail-closed and `configtest` errors if the provider module or
`mod_session_crypto` is absent. When `TOTPAuthSecondFactorAuth` is unset the
module works exactly as before (Basic auth, call arg = TOTP code) and none of
those modules are needed.

**Request-body cap.** The module reads and side-caches the MFA POST body so
the second-factor fields can be re-parsed on session resume. To bound that
cache it caps the body at `TOTPAuthFormSize` (default **8192** bytes) and
rejects an oversized body with **413** (`HTTP_REQUEST_ENTITY_TOO_LARGE`).
Set Apache's `LimitRequestBody` to a matching (or lower) value so the body is
bounded before it even reaches the module:

```apache
LoadModule authn_totp_module      .../mod_authn_totp.so
LoadModule auth_form_module       .../mod_auth_form.so
LoadModule authn_file_module      .../mod_authn_file.so
LoadModule session_module         .../mod_session.so
LoadModule session_cookie_module  .../mod_session_cookie.so
LoadModule session_crypto_module  .../mod_session_crypto.so
LoadModule socache_shmcb_module   .../mod_socache_shmcb.so

TOTPAuthSessionCache shmcb

<Location "/protected/mfa">
    AuthType form
    AuthName "TOTP reused"
    AuthFormProvider totp
    AuthFormLoginRequiredLocation /login.html
    AuthFormPassword httpd_password
    AuthFormUsername httpd_username
    TOTPAuthSecondFactorAuth file
    TOTPAuthFormPassword httpd_password
    TOTPAuthFormOTP otp
    TOTPAuthFormSize 8192
    LimitRequestBody 8192
    AuthUserFile /path/to/mfa_users.htpasswd
    TOTPAuthTokenDir /path/to/google_authenticator
    TOTPAuthStateDir /path/to/state
    TOTPAuthExpires 360
    Require valid-user
    Session On
    SessionCryptoPassphrase "a-secret-passphrase"
    SessionCookieName totp path=/
</Location>
```

The form HTML must submit `httpd_username`, `httpd_password` and `otp`
(`x-www-form-urlencoded`). Both factors are **actively re-verified on every
request** after login: the TOTP code via the server-side socache (`.codes`),
and the second-factor password via the named provider using the cleartext
`mod_auth_form` stores in the encrypted session cookie (`<AuthName>-pw`). When
`TOTPAuthExpires` elapses the session is rejected and the user re-authenticates.

**Footgun:** if you set `AuthFormFakeBasicAuth on`, `mod_auth_form` injects an
`Authorization: Basic` header carrying the value of `AuthFormPassword` (both
factors are verified by this module, but a downstream handler re-authenticating
against that header sees only the one credential).

5. Enable the `authn_totp`:

```
a2enmod authn_totp
```

6. Check configuration:

```
apachectl configtest
```

7. If everything checks out, then restart the Apache service:

```
apachectl restart
```

## Upgrade / breaking changes

This release changes two server defaults. Existing deployments are affected on
upgrade:

- **`TOTPAuthDisallowReuse` now defaults to `on`.** Previously the module only
  blocked same-code replay when a user's token file carried `DISALLOW_REUSE`.
  Now the server default is to reject replay *for every user* unless opted out.
  - Replay of a valid TOTP code inside the window is now blocked by default
    (same code twice -> the second use is rejected). That is the intended
    hardening.
  - A user whose token file already sets `DISALLOW_REUSE` is unaffected in
    behaviour, but the server now emits a **redundant warning** log line
    (`DISALLOW_REUSE ignored: TOTPAuthDisallowReuse on`) for that user. It is
    harmless; silence it by removing the per-user line.
  - To restore the old behaviour for a directory (allow replay, honour per-user
    `DISALLOW_REUSE`), set `TOTPAuthDisallowReuse off` there.

- **`TOTPAuthRateLimitDefault` now defaults to `5 300`.** The module throttles
  a user after 5 failed attempts in 300 seconds. The directive `0 0` disables
  the server-level floor entirely.

- **`TOTPExpires` is renamed to `TOTPAuthExpires`.** The old name is no longer
  recognised: `apachectl configtest` fails with an unknown-directive error while
  any config still uses `TOTPExpires`. Rename the directive in existing configs.
  The new name follows the `TOTPAuth*` prefix used by the other directives.

### TOTPAuthUserFilenameMode and per-user filenames

`TOTPAuthUserFilenameMode` defaults to `raw`: the per-user file is
`<tokenDir>/<user>` and the state files are `<stateDir>/<user>.codes`,
`.logins`, `.lock`, `.scratch-consumed` — the same naming as the previous
release. The accepted username set is unchanged too (`[A-Za-z0-9]` via the
existing `is_alnum_str`), with one addition: usernames are now capped at
**192 bytes** in `raw` mode. A longer alnum username that authenticated
before this release is now rejected; such names are far beyond any real
account (and beyond the OS filename limit once a state suffix is appended).

Setting `TOTPAuthUserFilenameMode base32` changes **every** per-user file on
disk to the RFC4648 base32 encoding of the username (standard alphabet, no
padding). Example: `alice@example.org` is stored as
`MFWGSY3FIBSXQYLNOBWGKLTPOJTQ`. `REMOTE_USER` and all log lines still carry the
raw username; only the filename is encoded. This lets email (or other
path-hostile) usernames authenticate and is safe on case-insensitive or shared
filesystems (base32 is bijective and has no case pairs). In `base32` mode the
raw username is capped at **128 bytes** (which encodes to 205 characters,
leaving room for the state-file suffixes under the 255-byte filename limit);
this is below the RFC 5321 maximum email length of 254 bytes, so the very
longest legal addresses cannot be used in this mode.

Switching an existing deployment between `raw` and `base32` requires an
**operator-run rename** of every per-user token file and every per-user state
file to the new basename. The module ships no migration helper. When the mode
and the on-disk names disagree, authentication fails closed and the error log
shows:

```
read_user_config: could not open user configuration file "<path>"
```

where `<path>` is the basename the module now expects — use it to rename the
files. Note: an existing `<user>.scratch-consumed` under the old name is not
renamed automatically, so a previously consumed scratch code becomes usable
once more after the switch; accept that one-time reset or re-provision scratch
codes.

`TOTPAuthUserFilenameMode` does **not** inherit into nested sections (the module
has no directory merger): repeat it in every `<Directory>`/`<Location>` where it
applies.

## Troubleshooting

If you get an `HTTP_INTERNAL_SERVER_ERROR` at startup with a log line naming
`TOTPAuthSessionCache`, the configured socache provider module is not loaded
(`LoadModule socache_<provider>_module ...`). Load it (or the default
`mod_socache_shmcb`) and the module starts normally.

Obviously, check your Apache log file. Debug logging historically exposed
credentials (shared secrets, TOTP codes, session tokens, passwords); the module
now redacts them, so no credential value appears in the log.

One very important thing is to make sure you have proper time synchronization. Use of a service such as NTP is highly recommended. Using a larger window of concurrently valid codes can help compensate for slop in time sync. A backward wall-clock step may expire a fresh cookie early; that is a safe failure — the client re-authenticates.

If users suddenly get 401s with an error log line `could not open lock file`, check `chmod`/`chown`/`df` on `TOTPAuthStateDir` (full disk, SELinux, a container overlay filesystem). Since this release the module fails closed when the per-user `<stateDir>/<user>.lock` cannot be opened: authentication is denied instead of proceeding without locking.

If users get 401s with `could not open user configuration file`, the on-disk
per-user basenames do not match `TOTPAuthUserFilenameMode`. Under `base32` the
file must be named the base32 encoding of the username; under `raw` it must be
the username verbatim. Rename the token and state files (see the migration
section above) — the log line carries the exact path expected.

On module load the module sweeps each configured `TOTPAuthStateDir` for crash-orphaned `<user>.codes.*` / `<user>.logins.*` scratch files. **Cold start** (no children running): every match is reaped unconditionally — no mtime guard, no warning. **Graceful restart** (`apachectl graceful`): only files with mtime older than the TOTP step window (30 s) are reaped; younger files are warned + left, because an old child may still be in the middle of renaming them. The cold/graceful split comes from httpd's config-generation counter (`ap_state_query(AP_SQ_CONFIG_GEN)`): generation ≤ 1 means this parent has never served a previous generation, which is a cold start; `apachectl restart` or `kill -9` + restart spawns a new parent and therefore counts as cold. The sweep runs once per load, on the real config parse (not the preflight pass). The match set is strict: only `*.codes.*` / `*.logins.*` — the live `<user>.codes`, `<user>.logins`, `<user>.lock`, and `<user>.scratch-consumed` files are never touched. State directories declared only in `.htaccess` are not swept (the registry is built at config-parse time, not per request); server / vhost / directory config is swept. A 401 with an error log line `could not create temporary file` distinguishes an orphan / full-disk failure from a credential mismatch.

## License

The ASF licenses this software to You under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.  You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
