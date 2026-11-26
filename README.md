# Apache2 Module implementing Two-Factor-Authentication using TOTP codes

Implementation follows the [Google Authenticator open source standard](https://github.com/google/google-authenticator).

Per-user config files use the [Google Authenticator file format](docs/FILEFORMAT.md)
(derived from google-authenticator-libpam, Apache-2.0 — see FILEFORMAT.md for the deviations).
Parsing is strict and fail-closed: a malformed or unrecognized option line, a
missing/non-digit option value, or a file without a usable base32 secret
denies authentication for that user (see FILEFORMAT.md, "Deviations").

## Features

1. Authentication using TOTP codes and scratch codes
2. Invalidate codes and scratch codes after use
3. Rate limit login attempts
4. Authentication using session tokens via [mod_session_cookie](https://github.com/apache/httpd/blob/trunk/modules/session/mod_session_cookie.c)
5. Per-user configuration in Google Authenticator file format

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

### Enable the module

```
a2enmod authn_totp
```

After configuring a site (see below), verify and apply the config:

```
apachectl configtest
apachectl restart
```

## Configuration

### Basic authentication example

Add TOTP authentication to an existing site:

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
TOTPAuthTokenDir "/path/to/google_authenticator" # must be readable by the user running Apache
TOTPAuthStateDir "/path/to/state" # must be readable and writable by the user running Apache
# if the per-user <stateDir>/<user>.lock cannot be opened, authentication is
# denied rather than proceeding without locking (fail-closed)
# consumed scratch codes persist in <stateDir>/<user>.scratch-consumed,
# TOTPAuthExpires-independent, never cleaned, bounded ~160 B/user (10 x 16 B)
# Scratch codes are not written to <stateDir>/<user>.codes; pre-refactor
# entries there age out via the normal TOTP expiry window on the next TOTP
# auth for that user. .scratch-consumed is the single permanent record.
TOTPAuthExpires 360 # optional, default 3600
TOTPAuthDisallowReuseDefault on # optional, default on; off lets per-user DISALLOW_REUSE take effect
# reuse-off mode contract: with reuse disallowed OFF, a valid code stays
# replayable within its validity window and the module performs NO used-code
# tracking — no `<stateDir>/<user>.codes` file is written at login and the
# session-resume path never consults one (`.codes` exists only in reuse-on
# mode). The `.logins` rate-limit ledger is unaffected and is written in all
# modes whenever a rate limit is configured.
TOTPAuthRateLimitDefault 5 300 # optional, default 5 300; '0 0' disables the server floor
# Per-user on-disk filename mode; see "Per-user filename mode" below.
TOTPAuthUserFilenameMode base32 # optional, default raw

</Directory>

</VirtualHost>
```

### Per-user filename mode

`TOTPAuthUserFilenameMode` selects how per-user files are named on disk. It
defaults to `raw`: the token file is `<tokenDir>/<user>` and the state files
are `<stateDir>/<user>.codes`, `.logins`, `.lock`, `.scratch-consumed`.

Setting `base32` changes **every** per-user file to
`b32.<RFC4648 base32 of the username>` (standard alphabet, no padding).
Example: `alice@example.org` is stored as
`b32.MFWGSY3FIBSXQYLNOBWGKLTPOJTQ` — token file and every state file.

The `b32.` prefix is a namespace discriminator: the raw-mode alphabet
`[A-Za-z0-9]` is a strict superset of the base32 output alphabet, so a bare
base32 basename would be reachable as a raw-mode username in any deployment
that mixes modes. The prefix contains a dot, and dots are invalid in raw-mode
usernames, so the two filename spaces are provably disjoint. `REMOTE_USER` and
all log lines still carry the raw username; only the filename is encoded.

`base32` lets email (or other path-hostile) usernames authenticate and is safe
on case-insensitive or shared filesystems (base32 is bijective and has no case
pairs). Accepted usernames are `[A-Za-z0-9]` (`is_alnum_str`) in raw mode,
capped at **192 bytes**; in base32 mode the raw username is capped at **128
bytes** (209 characters including the prefix, leaving room for the state-file
suffixes under the 255-byte filename limit). This is below the RFC 5321
maximum email length of 254 bytes, so the very longest legal addresses cannot
be used in base32 mode.

Two sections with **different** modes must not share a
`TOTPAuthTokenDir` or `TOTPAuthStateDir`; the module rejects this at
configuration-parse time and `httpd -t` fails:

```
TOTPAuthUserFilenameMode: "<path>" is already used by sections with a
different TOTPAuthUserFilenameMode (cross-mode aliasing is refused by this
module); use one mode per shared directory, or separate directories
```

Use one mode per shared directory, or separate directories.

**Filesystem `NAME_MAX` bound.** The worst-case on-disk basename needs a
filesystem `NAME_MAX` of at least **226**: `b32.` (4) + the 205-character
base32 encoding of a 128-byte username + `.scratch-consumed` (17) = 226 bytes.
Filesystems with a smaller `NAME_MAX` (some FUSE/overlay mounts) will fail
closed at lookup time; the bound is documented here instead of adding a
rejection message for it.

The directive does **not** inherit into nested sections (the module has no
directory merger): repeat it in every `<Directory>`/`<Location>` where it
applies.

**Mode switch / fresh re-deploy.** Stop httpd, wipe every configured
`TOTPAuthStateDir`, re-provision the users (`provision-totp-user`), start
httpd. There is no migration helper, and none is planned. This resets consumed
scratch codes (a previously burned scratch code becomes usable once more), and
empties the rate-limit and code-reuse ledgers. If the configured mode and the
on-disk names disagree, authentication fails closed and the error log shows:

```
read_user_config: could not open user configuration file "<path>"
```

where `<path>` is the basename the module now expects.

### Second factor (form login AND-walk)

Optional second-factor authentication AND-combines a primary credential
provider (e.g. `mod_authn_file`) with TOTP verification via four directives.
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

**You MUST set `SessionCryptoPassphrase` on every MFA section.** The module
cannot verify it: the passphrase lives in mod_session_crypto's own config,
which this module cannot read, so `configtest` cannot catch it — setting it
is the operator's duty. It is not optional decoration: without a passphrase
mod_session_crypto silently sends the session unencrypted, and `mod_auth_form`
stores the second-factor password in the session under `<AuthName>-pw`, so the
password travels in the client-visible cookie. This module re-reads that entry
on every session resume for the second-factor re-check.

**Session cookie attributes.** Set `HttpOnly` (and `Secure` on any TLS
deployment) on `SessionCookieName`:

```apache
Session On
SessionCryptoPassphrase "a-secret-passphrase"
# TLS deployment: keep Secure. Plain-HTTP test setups must drop Secure —
# the browser will not send a Secure cookie over http://.
SessionCookieName totp path=/ HttpOnly Secure
```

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
    # Assumes TLS: keep Secure. Plain-HTTP setups must drop Secure (the
    # browser will not send a Secure cookie over http://).
    SessionCookieName totp path=/ HttpOnly Secure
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

**Effective session lifetime.** With cookie-based sessions the effective
lifetime is `min(the minting section's TOTPAuthExpires, the serving section's
TOTPAuthExpires)`, measured wall-clock from the login that minted it, and a
serving section can only tighten it, never extend it.

## Directive context (where each directive may appear)

| Directive | Context | Loosening direction |
|-----------|---------|---------------------|
| `TOTPAuthTokenDir` | `ACCESS_CONF` — `<Directory>`/`<Location>` in `.conf` only | storage topology, no loosening |
| `TOTPAuthStateDir` | `ACCESS_CONF` — `<Directory>`/`<Location>` in `.conf` only | storage topology, no loosening |
| `TOTPAuthUserFilenameMode` | `ACCESS_CONF` — `<Directory>`/`<Location>` in `.conf` only | storage topology, no loosening |
| `TOTPAuthDisallowReuseDefault` | `ACCESS_CONF` — `<Directory>`/`<Location>` in `.conf` only | security posture, no `.htaccess` tier |
| `TOTPAuthRateLimitDefault` | `ACCESS_CONF` — `<Directory>`/`<Location>` in `.conf` only | security posture, no `.htaccess` tier |
| `TOTPAuthExpires` | `OR_AUTHCFG` | tighten-only: a section can only shorten foreign sessions, never extend (the effective lifetime is the `min()` above) |
| `TOTPAuthSecondFactorAuth` | `OR_AUTHCFG` | tighten-only (adds a factor) |
| `TOTPAuthFormPassword` / `TOTPAuthFormOTP` | `OR_AUTHCFG` | fail-closed plumbing (renaming a field denies, never grants) |
| `TOTPAuthFormSize` | `OR_AUTHCFG` | capped (handler-level 1 MB upper bound) |
| `TOTPAuthSessionCache` | `RSRC_CONF` — server level only | — |

`ACCESS_CONF` means the directive is a parse-time contract, not per-directory
policy: it may appear in `<Directory>`/`<Location>` inside `httpd.conf` (and
its includes), but never in an `.htaccess` file. An `.htaccess` carrying one
of the five is refused at request time with a 500 and an error-log line
naming the directive (`... .htaccess: <directive> not allowed here`).

### Upgrading: the five directives left `.htaccess`

Five directives moved from `.htaccess`-reachable (`OR_AUTHCFG`) to
`.htaccess`-forbidden (`ACCESS_CONF`): `TOTPAuthTokenDir`,
`TOTPAuthStateDir`, `TOTPAuthUserFilenameMode`, `TOTPAuthDisallowReuseDefault`,
`TOTPAuthRateLimitDefault`. Deployments that set any of the five in an
`.htaccess` **break on upgrade** (request-time 500 with the error-log line
above) — this is intended hardening, and moving those lines into the main
config before upgrading is the mitigation. All `<Directory>`/`<Location>`
usage stays legal; the `.htaccess` override tier is the only thing removed
(rate-limit/reuse layering semantics are unchanged: server-wins-when-set
keeps its meaning).

**Directive rename (breaking):** `TOTPAuthDisallowReuse` was renamed
`TOTPAuthDisallowReuseDefault` (it sets the server-level default, mirroring
`TOTPAuthRateLimitDefault` — the per-user `" DISALLOW_REUSE"` token-file
keyword is unchanged). A config still carrying the old name fails `httpd -t`
with `Invalid command 'TOTPAuthDisallowReuse'`; rename the directive in the
main config before upgrading.

## Testing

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

The full HTTP integration suite boots an isolated Apache on the test port and
covers the module's core flows: 401 for missing, invalid, or tampered
credentials; 2xx for valid TOTP, scratch, and session-cookie logins:

```
ctest --test-dir build -R '^integration$' --output-on-failure   # needs live httpd
```

`test/integration/00-cross-check.t` proves the Perl TOTP code generator used by the
integration suite agrees with the C core (RFC 6238 KAT vectors):

```
prove -I test/integration/lib test/integration/00-cross-check.t
```

## Troubleshooting

If you get an `HTTP_INTERNAL_SERVER_ERROR` at startup with a log line naming
`TOTPAuthSessionCache`, the configured socache provider module is not loaded
(`LoadModule socache_<provider>_module ...`). Load it (or the default
`mod_socache_shmcb`) and the module starts normally.

Check your Apache log file. Debug logging redacts credentials (shared secrets,
TOTP codes, session tokens, passwords), so no credential value appears in the
log.

Make sure you have proper time synchronization; a service such as NTP is
highly recommended. A larger window of concurrently valid codes can help
compensate for slop in time sync. A backward wall-clock step may expire a fresh
cookie early; that is a safe failure — the client re-authenticates.

If users suddenly get 401s with an error log line `could not open lock file`,
check `chmod`/`chown`/`df` on `TOTPAuthStateDir` (full disk, SELinux, a
container overlay filesystem). The module fails closed when the per-user
`<stateDir>/<user>.lock` cannot be opened: authentication is denied instead of
proceeding without locking.

If users get 401s with `could not open user configuration file`, the on-disk
per-user basenames do not match `TOTPAuthUserFilenameMode`. Under `base32` the
file must be named `b32.<base32-of-username>`; under `raw` it must be the
username verbatim. Follow the fresh re-deploy procedure above — the log line
carries the exact path expected.

On module load the module sweeps each configured `TOTPAuthStateDir` for
crash-orphaned temporary files (`<user>.codes.*`, `<user>.logins.*`,
`<user>.scratch-consumed.*`). A cold start reaps every match; a graceful
restart reaps only files older than the 30 s TOTP step window and leaves
younger ones with a warning. Live state files are never touched. State
directories declared only in `.htaccess` are not swept. A 401 with an error log
line `could not create temporary file` distinguishes an orphan / full-disk
failure from a credential mismatch.

## License

The ASF licenses this software to You under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.  You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
