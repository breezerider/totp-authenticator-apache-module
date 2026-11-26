# Example — typical 2FA OTP authentication flow

This example shows a complete, minimal deployment of `mod_authn_totp` for a
typical two-factor authentication flow: a user supplies a TOTP code (from a
Google Authenticator-style app) over HTTP Basic auth, and the module verifies
it against the per-user token file.

The directory layout below **mimics the module's config-file placement** — the
same subdirectory structure the module expects at runtime:

```
docs/examples/
├── conf/            # Apache configuration (the <Directory> block)
├── users/           # TOTPAuthTokenDir — one token file per user
└── state/           # TOTPAuthStateDir — runtime state, created by the module
```

## The flow

1. A client requests a protected resource with HTTP Basic credentials
   (`username` + a 6-digit TOTP code as the password).
2. `mod_authn_totp` looks up the user's token file in `TOTPAuthTokenDir`
   (`users/<username>`), computes the expected TOTP code from the shared
   secret, and compares it to the submitted code.
3. On a match the request is authorized (`Require valid-user`); on a mismatch
   the client gets `401` and re-prompted.
4. Optional hardening applies: replay of a used code is rejected
   (`TOTPAuthDisallowReuseDefault on`), and repeated failures are throttled
   (`TOTPAuthRateLimitDefault 5 300`).

## Files

### `conf/totp-authn.conf` — Apache configuration

```apache
# Load the module (path depends on your install; the Debian package installs
# to /usr/lib/apache2/modules/).
LoadModule authn_totp_module /usr/lib/apache2/modules/mod_authn_totp.so

# Server-side session cache provider (required for the session-cookie path).
LoadModule socache_shmcb_module /usr/lib/apache2/mod_socache_shmcb.so
TOTPAuthSessionCache shmcb

<Directory "/var/www/protected">
    AuthType Basic
    AuthName "Two-factor protected area"
    AuthBasicProvider totp

    # Per-user token files live here (one file per user, named <username>).
    TOTPAuthTokenDir /etc/totp-auth/users
    # Runtime state (locks, consumed codes, session tokens) lives here.
    # Must be readable AND writable by the user running Apache.
    TOTPAuthStateDir /etc/totp-auth/state

    # Optional hardening (defaults shown):
    TOTPAuthExpires 360            # session token lifetime, seconds (default 3600)
    TOTPAuthDisallowReuseDefault on       # reject replay of a used code (default on)
    TOTPAuthRateLimitDefault 5 300 # throttle after 5 failures in 300s (default 5 300)

    Require valid-user
</Directory>
```

### `users/alice` — per-user token file

The token file format is documented in [`docs/FILEFORMAT.md`](../FILEFORMAT.md).
The first line is the base32 shared secret; optional quoted option lines follow;
trailing 8-digit lines are scratch codes.

```
<base32-shared-secret>
" RATE_LIMIT 5 300
" WINDOW_SIZE 1
12345678
```

Replace `<base32-shared-secret>` with the user's actual secret (the same one
provisioned into their authenticator app). The file must be readable by the
user running Apache. One file per user, named exactly `<username>`.

### `state/` — runtime state directory

Empty at install time. The module creates per-user lock files, consumed-code
records, and session tokens here at runtime. It must be readable **and
writable** by the user running Apache. If the per-user `<stateDir>/<user>.lock`
cannot be opened, the module **fails closed** (authentication denied) rather
than proceeding without locking.

## Deploying

1. Create the directories and copy the token file:
   ```bash
   sudo mkdir -p /etc/totp-auth/users /etc/totp-auth/state
   sudo cp docs/examples/users/alice /etc/totp-auth/users/alice
   sudo chown -R www-data:www-data /etc/totp-auth/state   # or your Apache user
   ```
2. Include the config in your Apache setup (e.g. copy to
   `/etc/apache2/conf-available/` and `a2enconf totp-authn`, or add the
   `<Directory>` block to a vhost).
3. Validate and restart:
   ```bash
   apachectl configtest
   apachectl restart
   ```
4. Test with a live TOTP code:
   ```bash
   curl -u alice:"<current-6-digit-code>" http://localhost/protected/
   ```

## Notes

- **Time sync matters.** TOTP codes are time-based; the server and the
  authenticator app must agree on the time (use NTP). A larger `WINDOW_SIZE`
  in the token file compensates for clock slop.
- **Secrets are sensitive.** The example token file uses a placeholder. Never
  commit real shared secrets. The module redacts credential values from its
  logs.
- **Session persistence.** With `Session On` + `SessionCookieName` (not shown
  here), the module stores authenticated state server-side in the socache and
  the browser cookie carries only an opaque session ID. See the README's
  "Session persistence" section.
