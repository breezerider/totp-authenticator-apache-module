# Example — Debian 12 (bookworm) deployment with a custom login form

This example shows a complete `mod_authn_totp` deployment on **Debian 12
(bookworm)** using the packaged module. It assumes the Debian package
`libapache2-mod-authn-totp` is installed (which places the DSO in
`/usr/lib/apache2/modules/` and wires the `authn_totp` module for
`a2enmod`), and protects a `<Location>` with a **custom login form** that
POSTs a username, a password, and a TOTP code — the second-factor (MFA)
form-login flow.

## Assumed layout

```
/etc/apache2/
├── mods-available/authn_totp.load   # installed by the package
├── sites-available/example.conf     # the site config below
└── sites-enabled/example.conf       # symlink (a2ensite)
/var/lib/totp/
├── users/                           # TOTPAuthTokenDir — one token file per user
└── state/                           # TOTPAuthStateDir — runtime state
/var/www/example/
├── login.html                       # custom login form (a2enmod auth_form)
└── protected.html                   # the protected page (Alias /protected)
```

## The flow

1. A client requests a protected URL and is redirected to the login form
   (`AuthFormLoginRequiredLocation /login.html`).
2. The form POSTs `httpd_username`, `httpd_password` and `otp` (the TOTP code)
   to the handler.
3. `mod_authn_totp` AND-combines the primary credential provider
   (`mod_authn_file`, checking `httpd_password` against the htpasswd file)
   with the TOTP code (`otp` field) via `TOTPAuthSecondFactorAuth file`.
4. On success a session cookie is issued; on failure the client is re-prompted.

## Files

### `conf/example.conf` — Apache site config

```apache
# Debian 12 module loading is done via a2enmod, NOT explicit LoadModule
# (see the Deploying steps below — enable authn_totp, socache_shmcb, request,
# auth_form, authn_file, session, session_cookie, session_crypto).

# Server-side session cache provider (a2enmod socache_shmcb).
TOTPAuthSessionCache shmcb

<VirtualHost *:80>
    ServerName example.test

    # Site root.
    DocumentRoot /var/www/example

    # The protected page and the custom login form.
    Alias /protected  /var/www/example/protected.html
    Alias /login.html /var/www/example/login.html

    <Location "/protected">
        AuthType form
        AuthName "Two-factor protected area"
        AuthFormProvider totp
        AuthFormLoginRequiredLocation /login.html
        AuthFormPassword httpd_password
        AuthFormUsername httpd_username

        # AND-combine mod_authn_file (httpd_password) with the TOTP otp field.
        TOTPAuthSecondFactorAuth file
        TOTPAuthFormPassword httpd_password
        TOTPAuthFormOTP otp
        TOTPAuthFormSize 8192
        LimitRequestBody 8192

        AuthUserFile /var/lib/totp/users/htpasswd
        TOTPAuthTokenDir /var/lib/totp/users
        TOTPAuthStateDir /var/lib/totp/state
        TOTPAuthExpires 360
        TOTPAuthDisallowReuseDefault on
        TOTPAuthRateLimitDefault 5 300

        Require valid-user

        Session On
        SessionCryptoPassphrase "a-secret-passphrase"
        # Cookie hardening (main README "Session cookie attributes"): HttpOnly
        # is mandatory; Secure is dropped here because the example vhost is
        # plain HTTP (:80) — a browser will not send a Secure cookie over
        # http://. Add Secure on any TLS deployment.
        SessionCookieName totp path=/ HttpOnly
    </Location>
</VirtualHost>
```

### `conf/login.html` — the custom login form

The form must POST `httpd_username`, `httpd_password` and `otp`
(`x-www-form-urlencoded`):

```html
<!DOCTYPE html>
<html>
<head><title>Two-factor login</title></head>
<body>
  <form method="post" action="/protected">
    <label>Username <input type="text" name="httpd_username"></label><br>
    <label>Password <input type="password" name="httpd_password"></label><br>
    <label>OTP code <input type="text" name="otp" autocomplete="one-time-code"></label><br>
    <button type="submit">Log in</button>
  </form>
</body>
</html>
```

### `conf/protected.html` — the protected page

The resource `Alias /protected` serves (and the `<Location>` guards). The login
form POSTs to `/protected`; on success the client lands here:

```html
<!DOCTYPE html>
<html>
<head><title>Protected</title></head>
<body>
  <p>You're logged in!</p>
</body>
</html>
```

### `users/alice` — per-user token file

The token file format is documented in
[`docs/FILEFORMAT.md`](../../FILEFORMAT.md). The first line is the base32
shared secret; optional quoted option lines follow; trailing 8-digit lines
are scratch codes.

```
<base32-shared-secret>
" RATE_LIMIT 5 300
" WINDOW_SIZE 1
12345678
```

Replace `<base32-shared-secret>` with the user's actual secret (the same one
provisioned into their authenticator app). One file per user, named exactly
`<username>`.

### `users/htpasswd` — second-factor password file

Created with `htpasswd` (from `apache2-utils`):

```
alice:$apr1$...
```

### `state/` — runtime state directory

Empty at install time. The module creates per-user lock files, consumed-code
records, and session tokens here at runtime. Must be readable **and writable**
by the user running Apache (`www-data`). If a per-user
`<stateDir>/<user>.lock` cannot be opened, the module **fails closed**.

## Deploying

Run these on the Debian 12 host (as root or via `sudo`):

```bash
# 1. Install the package (module DSO + load wiring). The postinst auto-enables
#    authn_totp on a fresh install; a2enmod below is idempotent either way.
sudo apt install ./libapache2-mod-authn-totp_1.1.0_*.deb

# 2. Enable the modules the site config needs. Module loading is owned by
#    a2enmod (which symlinks mods-enabled -> mods-available); the site config
#    deliberately has NO LoadModule lines.
sudo a2enmod authn_totp          # from the package
sudo a2enmod socache_shmcb       # session-cache provider
sudo a2enmod request             # mod_auth_form dependency (form-body handling)
sudo a2enmod auth_form           # custom login form (MFA form-login)
sudo a2enmod authn_file          # second-factor password provider
sudo a2enmod session             # session persistence
sudo a2enmod session_cookie      # browser session cookie
sudo a2enmod session_crypto      # encrypted session cookie (required for 2FA)

# 3. Create the token/state directories and the password file.
sudo mkdir -p /var/lib/totp/users /var/lib/totp/state
sudo cp docs/examples/debian/users/alice /var/lib/totp/users/alice
sudo htpasswd -c /var/lib/totp/users/htpasswd alice   # set the second-factor password
sudo chown -R www-data:www-data /var/lib/totp/state

# 4. Install the site config, login form and protected page.
sudo cp docs/examples/debian/conf/example.conf /etc/apache2/sites-available/example.conf
sudo mkdir -p /var/www/example
sudo cp docs/examples/debian/conf/login.html    /var/www/example/login.html
sudo cp docs/examples/debian/conf/protected.html /var/www/example/protected.html

# 5. Enable the site, validate, reload.
sudo a2ensite example
sudo apachectl configtest
sudo systemctl reload apache2
```

## Notes

- **Time sync matters.** TOTP codes are time-based; the server and the
  authenticator app must agree on the time (use NTP). A larger `WINDOW_SIZE`
  in the token file compensates for clock slop.
- **Secrets are sensitive.** The example token file uses a placeholder. Never
  commit real shared secrets. The module redacts credential values from its
  logs.
- **Both factors are re-verified on every request** after login: the TOTP code
  via the server-side socache, and the second-factor password via
  `mod_authn_file` using the cleartext value `mod_auth_form` stores in the
  encrypted session cookie. When `TOTPAuthExpires` elapses the session is
  rejected and the user re-authenticates.
- **Footgun:** if you set `AuthFormFakeBasicAuth on`, `mod_auth_form` injects
  an `Authorization: Basic` header carrying only the `AuthFormPassword` value —
  a downstream handler re-authenticating against that header sees only the one
  credential.
