#!/usr/bin/env bash
# deploy-totp-debian.sh — provision a Debian 12 mod_authn_totp sample site.
#
# Self-contained: every file it produces (site config, login form) is embedded
# below; the per-user token file and htpasswd entry are delegated to the
# installed provision-totp-user. Based on docs/examples/debian/.
#
# Provisions:
#   0. required Debian 12 packages
#   1. the sample data directory (name configurable), a random session
#      passphrase (regenerated each run), and dir/file permissions
#   2. a user (username configurable) with a random TOTP secret + a random
#      second-factor password
#
# NOT committed to the repo — a sample deployment helper.
#
# Usage:
#   sudo ./deploy-totp-debian.sh [SITE_NAME] [USERNAME]
#   SITE_NAME=myapp USERNAME=bob sudo ./deploy-totp-debian.sh
#
# Defaults:
set -euo pipefail

SITE_NAME="${1:-${SITE_NAME:-example}}"
USERNAME="${2:-${USERNAME:-alice}}"

# Filename mode for both the token file and the site config: they must agree,
# so the value comes from this one variable. The provisioner's basename and
# the module's lookup both derive from it.
FILENAME_MODE="${FILENAME_MODE:-raw}"
case "$FILENAME_MODE" in
    raw|base32) ;;
    *) echo "error: FILENAME_MODE must be raw or base32 (got '$FILENAME_MODE')" >&2; exit 1 ;;
esac

PROVISION_TOTP_USER="${PROVISION_TOTP_USER:-/usr/libexec/provision-totp-user}"
if [ ! -x "$PROVISION_TOTP_USER" ]; then
    echo "error: $PROVISION_TOTP_USER not executable (is the package installed?)" >&2
    exit 1
fi

# --- paths (mirror docs/examples/debian) -------------------------------
DATA_DIR="/var/lib/totp"                 # parent of users/ + state/
USERS_DIR="$DATA_DIR/users"
STATE_DIR="$DATA_DIR/state"
SITE_CONF="/etc/apache2/sites-available/${SITE_NAME}.conf"
SITE_ROOT="/var/www/${SITE_NAME}"
LOGIN_HTML="login.html"
PROTECTED_HTML="protected.html"
HTPASSWD="$USERS_DIR/htpasswd"

# --- common random-string generator (Perl, stdlib only) -----------------
# gen_random <alphabet> <length> — prints a random string of <length> chars
# drawn from <alphabet> (a literal string of allowed chars). Used for the
# session passphrase and the second-factor password.
gen_random() {
    local alphabet="$1" length="$2"
    perl -e '
        my ($alpha, $len) = @ARGV;
        my @a = split //, $alpha;
        my $s = "";
        $s .= $a[int(rand(scalar @a))] for 1..$len;
        print "$s\n";
    ' "$alphabet" "$length"
}

# alphabets
ALNUM='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

# --- 0. provision required Debian 12 packages --------------------------
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y \
    apache2 apache2-utils

# --- enable the modules the site needs (a2enmod owns loading) ----------
a2enmod authn_totp socache_shmcb request auth_form authn_file \
        session session_cookie session_crypto

# --- 1. provision the sample data directory ----------------------------
mkdir -p "$USERS_DIR" "$STATE_DIR" "/var/www/$SITE_NAME"

# random session passphrase, regenerated on every run (Perl)
SESSION_PASSPHRASE="$(gen_random "$ALNUM" 32)"

# --- 2. provision a user via the installed CLI --------------------------
# Delegates the secret, the token file (named for the configured filename
# mode), the htpasswd entry and their ownership to provision-totp-user, so
# the package's own tool is what the harness exercises.
# random second-factor password
USER_PASSWORD="$(gen_random "$ALNUM" 16)"

PROVISION_REPORT="$(
    "$PROVISION_TOTP_USER" \
        --data-dir "$DATA_DIR" \
        --username "$USERNAME" \
        --filename-mode "$FILENAME_MODE" \
        --password "$USER_PASSWORD" --htpasswd \
        --scratch 2 \
        --issuer "mod_authn_totp" \
        --force
)"
TOKEN_FILE="$(printf '%s\n' "$PROVISION_REPORT" \
    | sed -n 's/^  token file    : \([^ ]*\).*/\1/p')"
if [ -z "$TOKEN_FILE" ] || [ ! -f "$TOKEN_FILE" ]; then
    echo "error: provision-totp-user did not report a token file" >&2
    exit 1
fi

# --- write the site config (mirrors docs/examples/debian/conf/example.conf)
cat > "$SITE_CONF" <<EOF
# Debian 12 module loading is done via a2enmod (see the a2enmod step above).
TOTPAuthSessionCache shmcb

<VirtualHost *:80>
    ServerName ${SITE_NAME}.test

    # Site root
    DocumentRoot $SITE_ROOT

    # Access log to stderr
    CustomLog /proc/self/fd/2 combined

    # Error log to stderr
    ErrorLog /proc/self/fd/2

    # Verbose diagnostic logging
    LogLevel debug

    # Alias protected webpage
    Alias /protected $SITE_ROOT/$PROTECTED_HTML

    <Location "/protected">
        AuthType form
        AuthName "Two-factor protected area"
        AuthFormProvider totp
        AuthFormLoginRequiredLocation /$LOGIN_HTML
        AuthFormPassword httpd_password
        AuthFormUsername httpd_username

        TOTPAuthSecondFactorAuth file
        TOTPAuthFormPassword httpd_password
        TOTPAuthFormOTP otp
        TOTPAuthFormSize 8192
        LimitRequestBody 8192

        AuthUserFile ${HTPASSWD}
        TOTPAuthTokenDir ${USERS_DIR}
        TOTPAuthStateDir ${STATE_DIR}
        TOTPAuthExpires 360
        TOTPAuthDisallowReuseDefault on
        TOTPAuthRateLimitDefault 5 300
        # Must match the mode provision-totp-user filed the token under, or
        # every lookup misses and the user is refused.
        TOTPAuthUserFilenameMode ${FILENAME_MODE}

        Require valid-user

        Session On
        SessionCryptoPassphrase "${SESSION_PASSPHRASE}"
        # Cookie hardening (README "Session cookie attributes"): HttpOnly is
        # mandatory; Secure is dropped because the script's vhost serves
        # plain HTTP (:80) — a browser will not send a Secure cookie over
        # http://. Add Secure on any TLS deployment.
        SessionCookieName totp path=/ HttpOnly
    </Location>
</VirtualHost>
EOF

# --- write the login form
cat > "$SITE_ROOT/$LOGIN_HTML" <<'EOF'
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
EOF

# --- write protected page
cat > "$SITE_ROOT/$PROTECTED_HTML" <<'EOF'
<!DOCTYPE html>
<html>
<head><title>Two-factor login</title></head>
<body>
  <p>You're logged in!</p>
</body>
</html>
EOF

# --- permissions --------------------------------------------------------
# token files + htpasswd: readable by the Apache user (www-data)
chown -R root:www-data "$USERS_DIR"
chmod 640 "$TOKEN_FILE" "$HTPASSWD"
# state dir: readable AND writable by the Apache user
chown -R www-data:www-data "$STATE_DIR"
chmod 750 "$STATE_DIR"

# --- enable the site, validate, reload ----------------------------------
a2ensite "$SITE_NAME"
apachectl configtest
#systemctl reload apache2

# --- report -------------------------------------------------------------
(
echo
echo "=== mod_authn_totp sample site provisioned ==="
echo "  site config : $SITE_CONF"
echo "  site root   : $SITE_ROOT"
echo "  login form  : $LOGIN_HTML"
echo "  token file  : $TOKEN_FILE"
echo "  htpasswd    : $HTPASSWD"
echo "  state dir   : $STATE_DIR"
echo "  filename    : $FILENAME_MODE"
echo
printf '%s\n' "$PROVISION_REPORT"
echo
echo "Provision the TOTP secret into the user's authenticator app, then log in"
echo "at http://${SITE_NAME}.test/protected with username + password + OTP code."
) > /totp-provisioned