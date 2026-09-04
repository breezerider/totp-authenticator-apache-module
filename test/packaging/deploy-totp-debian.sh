#!/usr/bin/env bash
# deploy-totp-debian.sh — provision a Debian 12 mod_authn_totp sample site.
#
# Self-contained: every file it produces (site config, login form, per-user
# token file, htpasswd, the TOTP secret generator) is embedded below. Based on
# docs/examples/debian/.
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

# --- paths (mirror docs/examples/debian) -------------------------------
DATA_DIR="/var/lib/totp"                 # parent of users/ + state/
USERS_DIR="$DATA_DIR/users"
STATE_DIR="$DATA_DIR/state"
SITE_CONF="/etc/apache2/sites-available/${SITE_NAME}.conf"
SITE_ROOT="/var/www/${SITE_NAME}"
LOGIN_HTML="login.html"
PROTECTED_HTML="protected.html"
HTPASSWD="$USERS_DIR/htpasswd"
TOKEN_FILE="$USERS_DIR/$USERNAME"

# --- common random-string generator (Perl, stdlib only) -----------------
# gen_random <alphabet> <length> — prints a random string of <length> chars
# drawn from <alphabet> (a literal string of allowed chars). Used for the
# session passphrase, the second-factor password, and (with the base32
# alphabet) the TOTP shared secret.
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
BASE32='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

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

# --- 2. provision a user ------------------------------------------------
# random TOTP shared secret (base32, RFC 4648). 32 base32 chars = 160 bits =
# 20 bytes exactly (no padding bits), so any 32-char string decodes cleanly.
TOTP_SECRET="$(gen_random "$BASE32" 32)"
# random second-factor password
USER_PASSWORD="$(gen_random "$ALNUM" 16)"

# per-user token file (module FILEFORMAT: base32 secret, options, scratch)
printf '%s\n" RATE_LIMIT 5 300\n" WINDOW_SIZE 1\n' "$TOTP_SECRET" > "$TOKEN_FILE"

# second-factor password file (mod_authn_file)
htpasswd -bc "$HTPASSWD" "$USERNAME" "$USER_PASSWORD"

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
        TOTPAuthDisallowReuse on
        TOTPAuthRateLimitDefault 5 300

        Require valid-user

        Session On
        SessionCryptoPassphrase "${SESSION_PASSPHRASE}"
        SessionCookieName totp path=/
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
echo
echo "  username            : $USERNAME"
echo "  TOTP secret (base32): $TOTP_SECRET"
echo "  second-factor pw    : $USER_PASSWORD"
echo "  session passphrase  : $SESSION_PASSPHRASE"
echo
echo "Provision the TOTP secret into the user's authenticator app, then log in"
echo "at http://${SITE_NAME}.test/protected with username + password + OTP code."
) > /totp-provisioned