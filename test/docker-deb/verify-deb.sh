#!/usr/bin/env bash
set -euo pipefail
DEB="$1"

# AC-auto-3a: named artifact exists
test -f "$DEB"

# AC-auto-3b: DSO ships to the Debian module dir
dpkg -c "$DEB" | grep -q 'usr/lib/apache2/modules/mod_authn_totp\.so'

# AC-auto-3c: load file installed with the exact LoadModule symbol
dpkg -x "$DEB" /tmp/x
grep -q '^LoadModule authn_totp_module /usr/lib/apache2/modules/mod_authn_totp\.so$' \
    /tmp/x/etc/apache2/mods-available/authn_totp.load

# AC-auto-3d: fresh-install-only auto-enable postinst wiring (control.tar)
dpkg-deb -e "$DEB" /tmp/ctrl
grep -q 'apache2_invoke enmod authn_totp' /tmp/ctrl/postinst
grep -q '\[ -z "\$2" \]' /tmp/ctrl/postinst
grep -q 'apache2_invoke dismod authn_totp' /tmp/ctrl/prerm

# AC-auto-3e: README.md shipped via .docs
dpkg -c "$DEB" | grep -q 'usr/share/doc/libapache2-mod-authn-totp/README\.md'

echo "verify-deb: OK"
