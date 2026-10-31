#!/usr/bin/env bash
#set -x
set -euo pipefail
DEB="$1"

function find_file {
    if [ -f "$1" ]; then
        echo "'$1' found"
    else
        echo "'$1' NOT found"
        exit 1
    fi

}

# AC-auto-3a: named artifact exists
find_file "$DEB"

dpkg -x "$DEB" /tmp/data

echo "Package Data:"
tree /tmp/data

# AC-auto-3b: DSO ships to the Debian module dir
find_file "/tmp/data/usr/lib/apache2/modules/mod_authn_totp.so"

# AC-auto-3c: load file installed with the exact LoadModule symbol
find_file "/tmp/data/etc/apache2/mods-available/authn_totp.load"
grep -q '^LoadModule authn_totp_module /usr/lib/apache2/modules/mod_authn_totp\.so$' \
    /tmp/data/etc/apache2/mods-available/authn_totp.load

# AC-auto-3e: README.md shipped via .docs
find_file "/tmp/data/usr/share/doc/libapache2-mod-authn-totp/README.md.gz"

# AC-auto-3d: fresh-install-only auto-enable postinst wiring (control.tar)
dpkg-deb -e "$DEB" /tmp/ctrl

echo "Package Control"
tree /tmp/ctrl

grep -q 'apache2_invoke enmod authn_totp' /tmp/ctrl/postinst
grep -q '\[ -z "\$2" \]' /tmp/ctrl/postinst
grep -q 'apache2_invoke dismod authn_totp' /tmp/ctrl/prerm

# user-provision-script: the provisioning CLI ships, executable, and is pinned
# to the Debian family by debian/rules' -DTOTP_DISTRO_FAMILY=debian.
find_file "/tmp/data/usr/libexec/provision-totp-user"
test -x "/tmp/data/usr/libexec/provision-totp-user" \
    || { echo "/tmp/data/usr/libexec/provision-totp-user is not executable"; exit 1; }
grep -q "DISTRO_FAMILY_CFG *=> *'debian'" /tmp/data/usr/libexec/provision-totp-user \
    || { echo "DISTRO_FAMILY_CFG is not pinned to debian"; exit 1; }

echo "verify-deb: OK"
