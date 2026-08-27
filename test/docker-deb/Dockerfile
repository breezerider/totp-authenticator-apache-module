# Test harness ONLY — builds the libapache2-mod-authn-totp .deb with the real
# Debian toolchain (dpkg-buildpackage + dh-apache2 + dh --buildsystem=cmake)
# and verifies its contents. The debian/ files it consumes must remain valid
# for a plain dpkg-buildpackage on a Debian host (no Docker shaping).
FROM debian:bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
        apache2 apache2-dev build-essential cmake debhelper \
        libapr1-dev dpkg-dev tree \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY --exclude=test/docker-deb/verify-deb.sh . /src

# Binary build only (-b), unsigned (-us -uc). No ORIG tarball (3.0 native).
# .deb emitted in the parent of /src -> "/". dh_auto_test runs the unit-only
# ctest (integration OFF via rules) and FAILS the build on unit failure.
RUN cd /src && dpkg-buildpackage -b -us -uc

COPY test/docker-deb/verify-deb.sh /usr/local/bin/verify-deb.sh
RUN chmod +x /usr/local/bin/verify-deb.sh
RUN verify-deb.sh /libapache2-mod-authn-totp_1.0.0-1_*.deb
