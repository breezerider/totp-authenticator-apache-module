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
COPY --exclude=test/docker-deb/ --exclude=test/integration/ . /src

# Binary build only (-b), unsigned (-us -uc). No ORIG tarball (3.0 native).
# .deb emitted in the parent of /src -> "/". dh_auto_test runs the unit-only
# ctest (integration OFF via rules) and FAILS the build on unit failure.
RUN dpkg-buildpackage -b -us -uc

COPY test/docker-deb/verify-deb.sh /usr/local/bin/verify-deb.sh

RUN chmod +x /usr/local/bin/verify-deb.sh && verify-deb.sh /libapache2-mod-authn-totp_1.1.0_*.deb
RUN dpkg -i /libapache2-mod-authn-totp_1.1.0_*.deb

COPY test/docker-deb/deploy-totp-debian.sh /usr/local/bin/deploy-totp-debian.sh
RUN chmod +x /usr/local/bin/deploy-totp-debian.sh && deploy-totp-debian.sh

COPY test/docker-deb/start-apache /usr/local/bin/start-apache
RUN chmod +x /usr/local/bin/start-apache

EXPOSE 80
CMD ["start-apache"]
