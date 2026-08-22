# Builds the mod_authn_totp Apache module during the image build, installs it
# (apxs -i) in the build stage, then copies the installed DSO into the final
# httpd image with a sample user config and a protected test site. The user
# secret below MUST match generate_totp.pl.
FROM httpd:2.4.67 AS build

# build-time dependencies for apxs / APR compilation
RUN apt-get update && apt-get install -y --no-install-recommends \
        apache2-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/src/totp

# module source (module + extracted pure core)
COPY mod_authn_totp.c totp_core.c totp_core.h ./

# build the module DSO (links core + module; APR is pulled in by apxs) ...
RUN apxs -c mod_authn_totp.c totp_core.c

# ... and install it into the build stage's modules dir (apxs -i resolves the
# correct LIBEXECDIR for this apxs; -a registers authn_totp in httpd.conf).
RUN apxs -i -a -n authn_totp mod_authn_totp.la

# stage the installed DSO to a well-known path so the final image can copy it
# without assuming the build stage's module dir layout
RUN cp "$(apxs -q LIBEXECDIR)/mod_authn_totp.so" /usr/src/totp/mod_authn_totp.so

# runtime image
FROM httpd:2.4.67

# sample TOTP user config: secret base32 TVANQ4XMI2TH4ISBFJXZMD67BU
RUN mkdir -p /etc/totp-auth-tokens /etc/totp-auth-state && \
    chown -R www-data:www-data /etc/totp-auth-tokens /etc/totp-auth-state && \
    chmod 755 /etc/totp-auth-tokens

# copy the module built and installed by the build stage
COPY --from=build /usr/src/totp/mod_authn_totp.so \
     /usr/local/apache2/modules/mod_authn_totp.so

# sample Google-Authenticator-style user config ("ali") bound to the secret
# (base32 secret, unused here; scratch code follows the user format)
COPY docker/totp/users/ali /etc/totp-auth-tokens/ali
RUN chown root:www-data /etc/totp-auth-tokens/ali && chmod 640 /etc/totp-auth-tokens/ali

# site config: enable module, protect a directory with totp Basic auth
COPY docker/totp/site.conf /usr/local/apache2/conf/extra/totp-site.conf
RUN echo 'Include conf/extra/totp-site.conf' >> /usr/local/apache2/conf/httpd.conf

# "It works!" page
COPY docker/totp/htdocs/protected/index.html /usr/local/apache2/htdocs/protected/index.html

EXPOSE 80
