# Runtime state directory for mod_authn_totp (TOTPAuthStateDir).
#
# Empty at install time. The module creates per-user lock files, consumed-code
# records, and session tokens here at runtime. Must be readable AND writable by
# the user running Apache (www-data on Debian). If a per-user
# <stateDir>/<user>.lock cannot be opened, the module fails closed
# (authentication denied).
