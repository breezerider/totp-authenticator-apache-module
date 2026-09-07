# Architecture Summary — mod_authn_totp

## What this is

An Apache HTTP Server (httpd) loadable module (`mod_authn_totp.c`, single file, 1342 lines) implementing TOTP-based authentication compatible with Google Authenticator. It registers as an Apache `authn_provider` named `"totp"` (consumed via `AuthBasicProvider totp`) plus a `check_authn` hook for session-token-based re-authentication. Target use case (per user request): **TOTP as the only authentication mechanism** — no password, no second factor, TOTP code or scratch code alone decides access.

## Tech stack

- Language: C (compiled as shared lib `mod_authn_totp.so` via `apxs`).
- Dependencies: Apache httpd (`httpd.h`, `http_request.h`, `mod_auth.h`), APR (`apr_*`), `mod_session` (optional, loaded at runtime via `APR_RETRIEVE_OPTIONAL_FN`). No database. State is the filesystem.
- Runtime: Apache child processes (typically running as `www-data` / `apache`). Module code runs in-process with full Apache request lifecycle.
- Build: `Makefile` → `apxs -c`; install → `apxs -i -a`.

## Comparables / baseline

Closest comparables: upstream `mod_authn_otp` (https://github.com/breezerider/totp-authenticator-apache-module predecessor / Google Authenticator PAM module). Google Authenticator PAM module is the direct spiritual sibling — same file format, same secret-on-first-line, same window-size / rate-limit / scratch-code / disallow-reuse directives. Key security tradeoff of this class: the TOTP secret lives in a per-user file readable by the Apache user; TOTP alone replaces password + OTP, so secret theft = full account takeover (no second factor to defeat).

## Trust model & privilege separation

- **Untrusted input surfaces (network):**
  - HTTP Basic Auth header (`Authorization: Basic <base64(user:pass)>`) → Apache decodes, calls `authn_totp_check_password(r, user, password)`. `user` and `password` are attacker-controlled C strings, NUL-terminated.
  - Session cookie (if `mod_session_cookie` loaded) → `authn_totp_check_authn` reads `{realm-user, realm-pw, realm-totp-token}` from session via `ap_session_get_fn`. All three values come from the cookie and are attacker-controlled.
- **Untrusted input (file-based):** per-user TOTP config files under `TOTPAuthTokenDir` (typically `/etc/apache2/totp/<username>`). Owned by admin/Apache user; format is Google Authenticator. `user` param reaches `apr_psprintf(pool, "%s/%s", token_dir, user)` → file path.
- **State files:** under `TOTPAuthStateDir`: `<user>.codes` (used-code logins), `<user>.logins` (rate-limit log). Written via tmp file + atomic rename.
- **Privilege:** runs as Apache child user. No privilege drop. No sandboxing. The module can read ALL users' TOTP secrets (any user's secret file) and read/write ALL state.
- **Authorization model:** none in-module. `Require valid-user` in config gates access; the module only answers *is this credential valid*. It does not enforce per-resource authz.
- **Bypass mechanisms:** `DEBUG_TOTP_AUTH` is `#define`d ON at line 55 — **secret key and TOTP codes are logged at APLOG_DEBUG** in every request. Real operational footgun but requires LogLevel debug to leak.

## Input → sink map (security-relevant data flows)

1. `user` (Basic auth header) →
   - `is_alnum_str` validation (line 1079) → if pass,
   - `apr_psprintf("%s/%s", token_dir, user)` (line 268) → `ap_pcfg_openfile` opens file; path also used at 886/964/1040 for `.codes`/`.logins` state paths.
   - Stored to session as `realm-user` (line 778).
   - `r->user` set from session data (line 819).
2. `password` (Basic auth header) →
   - len check 6 or 8, `is_digit_str` (lines 1086-1096).
   - `apr_atoi64(password)` → `user_code` (unsigned int, line 1122) → compare against generated TOTP codes / scratch codes.
   - Stored to session as `realm-pw` (line 781).
3. Session token (from cookie) → `parse_authn_token` (line 674):
   - Split on `.`, base64-decode two segments → `sent_timestamp` (apr_time_t) and `sent_hash` (SHA1 digest, 20 bytes).
   - **`sent_timestamp` is fully attacker-controlled** (just needs to base64-decode to 8 bytes). No freshness/expiry check against current time in `authn_totp_check_authn`.
   - `sent_hash` compared via `memcmp` against `generate_token_hash(pool, sent_timestamp, sent_totp_code, conf)` (line 1274) — HMAC-SHA1 over the user's TOTP secret, `sent_totp_code` (from session `realm-pw`), and `sent_timestamp`.
   - `verify_totp_code` (line 946) checks the `.codes` state file for `(timestamp, totp_code)` match — but uses the **attacker-supplied `sent_timestamp`**, not "now".
4. User TOTP config file contents → parsed at line 282: secret (b32 → bytes via `apr_pdecode_base32`), `WINDOW_SIZE`, `RATE_LIMIT`, scratch codes. Default `window_size=0` if unset → only the current time-step code accepted.
5. `.codes` / `.logins` state files → binary records of `totp_login_rec {apr_time_t timestamp; unsigned int totp_code}` and `apr_time_t`. Read via mmap (line 516), iterated byte-by-byte as fixed-size records (line 530). File size **not validated as multiple of entry_size** — partial trailing entry would read beyond valid record, or a zero-size / corrupt file could misbehave.

## Key file paths

- `mod_authn_totp.c` — the entire codebase
- `Makefile` — build only
- `generate_totp.pl` — test helper, **hardcoded default secret** `TVANQ4XMI2TH4ISBFJXZMD67BU`

## Key functions / line anchors

- `authn_totp_check_password` (line 1062) — Basic auth entry point, validates user+password, generates session token on success.
- `authn_totp_check_authn` (line 1196) — session-token re-auth entry; reads cookie, verifies HMAC. **No timestamp freshness check vs current time.**
- `read_user_config` (line 256) — parses per-user config file. `user` interpolated raw into path.
- `generate_totp_code` (line 413) — HMAC-SHA1 TOTP code.
- `generate_token_hash` (line 614) — HMAC-SHA1 over `(totp_code, timestamp)` → token hash stored in cookie.
- `parse_authn_token` (line 674) — decodes cookie token; **`hash` output param dereferenced at line 738-740 even when `*hash` may be uninitialized** if the second segment decode fails.
- `mark_code_invalid` (line 868) / `verify_totp_code` (line 946) / `check_rate_limit` (line 1019) — state file ops using `apr_file_rename` atomicity.
- `check_n_update_file_helper` (line 451) — generic tmp-file+rename state updater; mmap-reads existing file assuming whole records.
- `cb_check_code` / `cb_verify_code` / `cb_rate_limit` — file iteration callbacks.

## Notable observations for hunters

- `DEBUG_TOTP_AUTH` hardcoded ON; secrets logged.
- `parse_authn_token` log line 738 dereferences `*hash` unconditionally; if caller passes non-NULL `hash` but first tok fails, returns false earlier — but if first tok ok and second decode fails, `*hash` is written by `apr_decode_base64_binary(*hash,...)` only if `len == APR_SHA1_DIGESTSIZE`; otherwise `*hash` untouched → log path reads uninitialized `*hash`.
- `authn_totp_check_authn` reuses attacker-controlled `sent_timestamp` to drive TOTP verification & token-hash regeneration; no `apr_time_now()` freshness bound on `sent_timestamp`.
- `mark_code_invalid` uses `timestamp = apr_time_now()` from caller; `verify_totp_code` (re-auth path) uses the *stored* `sent_timestamp` and checks it against the `.codes` log — meaning a stolen token whose timestamp matches a logged login would validate.
- State file records are iterated as fixed `entry_size` strides without checking `target_finfo.size % entry_size == 0`.
- Tmp file name is `filepath + "." + timestamp` (line 468). Timestamp is microseconds since epoch; predictable. Created `APR_FOPEN_EXCL` so collisions fail open. Permissions `APR_UREAD|APR_UWRITE` only — fine.
- `apr_atoi64` of an 8-digit scratch code or 6-digit TOTP: max value 99999999 fits in `unsigned int`. Range OK.
- No constant-time compare on HMAC (`memcmp` at line 1274) — timing oracle, though SHA1-HMAC comparison over 20 bytes is a weak practical oracle.
- User name validation `is_alnum_str` blocks `..`/`/` — path traversal via Basic auth `user` blocked. **But session cookie `user` uses same validator** (line 1228). OK.
- File-path construction `"%s/%s"` (token_dir, user) — `user` is alnum-only so traversal blocked there. Good. State path same pattern, same guard.

## Prior runs

None (first run). Coverage improves with additional runs; recommend re-running to catch findings this run may miss.