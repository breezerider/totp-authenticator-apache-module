# Security Audit Report — mod_authn_totp

**Target:** `mod_authn_totp.c` (single-file Apache httpd module, TOTP authentication, 1342 lines)
**Scope:** TOTP-only authentication use case (no password as second factor — TOTP code/scratch code alone decides access)
**Run:** 1 (no prior runs; coverage improves with additional runs — recommend re-running)

## Executive summary

The module implements Google Authenticator-compatible TOTP authentication for Apache. When used as the **sole** authentication mechanism (the audited use case), it has multiple serious security defects that make it unsafe to deploy without significant additional hardening. The most severe: a captured valid TOTP code can be reused indefinitely via concurrent requests (lost-update race — no file locking), and a stolen session cookie can be replayed indefinitely (no server-side token expiry check against wall-clock time). The module also ships unsafe defaults for TOTP-only mode: rate limiting is opt-in (off by default) leaving the 1M-code space brute-forceable, and TOTP shared secrets are logged in plaintext whenever an operator follows the README's troubleshooting instructions (`DEBUG_TOTP_AUTH` is unconditionally `#define`d and cannot be compiled out without editing source).

**Headline findings (TOTP-only use case):**
- HIGH — Lost-update race defeats `disallow_reuse` (concurrent reuse of captured code) + same race defeats rate limiting
- HIGH — No enforceable session-token expiry (stolen cookie replayable indefinitely until legitimate user re-auths)
- HIGH — No default rate limiting (6-digit code brute-forceable in ~1 hour with default config)
- HIGH — Scratch codes never permanently consumed (reusable after `TOTPAuthExpires`, or immediately with `disallow_reuse` off)
- MEDIUM — TOTP shared secrets leaked to error logs at debug level (unconditional compile-time define; README encourages enabling)
- MEDIUM — Raw TOTP code stored in session cookie; encryption undocumented and unset by default
- MEDIUM — TOTP code replay within validity window when `DISALLOW_REUSE` off (default)
- LOW — Non-constant-time HMAC comparison (`memcmp`)
- LOW — Hardcoded base32 TOTP secret in `generate_totp.pl` dev helper
- LOW — `r->user` set from cookie before authentication completes (log/audit-trail pollution)

## Baseline & comparison

Comparable: `libpam-google-authenticator` (Google Authenticator PAM module) — same per-user file format, same `WINDOW_SIZE`/`RATE_LIMIT`/`DISALLOW_REUSE`/`scratch_codes` directives, same file-based "last-used-code" state. Key differences:
- PAM is normally the second factor with a password as first; TOTP-only Apache mode removes that compensation, breaking the assumption that made PAM's small 1M code space + opt-in rate limit acceptable.
- PAM-google-authenticator adds file locking around the last-used-code state file; this module has **no locking** (same bug class as historical PAM CVE-2014-1847-era issues, unpatched here).
- PAM consumes scratch codes by rewriting the user's secret file; this module never touches the config file after read, so scratch codes are not permanently consumed.

## Positive patterns (what the module does well)

- Username validated alphanumeric before path construction (`is_alnum_str` at lines 1079, 1228) — blocks path traversal via Basic-auth / session-cookie username.
- Token state files written via tmp file + atomic `apr_file_rename` — no torn writes under normal (single-request) operation.
- Tmp files created `APR_FOPEN_EXCL | APR_FOPEN_CREATE` with 0600 perms — blocks symlink attacks and limits secret-file readability.
- HMAC-SHA1 implementation correctly zeroizes intermediate buffers (`tmp_key`, `sha`, `hashed_key` at lines 164-166).
- `generate_totp_code` uses correct RFC 6238 big-endian counter and dynamic truncation (offset `hash[19]&0xF`, 4 bytes, `& 0x7FFFFFFF`, `% 1000000`).
- Errors in HMAC verification path fall through to DECLINED, never grant-on-error.
- Request-scoped pools (`apr_palloc(r->pool, ...)`) — secrets not retained across requests.

## Findings table

| # | Severity | Title |
|---|----------|-------|
| 1 | HIGH | Lost-update race in `check_n_update_file_helper` (no file locking) defeats `disallow_reuse` and rate limiting |
| 2 | HIGH | Session token has no enforceable expiry; stolen cookie replayable indefinitely |
| 3 | HIGH | No default rate limiting — 6-digit TOTP code brute-forceable in TOTP-only mode |
| 4 | HIGH | Scratch codes never permanently consumed; reusable after expiry window (or immediately if `DISALLOW_REUSE` off) |
| 5 | MEDIUM | TOTP shared secrets leaked to error logs at debug level (unconditional `DEBUG_TOTP_AUTH`) |
| 6 | MEDIUM | Raw TOTP code stored in session cookie; encryption undocumented and unset by default |
| 7 | MEDIUM | TOTP code replay within validity window when `DISALLOW_REUSE` off (unsafe default for TOTP-only) |
| 8 | LOW | Non-constant-time HMAC comparison (`memcmp`) — timing oracle |
| 9 | LOW | Hardcoded base32 TOTP secret in `generate_totp.pl` dev helper |
| 10 | LOW | `r->user` set from session cookie before authentication completes |

## Finding details

### Finding 1 — HIGH: Lost-update race defeats `disallow_reuse` and rate limiting

**File:** `mod_authn_totp.c:451-602` (`check_n_update_file_helper`); called from `mark_code_invalid:897`, `check_rate_limit:1046`.

**Root cause:** `check_n_update_file_helper` performs a read-modify-rename on the per-user state file (`<stateDir>/<user>.codes`, `<user>.logins`) with **no file locking** (confirmed: zero `apr_file_lock`/`flock`/`fcntl` calls in the entire 1342-line source). The sequence — open target READ (line 490), mmap (516), iterate (530-564), write to a separate tmp file (541-584), close, `apr_file_rename` (593) — has a multi-millisecond window between the read and the atomic rename. Two concurrent Apache children handling same-user requests both read the pre-write state, both append, and the second rename clobbers the first (last-writer-wins). The first child's entry is lost.

**Attack (defeats `disallow_reuse`):**
Config: user has `"DISALLOW_REUSE"`. Attacker captures a valid 6-digit TOTP code C for user U (phishing, MITM, log exposure, shoulder-surfing).
1. Send N concurrent HTTP Basic auth requests: `Authorization: Basic base64(U:C)`.
2. All N Apache children read the same stale `<stateDir>/U.codes` (no `(T,C)` entry).
3. All N compute `cb_check_code` → `res=0` (no match) → `mark_code_invalid` returns `res==0` → true.
4. All N return `AUTH_GRANTED`.
5. Child1's `(T1,C)` entry written then clobbered by Child2's `(T2,C)` rename — lost update.
6. N unauthorized authentications from one captured code within its 30-second validity window.

**Attack (defeats rate limiting):**
Same race on `<user>.logins` (`check_rate_limit`, line 1019; called at line 1115 *before* password validation). N concurrent attempts (any password) all read the stale `.logins`, all pass the `res <= rate_limit_count` check, all write, last-writer-wins undercounts. Brute-force rate limiting is bypassable by concurrency.

**Impact:** Defeats two of the module's anti-replay/anti-brute-force controls. Unauthenticated, requires only the ability to send concurrent HTTP requests for a known username. Same vulnerability class as historical `libpam-google-authenticator` locking issues (CVE-2014-1847 era).

**Fix:** Take an advisory exclusive lock (`apr_file_lock` with `APR_FLOCK_EXCLUSIVE`, or `flock(fd, LOCK_EX)`) on a per-user lock file (or the target file via a separate held fd) before the read at line 490, hold across the read-write-rename, release after line 593. The lock fd must not be the mmap-closed target fd (line 526).

### Finding 2 — HIGH: Session token has no enforceable expiry; stolen cookie replayable indefinitely

**File:** `mod_authn_totp.c:1275` (`verify_totp_code` called with `sent_timestamp` from cookie); `cb_verify_code:913-933`; `check_n_update_file_helper:451-602`.

**Root cause:** `authn_totp_check_authn` parses `sent_timestamp` from the stolen/replayed cookie and passes it to `verify_totp_code`. There is **no call to `apr_time_now()` anywhere in `authn_totp_check_authn`** (lines 1196-1294) and **no comparison of `sent_timestamp` against current time or `conf->expires`**. The `TOTPAuthExpires` directive is only used inside `cb_verify_code` (line 922) as `(pNew->timestamp - pOld->timestamp) <= timedelta`, where `pNew->timestamp` = the attacker-supplied `sent_timestamp`, not wall-clock time. So eviction is relative to the attacker-controlled timestamp.

The legitimate login at time T writes `(T, user_code)` to `<stateDir>/<user>.codes` (via `mark_code_invalid` at line 1134 with `timestamp = apr_time_now()` line 1068) and stores `base64(T).base64(HMAC)` in the cookie. An attacker replaying that cookie sends `sent_timestamp = T`:
- `cb_verify_code` for the original `(T, code)` entry: `T - T = 0 <= timedelta` → entry kept, `res++` → returns true → OK granted.
- `cb_verify_code` for new entry (`old==NULL`) returns `false` (line 932) → no new entry appended; the file is rewritten keeping only the original entry. The `(T, code)` entry survives every replay.

**Attack:**
1. Legitimate user logs in at time T. Cookie contains `{user, code, base64(T).base64(HMAC(secret, code||T))}`.
2. Attacker steals the cookie (XSS, shared machine, MITM without TLS, proxy log, backup, log file).
3. Attacker replays the cookie at any later time R (days/weeks/months) by sending requests with the unchanged cookie.
4. HMAC recomputes with `sent_timestamp = T` → matches (`memcmp` line 1274). `verify_totp_code` finds `(T, code)` still in `.codes` → returns OK.
5. Attacker has the account for as long as the legitimate user does not perform a fresh Path A login (which would evict `(T, code)` via `cb_check_code` with a newer `apr_time_now()`). Since the legitimate user thinks they're already authenticated, they have no reason to re-authenticate → the takeover is effectively permanent.

`mod_session`'s `SessionMaxAge` only expires the cookie client-side; the token value itself has no server-side expiry. A new cookie issuance doesn't invalidate the old stolen token.

**Impact:** Single cookie theft = indefinite account takeover in TOTP-only mode. Unauthenticated replay (only needs a previously stolen cookie).

**Fix:** In `authn_totp_check_authn`, before `verify_totp_code` (line 1275), add:
```c
if ((apr_time_now() - sent_timestamp) > apr_time_from_sec(conf->expires)) {
    return DECLINED;
}
```
Additionally pass `apr_time_now()` to `verify_totp_code` as the eviction reference instead of the cookie-supplied `sent_timestamp`.

### Finding 3 — HIGH: No default rate limiting — 6-digit code brute-forceable

**File:** `mod_authn_totp.c:280` (`memset` zeroes `rate_limit_count=0`); `306-330` (only set if user file has `RATE_LIMIT`); `1030` (`if (rate_limit_count == 0) return true;`); `1115` (call site before password validation).

**Root cause:** `rate_limit_count` and `rate_limit_seconds` default to 0 (struct zeroed at line 280). `RATE_LIMIT` is parsed only if the per-user config file contains a `" RATE_LIMIT <count> <seconds>"` line. There is **no server-level Apache directive** to set a default; the only mechanism is editing every user's file. `check_rate_limit` (line 1030) is a no-op when `rate_limit_count == 0`. The README deployment config example (lines 39-57) shows TOTP-only with no `RATE_LIMIT`. The README mentions rate limiting as a "feature" but the operator cannot enable it globally.

**Attack:** Unauthenticated, knows username U (discoverable). 6-digit code = 1,000,000 values; `window_size` default 0 → exactly 1 valid code per 30-second TOTP step. With no throttle:
- ~1000 req/s parallel (Apache prefork, local or distributed client) → 30,000 guesses per 30s window → 3% success per window.
- Over 1 hour (120 windows) → ~97% success probability.
- No lockout, no throttle, no account freeze. Each failed attempt is cheap (one file read + HMAC + compare).

Mitigating layers (`mod_evasive`, `fail2ban`, WAF) are NOT bundled, NOT required, NOT mentioned in README. Default deployment per README = no rate limiting.

**Impact:** Brute-force account takeover in ~1 hour average against any default-config TOTP-only deployment. The module's default is unsafe for its primary audited use case (the 2FA assumption — small code acceptable because password is primary — no longer holds).

**Fix:** Enforce a server-wide default rate limit (e.g., 5 attempts / 300s per user) regardless of per-user config, or refuse to authenticate if no rate limit is set and the module is the sole auth provider. At minimum require `RATE_LIMIT` in every user file and document prominently.

### Finding 4 — HIGH: Scratch codes never permanently consumed

**File:** `mod_authn_totp.c:1156-1183` (scratch code path); `mark_code_invalid:868-908`; `read_user_config:360-376`.

**Root cause:** On successful scratch-code use, `mark_code_invalid` (line 1164) writes `(apr_time_now(), scratch_code)` to `<stateDir>/<user>.codes` and returns. There is **no code path that removes the scratch code from the user's config file or the in-memory `scratch_codes[]` array**. `read_user_config` only reads. No function writes back to the user config. The scratch code remains valid permanently.

- **With `disallow_reuse` off (default):** `cb_check_code` never increments `res` → `mark_code_invalid` returns true → scratch code accepted *every single request* with no blocking. A captured scratch code grants unlimited access.
- **With `disallow_reuse` on:** `cb_check_code` blocks reuse within the expiry window. But the `(T, scratch_code)` entry is evicted from `.codes` after `TOTPAuthExpires` (default 3600s): the next `mark_code_invalid` call with `timestamp > T + 3600` drops it (line 851). After eviction, the same scratch code works again — it was never permanently consumed.

**Attack (disallow_reuse off):** capture a scratch code once (shoulder-surf, leaked config, log) → use it indefinitely.
**Attack (disallow_reuse on):** capture a scratch code; wait `TOTPAuthExpires + 1` second after last use; reuse. Repeat indefinitely.

**Baseline:** `libpam-google-authenticator` consumes scratch codes by rewriting `~/.google_authenticator` to remove the used code. This module does neither. Scratch codes are designed as one-time emergency recovery codes; in TOTP-only mode they may be the only account-recovery mechanism.

**Impact:** A single compromise of a scratch code = persistent unauthorized access (immediate if default config; after a 1-hour wait if `disallow_reuse` on).

**Fix:** On successful scratch code use, rewrite the user config file to remove the consumed code, or maintain a separate permanent `consumed-scratch` state file that is never evicted and is checked in `authn_totp_check_password` alongside the `.codes` file.

### Finding 5 — MEDIUM: TOTP shared secrets leaked to error logs

**File:** `mod_authn_totp.c:55` (`#define DEBUG_TOTP_AUTH` — unconditional); `1104-1112`, `1256-1264` (secret logged as hex at `APLOG_DEBUG`); `Makefile:6` (no `-D` flag); `README:80`.

**Root cause:** `#define DEBUG_TOTP_AUTH` at line 55 has no build-time guard — every compilation includes it. The `#ifdef DEBUG_TOTP_AUTH` blocks at lines 1104 and 1256 log `apr_pencode_base16_binary(shared_key, ...)` (the permanent TOTP secret as colon-separated hex) at `APLOG_DEBUG`. `Makefile` doesn't pass `-DDEBUG_TOTP_AUTH` because the source already defines it. README lines 80-83 tell operators: "To get verbose logs compile with `DEBUG_TOTP_AUTH` add this to your site configuration: `LogLevel authn_totp_module:debug`" — misleading, because the define is already on; the only step needed is the `LogLevel` directive, and the README encourages enabling it.

**Additional non-gated credential leaks at APLOG_DEBUG** (always compiled in, even if `DEBUG_TOTP_AUTH` were removed): lines 657-660 (session token + TOTP code), 822-825 (session user, password=raw code, token), 1128-1131 (expected+input TOTP codes), 1159-1161 (expected+input scratch codes), 1185-1187 (denied password=raw code).

**Attack:**
1. Operator hits auth issue, follows README, adds `LogLevel authn_totp_module:debug`.
2. Every authentication request logs every user's TOTP shared secret in hex to the Apache error log.
3. Anyone with log read access (operators, `adm` group, log aggregators Fluentd/Filebeat, SIEM ingestion, container stdout/stderr pipelines, backups, monitoring alerts) decodes hex → imports into any TOTP app → generates valid codes forever (the secret doesn't rotate).
4. Single log window during debug = permanent, silent account takeover for every user who authenticated in that window.

**Impact:** In TOTP-only mode the shared secret is the entire authentication factor. Leak = permanent account takeover. Requires debug LogLevel (operator action); README actively encourages it; define cannot be compiled out without source editing.

**Fix:** Remove `#define DEBUG_TOTP_AUTH` from line 55. Delete the secret-logging blocks (lines 1104-1112, 1256-1264). Never log the raw shared key at any level. Remove/redact all credential values (codes, tokens, passwords) from the non-gated debug log lines. Update README to warn that debug logging exposes credentials.

### Finding 6 — MEDIUM: Raw TOTP code stored in session cookie; encryption undocumented

**File:** `mod_authn_totp.c:779-781` (`set_session_auth` stores raw code under `MOD_SESSION_PW`); `1139-1141`, `1169-1171` (call sites pass `apr_psprintf("%6.6u", user_code)` / `"%8.8u", user_code` as the password); `README:39-57` (deployment config omits `SessionCryptoKey`).

**Root cause:** `set_session_auth` stores the raw 6-digit TOTP code (or 8-digit scratch code) in the session under `MOD_SESSION_PW`. `mod_session_cookie` (referenced in README line 10 as the default session backend) does NOT encrypt session data unless `SessionCryptoKey` is configured. The README deployment example shows no `SessionCryptoKey` and no `mod_session_crypto`. Default deployment = plaintext cookie.

Path B's design requires the raw code (`generate_token_hash` needs `sent_totp_code` from `sent_password` at line 1267), so storing it is necessary for the current client-side-state design — but the design choice (full client-side state, no server-side session record) and the undocumented encryption requirement are the defects.

**Attack:** Cookie theft (XSS, browser extension, shared computer, MITM without TLS, proxy that logs cookies, backup) reveals:
1. Bearer token → replayable via Path B (see Finding 2 — indefinitely).
2. Raw TOTP code → reusable via Path A directly for the remaining 30s validity window (with `disallow_reuse` off — default — usable within the time window regardless).

**Impact:** Cookie theft grants both session hijack and raw-credential disclosure (a distinct attack path via Path A). The module-specific defect: storing a credential in the session without requiring or documenting encryption, and the README deployment example omits `SessionCryptoKey`.

**Fix:** Document `mod_session_crypto` + `SessionCryptoKey` as mandatory for TOTP-only deployments. Better: redesign to store only an opaque server-side session ID, avoiding client-side storage of the raw code entirely.

### Finding 7 — MEDIUM: TOTP code replay within validity window when `DISALLOW_REUSE` off (default)

**File:** `mod_authn_totp.c:280` (`disallow_reuse` defaults false); `1124-1153` (TOTP loop); `mark_code_invalid:868-907`; `cb_check_code:847`.

**Root cause:** `disallow_reuse` defaults to false (struct zeroed at line 280). With it off, `cb_check_code` (line 847) never increments `res` (the `&& data->conf->disallow_reuse` guard is false). `mark_code_invalid` returns `res==0` → true. The same 6-digit code can be submitted multiple times within its validity window with no server-side blocking.

**Attack:** Attacker observes victim enter TOTP code C (shoulder-surf) or intercepts it (network/log). Within the current 30-second TOTP step (or `(2*window_size+1)*30`s with `window_size > 0`), sends `Authorization: Basic base64(victim:C)`. `generate_totp_code` produces the same code → match. `mark_code_invalid` returns true → `AUTH_GRANTED`. No second factor exists in TOTP-only mode → access.

**Baseline:** Same opt-in pattern as `libpam-google-authenticator`. In 2FA mode the password compensates; in TOTP-only mode it does not.

**Impact:** Single observed code grants access within its 30s (default) validity window. Automated replay on botnet time scale.

**Fix:** Default `disallow_reuse` to true, or enforce it when no password factor is configured. Document that `DISALLOW_REUSE` is required for safe TOTP-only operation.

### Finding 8 — LOW: Non-constant-time HMAC comparison

**File:** `mod_authn_totp.c:1274` (`memcmp(hash, sent_hash, APR_SHA1_DIGESTSIZE)`).

Raw `memcmp` on a 20-byte HMAC. Theoretically a timing oracle, but: (a) network RTT jitter dwarfs the nanosecond-per-byte `memcmp` timing signal for a remote attacker; (b) glibc `memcmp` uses word-sized comparisons, making the oracle coarse; (c) `verify_totp_code` still requires a matching `.codes` entry the attacker can't fabricate without the secret. Local co-tenant has better odds but still requires many requests per byte. The fix is trivial (constant-time compare) and is standard best practice.

**Fix:** Replace with a constant-time comparison:
```c
static int ct_memcmp(const void *a, const void *b, size_t len) {
    const unsigned char *pa = a, *pb = b; int diff = 0;
    for (size_t i = 0; i < len; i++) diff |= pa[i] ^ pb[i];
    return diff;
}
```

### Finding 9 — LOW: Hardcoded base32 TOTP secret in dev helper

**File:** `generate_totp.pl:9` (`my $base_32_secret = "TVANQ4XMI2TH4ISBFJXZMD67BU";`)

Committed to a public repo. If an operator used this script's output to seed a real user's authenticator config, that user's TOTP secret is publicly known → permanent account takeover in TOTP-only mode. The module itself doesn't reference this script. `test_basic_auth.sh` also hardcodes user `oleksandr` and target `https://ostrenko.dev`.

**Fix:** Accept the secret as a command-line argument with no default. If this secret was used for a real account, rotate it.

### Finding 10 — LOW: `r->user` set from cookie before authentication completes

**File:** `mod_authn_totp.c:817-819` (`get_session_auth` sets `r->user = (char *)*user` unconditionally if `*user` non-NULL); called at line 1221 before verification.

`get_session_auth` sets `r->user` from the cookie-supplied username at line 819, before HMAC verification (line 1274), code verification (line 1275), or even format validation (lines 1228-1246). The comment at line 817 acknowledges this: *"set the user, even though the user is unauthenticated at this point"*. On any subsequent DECLINED, `r->user` remains set to the attacker-supplied value. Impact: log injection (attacker-chosen username in access/audit logs), potential cross-module confusion if another `check_authn` provider treats `r->user != NULL` as "already authenticated."

**Fix:** Move `r->user` assignment from `get_session_auth` to after successful verification, just before `return OK` at line 1279.

## Hardening notes (defense-in-depth, not findings)

- `check_n_update_file_helper` mmap iteration (line 530) does not validate `target_finfo.size % entry_size == 0`. Not attacker-reachable under normal operation (module writes whole records), but add the bounds check to reject truncated files defensively.
- `apr_file_close(tmp_file)` return value ignored at line 591; a flush failure on a `APR_FOPEN_BUFFERED` fd could leave an incomplete tmp that then renames over a good target — I/O-error reliability, not attacker-triggered.
- Orphan tmp files accumulate on rename failure (line 593-598) — low-impact disk-exhaustion over time.
- `max`/`min` macros (lines 59-71) could collide with any future Apache/APR `max`/`min` definition; consider renaming to `totp_max`/`totp_min`.
- `#ifdef DEBUG_TOTP_AUTH` is a compile-time switch with no runtime config; debug logging of secrets is permanent in any binary built from default source.
- README mentions NTP for clock sync but doesn't warn that an attacker controlling NTP could shift the valid-code window.

## Detail document

See `FINDINGS-DETAIL.md` for complete data flows and exact exploit payloads for all HIGH and MEDIUM findings.