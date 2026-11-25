# Run 6 — detailed data flows (MEDIUM+ findings)

## F-A (MEDIUM) — MFA second-factor password cleartext in the cookie when
## mod_session_crypto is linked without a passphrase

### Chain, verified link-by-link

```
operator config                    module gate                       upstream session transport
─────────────                      ───────────                       ──────────────────────────
LoadModule session_crypto_module   set_totp_second_factor_provider   mod_session (no SessionCache):
LoadModule auth_form_module        mod_authn_totp.c:283-298          session entries serialized into
TOTPAuthSecondFactorAuth file      checks ONLY ap_find_linked_       the Cookie (urlencode + base64)
(no SessionCryptoPassphrase)       module("mod_session_crypto.c")    mod_session_crypto encode hook:
                                   -> configtest PASSES              session_crypto_encode():
httpd -t: Syntax OK                refusal text (for the missing     if (dconf->passphrases_set &&
                                   module case) CLAIMS: "MFA          z->encoded && *z->encoded) { ... }
                                   sessions are encrypted             return OK;      <- silent no-op
                                   server-side"                       when passphrases_set == 0
                                                                     (httpd-2.4.67 mod_session_crypto.c)
```

### Request-time flow

1. Victim POSTs the MFA form (httpd_password + otp).
2. `mfa_insert_filter` (mod_authn_totp.c:1085) caches the body
   (cap `mfa_form_size`, default 8192 — run-3 fix).
3. `authn_totp_check_password` (:1190) parses both fields
   (:1208-1234), AND-walks `totp_second_walk` — provider verifies the
   password; TOTP block verifies the code; `mark_code_invalid` burns it.
4. Upstream `mod_auth_form` handles the same POST as form-login
   infrastructure and — independent of this module — stores the login
   password verbatim in the session:
   `ap_session_set_fn(r, z, "<AuthName>-pw", pw)`
   (mod_auth_form.c:532, called from the login paths :1033/:1140).
5. mod_session saves the session at response time. With no
   SessionCache, "saving" means writing it into the Set-Cookie header;
   with no passphrase the crypto hook no-ops, so the header carries
   `<AuthName>-pw=<victim password>` in base64-cleartext.
6. Every later request: `authn_totp_check_authn` (:1488-1504) re-reads
   `<AuthName>-pw` (:1495-1496) and re-verifies via the provider
   (:1499) — the module DEPENDS on this entry, which proves it is part
   of the client-visible session payload.

### Why this is the module's finding, not just upstream's

- The module chose the gate: linkage-check only, at :292-295.
- The gate's refusal message makes a factual security claim
  ("encrypted server-side") that is false in the exact configuration the
  weaker check lets through. An operator who reads the error text when
  temporarily removing the module learns "linkage == safety".
- The module's resume path is a consumer of the exposed entry; it could
  equally re-verify from its own socache entry (which stores what it
  needs server-side) instead of mod_auth_form's session entry.

### Attack

- Precondition: `SessionCryptoPassphrase` omitted (configtest passes),
  non-TLS segment / proxy log / shared browser.
- Action: capture one Cookie header at or after victim login.
- Result: `urldecode + base64decode(cookie)` → `<AuthName>-pw=<victim
  password>` — reusable, non-expiring, cross-site credential.
- Not reproducible end-to-end in this audit env (no httpd binary; IT
  conf always sets a passphrase — test/integration/conf/extra.conf.in:249).
  All five links verified from httpd-2.4.67 / apr-1.7.6 sources read
  this run. **Requires deployment testing for the final capture.**

### Fix sketch

Truthful gate message + README hardening now; structurally, stop
relying on the session-carried password: store an HMAC (or the provider
result) in the module's OWN socache entry at mint time and re-verify
against that on resume — the raw password then never enters the
client-visible session at all.

---

## F-B (LOW) — logout does not revoke the TOTP-only session

```
victim: POST logout-handler            upstream mod_auth_form.c:1204
        -> set_session_auth(r,NULL,NULL,NULL)
        -> clears <AuthName>-user, <AuthName>-pw, <AuthName>-site ONLY

attacker: GET /protected
        Cookie: <AuthName>-tot-session-id=<sid>          (still present)

module resume path, TOTP-only (second_factor_set == false):
  authn_totp_check_authn (:1389)
    get_session_auth (:619)  -> sid -> shmcb retrieve -> user|code|token
      (stored at mint with TTL now+TOTPAuthExpires, :596-601; the ONLY
       store site in the codebase; no remove site exists)
    parse token (:1419)      -> hash over CURRENT section's secret  OK
    token_is_expired (:1476) -> wall-clock, not yet expired          OK
    verify_totp_code (:1483) -> .codes entry matches                OK
    pw block (:1488)          -> SKIPPED (second factor unset)
    r->user = sent_user (:1506); return OK                           GRANTED
```

MFA deployments unaffected: logout clears `<AuthName>-pw`, the resume
path denies at :1497-1498. TOTP-only Basic deployments unaffected (no
form logout handler in play unless configured). The window is
`min(TOTPAuthExpires, socache TTL)` — default 3600 s.

Not reproduced live (no TOTP-only form-logout IT fixture; requires
deployment testing). Store-site inventory confirmed by grep: sole
`store` call is set_session_auth; sole `destroy` is process-exit
cleanup.

Fix options: (a) also require `<AuthName>-user` on the TOTP-only resume
path (logout clears it); (b) module logout handler that unsets the sid
entry and calls socache remove; (c) document SessionMaxAge pairing.
