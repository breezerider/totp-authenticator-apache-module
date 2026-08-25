# Detailed Findings — Run 3

## F-R3-1 (MEDIUM) — Unbounded per-request body cache copy in `totp-second-factor`

### Intended behavior

The `totp-second-factor` feature AND-combines a named authn provider (e.g.
`mod_authn_file`) with TOTP via `AuthType form`. `mod_auth_form` reads the POST
body for `httpd_username`/`httpd_password`, then strips it (setting
`r->kept_body` to an empty brigade) before calling the provider's
`check_password`. To let `check_password` re-read the POST form (to extract the
`otp` field), the module installs a snapshot input filter
(`mfa_body_cache_snapshot_filter`) on the MAIN request that copies the upstream
body into a cache brigade, and a throwaway replay filter
(`mfa_replay_parse`) that serves the cached bytes to `ap_parse_form_data`.

### Root cause

`mfa_body_cache_snapshot_filter` in `mod_authn_totp.c` copies every non-metadata
bucket of the upstream body into the per-request cache brigade via
`apr_brigade_write` with no size bound, while `ap_parse_form_data`'s
`mfa_form_size` cap only fires later when the form is parsed — by which time
the entire body has already been duplicated in memory.

### Data flow

1. **entrypoint:** Attacker POSTs to `/protected/mfa/` (any Location where
   `TOTPAuthSecondFactorAuth` is set) with
   `Content-Type: application/x-www-form-urlencoded` and a large body (up to
   `LimitRequestBody`, default 1 GB on httpd 2.4.67). No credentials needed.
2. **propagation:** `mfa_insert_filter` (mod:856) — the `ap_hook_insert_filter`
   callback. Self-gates on `conf->second_factor_set && POST &&
   form-urlencoded` (via `totp_sf_should_install`, core:791-795) and installs
   `mfa_body_cache_snapshot_filter` on the request (mod:882). The cache-brigade
   holder is pre-created on the MAIN request's `request_config` (mod:879-881)
   and doubles as the install sentinel.
3. **propagation:** `mfa_body_cache_snapshot_filter` (mod:790-823) — invoked as
   the input filter chain reads the body. Calls
   `ap_get_brigade(f->next, b, mode, block, readbytes)` (mod:799) to pull the
   next brigade from the upstream (`AP_FTYPE_PROTOCOL` HTTP_IN filter, which
   enforces `LimitRequestBody`). For every non-metadata bucket in that brigade
   (mod:813-821): `apr_bucket_read(e, &data, &len, APR_BLOCK_READ)` (mod:819)
   then `apr_brigade_write(*cache, NULL, NULL, data, len)` (mod:820).
4. **propagation (copy semantics):** `apr_brigade_write` → `apr_bucket_heap_make`
   with `free_func=NULL` → allocates a new heap bucket via
   `apr_bucket_alloc` + `memcpy`s the bytes (the `apr_bucket_heap` struct stores
   its own `base` pointer allocated from `apr_bucket_alloc`). The bytes are
   **duplicated**, not referenced from the upstream bucket. A 1 GB upstream body
   produces a 1 GB cache brigade of HEAP buckets, held in `main->pool` /
   `main->connection->bucket_alloc` until request cleanup.
5. **propagation (the bound that does NOT bound):** Later,
   `authn_totp_check_password` (mod:922) parses the form via
   `ap_parse_form_data(r, &pf, &pairs, -1, conf->mfa_form_size)` (mod:960). The
   `mfa_form_size` (default 8192, mod:124) caps the TOTAL bytes `ap_parse_form_data`
   reads from the replay filter (`mfa_replay_parse`, mod:829-848), which serves
   the cache brigade. So only 8192 bytes are ever *used* — but the cache already
   holds the entire body. The cap is downstream of the copy.
6. **sink:** Per-request memory = full upstream body size S. With `W =
   MaxRequestWorkers` concurrent attacker connections (prefork MPM, default W
   ≤ 256 on most distros; event MPM higher), total extra memory held by the
   module = W × S. With S = 100 MB and W = 256 → 25.6 GB of extra memory beyond
   Apache's own body buffer. With the default `LimitRequestBody=1 GB` the upper
   bound is W × 1 GB — guaranteed OOM on any real host. No authentication, no
   valid credentials, no valid OTP required.

### Conditions

- **system_configuration:** A `<Location>` / `<Directory>` with
  `TOTPAuthSecondFactorAuth <provider>` configured (the only requirement for the
  snapshot filter to install). The README's `totp-second-factor` example
  (README:130-181) enables it. The test config `t/conf/extra.conf.in`
  `/protected/mfa` enables it. An operator who adopts the feature is exposed.
- **system_configuration:** `LimitRequestBody` not set (httpd 2.4.67 default =
  `1<<30` = 1 GB) OR set to a value larger than the host can absorb W-times. No
  module-level cap exists.
- **authentication_level:** Unauthenticated. The attacker needs neither a valid
  username nor a valid OTP — the snapshot filter runs on the body read, before
  `check_password` validates credentials. A POST with
  `httpd_username=anybody&httpd_password=x&otp=000000&<padding>` triggers it.

### Execution

**Attacker perspective:** an unauthenticated remote attacker who can reach any
Location with `TOTPAuthSecondFactorAuth` set. Wants to deny service to the
Apache deployment.

**Payloads:**
- `Content-Type: application/x-www-form-urlencoded`
- Any small valid form prefix (`httpd_username=a&httpd_password=b&otp=000000&`)
  followed by padding to the chosen body size S.

**Instructions:**
1. Identify a `<Location>` / `<Directory>` where `TOTPAuthSecondFactorAuth` is
   set (the README documents this as the `totp-second-factor` deployment; any
   operator who adopts the feature is exposed).
2. Send W concurrent POST requests (W = `MaxRequestWorkers`, typically 256) to
   that Location, each with `Content-Type: application/x-www-form-urlencoded`
   and a body of size S (e.g. 100 MB of padding after a minimal valid form).
3. Each request installs `mfa_body_cache_snapshot_filter` and copies the full S
   bytes into a per-request cache brigade.
4. Apache's own buffering already holds S bytes (`HTTP_IN`); the module holds a
   second S. With W concurrent connections, total module-held memory = W × S —
   25.6 GB for the 100 MB / 256-worker example, 256 GB for the default
   `LimitRequestBody=1 GB`.
5. The host OOMs and the Apache child is killed; sustained forking+crashing can
   take the server unresponsive.

**Expected result:** the Apache server exhausts memory and becomes unresponsive
to all clients. No logs identify a credential misuse (the attack does not use
credentials); only the memory growth and OOM kills are observable.

### Remediation

**Strategy:** cap the cache brigade inside the snapshot filter at
`conf->mfa_form_size` (or a new `TOTPAuthMfaBodyLimit` directive). The form
parser only ever reads up to `mfa_form_size` bytes total from the cache, so
caching more is pure waste. Stop copying when the cap is reached.

**Code change:**

```c
/* In mfa_body_cache_snapshot_filter (mod_authn_totp.c:790-823), track the
 * cache length and stop once it exceeds mfa_form_size. The filter needs
 * conf->mfa_form_size from the MAIN request's per_dir_config.
 */
static apr_status_t
mfa_body_cache_snapshot_filter(ap_filter_t *f, apr_bucket_brigade *b,
                                ap_input_mode_t mode, apr_read_type_e block,
                                apr_off_t readbytes)
{
    (void) block;
    request_rec *src = f->r->main ? f->r->main : f->r;
    apr_status_t rv;
    totp_auth_config_rec *conf =
        ap_get_module_config(src->per_dir_config, &authn_totp_module);

    rv = ap_get_brigade(f->next, b, mode, block, readbytes);
    if (rv != APR_SUCCESS || mode != AP_MODE_READBYTES)
        return rv;

    apr_bucket_brigade **cache = ap_get_module_config(src->request_config,
                                                      &authn_totp_module);
    if (!cache) {
        cache = apr_pcalloc(src->pool, sizeof(*cache));
        *cache = apr_brigade_create(src->pool, src->connection->bucket_alloc);
        ap_set_module_config(src->request_config, &authn_totp_module, cache);
    }
    apr_bucket *e;
    for (e = APR_BRIGADE_FIRST(b); e != APR_BRIGADE_SENTINEL(b);
         e = APR_BUCKET_NEXT(e)) {
        const char *data;
        apr_size_t  len;
        if (APR_BUCKET_IS_METADATA(e))
            continue;
        if (apr_bucket_read(e, &data, &len, APR_BLOCK_READ) == APR_SUCCESS) {
            apr_off_t cached_len = 0;
            apr_brigade_length(*cache, 0, &cached_len);
            if (conf && cached_len + (apr_off_t)len > (apr_off_t)conf->mfa_form_size) {
                /* body exceeds the form parser's cap: drop the cache, the form
                 * parse will fail and check_password will AUTH_DENIED. */
                apr_brigade_destroy(*cache);
                *cache = NULL;
                return APR_EGENERAL;
            }
            apr_brigade_write(*cache, NULL, NULL, data, len);
        }
    }
    return rv;
}
```

The cap should be the same `mfa_form_size` already used by `ap_parse_form_data`
(a single source of truth) or a new dedicated directive.

---

## F-R3-2 (LOW) — 1-byte NUL heap overflow in `get_session_auth`

### Intended behavior

`get_session_auth` retrieves the serialized session payload
(`user|password|token`) from the ap_socache store keyed by the opaque session
id from the cookie, and deserializes it into three out-parameters for the
`authn_totp_check_authn` resume path.

### Root cause

`get_session_auth` in `mod_authn_totp.c` allocates the deserialized payload with
`apr_pmemdup(r->pool, buf, datalen)` (exactly `datalen` bytes) and then writes a
NUL terminator one byte past the allocation with `serial[datalen] = '\0'`,
allowing a 1-byte heap overflow into the next APR pool allocation whenever
`datalen % 8 == 0` (APR pool 8-byte alignment).

### Data flow

1. **entrypoint:** A client (legitimate user resuming, or an attacker replaying
   a stolen sid) sends a request with a `totp-tot-session-id` cookie to a
   TOTP-protected Location. `authn_totp_check_authn` (mod:1151) runs.
2. **propagation:** `get_session_auth` (mod:411) is called at mod:1176. It loads
   the session, reads the sid (mod:432-434), and retrieves the socache payload
   into a stack buffer `unsigned char buf[4096]` with
   `unsigned int datalen = sizeof(buf)` (mod:418-419).
3. **propagation:** `totp_session_provider->retrieve(...)` (mod:441-444) fills
   `buf` and sets `datalen` to the actual payload length (the serialized
   `user|password|token`).
4. **propagation:** `if (datalen >= sizeof(buf)) return;` (mod:451) rejects
   oversized payloads — so `datalen` is at most 4095.
5. **sink:** `serial = apr_pmemdup(r->pool, buf, datalen);` (mod:455) allocates
   exactly `datalen` bytes. `serial[datalen] = '\0';` (mod:456) writes a NUL at
   offset `datalen` — one byte past the `apr_pmemdup` allocation. APR pools align
   to 8 bytes, so when `datalen % 8 == 0` the write lands in byte 0 of the next
   pool allocation.

### Triggerability

The payload is `user|password|token`:
- `user` is alnum (validated upstream), variable length.
- `password` is `"123456"` (6) for a TOTP login or `"12345678"` (8) for a scratch login.
- `token` is `base64(timestamp).base64(hmac)` = always 41 chars (12 + 1 + 28).

Total `datalen = len(user) + 1 + len(pw) + 1 + 41`. For 6-digit OTP:
`datalen = len(user) + 48`. For 8-digit scratch: `datalen = len(user) + 50`.
Overflow triggers when `datalen % 8 == 0`:
- 6-digit OTP: `len(user) % 8 == 0` (e.g. 8, 16, 24, 32...) → common in real
  usernames.
- 8-digit scratch: `len(user) % 8 == 6` (e.g. 6, 14, 22...).

Example: a 7-char username `abcdefg` + TOTP `123456` → serial =
`"abcdefg|123456|<41-char-token>"` = 56 bytes → 56 % 8 == 0 → overflow. This is
reachable by any user whose serialized payload hits the alignment boundary —
ordinary session-resume traffic.

### Exploitability assessment

**Not exploitable for auth bypass or RCE.** The overflowed byte is always NUL
(attacker cannot control the value) and only the *trigger* (whether the
session-resume runs for a payload length that is a multiple of 8) is
attacker-influenced — the attacker cannot control *what* the NUL overwrites.

Traced both downstream paths:

1. **Well-formed payload** (normal resume): after `serial[datalen] = '\0'` at
   mod:456, the next operation is `end = strchr(serial, '|')` (mod:459) which
   does not allocate; then `*user = apr_pstrndup(r->pool, serial, end-serial)`
   at mod:461 — this `apr_pstrndup` allocates at the next pool slot (exactly
   `serial + datalen` in the 8-aligned case) and writes the username string +
   NUL, **overwriting the overflow byte before any code reads it**. The
   overflowed NUL is clobbered by valid data immediately. Verified in the
   standalone harness.

2. **Malformed payload** (no `|` in the socache data): all three extractions
   (`*user`, `*password`, `*token`) remain NULL because the `strchr` find fails.
   The caller at mod:1178 checks `if (sent_user && sent_password && sent_token)`
   — all NULL → the function returns DECLINED without using the fields. The
   overflow NUL byte sits in unallocated pool space until overwritten by
   subsequent allocations from other request-processing modules; the pool is
   destroyed at request end. No functional impact. An attacker cannot plant a
   malformed payload in the socache (the key is a server-generated random
   128-bit sid; there is no write API exposed to the client).

**Why report as LOW:** an out-of-bounds heap write triggered by ordinary
traffic is a genuine memory-safety defect, not a defense-in-depth gap. APR
pool debug allocators (`apr_pool_abort`) and ASAN pool wrappers will flag it;
in a hardened pool build the NUL write could trip a guard. The fix is a one-line
`apr_pstrndup` call. Report as LOW because there is no escalation path to
auth-bypass, information disclosure, or RCE.

### Remediation

**Strategy:** replace `apr_pmemdup` + manual NUL with `apr_pstrndup`, which
allocates `datalen + 1` and NUL-terminates in one call.

**Code change:**

```c
/* In get_session_auth (mod_authn_totp.c:455-456), replace:
 *     serial = apr_pmemdup(r->pool, buf, datalen);
 *     serial[datalen] = '\0';
 * with:
 */
serial = apr_pstrndup(r->pool, (const char *)buf, datalen);
```

`apr_pstrndup` is the right tool: it allocates a NUL-terminated string copy of
up to `datalen` bytes from `buf`, returning a buffer of size `datalen + 1`.