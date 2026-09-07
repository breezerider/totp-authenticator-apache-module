# Findings Detail — Run 2 (MEDIUM and above)

## Finding 1 — NULL-deref DoS via `apr_strtok` NULL token

### Data flow (input → sink)

1. **entrypoint** `mod_authn_totp.c:722` `authn_totp_check_password` — Apache
   calls the authn provider with `user` and `password` from the decoded Basic
   auth header. Attacker sends `Authorization: Basic base64(<username>:123456)`
   where `<username>` is any username whose config file in `tokenDir` contains
   one of the malformed directives below.
2. **propagation** `mod_authn_totp.c:740` `authn_totp_check_password` —
   `is_alnum_str(user)` passes (the username is alnum; the malformation is in
   the config FILE, not the request).
3. **propagation** `mod_authn_totp.c:748` `authn_totp_check_password` —
   `is_digit_str(password)` passes (`123456` is digits, length 6).
4. **propagation** `mod_authn_totp.c:759` `authn_totp_check_password` —
   `get_user_config(r, user)` called. **This runs BEFORE `check_rate_limit`
   at line 778**, so the crash is unthrottled.
5. **propagation** `mod_authn_totp.c:223` `get_user_config` → calls
   `read_user_config(r, user, conf->tokenDir)`.
6. **propagation** `mod_authn_totp.c:202` `read_user_config` → calls
   `read_user_config_pure(r->pool, totp_log_apache, r, user, token_dir)`.
7. **propagation** `totp_core.c:292` `read_user_config_pure` — builds
   `config_filename = apr_psprintf(pool, "%s/%s", token_dir, user)` and opens
   it with `apr_file_open` at line 294.
8. **propagation** `totp_core.c:308` `read_user_config_pure` —
   `apr_file_gets(line, sizeof(line), config_file)` reads each line. The
   malformed line is one of:
   - `" WINDOW_SIZE\n` (directive with no value)
   - `" RATE_LIMIT\n` (no count, no seconds)
   - `" RATE_LIMIT 5\n` (count present, seconds missing)
9. **propagation** `totp_core.c:315` `read_user_config_pure` —
   `if (line[0] == '"')` → true for all three cases.
10. **propagation** `totp_core.c:316` `read_user_config_pure` —
    `token = apr_strtok(&line[2], psep, &last)` returns the directive name
    (`WINDOW_SIZE` or `RATE_LIMIT`); non-NULL, passes the `if (token != NULL)`
    guard at line 317.
11. **propagation** `totp_core.c:321` (WINDOW_SIZE) or `:331` (RATE_LIMIT) —
    `apr_strnatcmp(token, "WINDOW_SIZE")` / `"RATE_LIMIT"` matches.
12. **propagation** `totp_core.c:322` (WINDOW_SIZE) or `:333` (RATE_LIMIT
    count) or `:343` (RATE_LIMIT seconds) —
    `token = apr_strtok(NULL, psep, &last)` returns NULL (no more tokens).
13. **sink** `totp_core.c:324` / `:335` / `:345` `read_user_config_pure` —
    `if (!is_digit_str(token))` where `token == NULL`.
14. **sink** `totp_core.c:40` `is_digit_str` — `const char *tmp = val;`
    (tmp = NULL); `for (; *tmp; ++tmp)` → `*tmp` dereferences NULL → SIGSEGV.
    Apache child dies.

### Exact HTTP request

```http
GET /protected/ HTTP/1.1
Host: target.example.com
Authorization: Basic <base64(testuser:123456)>
```

(Any username whose `<tokenDir>/<username>` config file contains one of the
malformed directives. The password `123456` is just a valid-shape 6-digit
string; it never gets checked because the crash happens during config read.)

### Config file that triggers it

Place any of these as `<tokenDir>/<username>` (e.g. `<tokenDir>/testuser`):

```
TVANQ4XMI2TH4ISBFJXZMD67BU
" WINDOW_SIZE
```

or

```
TVANQ4XMI2TH4ISBFJXZMD67BU
" RATE_LIMIT
```

or

```
TVANQ4XMI2TH4ISBFJXZMD67BU
" RATE_LIMIT 5
```

(Line 1 is the base32 secret, required before the directive lines are parsed.
The malformation is on line 2.)

### What the attacker gets

- **Single-operator deployment (operator typo):** self-DoS — every auth
  attempt for the affected user crashes an Apache child. The operator notices
  quickly. Low impact.
- **Multi-tenant self-service (the libpam-google-authenticator heritage —
  `docs/FILEFORMAT.md:13` holds config in `~/.google_authenticator`,
  user-owned):** a local user plants a malformed file for ANY chosen username,
  then sends repeated unauthenticated remote requests for that username → each
  crashes an Apache child, faster than httpd respawns → worker-pool exhaustion
  under prefork MPM → server unresponsive for all users. Medium impact DoS.

The crash is per-request (no caching of `read_user_config_pure` results),
unthrottled (crash precedes `check_rate_limit`), and uncatchable (httpd does
not catch SIGSEGV in workers).

### Reproduction

Built a minimal harness linking the real `totp_core.c`, called
`read_user_config_pure` with each malformed file. All three cases: child killed
by SIGSEGV (signal 11) without ASAN; with ASAN:
`SEGV on unknown address 0x000000000000 ... load of null pointer of type
'const char'`, stack `is_digit_str (totp_core.c:40) ← read_user_config_pure
(:324 / :335 / :345)`. Exact line match.

### How the baseline comparable handles it

libpam-google-authenticator and mod_authn_otp both validate every config-token
parse; a missing value produces a logged error and the directive is skipped,
not a crash. This module is below that bar at three sites.

### Recommended fix

Guard inside `is_digit_str` (one-line, covers all callers):

```c
bool is_digit_str(const char *val)
{
    if (!val) return false;          /* apr_strtok can return NULL */
    const char *tmp = val;
    for (; *tmp; ++tmp)
        if (!apr_isdigit(*tmp))
            return false;
    return true;
}
```

OR guard each call site (3 sites): `if (!token) { log("missing value for
WINDOW_SIZE/RATE_LIMIT at line %d", line_no); continue; }` before the
`is_digit_str(token)` call.

The `is_digit_str` guard is simpler and defends any future caller. The
call-site guard produces a better operator-facing error message. Both are
correct; prefer the `is_digit_str` guard for defense-in-depth plus a
call-site log for usability.

---

## Finding 2 — Scratch-code reuse TOCTOU under `TOTPAuthDisallowReuse off`

### Data flow (input → sink)

Concurrent requests R1, R2 with the same captured scratch code S for user U,
under a Directory configured with `TOTPAuthDisallowReuse off`.

1. **entrypoint** `mod_authn_totp.c:722` `authn_totp_check_password` —
   Apache calls the authn provider for R1 and R2 in two separate child
   processes. Both send `Authorization: Basic base64(U:S)` where S is the
   8-digit captured scratch code.
2. **propagation** `mod_authn_totp.c:816` `authn_totp_check_password` —
   both reach the scratch `else` branch (password_len == 8).
3. **propagation** `mod_authn_totp.c:818` `authn_totp_check_password` —
   both call `is_scratch_consumed(r, user, conf, totp_config, user_code)`.
4. **propagation** `mod_authn_totp.c:700` `is_scratch_consumed` →
   `mod_authn_totp.c:650` `run_scratch_op` (append=false) → opens `.lock`
   (line 670), calls `check_n_update_file_helper_pure` read-only on
   `.scratch-consumed`, closes `.lock` (line 690). File is empty → `res=0` →
   `is_scratch_consumed` returns false. BOTH R1 and R2 see false. **Both
   proceed.** Lock released between them.
5. **propagation** `mod_authn_totp.c:823-828` `authn_totp_check_password` —
   both loop over `scratch_codes[]`, both find `scratch_codes[i] == user_code`
   (line 828).
6. **propagation** `mod_authn_totp.c:829` `authn_totp_check_password` —
   both call `mark_code_invalid(r, timestamp, user, totp_config, user_code)`.
7. **propagation** `mod_authn_totp.c:441-499` `mark_code_invalid` — opens
   `.lock` (line 465), calls `check_n_update_file_helper_pure` with
   `cb_check_code` on `.codes`. R1 and R2 serialize on `.lock`.
   - Whichever acquires `.lock` first (say R1) writes (T1, S) to `.codes`.
     `cb_check_code` (totp_core.c:159): no prior entry → `res` stays 0 →
     returns true → `mark_code_invalid` returns `(cb_data.res == 0)` = true.
   - R2 acquires `.lock` next, sees R1's (T1, S) entry. `cb_check_code`
     (totp_core.c:167): `(T2 - T1) <= timedelta` (small) → true; line 168
     `if ((pNew->totp_code == pOld->totp_code) && data->conf->disallow_reuse)`
     — with `disallow_reuse=false`, the `&&` short-circuits → `res` NOT
     incremented → returns true (keeps R1's entry). New entry appended
     (totp_core.c:174 returns true). `cb_data.res` stays 0. `mark_code_invalid`
     returns true. **R2 passes mark_code_invalid.**
   - (Same outcome if R2 marks first — `disallow_reuse off` disables the
     reuse check in both orderings.)
8. **propagation** `mod_authn_totp.c:834` `authn_totp_check_password` —
   both call `consume_scratch_code(r, user, conf, totp_config, user_code)`.
9. **propagation** `mod_authn_totp.c:710-718` `consume_scratch_code` →
   `mod_authn_totp.c:650` `run_scratch_op` (append=true) → opens `.lock`
   (line 670), calls `check_n_update_file_helper_pure` with
   `cb_scratch_consumed` on `.scratch-consumed`. R1 and R2 serialize.
   - R1 (first): file empty → `cb_scratch_consumed` loop over no entries →
     `res=0`. Append decision (totp_core.c:276):
     `data->append_membership && (data->res == 0)` → `true && true` → true →
     appends (S, T1). `tmp_written > 0` → not the no-op short-circuit
     (totp_core.c:596) → not the read-only short-circuit (totp_core.c:613
     requires `append_membership == false`, but consume sets it true) →
     `apr_file_rename(tmp, .scratch-consumed)` (totp_core.c:621) → APR_SUCCESS.
     `run_scratch_op` returns true (mod_authn_totp.c:696). `consume_scratch_code`
     returns true.
   - R2 (second): file has R1's (S, T1) entry → `cb_scratch_consumed` loop:
     `n->code == o->code` (S == S) → `res++` (res=1); `return true` (keep,
     totp_core.c:272). Append decision (totp_core.c:276):
     `data->append_membership && (data->res == 0)` → `true && false` → false
     → does NOT append (dedup). `tmp_written` = kept entry size (nonzero). Not
     the no-op short-circuit. Not the read-only short-circuit (append=true).
     `apr_file_rename(tmp, .scratch-consumed)` (totp_core.c:621) — renames a
     byte-identical tmp over the target. APR_SUCCESS. `run_scratch_op` returns
     true (status APR_SUCCESS, regardless of `res=1`). `consume_scratch_code`
     returns true.
10. **sink** `mod_authn_totp.c:834` `authn_totp_check_password` —
    `if (!consume_scratch_code(...))` — both R1 and R2's consume returned
    true → both proceed to `set_session_auth` (line 841-847) and
    `return AUTH_GRANTED` (line 853). **Two authenticated sessions minted from
    one single-use scratch code.** `.scratch-consumed` has ONE entry
    (dedup prevented the second append).

### Exact HTTP requests (concurrent)

```http
# Request R1                              # Request R2
GET /protected/ HTTP/1.1                   GET /protected/ HTTP/1.1
Host: target.example.com                  Host: target.example.com
Authorization: Basic base64(U:S)           Authorization: Basic base64(U:S)
```

Sent simultaneously (parallel HTTP connections). S is the captured 8-digit
scratch code. U is the target username. The Directory must be configured with
`TOTPAuthDisallowReuse off` (e.g. the `reuseoff` Directory in
`t/conf/extra.conf.in`).

### What the attacker gets

N concurrent requests with the same captured scratch code → N authenticated
sessions. The scratch code was supposed to be one-time (README:11, feature 2).
`.scratch-consumed` correctly records the code once (dedup), but N session
cookies are issued. Attacker impersonates U for N independent sessions.

### Crash-recovery variant (disallow_reuse ON, lower likelihood)

If an Apache child crashes (OOM, segfault from another request,
MaxRequestWorkers reset) between `mark_code_invalid` (line 829, `.codes`
written) and `consume_scratch_code` (line 834, `.scratch-consumed` empty):
- Retry within `TOTPAuthExpires`: `is_scratch_consumed` → false;
  `mark_code_invalid` with `disallow_reuse ON` → `cb_check_code` sees the
  prior (T1, S) entry within timedelta → `res++` → returns false → AUTH_DENIED
  (blocked).
- After `TOTPAuthExpires` (default 3600s = 1 hour): `.codes` entry evicted
  (totp_core.c:167 timedelta exceeded) → scratch code reusable.

Crash-induced, low likelihood, but the state is inconsistent for the expires
window.

### How the baseline comparable handles it

libpam-google-authenticator consumes scratch codes by rewriting the user file
atomically under a single lock — one transaction, no TOCTOU. The D4 redesign
split the consume across three lock acquisitions and used the I/O status as
the success signal, reintroducing the class.

### Recommended fix

**Option A (preferred): make `consume_scratch_code` return the semantic
"newly consumed" result.**

```c
static bool
consume_scratch_code(request_rec *r, const char *user, totp_auth_config_rec *conf,
                     totp_user_config *totp_config, unsigned int code)
{
    int res = 0;
    if (!run_scratch_op(r, user, conf, totp_config, code, true, &res))
        return false;          /* I/O failure: fail-closed */
    return res == 0;           /* res==0 means we appended (newly consumed);
                                  res>0 means already consumed -> reject */
}
```

This makes R2's re-consume (res=1) return false → `if (!consume_scratch_code)`
→ AUTH_DENIED. The dedup still prevents file growth. Single-line semantic
fix.

**Option B (stronger): hold one `.lock` across all three operations.** Refactor
the scratch path to acquire the per-user `.lock` once at line 817, pass the
fd through `is_scratch_consumed` + `mark_code_invalid` + `consume_scratch_code`
(reusing the D1 fd-based lock seam), release at the end. Eliminates the TOCTOU
window entirely. Larger change but consistent with the D1 locking model.

Option A is the minimal fix; Option B is defense-in-depth. Both close the
finding.

---

## Finding 3 — Hardcoded TOTP secret in runnable Docker sample

### Data flow (input → sink)

1. **entrypoint** `docker/totp/users/testuser:1` — the file contains the
   base32 secret `TVANQ4XMI2TH4ISBFJXZMD67BU` (line 1), `" RATE_LIMIT 5 300`
   (line 2), `" WINDOW_SIZE 1` (line 3), and scratch code `12345678` (line 4).
   Source: public git repo (`https://github.com/breezerider/totp-authenticator-apache-module.git`).
2. **propagation** `docker/Dockerfile:38` —
   `COPY docker/totp/users/testuser /etc/totp-auth-tokens/testuser` installs
   the file into the runtime image.
3. **propagation** `docker/Dockerfile:26` — comment:
   `# sample TOTP user config: secret base32 TVANQ4XMI2TH4ISBFJXZMD67BU` —
   hardcodes the secret value in the Dockerfile itself, with a "MUST match
   generate_totp.pl" instruction (consistency pressure, not rotation
   guidance).
4. **propagation** `docker/totp/site.conf:13` —
   `TOTPAuthTokenDir "/etc/totp-auth-tokens"` points the module at the
   installed file. `:11` `AuthBasicProvider totp`, `:17` `Require valid-user`
   protect `/usr/local/apache2/htdocs/protected`.
5. **propagation** `docker/docker-compose.yml:9` — `ports: - "8080:80"` exposes
   the container. `docker compose up` runs it.
6. **propagation** `t/scripts/generate_totp.pl:9` —
   `my $base_32_secret = "TVANQ4XMI2TH4ISBFJXZMD67BU";` — the same secret,
   runnable by anyone with the repo. Outputs the current valid 6-digit TOTP
   code.
7. **propagation** `totp_core.c:114` `generate_totp_code` — the C
   implementation produces the same code (proven by `t/00-cross-check.t`).
8. **sink** `mod_authn_totp.c:794` `authn_totp_check_password` —
   `totp_code == user_code` → AUTH_GRANTED. The attacker's request with the
   generated code is accepted.

### Exact attack

```bash
# Attacker: clone the public repo
git clone https://github.com/breezerider/totp-authenticator-apache-module.git
cd totp-authenticator-apache-module

# Operator (victim) runs the sample
cd docker && docker compose up -d   # exposes httpd on :8080

# Attacker: generate the current valid TOTP code with the known secret
perl t/scripts/generate_totp.pl     # → e.g. 214488

# Attacker: authenticate as testuser
curl -u testuser:214488 http://<target>:8080/protected/   # → HTTP 200
```

Reproduced end-to-end: live TOTP computed with the shipped Perl and an
independent Python implementation (HMAC-SHA1, 30s step, 6-digit dynamic
truncation) yields identical codes; both match `totp_core.c:114`. The scratch
code `12345678` (docker/totp/users/testuser:4) is also publicly known and
usable once (D4 makes it single-use, but it's still public).

### What the attacker gets

Full authentication bypass for the sample's only configured user (`testuser`).
Permanent — the secret does not rotate; the attacker can generate valid codes
on demand forever. Silent — the attacker never logs in themselves; they just
generate codes. The protected content in the sample is "It works!" (low
value), but an operator who points real content at the scaffold or adds real
users reusing the config inherits the hole.

### How the baseline comparable handles it

- **mod_auth_openidc** sample docker: ships placeholder OIDC client secrets
  with explicit rotation notes. This repo is below that norm — no rotation
  note, and a "MUST match" comment that actively discourages changing the
  secret.
- **libpam-google-authenticator**: generates the TOTP secret at PAM enrollment;
  no shipped secret. This repo is below that norm too — no generation
  mechanism.

### Recommended fix

Any one of:

1. **Generate on first run** — the container entrypoint generates a random
   base32 secret for `testuser` on first start, writes it to
   `/etc/totp-auth-tokens/testuser`, and prints it + a QR code to stdout.
   Subsequent starts reuse the existing file.
2. **Refuse to start with the default secret** — `authn_totp_post_config`
   (or the container entrypoint) checks if the installed secret equals the
   known-default `TVANQ4XMI2TH4ISBFJXZMD67BU` and refuses to start with an
   error.
3. **Accept the secret as a build arg / env var with no usable default** —
   `ARG TOTP_SECRET` in the Dockerfile; `docker build --build-arg
   TOTP_SECRET=<your-secret>`; the `testuser` file is generated from it. No
   default.
4. **Prominent rotation warning** — add a `docker/README` that says in the
   first line "The sample secret is publicly known; rotate it before exposing
   the container to any network. Generate a new one with `head -c 20
   /dev/urandom | base32`." Change the Dockerfile comment from "MUST match
   generate_totp.pl" to "MUST be rotated before deployment; the default is
   publicly known."

Option 1 or 2 is preferred (mechanical guarantee); option 4 is the minimum.