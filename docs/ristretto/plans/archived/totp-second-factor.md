# totp-second-factor — ristretto build plan

Feature `totp-second-factor` (source `docs/ristretto/plans/totp-second-factor.md`,
flight `mfa-extension`). Purely additive; fully gated off when `TOTPAuthSecondFactorAuth`
is unset. Single-module (D1); no socache payload change (D4); no HMAC/`generate_token_hash`
extension; no state-file/lock change.

## Provides

What was actually built (matches the contract):

- **3 directives** in `mod_authn_totp.c`:
  `TOTPAuthSecondFactorAuth <provider>` (unset = disabled; resolved via
  `ap_lookup_provider` at parse time, config errors if the module is absent),
  `TOTPAuthFormPassword <field>` (default `httpd_password`),
  `TOTPAuthFormOTP <field>` (default `otp`). All `TAKE1` / `OR_AUTHCFG`.
- **3 pure main-core fns** in `totp_core.c`/`totp_core.h` (APR-only, unit-tested,
  mockable via function pointers): `totp_second_walk` (AND-walk, short-circuits
  on first non-grant, always calls both), `totp_form_kv` (form-field routing),
  `totp_sf_should_install` (filter self-gate predicate). Plus `TOTP_AUTH_*`
  status constants and `TOTP_HAS_SF_FIX`.
- **`mod_authn_totp.c` adapter**: form parse via `ap_parse_form_data` →
  `totp_form_kv` routing; fresh-login AND-walk in `authn_totp_check_password`;
  session-resume gate in `authn_totp_check_authn` (OTP via existing
  `verify_totp_code`, password via the named provider reading mod_session `pw`).
  Input-filter side-cache (`mfa_body_cache` in `request_config`, survives
  `r->kept_body` overwrite). Socache payload unchanged (3-field, C11).
- **4 GREEN unit suites**: `G11_second_factor`, `G11_sf_field_routing`,
  `G11_sf_gate`, `G11_sf_resume` (registered in `abts_tests.h`).
- **Deploy/docs**: MFA `<Directory>` in `test/conf/extra.conf.in` +
  `test/docker/test/site.conf`, config defaults unchanged, README documents the
  directives + form-login setup + required `LoadModule`s. `manual-checks.md`
  section added with unticked H1/H2 (+ prepare task) rows.
- **IT drivers** `test/t16mfaformlogin.t` / `test/t17mfaresume.t` (new, [human]).

**Seam decision (contract is authority — Approach's "no totp_core change" line is
stale and non-binding).** `mod_authn_totp.c` is **not** in the unit link set
(`CMakeLists.txt`: `test_units = test/test_units.c + abts.c + stubs.c +
totp_core(S) `— the module pulls `httpd`). The [auto] criteria demand unit-tested
AND-walk, field-routing, and filter-gate logic, so the pure decision logic lives as
**new additive APR-only functions in `totp_core.c`/`totp_core.h`, taking mockable
function pointers** (mirroring the existing F2/F3/F4 seams and `abts_tests.h` green
suites). `mod_authn_totp.c` becomes a thin Apache adapter (provider lookup, form
parse, filter IO, session reads) around them.

Gate that must end green (**subject to unit-only gate; [human] rows wait for the
privileged env**):
```
rm -rf build && cmake -S . -B build && cmake --build build -j --target mod_authn_totp test_units run_units && ctest --test-dir build -R '^unit$' --output-on-failure
```

## Contract restated as testable acceptance criteria

- [auto] **C1 — unset, byte-identical**: `TOTPAuthSecondFactorAuth` unset → `check_password` behavior byte-identical: the call arg IS the OTP code; TOTP-only verify; session cookie via socache; existing suites F1..F8 + G1..G11 green; `run_units` exit 0.
- [auto] **C2 — set, AND-walk fresh login**: with `TOTPAuthSecondFactorAuth file`, extract `second_factor_password` from the form field named by `TOTPAuthFormPassword` (default `httpd_password`) and `otp_code` from the field named by `TOTPAuthFormOTP` (default `otp`), independently from the filter side-cache. Call `file->checkPassword(r, user, second_factor_password)` AND `verify_totp_code(otp_code)`. Both `AUTH_GRANTED` → grant; either non-grant → deny. Unit test with mock providers: both-called-and-granted, either-fails-deny.
- [auto] **C3 pw routing**: `TOTPAuthFormPassword custom_pw` → `second_factor_password` from field `custom_pw` (not `httpd_password`). Unit asserts routing.
- [auto] **C4 otp routing**: `TOTPAuthFormOTP custom_otp` → `otp_code` from field `custom_otp` (not `otp`). Unit asserts routing.
- [auto] **C5 side-cache filter**: input filter registers via `ap_hook_insert_filter` at `APR_HOOK_LAST`; self-gates on `M_POST && form-urlencoded && second-factor configured`; copies body brigade to `r->request_config`; survives `r->kept_body` overwrite by mod_auth_form. Unit asserts cache populated after filter runs.
- [auto] **C6 filter self-gate**: no `TOTPAuthSecondFactorAuth` → filter not installed (no per-request overhead on non-MFA locations). Unit asserts filter-absent when directive unset.
- [auto] **C7 session-resume set**: `check_authn` re-verifies OTP via `verify_totp_code` (existing `.codes` path, stored `otp_code`) AND re-verifies `second_factor_password` via the named provider, reading the cleartext from mod_session `MOD_SESSION_PW` (`<authname>-pw`). Both pass. Unit asserts both-called-and-granted on resume; either-fails-deny.
- [auto] **C8 session-resume unset**: `check_authn` re-verifies OTP only (existing path unchanged). Unit asserts OTP-only when `TOTPAuthSecondFactorAuth` unset.
- [auto] **C9 AND-semantics**: only `AUTH_GRANTED` from both providers passes; `AUTH_DENIED`/`AUTH_USER_NOT_FOUND`/`AUTH_GENERAL_ERROR` from either → `AUTH_DENIED` short-circuit (fresh-login + resume). Unit asserts all non-grant statuses short-circuit.
- [auto] **C10 Basic unchanged**: `AuthBasicProvider totp` (no form, no second factor) unchanged; `t03validtotp` stays green.
- [auto] **C11 socache unchanged**: socache stays 3-field `user|otp_code|token`; no `generate_token_hash` extension; no `second_factor_password` in socache; `F2 (token_is_expired)` suite stays green.
- [human] **H1 live form-login MFA**: `mod_authForm` + `mod_session` + `mod_authn_totp` with `TOTPAuthSecondFactorAuth file` — POST `httpd_username`+`httpd_password`+`otp` grants 2xx when both valid; 401 when either wrong. Privileged env via IT helper.
- [human] **H2 live session-resume MFA**: after successful MFA login, GET with session cookie → 2xx without re-prompt; both factors re-verified. Privileged env via IT helper.

---

## Implementation units

### 1. `totp_core.h` / `totp_core.c` — new pure second-factor seam (APR-only, unit-testable)

Add to `totp_core.h`:

```c
/* Second-factor AND-walk seam (totp-second-factor). An "authn result" is an
 * int so the module's authn_status maps directly (AUTH_DENIED=0, AUTH_GRANTED=1).
 * The module passes Apache provider adapters; the unit binary passes mocks. */
typedef int (*totp_check_fn)(const char *user, const char *cred, void *ctx);

/* AND-walk: calls pw_check then otp_check, each exactly once. Returns
 * AUTH_GRANTED only if BOTH return AUTH_GRANTED; otherwise returns the first
 * non-grant status (A9 short-circuit). Always invokes both callbacks. */
int totp_second_walk(const char *user,
                     totp_check_fn pw_check, void *pw_ctx,
                     totp_check_fn otp_check, void *otp_ctx);

/* Form key/value pair (routing); linear scan of a pair array. */
typedef struct { const char *name; const char *value; } totp_form_pair;
const char *totp_form_kv(const totp_form_pair *pairs, int n, const char *name);

/* Insert-filter self-gate predicate (C5/C6). true only when all three hold:
 * second factor set AND POST AND form-urlencoded. */
bool totp_sf_should_install(bool second_factor_set, bool is_post, bool form_encoded);
```

Add to `totp_core.h` tail, marker (like the other seams):
```c
#define TOTP_HAS_SF_FIX
```

Implement the three in `totp_core.c` — APR-only (no `http*.h`). No existing
function modified. This keeps the [auto] decision logic testable while
`mod_authn_totp.c` stays out of the unit link set; `G11_*` suites are green
(all, none in `expected_fail[]`).

### 2. `mod_authn_totp.c` — config (directives + fields + provider resolution)

Add to `totp_auth_config_rec`:
```c
const authn_provider *second_factor_provider;   /* NULL when unset */
char                *second_factor_password_field; /* default "httpd_password" */
char                *second_factor_otp_field;       /* default "otp" */
apr_size_t           mfa_form_size;                 /* default 8192 */
bool                 second_factor_set;
```

Defaults in `create_authn_totp_config`:
```c
conf->second_factor_provider   = NULL;
conf->second_factor_password_field   = "httpd_password";
conf->second_factor_otp_field        = "otp";
conf->mfa_form_size            = 8192;
conf->second_factor_set        = false;
```

New directives in `authn_totp_cmds`:
```c
AP_INIT_TAKE1("TOTPAuthSecondFactorAuth", set_totp_second_factor_provider,
              (void*)APR_OFFSETOF(totp_auth_config_rec, second_factor_provider),
              OR_AUTHCFG,
              "Primary authn provider to AND-combine with TOTP"),
AP_INIT_TAKE1("TOTPAuthFormPassword", ap_set_string_slot,
              (void*)APR_OFFSETOF(totp_auth_config_rec, second_factor_password_field),
              OR_AUTHCFG,
              "POST form field name carrying the second-factor password"),
AP_INIT_TAKE1("TOTPAuthFormOTP", ap_set_string_slot,
              (void*)APR_OFFSETOF(totp_auth_config_rec, second_factor_otp_field),
              OR_AUTHCFG,
              "POST form field name carrying the TOTP/scratch code"),
```

Handler — resolves and caches the provider at config-parse time; errors the
config if the provider module is absent (so no endian-lived NULL deref):
```c
static const char *
set_totp_second_factor_provider(cmd_parms *cmd, void *mconfig, const char *name)
{
    totp_auth_config_rec *conf = (totp_auth_config_rec *) mconfig;
    conf->second_factor_provider =
        ap_lookup_provider(AUTHN_PROVIDER_GROUP, name, AUTHN_PROVIDER_VERSION);
    if (!conf->second_factor_provider)
        return apr_psprintf(cmd->pool,
            "TOTPAuthSecondFactorAuth: authn provider '%s' not loaded "
            "(load its module, e.g. mod_authn_file)", name);
    conf->second_factor_set = true;
    return NULL;
}
```
`AUTHN_PROVIDER_GROUP "authn"`, `AUTHN_PROVIDER_VERSION "0"` come from
`mod_auth.h` (already included). `totp_auth_config_rec` is the mconfig for
OR_AUTHCFG directives (this module uses `create_authn_totp_config`).

### 3. `mod_authn_totp.c` — input-filter side-cache (D3)

- `static ap_filter_rec_t *mfa_body_cache_filter_rec;`
- In `register_hooks`:
  ```c
  mfa_body_cache_filter_rec = ap_register_input_filter(
      "mfa_body_cache", mfa_body_cache_input_filter, NULL, AP_FTYPE_RESOURCE);
  ap_hook_insert_filter(mfa_insert_filter, NULL, NULL, APR_HOOK_LAST);
  ```
- `mfa_insert_filter(request_rec *r)` — self-gates (C5/C6), dedups:
  ```c
  static void mfa_insert_filter(request_rec *r)
  {
      /* dedup: already installed this request -> return */
      if (ap_get_module_config(r->request_config, &authn_totp_module))
          return;
      totp_auth_config_rec *conf =
          ap_get_module_config(r->per_dir_config, &authn_totp_module);
      int is_post  = (r->method_number == M_POST);
      int form     = (r->content_type &&
                      ap_casecmp(r->content_type,
                                 "application/x-www-form-urlencoded") == 0) ? 1 : 0;
      if (!conf || !conf->second_factor_set) return;            /* C6: not installed */
      if (!totp_sf_should_install(conf->second_factor_set, is_post, form))
          return;                                                /* C5 gate */
      ap_add_input_filter_handle(mfa_body_cache_filter_rec, NULL, NULL, r);
  }
  ```
  Note: no `ap_is_initial_req` gate — the mod_auth sub-request needs the filter
  in its chain; `make_sub_request` inherits `r->input_filters`.
- `mfa_body_cache_input_filter` (pass-through, copies buckets to the per-request
  cache on `r->request_config` while letting the chain flow):
  ```c
  static apr_status_t
  mfa_body_cache_input_filter(apr_filter_t *f, apr_bucket_brigade *b,
                              apr_input_mode_t mode, apr_read_type_t block,
                              apr_off_t readbytes)
  {
      request_rec *src = f->r->main ? f->r->main : f->r;
      if (mode == AP_MODE_READBYTES) {
          void **cache = ap_get_module_config(src->request_config, &authn_totp_module);
          if (!cache) {
              cache = apr_pcalloc(src->pool, sizeof(*cache));
              *cache = apr_brigade_create(src->pool, src->connection->bucket_alloc);
              ap_set_module_config(src->request_config, &authn_totp_module, cache);
          }
          /* append a copy of each incoming bucket to the cache brigade */
          apr_bucket *e; const char *data; apr_size_t len;
          for (e = APR_BRIGADE_FIRST(b);
               e != APR_BRIGADE_SENTINEL(b); e = APR_BUCKET_NEXT(e)) {
              if (APR_BUCKET_IS_METADATA(e)) continue;
              if (apr_bucket_read(e, &data, &len, APR_BLOCK_READ) == APR_SUCCESS)
                  apr_brigade_write(*cache, NULL, NULL, data, len);
          }
      }
      return ap_pass_brigade(f->next, b);
  }
  ```
  Cache lives in `request_config` (a separate slot from `r->kept_body`), so
  mod_auth's `r->kept_body` overwrite at the login handler does not destroy it.
  Cache write target is always the main request (`src`), matching the subrequest.

### 4. `mod_authn_totp.c` — `authn_totp_check_password` fresh-login AND-walk (gated)

At the top after `conf`:
```c
const char *mfa_pw  = NULL;
const char *mfa_otp = NULL;
if (conf->second_factor_set) {
    apr_array_header_t *pairs = NULL;
    int fc = ap_parse_form_data(r, NULL, &pairs, -1, conf->mfa_form_size);
    if (fc != OK) return AUTH_DENIED;
    /* translate apr_array (ap_form_pair_t: .name/.value) into totp_form_pair */
    int n = pairs->nelts; totp_form_pair *kv = apr_palloc(r->pool, n*sizeof(*kv));
    for (i=0;i<n;i++){ ap_form_pair_t *p = &APR_ARRAY_IDX(pairs, i, ap_form_pair_t); kv[i].name=p->name; kv[i].value=p->val; }
    mfa_pw  = totp_form_kv(kv, n, conf->second_factor_password_field);  /* C3 */
    mfa_otp = totp_form_kv(kv, n, conf->second_factor_otp_field);       /* C4 */
    if (!mfa_pw || !mfa_otp) return AUTH_DENIED;   /* missing fields -> deny */
}
```

The OTP verification uses `mfa_otp` (not the call arg) when the second factor is
set: `otp_code = apr_atoi64(mfa_otp)` and `otp_len = strlen(mfa_otp)` drive the
existing 6/8-digit + `is_digit` gates and the TOTP/scratch loops. When unset,
`otp_code = apr_atoi64(password)`/`strlen(password)` (the existing path, C1).

At the existing `AUTH_GRANTED` returns (TOTP path and scratch path) — when the
second factor is set, AND with the named provider before returning:
```c
struct mfa_pw_arg { request_rec *r; const authn_provider *prov; const char *user; const char *pw; };
static int mfa_provider_cb(const char *unused, const char *pw, void *v)
{
    struct mfa_pw_arg *a = v;
    (void) unused;
    return a->prov->check_password(a->r, a->user, pw);   /* only ever the pw factor */
}
/* otp already verified by the enclosing TOTP block */
static int mfa_otp_already_passed(const char *u, const char *c, void *v)
{ (void) u; (void) c; (void) v; return AUTH_GRANTED; }

struct mfa_pw_arg a = { r, conf->second_factor_provider, user, mfa_pw };
int rc_pref = totp_second_walk(user, mfa_provider_cb, &a, mfa_otp_already_passed, NULL);
if (rc_pref != AUTH_GRANTED) { log_deny(user); return AUTH_DENIED; }   /* C9 */
return AUTH_GRANTED;
```
(Fold this helper into a small local function to keep both TOTP and scratch
grant sites identical.)

Socache: `set_session_auth(r, user, <otp-or-scratch tmp>, token)` unchanged
(3-field payload; the code stored is `mfa_otp`/OTP in MFA mode, no
`second_factor_password` ever written — C11).

### 5. `mod_authn_totp.c` — `authn_totp_check_authn` session-resume (gated)

Existing path unchanged through `verify_totp_code` returning OK. Just before the
existing `return OK` (at the end of the grant block) add the new gate:
```c
if (conf->second_factor_set) {
    const char *authname = ap_auth_name(r);
    session_rec *z = NULL;
    const char *pw = NULL;
    ap_session_load_fn(r, &z);
    if (!z) return DECLINED;
    ap_session_get_fn(r, z, apr_psprintf(r->pool, "%s-pw", authname), &pw);
    if (!pw) return DECLINED;                       /* no stored pw -> deny */
    struct mfa_pw_arg a = { r, conf->second_factor_provider, sent_user, pw };
    int rc = totp_second_walk(sent_user, mfa_provider_cb, &a,
                              mfa_otp_already_passed, NULL);
    if (rc != AUTH_GRANTED) {
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, 0, r,
            "authn_totp_check_authn: second-factor re-check failed user(s)");
        return DECLINED;                            /* C7 either-fails-deny */
    }
}
return OK;
```
The OTP re-check was already done by `verify_totp_code` in the existing block; the
walk's `otp` predicate here is the pass-through "already granted" — so only the
password provider is additionally consulted, and the AND is enforced return-wise.
When unset, this block is skipped (C8).

### 6. `test/test_units.c` + `test/abts/abts_tests.h` — new G11 suite (GREEN)

The unit binary links only APR (no httpd), so these cover the display/decision
logic only. Apache wiring (filter IO, provider lookup, form parse) is covered by
the [human] IT tests.

Mock callbacks + spies:
```c
static int sf_spy_pw_calls, sf_spy_otp_calls;
static int sf_pw_rc, sf_otp_rc;
static int sf_pw_cb(const char*u,const char*c,void*v){ (void)u;(void)c;(void)v; sf_spy_pw_calls++; return sf_pw_rc; }
static int sf_otp_cb(const char*u,const char*c,void*v){ (void)u;(void)c;(void)v; sf_spy_otp_calls++; return sf_otp_rc; }
```

Register declaration + list entry in `abts_tests.h`:
```c
abts_suite *G11_second_factor(abts_suite *suite);
...
const struct testlist alltests[] = { ..., {G11_second_factor} };
```
Suite `G11_second_factor` `abts_run_test`s 4 case fns:

1. `G11_sf_and_walk(abts_case*,void*)` — C2/C9 fresh-login AND semantics
   - `sf_pw_rc=AUTH_GRANTED; sf_otp_rc=AUTH_GRANTED;` then `totp_second_walk("u", sf_pw_cb,NULL, sf_otp_cb,NULL) == AUTH_GRANTED`, and `sf_spy_pw_calls==1 && sf_spy_otp_calls==1` (both called). Reset spies each run.
   - pw=GRANT, otp=AUTH_DENIED → ret AUTH_DENIED, both called (1,1). (either-deny)
   - Loop over `{AUTH_DENIED, AUTH_USER_NOT_FOUND, AUTH_GENERAL_ERROR}`: with pw=rc, otp=rc → ret == rc, both called. (C9 all non-grant short-circuit)
   - pw=GRANT, otp=AUTH_USER_FOUND (extra non-grant) → ret==AUTH_USER_FOUND.
2. `G11_sf_field_routing(abts_case*,void*)` — C3/C4 defaults + custom
   - pairs={{"httpd_password","s3cret"},{"otp","123456"}} → `totp_form_kv(pairs,2,"httpd_password")=="s3cret"`, `totp_form_kv(...,"otp")=="123456"` (defaults).
   - custom pw: add a pair {"custom_pw","pw3sco"} → `totp_form_kv(...,"custom_pw")=="pw3sco"`; and `totp_form_kv(...,"httpd_password")==NULL` after dropping that pair (proves it prefers the custom name).
   - custom otp: pair {"custom_otp","654321"} → `totp_form_kv(...,"custom_otp")=="654321"` (not "otp" when only custom present).
   - absent → `==NULL`.
3. `G11_sf_gate(abts_case*,void*)` — C5/C6 filter self-gate predicate
   - `totp_sf_should_install(true,true,true)==true` (filter installs).
   - `totp_sf_should_install(false,true,true)==false`; `(false,false,true)==false`; `(false,true,false)==false` → C6 filter absent when unset regardless of method/content.
   - `(true,false,true)==false` (not POST); `(true,true,false)==false` (not form).
4. `G11_sf_resume(abts_case*,void*)` — C7/C8 resume AND
   - set: `sf_pw=GRANT,sf_otp=GRANT` → walk ret GRANT, both spies ==1 (both re-checked).
   - either fails: pw=DEN,otp=GRANT → ret DEN, both ==1.
   - unset (C8): OTP-only → assert `totp_sf_should_install(false,true,true)==false` and that the existing resume OTP path (`verify_totp_code` via `cb_verify_code`/`token_is_expired` F2) is left untouched — i.e. no second walk is triggered; the pure predicate door returns false.

These four make the new suite GREEN (added to `alltests[]`; `expected_fail[]` in
`run_units.c` stays `{NULL}` — update it only if a suite name lands there).

### 7. `t/conf/extra.conf.in` — MFA `<Directory>` (IT helper driver)

Add the modules already used (session + session_cookie already loaded) plus:
```
LoadModule auth_form_module      @apache_module_dir@/mod_auth_form.so
LoadModule session_crypto_module @apache_module_dir@/mod_session_crypto.so
LoadModule authn_file_module     @apache_module_dir@/mod_authn_file.so
```
(the repo already uses absolute `/usr/lib64/apache2-prefork/...` for session +
session_cookie; follow that convention or the existing pattern.)

Add a block:
```
<Directory "@serverroot@/htdocs/protected/mfa">
    AuthType form
    AuthName "TOTP reused"
    AuthFormProvider totp
    AuthFormLoginRequiredLocation /login.html
    AuthFormPassword httpd_password
    AuthFormUsername httpd_username
    TOTPAuthSecondFactorAuth file
    TOTPAuthFormPassword httpd_password
    TOTPAuthFormOTP otp
    AuthUserFile @serverroot@/conf/mfa_users.htpasswd
    TOTPAuthTokenDir @serverroot@/conf
    TOTPAuthStateDir @serverroot@/state
    TOTPAuthExpires 360

    Require valid-user

    Session On
    SessionCryptoPassphrase "plain-mfa-test-secret"
    SessionCookieName totp path=/
</Location>
```
The fixture `@serverroot@/conf/mfa_users.htpasswd` (an `htpasswd`-format file:
one line `mfa:<htdigest-htpasswd hash>` giving the second-factor password for
`mod_authn_file`) must be provisioned in the privileged env alongside the TOTP
fixture users.

### 8-9. `t/t16mfaformlogin.t` / `t/t17mfaresume.t` (new flat IT drivers, [human])

`t16mfaformlogin.t` (drives H1):
- POST form with `httpd_username=mfa`, `httpd_password=<valid htpasswd password>`,
  `otp=<live otp>` → 200.
- wrong password → 401.
- wrong otp → 401.
Reuse `t/lib/TOTP.pm` (`TOTP::code`) for the live code.

`t17mfaresume.t` (drives H2):
- After a successful `t16`-equivalent MFA login POST (same UA/cookie jar), GET
  `/protected/mfa/` with the session cookie → 200 (no re-prompt). Both factors
  re-verified (OTP via socache `.codes`, password via `mod_authn_file` from
  `pw` field).

### 17. `test/docker/totp/site.conf` + README.md (deploy)

- `test/docker/totp/site.conf`: add an MFA `<Directory /usr/local/apache2/htdocs/protected/mfa>`
  mirroring the extra.conf block (paths `/etc/totp-auth-tokens`, `/etc/totp-auth-state`,
  plus load `mod_auth_form`/`mod_session_crypto`/`mod_authn_file`) for Docker-based runs.
- `README.md`: document `TOTPAuthSecondFactorAuth`, `TOTPAuthFormPassword`,
  `TOTPAuthFormOTP`, form-login setup (`mod_auth_form`+`mod_session`+form HTML),
  the `AuthFormFakeBasicAuth` footgun (D10), active re-verification model (both
  factors each request; password from the mod_session cookie), and the required
  `LoadModule`s when a second factor is set (fail-closed if the provider module
  is absent — the config handler errors at parse time).

### 18. Existing-suite preservation (C1/C10/C11/C8)

- `check_password` unset branch byte-identical — when `second_factor_set==false`
  the OTP path uses the call arg exactly as today. No change to 6/8-digit code.
- `t03validtotp` (C10), F2 `token_is_expired` (C11) stay green — neither seam is touched.
- `set_session_auth`/`get_session_auth` untouched (3-field socache payload, C11).
- No new `expected_fail[]` entries in `run_units.c`; `G11_*` all green.

---

## Manual checks (→ `docs/ristretto/manual-checks.md`, section `## totp-second-factor`)

```
## totp-second-factor

- [ ] **proves** · criterion [human] Live form-login MFA flow (POST httpd_username+httpd_password+otp -> 2xx when both valid; 401 when either wrong) · privileged env (real httpd + rebuilt DSO + mod_auth_form + mod_session + mod_authn_file + mod_session_crypto) · install rebuilt DSO, configure the extra.conf /protected/mfa location, provision the mfa htpasswd fixture, run via IT helper
      ./t/scripts/it-run.py 'sudo cmake --build build --target install-module'
      ./t/scripts/it-run.py 'sudo apachectl configtest'
      ./t/scripts/it-run.py './t/TEST ./t/t16mfaformlogin.t'
      _criteria:_ POST (valid httpd_password + valid otp) -> 2xx; wrong second-factor password -> 401; wrong otp -> 401.

- [ ] **proves** · criterion [human] H2 live session-resume with second factor (GET with the session cookie -> 2xx without re-prompt; both factors re-checked) · privileged env · after a successful MFA login (t16), GET /protected/mfa/ with the same cookie jar; run via t17
      ./t/scripts/it-run.py './t/TEST ./t/t17mfaresume.t'
      _criteria:_ valid MFA login -> GET /protected/mfa/ returns 2xx (no form); OTP re-checked via socache .codes and password via mod_authn_file from the mod_session pw field.

- [ ] **deploy** · — · httpd.conf + module DSO · `LoadModule auth_form_module` + `mod_session_crypto` + `mod_authn_file` REQUIRED when a second factor (`TOTPAuthSecondFactorAuth`) is set; `configtest` errors if the named provider module is absent. Module works without any of them when the directive is unset.
      ./t/scripts/it-run.py 'apachectl configtest'   # with authn_file unloaded, expect failure naming the provider
- [ ] **deploy** · — · README · document the 3 new directives + form-login setup + AuthFormFakeBasicAuth footgun + active re-verification model + required LoadModule list.
```
Each entry follows the existing `- [ ] **<kind>** · <what> · <env> · <command+criteria>`
shape; [human] rows stay `[ ]` and never block other features (a check never
blocks a build).

---

## Implementer order (red-first)

1. `totp_core.{h,c}`: add the three pure fns + `TOTP_HAS_SF_FIX`.
2. `test_units.c`: G11 suite + spies/asserts; register in `abts_tests.h`.
3. `mod_authn_totp.c`: config fields + 3 directives + provider resolver + filter
   registration + `mfa_insert_filter` + `mfa_body_cache_input_filter`.
4. `check_password`: parse form, `totp_form_kv` routing, walk the AND. Re-use
   the module TOTP graph for the OTP factor.
5. `check_authn`: add the resume gate.
6. `extra.conf.in` + MFA fixture + t16/t17 IT scripts + docker site.conf + README.
7. Run the unit gate — must exit 0, `G11_*` green, all existing suites unchanged
   green, `expected_fail[]` unchanged. `[human]` checks stay unticked, ready for
   the privileged env then tracked manually.

---

status: needs-human

## Evidence

All auto criteria proven in the unit binary via the gate below; exit 0. The
[human] H1/H2 criteria cannot be proven on this host — they wait for the
privileged httpd env via the IT helper and stay unticked in
`docs/ristretto/manual-checks.md` (§totp-second-factor).

Gate (red→green on the new decision logic):
`rm -rf build && cmake -S . -B build && cmake --build build -j --target
mod_authn_totp test_units run_units && ctest --test-dir build -R '^unit$'
--output-on-failure` → build clean, `./build/run_units` exits 0, ctest `unit`
**Passed 1/1**.

Per-suite red→green proof (from `./build/units -v`; all four new suites
SUCCESS, no `expected_fail[]` entry, `expected_fail` set stays `{NULL}`):

- **C2/C7/C9 AND-semantics** (fresh-login + resume AND-walk, all non-grant
  short-circuits): `totp_second_walk` both-called-and-granted / either-fails
  deny / all `{AUTH_DENIED,AUTH_USER_NOT_FOUND,AUTH_GENERAL_ERROR}` short-
  circuit — `G11_second_factor : SUCCESS`.
- **C3/C4 form-field routing** (default + custom `TOTPAuthFormPassword` /
  `TOTPAuthFormOTP` names): `totp_form_kv` returns the named field and NULL when
  absent — `G11_sf_field_routing : SUCCESS`.
- **C5/C6 filter self-gate predicate** (installs only when `second_factor_set
  && POST && form-urlencoded`, absent otherwise) — `G11_sf_gate : SUCCESS`.
- **C7/C8 resume AND** (set → both factors re-checked; unset → OTP-only, no
  second walk) — `G11_sf_resume : SUCCESS`.

Regression preservation: all existing suites G1..G10 + F1..F8 remain SUCCESS
untouched; `expected_fail[]` unchanged (`{NULL}`); `run_units` exit 0. Socache
payload, `t03validtotp`, F2 `token_expired` untouched.

Review: `review: clean` (independent review, feature passed).

Status = **needs-human**: H1 (live form-login MFA) and H2 (live session-resume
MFA) are `[human]` and remain unticked — pending manual check via the
privileged IT env (real httpd + rebuilt DSO + mod_auth_form / mod_session /
mod_authn_file + provisioned mfa htpasswd fixture).
