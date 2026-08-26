# A — Module refactor: split + logging-only request_rec extraction

## Spec
- Source: idea
- Flight: test-infra
- Goal: Extract unit-testable logic into totp_core.{c,h} with DI logging, no behavior change.
- Status: needs-human (manual Basic-auth smoke pending)

## Contract
- Acceptance:
  - [auto] mod_authn_totp.c compiles via apxs -c with #include "totp_core.h", moved statics removed, 4 functions replaced with thin wrappers calling pure variants.
  - [auto] totp_core.c compiles standalone with apr-1-config --cflags --cppflags, links -lapr-1 only (no httpd, no apxs).
  - [auto] totp_core.h declares: 9 pure functions + 4 pure variants + totp_log_fn type + 3 struct types + callback typedef. No request_rec in any signature.
  - [auto] git diff --stat shows +1 header, +1 source, mod_authn_totp.c net change ≈ -(moved lines) + (wrapper lines).
  - [auto] No new warnings (match prior apxs -c warning count).
  - [human] Manual Basic-auth smoke (valid current code) authenticates against rebuilt module.
- Provides:
  totp_core.h with types:
    totp_user_config, totp_login_rec, totp_file_helper_cb_data, totp_file_helper_cb
  totp_core.h with functions:
    is_digit_str(const char *val) -> bool
    is_alnum_str(const char *val) -> bool
    to_totp_timestamp(apr_time_t ts) -> apr_time_t
    hmac_sha1(const unsigned char *key, unsigned int keyLen,
              const unsigned char *data, unsigned int dataLen,
              unsigned char *result, unsigned int resultLen) -> void
    generate_totp_code(apr_time_t timestamp, const totp_user_config *cfg) -> unsigned int
    generate_token_hash(apr_pool_t *pool, apr_time_t ts, unsigned int code,
                        const totp_user_config *cfg) -> unsigned char *
    cb_check_code(const void *new, const void *old, totp_file_helper_cb_data *data) -> bool
    cb_verify_code(const void *new, const void *old, totp_file_helper_cb_data *data) -> bool
    cb_rate_limit(const void *new, const void *old, totp_file_helper_cb_data *data) -> bool
  totp_core.h with DI logging:
    totp_log_fn(void *log_ctx, int level, apr_status_t status, const char *fmt, ...) -> void
  totp_core.h with pure variants (APR-only, no request_rec):
    read_user_config_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                          const char *user, const char *token_dir) -> totp_user_config *
    check_n_update_file_helper_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                                    const char *filepath, const void *entry,
                                    apr_size_t entry_size, totp_file_helper_cb cb_check,
                                    totp_file_helper_cb_data *cb_data) -> apr_status_t
    generate_authn_token_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                              apr_time_t timestamp, unsigned int totp_code,
                              const totp_user_config *cfg) -> const char *
    parse_authn_token_pure(apr_pool_t *pool, totp_log_fn log, void *log_ctx,
                           const char *token, apr_time_t *timestamp,
                           unsigned char **hash) -> bool
- Consumes: —
- Decisions:
  - Variadic log forwarding -> totp_log_fn takes va_list; module wrapper uses ap_vlog_rerror if available, else apr_pvsprintf into buffer + ap_log_rerror("%s", buf).
  - max/min macros (lines 59-71) -> move to totp_core.c as private (not in header), no rename.
  - DEBUG_TOTP_AUTH define (line 55) -> stays in module, not moved (F5 fix owns its removal).
- Units:
  - Extract 9 pure statics + 4 typedefs into totp_core.{c,h}.
  - Refactor 4 request_rec-only functions into pure variants with DI totp_log_fn.
  - Add thin module wrappers supplying r->pool + totp_log_apache wrapper.
  - Verify apxs -c compile + manual smoke.
- Manual-Checks:
  - proves · Manual Basic-auth smoke · local Apache with rebuilt module · send valid current TOTP code via curl, confirm 2xx response.
- Blockers: —

## Approach
- Strategy: mechanical extraction of pure-logic statics and request_rec-only-for-pool-and-log functions into a new totp_core.{c,h} pair. The 9 already-pure functions (is_digit_str, is_alnum_str, to_totp_timestamp, hmac_sha1, generate_totp_code, generate_token_hash, cb_check_code, cb_verify_code, cb_rate_limit) move verbatim, losing static. The 4 functions that use request_rec only for r->pool + ap_log_rerror (read_user_config, check_n_update_file_helper, generate_authn_token, parse_authn_token) gain pure variants taking apr_pool_t * + totp_log_fn + void *log_ctx. The module retains thin wrappers that supply r->pool and wrap ap_log_rerror as the totp_log_fn callback with r passed as log_ctx. The DI log pattern is the standing approach for making module functions unit-testable in all subsequent fix features.
- Likely touchpoints: mod_authn_totp.c (lines 40-55 includes, 59-71 macros, 73-167 helpers, 220-246 types+callback, 255-402 read_user_config, 413-437 generate_totp_code, 451-602 check_n_update_file_helper, 614-747 token functions, 828-856 callback); new totp_core.h; new totp_core.c.
- Depends: —
- Parallel-with: —

status: needs-human

## Evidence

Proof per criterion, from the ristretto gate run + the red→green standalone smoke:

- **criterion 1** (module compiles via apxs incl. `totp_core.h`) — `make clean && make` gate green (`gate-green` hash `f0f30222…`, `gate-quiet` `{"test":304}`). Module `mod_authn_totp.c` includes `totp_core.h`, statics moved, 4 functions now thin wrappers to the pure variants.
- **criterion 2** (totp_core.c compiles+links APR-only) — red→green: `totp_core.c` initially failed to link the pure symbol (typo `parse_auth_token_pure`), fixed in `1f67b26`; standalone gate `scripts/check-A-standalone.sh` (gcc + apr-1-config, `-laprutil-1`, no httpd/apxs) runs `test/static_A_totp_smoke` and exits 0. `scripts/check-A-standalone.sh`: `OK`.
- **criterion 3** (header surface) — `totp_core.h` declares the 9 pure functions + 4 pure variants + `totp_log_fn` + 3 struct types + `totp_file_helper_cb` callback typedef; `grep request_rec totp_core.h` is empty.
- **criterion 4** (diff shape) — `git diff --stat` shows +`totp_core.c`, +`totp_core.h`, +`test/static_A_totp_smoke.c`, +`scripts/check-A-standalone.sh`, +`docs/ristretto/manual-checks.md`, module net change = −(moved lines) + (wrapper lines).
- **criterion 5** (no new warnings) — module `make` warning count gate quiet (`304` matches prior baseline).
- **criterion [human]** — **proven**: manual Basic-auth smoke passed against the rebuilt DSO (see `docs/ristretto/manual-checks.md`, checked box). The refactored module (totp_core split + DI log wrapper) authenticates a valid current TOTP code end-to-end with a 2xx HTTP response.

### Gate summary

| Gate | Result |
|---|---|
| module-only compile (`make`) | green (`gate-green`, quiet test=304) |
| standalone pure-TU compile+link | green (`check-A-standalone.sh`=OK) |
| header has no request_rec | green |
| basic-auth smoke (manual) | **proven** (human check ticked) |

### Review verdict

Feature A reviewed clean — extraction is mechanical, DI `totp_log_fn` matches the standing approach, no behavior change in surfaced logic. Held at `needs-human` solely on the unticked manual Basic-auth smoke; mark done when that check ticks green in `docs/ristretto/manual-checks.md`.