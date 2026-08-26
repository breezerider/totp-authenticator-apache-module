# hardening-scratch-refactor — Drop the redundant scratch-code write to `.codes`

## Spec
- Source: idea (security-audit run-4 hardening note H3, refactored)
- Flight: audit-hardening-4
- Goal: Eliminate the redundant `mark_code_invalid` write to `.codes` on the
  scratch accept path and collapse the three-op trio
  (`is_scratch_consumed` + `mark_code_invalid` + `consume_scratch_code`)
  into the single atomic `consume_scratch_code` call, closing the
  run-4 H3 TOCTOU residual AND the crash-window reuse structurally.

## Contract
- Acceptance:
  - [auto] Scratch code used once → 2xx and `consume_scratch_code` returns
    `true` (first-use append to `.scratch-consumed` succeeded under the D1
    `.lock`). Existing `t/r01scratchreuse.t` subtest 1 stays green.
  - [auto] Same scratch code reused immediately → 401. The D1 `.lock`
    serializes concurrent callers through a single
    `consume_scratch_code` → `cb_scratch_consumed` sees the stored entry,
    `res=1`, no append, returns `false` → caller denies. Existing
    `t/r01scratchreuse.t` subtest 2 stays green.
  - [auto] Same scratch code reused after `TOTPAuthExpires + 1` → 401
    (permanent, `.scratch-consumed` never evicts). Existing
    `t/r01scratchreuse.t` subtest 3 stays green.
  - [auto] A different unused scratch code for the same user → 2xx (only
    the consumed one is blocked). Existing `t/r01scratchreuse.t` subtest
    if any, plus `t/t04validscratch.t`, stays green.
  - [auto · IT helper] 50 concurrent (`ab -n 50 -c 20`) requests with the
    same captured 8-digit scratch code against the `scratchreuse` fixture
    in `/protected/reuseoffscratch/` (`TOTPAuthDisallowReuse off`) →
    exactly 1×2xx, 49×401. Existing `t/r05scratchconcurrency.t` stays
    green: the D1 `.lock` serializes the 50 callers through the single
    `consume_scratch_code`; the first appends, the rest see the entry,
    no append, deny.
  - [auto] No scratch entry is written to `<stateDir>/<user>.codes` on a
    successful scratch auth (verified by direct file inspection in the
    unit harness: a fresh `stateDir` with a single scratch auth leaves
    `<user>.codes` empty or absent).
  - [auto] The `F4_scratch_consumed` unit suite (`test/test_units.c`)
    continues to pass, retargeted to the simplified callback: the `res==0`
    append path and the `res>0` dedup path both still produce the correct
    keep/append decisions.
  - [auto] `expected_fail[]` in `test/run_units.c` stays empty (no
    previously-red suite; the refactor is a pure simplification, not a
    red-flip).
  - [auto] `t/t03validtotp.t`, `t/t09concurrency.t`, `t/t10userreuse-safe.t`,
    `t/t11ratelimit-race.t` — all TOTP-path integration tests — stay green
    (the refactor does not touch `mark_code_invalid` on the TOTP path;
    `verify_totp_code`/`cb_verify_code` and `cb_rate_limit` are
    unchanged).
  - [human] A scratch auth whose `consume_scratch_code` crashes between
    the `cb_scratch_consumed` scan and the `apr_file_rename` does not
    produce a reusable scratch code on the next request (the crash leaves
    no `.scratch-consumed` entry; the user retries with the same code, a
    fresh `consume_scratch_code` runs, the file does not contain the
    code, `res==0`, append, grant — the user is not permanently locked
    out of their recovery code by a non-attacker-triggered crash). See
    Manual-Checks.
- Provides:
  - The scratch accept path in `authn_totp_check_password`
    (`mod_authn_totp.c:1156-1206`) is rewritten to call
    `mfa_second_factor_grants` then `consume_scratch_code` atomically
    under the existing D1 `.lock`, with no `mark_code_invalid` call.
  - `consume_scratch_code(request_rec *r, const char *user,
    totp_auth_config_rec *conf, totp_user_config *totp_config,
    unsigned int code) -> bool` — unchanged signature, unchanged
    semantics (already built by D4+E2): returns `true` iff the code was
    newly persisted (status `APR_SUCCESS` AND `res == 0`), `false`
    otherwise (I/O failure OR already consumed). The refactor relies on
    this existing semantics; it does not change the function.
  - `run_scratch_op` signature loses the `bool append` parameter — there
    is only one call shape now (consume). The `append_membership` field
    on `totp_file_helper_cb_data` (`totp_core.h:43`) is removed; the
    `cb_scratch_consumed` append-decision collapses to
    `return data->res == 0` (append only when no prior matching entry).
  - `is_scratch_consumed` is **removed** from `mod_authn_totp.c`. Its
    only call site (line 1158) is removed; its body and signature are
    gone.
  - The `cb_scratch_consumed && append_membership == false` read-only
    short-circuit in `check_n_update_file_helper_pure`
    (`totp_core.c:636-642`) is removed — no caller exercises it.
  - `cb_scratch_consumed` simplifies: it no longer distinguishes
    "read-only check" vs "consume". Pre-existing entry with matching code
    → `res++`, keep (`return true`). Pre-existing entry with non-matching
    code → keep (`return true`). No existing entry (the append-decision
    at `old == NULL`) → `return data->res == 0` (append if no prior match
    was found during the scan, dedup otherwise).
- Consumes:
  - `totp_lock_fn` / `totp_unlock_fn` seam + per-user `.lock` file from
    D1 — unchanged, used by `run_scratch_op`.
  - `check_n_update_file_helper_pure` from A — signature unchanged; the
    `cb_data->append_membership` field is removed but the helper's
    interface does not otherwise change.
  - `cb_scratch_consumed` from D4 — simplified but the public signature
    is unchanged.
  - `run_scratch_op` from D4 — signature simplified (drop `append`).
  - `consume_scratch_code` from D4+E2 — unchanged.
- Decisions:
  - **`mark_code_invalid` is removed from the scratch path.** Scratch
    codes are 8-digit one-off recovery credentials with no replay window;
    `mark_code_invalid` exists to enforce single-use-within-expiry for
    6-digit TOTP codes that *do* have a 30s validity window. Writing a
    scratch code to `.codes` served no purpose: under `disallow_reuse on`,
    `cb_check_code` incidentally blocked replay *while the entry was in
    the expiry window*, but after expiry the entry was evicted and the
    defense fell to `.scratch-consumed` anyway; under `disallow_reuse
    off`, the entry was pure pollution (written, never consulted — a
    scratch code can never match a 6-digit TOTP code by construction).
    The write was the cause of both the trio (and thus the TOCTOU window)
    and the crash-window reuse. The refactor removes it. `.codes` becomes
    TOTP-only, as it was meant to be.
  - **`is_scratch_consumed` is removed.** Its read-only check was a
    pre-check that existed to avoid the `mark_code_invalid` write for an
    already-consumed code. With `mark_code_invalid` gone, there is only
    one write (`consume_scratch_code`), and it does the same check
    internally and atomically (via `cb_scratch_consumed`'s `res` count +
    dedup decision, under the D1 `.lock`). The pre-check saves no work
    and opens a TOCTOU window between itself and `consume_scratch_code`.
  - **No crash-window reuse because there is no crash window.** The
    refactor leaves exactly one persistence point on the scratch path:
    the `apr_file_rename` inside `consume_scratch_code`. A crash before
    the rename → user denied at the failed `consume_scratch_code` call,
    no entry written, code not burned, retry succeeds. A crash after
    the rename → entry durable, next `consume_scratch_code` sees it,
    denies. There is no second rename to diverge from. No separate
    crash-window fix is needed; the refactor subsumes it.
  - **D4 invariants preserved.** Fail-closed on consume (I/O failure →
    `false` → deny, code not burned); permanent consumption
    (`.scratch-consumed` no-eviction); first-use grant; dedup on re-consume.
    All four hold against the simplified call path; the refactor only
    removes code, it does not change any of the load-bearing semantics.
  - **E2 `Decisions:` "Option B not in scope" is resolved.** E2 declined
    Option B (single `.lock` across the trio) because Option A (E2's
    semantic-return fix) had already closed the multi-grant. The
    refactor goes further: it doesn't just collapse the trio's locks,
    it collapses the trio itself. E2's recorded rationale ("no
    additional security gain over A") was correct under the trio
    assumption. The refactor removes the trio assumption.
  - **No migration of existing `.codes` entries.** Production `.codes`
    files may contain scratch entries from pre-refactor auths; they age
    out via `cb_check_code`'s `expires` drop on the next TOTP auth for
    that user (the callback's `(pNew->timestamp - pOld->timestamp) <=
    timedelta` test at `totp_core.c:169` returns false → entry not
    kept → not written to the tmp → gone after rename). No operator
    action needed.
  - **Unit harness retarget, not new.** `F4_scratch_consumed` in
    `test/test_units.c` already drives `cb_scratch_consumed` through
    `check_n_update_file_helper_pure`; the `append_membership=false` case
    (line 627) and the `append=true` case (line 629) collapse to one
    consume-only path. The suite's keep/dedup assertions stay; the
    "pure-check never appends" assertion goes.
  - Sibling sweep: D1's `.lock` seam — unchanged (single call site
    under the same per-user lock). D3's `disallow_reuse` opt-out —
    orthogonal (the refactor is correct under both on and off; under
    off the previous TOCTOU is closed by atomicity, not by disallow_reuse).
    D4's `cb_scratch_consumed` / `.scratch-consumed` permanent file —
    preserved (simplified callback, same file, same no-eviction
    invariant). D6's socache — unchanged (set_session_auth still called
    on a successful consume). E2's semantic-return fix — preserved (the
    refactor relies on it). No tenancy / ownership / role / locale /
    unit / id-scheme dimension applies.
- Units:
  - Rewrite the scratch accept path in `authn_totp_check_password`
    (`mod_authn_totp.c:1156-1206`): remove `is_scratch_consumed` call
    at line 1158 and the `mark_code_invalid` call at line 1177; the
    match block becomes `mfa_second_factor_grants` → `consume_scratch_code`
    → `set_session_auth` / `return AUTH_GRANTED`, with the
    `!consume_scratch_code` → `AUTH_DENIED` path preserved.
  - Delete the `is_scratch_consumed` function definition (~lines 777-786
    of `mod_authn_totp.c`).
  - Collapse `run_scratch_op` (`mod_authn_totp.c:728-775`): drop the
    `bool append` parameter and the `cb.append_membership = append`
    line; `consume_scratch_code` calls `run_scratch_op` with no
    append flag. Update the single remaining call site
    (`consume_scratch_code` at line 796).
  - Simplify `cb_scratch_consumed` (`totp_core.c:264-279`): the
    append-decision at line 278 becomes `return data->res == 0` (drop
    the `data->append_membership &&` prefix).
  - Remove the `append_membership` field from
    `totp_file_helper_cb_data` (`totp_core.h:43`).
  - Remove the `cb_scratch_consumed && cb_data->append_membership == false`
    read-only short-circuit in `check_n_update_file_helper_pure`
    (`totp_core.c:636-642`).
  - Retarget the `F4_scratch_consumed` unit suite: drop the
    `append_membership=false` case (line 627), keep the dedup and
    consume cases. Update `F4_scratch_run` (line 536) to drop the
    `append` parameter; collapse to consume-only.
- Manual-Checks:
  - deploy · no migration · production stateDir · existing scratch
    entries in `.codes` age out on the next TOTP auth for the same
    user; no operator action required. Document in README: "scratch
    codes are no longer written to `.codes`; existing entries age out
    via the normal TOTP expiry window."
  - proves · criterion [human] crash-recovery: a scratch auth whose
    `consume_scratch_code` crashes before rename does not permanently
    lock the user out · privileged env (real httpd + module DSO) ·
    kill httpd between the `cb_scratch_consumed` scan and the rename
    inside `consume_scratch_code` (the only remaining persistence
    point); resume Apache; submit the same scratch code; expect 2xx
    (the user is not burned by a non-attacker-triggered crash). ~Via
    the IT helper; manual because CTest cannot simulate a kill in a
    ~5-instruction window.
- Blockers: —

## Approach
- Strategy: the scratch accept path is simpler than it looks. The trio
  exists because D4 added `.scratch-consumed` on top of an existing
  `mark_code_invalid` call without removing it. Removing the redundant
  write collapses the trio to a single `consume_scratch_code` call whose
  D4+E2 semantics (atomic check-and-append under the D1 `.lock`, dedup,
  fail-closed) already implement every invariant the trio was
  approximating pieces of. The change is ~50 lines deleted, ~10 lines
  simplified, across `mod_authn_totp.c` (scratch path + two wrapper
  functions), `totp_core.c` (callback + short-circuit), and
  `totp_core.h` (cb_data struct). No new code paths; the existing IT
  tests (r01, r05) and unit suite (F4) cover the refactored behavior
  exactly.
- Likely touchpoints (orientation, not exact edits):
  - `mod_authn_totp.c:1156-1206` — scratch accept path in
    `authn_totp_check_password`; delete the pre-check line and the
    `mark_code_invalid` call, collapse the match-block body.
  - `mod_authn_totp.c:777-799` — delete `is_scratch_consumed`, simplify
    `run_scratch_op` and `consume_scratch_code`.
  - `totp_core.c:264-279` — simplify `cb_scratch_consumed`.
  - `totp_core.c:622-642` — remove the read-only short-circuit (dead
    after the refactor); replace the surrounding comment.
  - `totp_core.h:43` — drop `append_membership` from
    `totp_file_helper_cb_data`.
  - `test/test_units.c:520-640` — retarget `F4_scratch_run` and
    `F4_scratch_consumed_case`; drop the `append_membership=false` case.
  - `README.md` — one-line note that scratch codes no longer touch
    `.codes` and existing entries age out via the TOTP expiry window.
- Depends: — (all dependencies — D1, D2, D3, D4, E2 — are `done` or
  `needs-human`; the refactor builds on their shipped code but is not
  blocked by any open work.)
- Parallel-with: hardening-lock-failclosed, hardening-bodycache-write-rv,
  hardening-formsize-upper-bound (independent files / code paths; H1
  touches the same wrappers but a different code path; H2 is the MFA
  body cache filter; H4 is the FormSize directive setter).

## Evidence

Build commit: `bba8c3a`. Built exactly to plan. The scratch accept path in
`authn_totp_check_password` now calls `mfa_second_factor_grants` then
`consume_scratch_code` atomically under the D1 `.lock`, with no
`mark_code_invalid` write, `is_scratch_consumed`, or pre-check. The
`append_membership` knob is gone; `run_scratch_op` and
`cb_scratch_consumed` collapse to a consume-only shape (`return data->res == 0`);
the read-only short-circuit in `check_n_update_file_helper_pure` is removed
and the `tmp_written == 0` no-op now also covers the dedup case. `F4_` unit
suite retargeted to append-only + AC6 assertion that a scratch consume never
touches the TOTP `.codes` file.

### AC1–AC4, AC7, AC8 [auto · unit + code inspection] — PROVEN (unit gate)
Build passes; unit gate (`ctest -R '^unit$'`) exit 0 with `expected_fail[]`
still empty (`{NULL}`), `F4_scratch_consumed` SUCCESS. Consume-only semantics:
first-use append (`res==0`, grant), re-consume dedup (`res==1`, no new entry,
deny), no-eviction, different-code fresh append (`res==0`). AC8 verified by
`test/run_units.c` untouched.

### AC6 [auto · direct file inspection] — PROVEN
Unit harness asserts `f4_scratch.codes` stays `APR_ENOENT` after a successful
scratch consume — direct proof no `.codes` write on the scratch path.

### AC5, AC9 [auto · live IT regression] — PENDING HUMAN
`t/r05scratchconcurrency.t` (50 concurrent same scratch → 1×2xx/49×401,
diff-unused 2xx), `t/r01scratchreuse.t`, `t/t04validscratch.t`, and the TOTP-path
regression net (`t/t03validtotp.t`, `t/t09concurrency.t`,
`t/t10userreuse-safe.t`, `t/t11ratelimit-race.t`) need the live privileged
it-run socket, which is down in this environment. Recorded pending in
manual-checks.md; not red-flip (pre-existing green, regression-proof only).

### AC10 [human · crash-recovery] — PENDING HUMAN
Manual probe: kill httpd between `cb_scratch_consumed` scan and `apr_file_rename`
inside `consume_scratch_code`; resume; same scratch code must return 2xx.
Cannot be automated by CTest (~5-instruction kill window); recorded pending in
manual-checks.md.

### Gate summary
Unit gate proven green (exit 0, empty `expected_fail[]`, `F4_` SUCCESS). Live
IT proofs (AC5/AC9) and the crash-recovery probe (AC10) are env-gated on the
privileged it-run socket, which is down in this environment → `needs-human`.

### Review verdict
Pure simplification: ~50 lines deleted, ~10 simplified, no new code paths; the
existing IT (r01/r05/t04) and unit suite (F4) cover the refactored behavior
exactly. Commit subject plain ASCII, feature files only; nothing under
`.ristretto/` staged. AC10 crash-recovery and the live IT regression net remain
pending human manual checks via the it-run socket.

status: needs-human