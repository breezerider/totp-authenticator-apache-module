# run5-fixes — All 9 findings from security-audit run-5

- Goal: close every run-5 finding on `feature/brew-2026-10-30` (3 MEDIUM, 4 LOW,
  2 INFO) under the two locked rulings that shaped the shape of the work:
  **alpha stage, no real deployments** → **fresh re-deploy is the migration
  procedure** (wipe stateDir + re-provision; no migration code, no back-compat
  shims), and **mode switch requires the same wipe**.

## What landed (mapped to findings)

| Finding | Fix | Proven by |
|---|---|---|
| F1 MEDIUM cross-mode user-file aliasing | `totp_user_filename` writes base32 basenames as `b32.<enc>`; parse-time mode-conflict registry refuses two different-mode sections sharing a tokenDir/stateDir (configtest error, order-free) | unit `G12_namespace_safety`, `F1_mode_registry`; IT `t24filename-namespace.t` (configtest refusals + the audit's live lockout request → 401, zero bare-name state) |
| F2 MEDIUM provision script symlink-unsafe file ops | tmp via `sysopen O_WRONLY|O_CREAT|O_EXCL` + 64-bit urandom suffix (not PID); symlinked token/.bak/QR paths refused; `ensure_dir` refuses symlinked / group-or-world-writable / foreign-owned dirs | `provision.t` §20a–f (600 planted `$$`-tmp links, dangling `.bak` exfil repro, 0777 + symlinked dirs) |
| F3 MEDIUM QR PNG umask window | pre-create `--qr-out` at 0640 via `O_CREAT\|O_EXCL` before qrencode; existing output refused | `provision.t` §21 (mode 0640, regular file, pre-create precedes qrencode) |
| F4 LOW dry-run echoes secret | dry-run URI prints `secret=<redacted>`; wet run keeps the scannable URI | `provision.t` §22 |
| F5 LOW secrets on argv / PATH helpers as root | `--secret-env NAME` / `--secret-file PATH`; htpasswd `-i` stdin; `safe_helper_path` refuses non-root-owned or group/writable PATH dirs when euid=0 | `provision.t` §13/§22 + htpasswd probe |
| F6 LOW transactionality / tmp debris | random-suffix tmp names + `%TEMP_FILES` END-unlink (pre-existing) + users-dir O_EXCL; module sweep pattern extended to `.scratch-consumed.<suffix>` orphans | module: sweep cold unit (4 orphans incl. scratch tmp); IT t30–t32 green |
| F7 LOW consumed-scratch not migrated on mode switch | resolved by the **wipe ruling**: mode switch = fresh re-deploy, doc'd; no carry-over code | README "Fresh re-deploy" section |
| F8 INFO gen_scratch modulo bias | rejection sampling: reject words ≥ 4_200_000_000 (42 preimages per code) | `provision.t` §18 (10⁷-word 100-bucket χ² < 160; biased ≈ 200) |
| F9 INFO b32_valid pad divergence | pad cap `={0,6}` — mirrors apr_pdecode_base32 rejection of 7+ pads | `provision.t` §19 |

## Strategy notes

- Module half went into `totp_core.c` (pure): `G12`/`F1` suites, sweep-match
  extension, and a **second parse-time registry** (`TOTP_MODE_REGISTRY_KEY`).
  The sweep registry (stateDir-only) is deliberately untouched — the sweep
  must never walk token dirs.
- The mode-conflict check uses **final-state pairwise semantics**: after any
  register/update, a path conflicts iff two different non-NULL owner sections
  hold different modes. This makes the check order-free (mode set before or
  after the dir directive both caught) and satisfied the repo's own 14 raw
  sections sharing conf/state — one-mode-per-shared-dir, enforced, not
  advisory.
- `b32.` prefix vs `b32.<enc>` is a **parity contract** between C
  `totp_user_filename` and Perl `encode_username`; golden vectors live in
  BOTH `test/unit/test_units.c` (G12) and `test/packaging/t/provision.t` §6.
- Since the b32. rename orphans every earlier base32-mode on-disk file, the
  alpha ruling says fresh re-deploy; the README documents the wipe procedure
  and its intended state resets (scratch ledgers, rate limits).

## Decisions locked

- D-migration: wipe + re-provision, no migration helper (alpha, no deployments).
- D-configtest: hard **error**, not warning (no real users to break).
- D-tree: base32 fixture lives in `test/integration/conf-b32/` +
  `state-b32/`; `test/integration/TEST` wipes both state dirs per run.
- D-pad: script validator mirrors the decoder, cap 6.
- Helper PATH as root: refuse (not warn) when resolved dir is non-root-owned
  or group/world-writable.

## Prove

- Unit gate: 39 suites green, `expected_fail[]` still empty.
- IT gate (privileged it-run driver): 36 programs, 284 subtests, 0 failures.
- `test/packaging/check-deb-packaging.sh` OK (182 provision tests + OFF-mode
  configure builds + unit gate).
- Pending human: none for the code; a run-6 audit re-verification against the
  merged result is recommended by the run-5 report (single runs find ~half of
  total vulnerabilities).
