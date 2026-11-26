# disallow-reuse-default-rename — Rename TOTPAuthDisallowReuse → TOTPAuthDisallowReuseDefault

## Spec
- Source: idea
- Flight: —
- Goal: the server-level default directive's name stops implying per-user
  override authority it does not have — it sets the DEFAULT (per-user
  `" DISALLOW_REUSE` wins-or-is-ignored per `apply_defaults`), so it takes
  the `TOTPAuthRateLimitDefault` naming pattern.

## Contract
- Acceptance:
  - [auto] configtest accepts `TOTPAuthDisallowReuseDefault on|off` in a
    conf-only `<Directory>`/`<Location>` block (t21-style subtest,
    mirroring the UFM2 pattern)
  - [auto] configtest rejects a bogus value with the new-name error string
    `TOTPAuthDisallowReuseDefault: expected on/off` (t21-style, mirroring
    UFM1)
  - [auto] old name `TOTPAuthDisallowReuse` fails configtest as an unknown
    command (hard cut, no alias — user-confirmed)
  - [auto] r09 .htaccess proof carries the new name: GET /htx/disallowreuse/
    → 500 and the error_log delta carries
    `TOTPAuthDisallowReuseDefault not allowed here`
  - [auto] full IT suite green via the privileged driver — reuse semantics
    unchanged (t13reuseoff, t10userreuse-safe, r05scratchconcurrency,
    t36reuseoffnomark regression net)
  - [auto] readme.t extended + green: the two five-name lists (§4 upgrade
    note, §7 AGENTS.md) carry `TOTPAuthDisallowReuseDefault`; the old name
    survives ONLY inside the README `### Upgrading:` rename note — zero
    occurrences in any other living surface (src, test harness, README
    body, AGENTS.md, examples trees, deploy heredoc)
  - [auto] unit gate stays green unchanged (G10/G13 pin the per-user
    `" DISALLOW_REUSE` file keyword, which is not renamed)
- Provides: Apache directive `TOTPAuthDisallowReuseDefault on|off`
  (server-level default, ACCESS_CONF, default on) — renamed config
  surface; the per-user `" DISALLOW_REUSE`" token-file keyword is
  unchanged.
- Consumes: —
- Decisions:
  - per-user file keyword `" DISALLOW_REUSE`" stays — deployed data
    format, pinned by G10/G13 goldens + FILEFORMAT.md + provisioning-script
    parity (run-5 F1 contract class); the rename is config-side only
  - internal C symbols stay (`set_totp_auth_config_disallow_reuse`,
    `disallow_reuse_default` field, `apply_defaults` seam) — house rule:
    `apply_defaults` owns server-wins-when-set; nothing a test observes
    changes, so no symbol churn
  - the runtime log line at `totp_core.c:526` ("DISALLOW_REUSE ignored:
    TOTPAuthDisallowReuse on") is updated to name the new directive
    (run-6 truthful-logging posture); no live test pins the old string —
    verified by grep
  - historical records stay as written: `docs/ristretto/plans/archived/`,
    `docs/security-audit/`, past `[x]` manual-checks entries, generated
    `conf/extra.conf`, `logs/` — the grep gate exempts them
  - no version bump: the deb gate pins `project() VERSION 1.1.0`
    (`check-deb-packaging.sh` criterion); the README `### Upgrading:`
    note carries the breaking rename instead
  - r09 tests only the new name from `.htaccess`; the old name in
    `.htaccess` becomes a different failure class (unknown command) and
    is not r09's contract
  - AGENTS.md five-name line (`AGENTS.md:249`): agent edits it during
    pull; if the ristretto house-rule hook refuses (run6-config-docs
    precedent), the user lands the one-line list swap and the feature
    closes needs-human on that step alone
  - Q1 ruled (user): hard cut, no alias — httpd fails the old name at
    configtest as an unknown command (file/line visible, fail-closed);
    no one-release alias, the README `### Upgrading:` note is the
    breaking-change channel (readme.t §4 pattern)
- Units:
  - C surface + configtest: directive string, errmsg, directive
    description, `totp_core.c` log line; three new t21-style subtests
    (accept new, reject bogus value, old-name failure per Q1 ruling)
  - IT harness: `extra.conf.in` (12 sections), `SweepServer.pm:139`
    template, `r09htaccess-context.t` %directive map +
    `htdocs/htx/disallowreuse/.htaccess`; full-suite driver run green
  - Docs + gates: README (usage line 94, context-table row 306, upgrade
    note 324), AGENTS.md:249, `docs/examples/basic/` (README +
    conf/totp-authn.conf), `docs/examples/debian/` (README +
    conf/example.conf), `test/packaging/deploy-totp-debian.sh` heredoc —
    cookie-hardening lines preserved verbatim (readme.t §8 greps them);
    readme.t §4/§7 lists + the old-name-scope grep; unit gate re-run
- Manual-Checks: —
- Blockers: —

## Approach
- Strategy: behavior-neutral string rename across living surfaces. The
  semantics (`apply_defaults` server-wins-when-set, per-user override,
  ACCESS_CONF mask) move untouched — only the operator-facing name and
  its mirrors change. Proofs ride the existing configtest harness (t21),
  the r09 pattern, and the driver regression net; no new mechanism.
- Likely touchpoints: mod_authn_totp.c (command_rec entry ~:380, errmsg
  ~:263, description ~:383), totp_core.c:526 (log string),
  test/integration/conf/extra.conf.in, test/integration/lib/SweepServer.pm,
  test/integration/r09htaccess-context.t,
  test/integration/htdocs/htx/disallowreuse/.htaccess,
  test/integration/t21configtest-formsize.t, test/packaging/t/readme.t,
  README.md, AGENTS.md, docs/examples/basic/*, docs/examples/debian/*,
  test/packaging/deploy-totp-debian.sh
- Depends: —
- Parallel-with: —

status: needs-human

## Evidence

- Red A (configtest, red-first): t21 extension landed alone; privileged
  driver run red on exactly the three new subtests —
  `Failed test 'DRD1: TOTPAuthDisallowReuseDefault bogus rejected'`,
  `'DRD2: ...On/off accepted'`, `'DRD3: ...fails as unknown command'`
  (3/9 subtests, 336/339 suite-wide green) — proving the tests bite.
- Green B (rename lands together): C strings + harness renames in one
  change, DSO rebuilt, driver run exit 0, full suite green (t21 9/9,
  r09 `TOTPAuthDisallowReuseDefault not allowed here` alert green,
  t13/t10/r05/t36 reuse regression net green).
- Red C (doc gate, red-first): readme.t §9 + list swaps landed alone →
  `Failed 9/38 subtests` (12, 21, 32-38), all doc-side.
- Green D (docs land): `prove test/packaging/t/readme.t` → 36/38, the
  two reds exactly §7 + §9b, both naming `AGENTS.md:249` — the
  house-rule hook refused the agent's AGENTS.md edit during the armed
  run (run6-config-docs precedent), so per the plan's pre-ruled
  Decision the one-line swap is the pending-human step.
- Unit gate green unchanged (`ctest -R '^unit$'` 100%, expected_fail[]
  untouched — G10/G13 pin the un-renamed file keyword).
- `gate.js prove` exit 0, `gate.js verify` exit 0 (full rebuild + unit).
- Round-1 review: blocking (2) — missed old-name literal in
  `docs/examples/basic/README.md:57` sample block, and t21's DRD3
  old-name literals self-hitting readme.t §9b's test-tree sweep. Fixed:
  line 57 renamed; DRD3 + header + subtest name now assemble the
  retired name from string halves at runtime (readme.t:121 idiom),
  driver re-run green with the halved build.
- Round-2 review: notes-only; one lean (test-tagged) — §9a's
  new-name conjunct duplicated §4's loop assertion, zero discriminating
  power. Trimmed: conjunct deleted, §9a keeps proving the old name's
  retirement note; 36/38 reds unchanged (21, 33).
- Final state: every criterion proven except the readme.t §7/§9b pair,
  which is `pending human: AGENTS.md:249 one-line five-name swap`.

review: notes-only · rounds: 2 · open: 0 block, 0 note, 1 lean · trimmed: 1
tier: normal
