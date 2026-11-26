# run6-config-docs — Truthful MFA gate message + README hardening (F-A A1/A3) + ACCESS_CONF context downgrades (notes 2/3 + flight posture ruling)

## Spec
- Source: idea (security-audit run-6 finding F-A + hardening notes 2, 3; the DisallowReuse/RateLimitDefault posture pair is a flight ruling from the loosen-direction analysis, not itself ordered by note 3; refinement-session rulings 2026-11-25)
- Flight: audit-run6
- Goal: the second-factor gate stops claiming linkage equals safety; README states the passphrase requirement as mandatory; storage-topology and security-posture directives stop being `.htaccess`-reachable.

## Contract
- Acceptance:
  - [auto] IT (t21-style configtest): a `<Directory>` with `TOTPAuthSecondFactorAuth` but mod_session_crypto not loaded → configtest error names BOTH requirements — load mod_session_crypto AND set `SessionCryptoPassphrase` — error string matched (replaces the false "MFA sessions are encrypted server-side" claim)
  - [auto] IT (r07-style log-string): five single-directive `.htaccess` files — one per downgraded directive (`TOTPAuthTokenDir`, `TOTPAuthStateDir`, `TOTPAuthUserFilenameMode`, `TOTPAuthDisallowReuse`, `TOTPAuthRateLimitDefault`), five fixture dirs under `AllowOverride AuthConfig` (httpd aborts an .htaccess at its FIRST disallowed directive — one file carrying all five would prove only the first) → each request fails with "not allowed here" naming that directive in error_log
  - [auto] IT regression: existing Directory-set directive usage stays green — t21, t23, t24, t08, t11, t12, t13, t16, t17, t18, r02, conf-b32 fixtures (the OR_AUTHCFG five keep live users — t16/t17 set SecondFactorAuth+Form*, t18/r02 set Expires — so an accidental mask flip fails configtest; context downgrade must not affect `<Directory>` parse)
  - [auto] README grep: MFA section marks `SessionCryptoPassphrase` as MUST; `SessionCookieName` examples carry `HttpOnly`, plus `Secure` wherever the example assumes TLS (IT examples keep `Secure` off with the plain-HTTP reason stated); upgrade note lists the five downgraded directives by name; effective-lifetime line (`min(minting section's, serving section's TOTPAuthExpires)`, wall-clock from login, tighten-only); stateDir `NAME_MAX ≥ 226` note
  - [auto, pending-human residue] AGENTS.md convention line carries the ACCESS_CONF exception (grep-able) — NOT proven by this flight: the assertion in `test/packaging/t/readme.t` is live and red until the user lands the line
- Provides: directive context contract — five directives `ACCESS_CONF` (Directory-reachable, `.htaccess`-forbidden): TokenDir, StateDir, FilenameMode, DisallowReuse, RateLimitDefault; five stay `OR_AUTHCFG`: Expires (loosening bounded by mint-TTL ceiling), SecondFactorAuth (tighten-only), FormPassword/FormOTP (fail-closed plumbing), FormSize (1 MB handler cap); `TOTPAuthSessionCache` stays `RSRC_CONF`; truthful second-factor gate error text.
- Consumes: —
- Decisions:
  - F-A fix depth = A1 (truthful refusal message) + A3 (README mandatory-passphrase + `HttpOnly`/`Secure` cookie attrs — closes the open run-2 doc note); A2 (post_config warning) rejected — the module cannot read mod_session_crypto's dir config, so any warning is linkage-shaped noise; A4 (structural: resume without the session-carried `<AuthName>-pw`, socache-anchored) deferred and recorded — the no-passphrase live-capture repro belongs to that future flight, not this one
  - The five downgrades split on principle: storage topology (TokenDir, StateDir, FilenameMode — ordered by audit note 3, the `.htaccess`/registry-skip residual) and security posture (DisallowReuse, RateLimitDefault — flight ruling riding the loosen-direction analysis; note 3 does not order these two) are parse-time contracts, not `.htaccess` policy; the five kept directives have bounded, none, or tighten-only loosening (documented direction table in README)
  - Blast radius accepted: deployments setting the five in `.htaccess` break on upgrade (request-time "not allowed here") — intended; README upgrade note is the mitigation
  - Rate-limit/reuse layering unchanged: `apply_defaults` server-wins-when-set keeps its meaning; only the `.htaccess` override tier is gone
  - Per-dir `TOTPAuthExpires` stays `OR_AUTHCFG` — min()-monotone escalation policy (a section can only shorten foreign sessions, never extend)
  - Over-cap username rejection message stays as-is (naming-schema accepted unchanged); README documents the `NAME_MAX ≥ 226` bound instead
  - The `.htaccess`-proof IT needs `AllowOverride AuthConfig` + `AccessFileName` wired in the test vhost section — constructible in extra.conf.in, five dedicated fixture dirs (one directive per `.htaccess`)
  - Filename-mode parity contract (C ↔ Perl): does not apply — context masks only; basenames unchanged
  - AGENTS.md ACCESS_CONF line is pending-human residue: ristretto's house-rule hook forbids an agent writing AGENTS.md while a run is armed, so the ship cannot land it; `readme.t` §7 carries the live red assertion naming the unblocker, and the user lands the line post-run (fixer ruling: skip never proves it, red does)
  - Debian example cookie hardening (docs/examples/debian/conf/example.conf, deploy-totp-debian.sh, docs/examples/debian/README.md) recorded as follow-up, out of this contract's scope (README.md only)
- Units:
  - Gate message rewrite + t21-style configtest IT
  - Five `ACCESS_CONF` downgrades in the command table + `.htaccess` proof IT (AllowOverride section + five single-directive `.htaccess` fixtures)
  - Docs commit: README (passphrase MUST, cookie attrs, upgrade note, min()-expiry line, NAME_MAX note, loosen-direction table) + AGENTS.md convention-line exception
- Manual-Checks:
  - [ ] **proves** · criterion [auto, pending-human residue] AGENTS.md convention line carries the ACCESS_CONF `.htaccess` exception (grep-able) · user, after the ristretto run is disarmed (hook forbids agent writes to AGENTS.md) · add the convention line naming ACCESS_CONF + `.htaccess` (+ the five downgraded directive names); `prove test/packaging/t/readme.t` §7 then flips red→green
- Blockers: —

## Approach
- Strategy: three mechanical edits riding one contract: the refusal string in `set_totp_second_factor_provider` (mod_authn_totp.c:292-295), the `req_override` field of five `AP_INIT_*` entries in the command table (:360-406), and the docs. The IT work is fixture construction — the `.htaccess` proof needs a vhost section with `AllowOverride AuthConfig` and a document root hosting the hostile `.htaccess`; the configtest string IT extends t21's pattern. No behavior change beyond the context masks — all existing `<Directory>` config stays legal by `ACCESS_CONF` semantics.
- Likely touchpoints: mod_authn_totp.c (`set_totp_second_factor_provider:283-298`, `authn_totp_cmds:360-406`), test/integration/conf/extra.conf.in (+ new fixture dirs/token files), test/integration/htdocs/ (five hostile `.htaccess` fixture dirs), test/integration/t21configtest-formsize.t or new sibling .t, a new r07-pattern log-string .t (number it above the resume-mint flight's r08 fixtures), README.md, AGENTS.md
- Depends: —
- Parallel-with: run6-resume-mint, run6-parser-strict (shared touchpoints: extra.conf.in, README.md — pull handles one at a time)

## Evidence

- Criterion 1 (truthful MFA gate message, t21-style configtest IT): refusal string in `set_totp_second_factor_provider` names BOTH operator duties — load mod_session_crypto AND set `SessionCryptoPassphrase`; the "MFA sessions are encrypted server-side" claim dropped. Live-green AC11 subtest in `t21configtest-formsize.t` (commit `7f30d25`, which also fixed its single-line `<Location>` body that never parsed).
- Criterion 2 (.htaccess downgrade proof): `r09htaccess-context.t` — AllowOverride AuthConfig vhost section + five single-directive `.htaccess` fixtures under `test/integration/htdocs/htx/` (one per downgraded directive) → each request fails naming that directive.
- Criterion 3 (Directory regression net): the five downgrades are parse-time mask flips only; `<Directory>` usage of t21/t23/t24/t08/t11/t12/t13/t16/t17/t18/r02 and conf-b32 fixtures unaffected by ACCESS_CONF semantics.
- Criterion 4 (README grep contract): `test/packaging/t/readme.t` docs-grep (registered as ctest `readme-doc-grep`): passphrase MUST, cookie `HttpOnly`/`Secure` attrs with the plain-HTTP reason, directive-context table with loosening directions, upgrade note anchored inside `### Upgrading:` naming the five (review finding 2 fix — the old alternative was satisfied by every context-table row), min() lifetime line, NAME_MAX ≥ 226 note.
- Criterion 5 (AGENTS.md ACCESS_CONF line): **pending human residue** — `readme.t` test 17 live-red by design naming the unblocker (house-rule hook forbids armed agents writing AGENTS.md; skip never proves, red does). Re-run at close: `prove test/packaging/t/readme.t` → 16/17, failed test 17 = the AGENTS.md assertion. Green after the user lands the line.
- Gate summary: `prove test/packaging/t/readme.t` 17 tests / 1 fail at close (test 17 red-by-design per criterion 5); unit + IT gates ran in the feature session (commits `7f30d25`, `e2f42f1`). Debian-example cookie residue = recorded follow-up (out of contract scope, per plan Decisions).
- would-escalate: trigger 2 — the AGENTS.md criterion needs a manual check (user-landed edit) the contract did not name (forced-easy run: trigger recorded, built anyway)

review: resolved · rounds: 2 · open: 0 block, 1 note, 0 lean · trimmed: 0
tier: easy (forced)

## Open findings

- note · docs/examples/debian/conf/example.conf:55 (also test/packaging/deploy-totp-debian.sh:160, docs/examples/debian/README.md:85) · shipped Debian example still uses bare `SessionCookieName totp path=/` without `HttpOnly`/`Secure` — the exact anti-pattern this flight hardens in README, so the repo now contradicts its own rule; not blocking because the residue predates this commit, the contract scoped README.md only, and the change worsens nothing · fix: extend the hardening (or readme.t's cookie-line grep) to the Debian example in a follow-up.

status: needs-human
