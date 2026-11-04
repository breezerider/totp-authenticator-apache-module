# Findings Detail — run-5 (MEDIUM findings)

## F1 — Cross-mode user-file aliasing (MEDIUM)

**Files:** `totp_core.c:111-117` (`totp_user_filename` raw passthrough),
`mod_authn_totp.c:289-292` (OR_AUTHCFG directive, no dir merger at :1563),
`mod_authn_totp.c:368-397` (`state_file_paths`), `mod_authn_totp.c:329-340`
(`read_user_config`), `mod_authn_totp.c:1159` / `:1330` (username gates).

### Mechanism

`totp_user_filename` in raw mode returns the username verbatim; in base32
mode it returns `apr_pencode_base32_binary(username)` (unpadded). The raw
alphabet `[A-Za-z0-9]` (≤192) is a strict superset of the base32 output
alphabet `[A-Z2-7]`; every base32-encoded username ≤192 chars (i.e. every
base32-mode username ≤120 raw bytes) is therefore ALSO a valid raw-mode
username that resolves to the byte-identical token path
`<tokenDir>/<basename>` and state paths
`<stateDir>/<basename>.{codes,logins,lock,scratch-consumed}`.

Repro vector from the repo's own fixture: base32("t23email@example.org") =
`OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH`. A raw-mode request with username
`OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH` opens `conf/OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH`
— the base32 user's token file — and writes the same user's
`state/OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH.{codes,logins,...}`.

Mechanically verified: 120/120 enumerated base32-mode usernames each have a
raw-mode alias producing byte-identical token + all four state paths (real
`totp_core.c` via standalone APR harness). Within-mode base32 is injective
(the design's stated safety property); the aliasing is strictly cross-mode.

### Data flow (live-proven on the repo's integration httpd, port 18080)

Topology: any deployment with one raw-mode and one base32-mode section over
shared `TOTPAuthTokenDir`/`TOTPAuthStateDir` — exactly the repo's own tested
config (`test/integration/conf/extra.conf.in:341-358` base32
`/protected/filename` vs raw `/protected`, `/protected/reuseoff/`, shared
`@serverroot@/conf` + `@serverroot@/state`), and what any staged
per-Directory raw→base32 migration produces mid-flight (the feature ships no
migration helper, making staged migration the natural path).

Attacker A, victim V=`t23email@example.org` (base32 section):

1. **Lockout / state poisoning (no victim knowledge needed).**
   `GET /protected/` with `Authorization: Basic base64("OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH:000001")`
   → 401, but `check_rate_limit` runs at `mod_authn_totp.c:1198` BEFORE the
   code comparison at :1214, and its helper always appends to
   `<base32(V)>.logins` — the victim's rate-limit file grew 8→16 bytes
   (observed live). Repeat → victim locked out by requests logged under a
   different principal name.
2. **Cross-identity grant (needs a valid code for V's secret).**
   `GET /protected/reuseoff/` with the alias username + a valid code for V →
   **HTTP 200** (observed live; error log: `access granted for user
   "OQZDGZLNMFUWYQDFPBQW24DMMUXG64TH"`). The alias identity consumes V's
   disallow-reuse `.codes` entries, V's scratch codes (shared
   `.scratch-consumed`), and V's rate-limit budget — all state written by a
   request authenticated and logged as a different identity.

### Bounded impact (honest)

- The attacker never obtains `r->user` = V's name; a grant still requires a
  code valid for V's secret, so the credential boundary itself is not
  defeated (this is why MEDIUM, not HIGH).
- Without the alias, an attacker can already lock V out by attacking V's own
  name in V's own section, and with V's code can already authenticate as V —
  the DELTA the alias adds is: (a) two distinct principals silently share one
  credential file and state namespace in a topology the project itself runs
  in CI; (b) audit/attribution break — grants and state writes against V's
  credential file are logged under an unrelated principal name; (c) per-Directory
  policy (e.g. `TOTPAuthDisallowReuse off` in the raw section) applies to V's
  shared state through a name V never uses.
- In second-factor (MFA) raw sections the AND-walk additionally requires an
  htpasswd entry under the alias name — a partial mitigator for MFA sections
  only.
- Reverse direction (base32 section reaching raw-named files) requires the
  raw name to be structurally valid unpadded base32 AND decode into the
  base32-mode username charset — mostly unreachable; dominant direction is
  raw→base32.

### Fix

Give one mode a namespace discriminator (e.g. base32 files written as
`b32.<encoding>`, so no raw username can collide), or emit a configtest /
startup warning when two sections with different `TOTPAuthUserFilenameMode`
register the same `tokenDir`/`stateDir` (the parse-time stateDir registry
from the sweep feature is a ready-made hook for the stateDir half).
Minimally: document the mixed-mode hazard in the README migration section.

---

## F2 — Provisioning script symlink-unsafe file ops + unvalidated pre-existing users dir (MEDIUM)

**Files:** `cmake/provision-totp-user.pl.in:220-236` (`write_atomic`),
`:464-474` (`.bak` handling), `:262-277` (`ensure_dir`).

### Mechanism — three sinks, all attacker-guessable names, all
symlink-following

1. **tmp symlink → new-secret exfiltration + hijacked token file.**
   `write_atomic` opens `"$path.tmp.$$"` with plain `open '>'` (follows
   symlinks, no O_EXCL; `$$` = script PID, predictable/sprayable). If an
   attacker with write access to the users dir pre-plants
   `users/<basename>.tmp.<pid> -> /attacker/drop`, the run as root writes
   the full token content (base32 secret + scratch codes) through the
   symlink, chmods through it (0640), and then `rename($tmp, $path)` moves
   the SYMLINK ITSELF to the token path — the final token file is the
   attacker's symlink. Live-reproduced: final token file was
   `lrwxrwxrwx <user> -> /tmp/.../pwned-target.txt`, and the attacker file
   contained the generated secret + scratch codes.
2. **`.bak` dangling symlink → old-secret exfiltration.** The `-e $bak`
   guard is FALSE for a dangling symlink, so the `unlink` is skipped and
   `File::Copy::copy` creates through the link: on `--force`, the PREVIOUS
   secret is written to the attacker's path (live-reproduced; dangling `-e`
   behavior verified independently in Perl).
3. **`ensure_dir` accepts any pre-existing dir.** If `users` already exists
   — as anything (0777, group-writable, or itself a symlink to elsewhere) —
   the script provisions into it with no warning (verified live with a 0777
   dir and a symlinked dir). This is the precondition-provider for 1 and 2.

### Preconditions (why MEDIUM, not HIGH)

The script-created layout (`0750 root:apache-group`) is not writable by any
non-root principal, so the default production path is safe. Exploitation
requires operator deviation: a non-root run into an attacker-writable
`--users-dir` (first-class supported mode — the script only warns "not
running as root; ownership left alone"), or a pre-existing loose/symlinked
users dir, which `ensure_dir` silently accepts. In those configurations the
outcome is HIGH-equivalent (secret theft; persistent attacker-controlled
token file → attacker-known secret → impersonation of the provisioned user).

### Fix

- `sysopen` with `O_WRONLY|O_CREAT|O_EXCL` for the tmp (retry on EEXIST with
  a fresh random suffix from `/dev/urandom`, not PID), and `rename` only
  over a self-created regular file;
- resolve and refuse symlinked `.bak`/token paths (`-l` check);
- `ensure_dir`: when the dir pre-exists, verify owner root (or the running
  user), group apache-group, mode without world/group write, and that it is
  not a symlink — refuse otherwise.

---

## F3 — QR PNG world-readable umask window (MEDIUM)

**File:** `cmake/provision-totp-user.pl.in:486-498`.

`--qr-out PATH` runs `system('qrencode','-t','PNG','-o',PATH,$uri)`; qrencode
creates the PNG under the process umask (observed 0644 mid-run), and
`chmod 0640` happens only after qrencode exits (:494). The PNG encodes
`otpauth://...?secret=<SECRET>`. An unprivileged local user with an inotify
watcher (`IN_CREATE`/`IN_CLOSE_WRITE`) on a traversable directory (e.g.
`--qr-out /tmp/qr.png`) opens the file inside the create→chmod window and
decodes the QR → clones the shared secret. Observed live: mode 0644 during
the window, 0640 after.

Why MEDIUM: secret disclosure with real impact, but requires the operator to
choose a world-traversable `--qr-out` path AND a local attacker with a
watcher racing a ms-scale window.

### Fix

Create the output file first with restrictive mode (e.g. `sysopen O_CREAT|O_EXCL, 0640`
or set umask 0027 around the qrencode call), then let qrencode truncate-write
into it; or `chmod`-loop is not sound — pre-create is. Alternative: have
qrencode write to a 0700 temp dir and `rename` into place after chmod.
