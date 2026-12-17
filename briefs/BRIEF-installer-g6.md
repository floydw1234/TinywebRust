# BRIEF — Fix installer gap G6: glibc probe must count NEEDS, not DEFINITIONS

Repo: TinywebRust. Work in worktree `~/tw-wt-installer-g6`, branch
`wt-installer-g6`, base `main` `02c1cff`. Source evidence:
`~/worker-logs/installer-phase2-audit-report.md` (Dec 16, 2026),
Brief G6; live proof in `~/worker-logs/installer-bookworm-report.md`
gap 3 (Dec 15, 2026).

## ROUTES

ROUTES: none (installer gate, no box routes — verified against ~/TinywebRust/rust/src/api.rs).

## The gap (must fix)

`binary_required_glibc` (`install.sh:174-194`) greps all `GLIBC_x.y`
strings, so a compat-shimmed binary whose true needs max at 2.34 but
which *defines* 2.38 is refused as "requires 2.38". Normal artifacts
carry no definitions, so this bites only shimmed builds — but the
gate's answer is wrong on its face.

## Fix requirements

1. Fix at the gate's owner (`install.sh` only). Prefer parsing
   `.gnu.version_r` (needs) only when binutils is present: scope the
   `readelf --version-info` probe to the Version needs section and the
   `objdump -T` probe to undefined (`*UND*`) symbols. Fall through to
   the next probe only when the scoped probe finds nothing, exactly as
   today.
2. Keep the raw `grep -a` fallback for no-binutils hosts (stock Pi OS /
   Debian ship no binutils) scoped as tightly as the raw format allows.
   Raw strings carry no section info, so scoping is impossible there:
   keep today's over-count with its existing loud semantics (proven
   mismatch refuses plainly; undeterminable warns loudly and continues)
   rather than a silent pass. Never fail open.
3. The probe must still NEVER fail: it runs inside a command
   substitution under `set -euo pipefail`, so every pipeline stays
   guarded and empty still means "could not determine".
4. Add `scripts/test_install.sh` cases in the existing restricted-PATH
   farm style: a binary with defs-above-needs passes at its needs
   ceiling on the binutils path; no-binutils behavior unchanged and
   still gated by the `ldd` check.

## Hierarchy fit / state ownership

Pure `install.sh` gate logic. `install.sh` owns host-side gate logic
only and touches no node state: it reads the staged binary and the
host's glibc, then refuses or continues. It never writes `state/`,
never founds, never launches. The `tinyweb` binary owns `state/`,
founding, and shutdown; `start.sh` is the only launch path. This change
touches no state, so no state owner is involved beyond the gate's
read-only inputs (binary bytes + host glibc, both owned by the host
operator's handoff, not by any repo writer).

## Rejected shortcuts

Deleting the no-binutils fallback and requiring binutils (re-opens the
Pi gap); silently passing shimmed binaries when scoping is impossible
(fail-open); a second glibc rule beside `verify_binary` or a copied
classifier (second writer / copied rule); patching one shimmed setup
with a special case instead of parsing needs (fitted shortcut). If the
only way to make it work were a shortcut, the model would be wrong —
this brief fixes the gate's model instead (needs, not strings).

## Proof (required before done)

- Run `bash scripts/test_install.sh` foreground; record exact tallies.
- New cases prove: defs-above-needs passes at needs ceiling with
  binutils; without binutils the same input keeps today's behavior and
  the `ldd` gate still applies.

## Deliverables

- This brief, committed on `wt-installer-g6` before any code.
- The `install.sh` fix plus the extended installer tests, committed on
  the same branch. Do not merge.
- Report at `~/worker-logs/installer-g6-fix-report.md`; touch
  `/tmp/installer-g6-fix.done` only when verified complete.
