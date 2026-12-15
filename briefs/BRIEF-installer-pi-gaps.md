# BRIEF — Fix the tinyweb installer gaps found by the Pi proof

Repo: ~/TinywebRust. Work on branch `wt-installer-fix` off `main`
(this brief is the first commit on that branch). Source evidence:
`~/worker-logs/installer-pi-report.md` (Dec 15, 2026), the Pi
proof of the phase 1 one-command installer (`install.sh`, branch
`wt-installer`, already on `main`).

This change touches no HTTP routes. It changes only `install.sh`
(the box installer) and adds installer test coverage. No Rust
handler, record type, or wire shape is added, removed, renamed,
or re-shaped by this work.

## The blocking gap (must fix)

On a stock Pi-class box with no `binutils` (no `readelf`,
`objdump`, or `strings` on `PATH`), the one-command install
exits 1 silently: no error message, no warning, no prefix
created. A family member on that box hits a dead end with zero
guidance, so "a family member could do this unaided" is false
until this is fixed.

Root cause, confirmed with `bash -x` in the Pi report.
`binary_required_glibc` in `install.sh` collects probe output
into `out`; with no binutils tools `out` is empty, so the
pipeline `echo "$out" | grep -oE 'GLIBC_...' | ...` has `grep`
match nothing and exit 1. The `verify_binary` caller runs
`required="$(binary_required_glibc ...)"` under
`set -euo pipefail`, so the command-substitution failure kills
the installer before the intended warn-and-continue fallback
("could not read required GLIBC_ versions ... skipping the
glibc gate") can print. That degrade path exists in the code
but is unreachable today.

## Fix requirements

1. The glibc gate must never hard-fail because probe tools are
   missing. Preferred order:
   - Make the probe work without binutils. The installer
     already relies on `od` for the ELF arch check; parse the
     needed `GLIBC_` version strings with tools in that same
     base class (tools a stock Debian or Pi OS image ships
     without any extra package).
   - Keep a working degrade path. If the required glibc truly
     cannot be determined, print a clear warning naming what
     could not be read and continue the install. This path
     must be reachable and covered by a test, not dead code.
   - The refusal must survive. If the binary provably requires
     a newer glibc than the host (the Dec 11 failure
     direction), the installer still refuses, with a plain
     message saying what is wrong: the binary's required
     glibc, the host glibc, and the fix (use the artifact
     built for this platform class).
2. Cover the lesser gaps from the Pi report where they are
   small, in-scope installer changes. Anything deliberately
   left for phase 2 (for example the binary download step) is
   listed as deferred in the fix report instead of being done
   here.
3. Add or extend the installer test coverage the repo already
   has for `install.sh`. If none exists, add a shell-level
   test that runs the probe path with a `PATH` lacking
   binutils.

## Proof (required before done)

Re-run the one-command install in a fresh prefix on the Pi
(`william@100.101.2.15`, SSH from spark over Tailscale; API
port 8010 and gossip port 9010, as the earlier proof used).
The Pi is back to its as-found state without binutils, and
binutils must not be installed for this proof. Success is:
the install completes unaided, the node answers `/health`
200 from a fresh connection, then the proof prefix is
cleaned up and the proof node stopped.

Never touch the running test node in `~/tinyweb-node` on the
Pi (port 8000). Verify it is healthy before and after the
proof.

## Deliverables

- Commits on `wt-installer-fix` (brief first, then the fix).
- `~/worker-logs/installer-fix-report.md`: root cause, fix,
  tests, Pi proof transcript summary, and the gaps deferred
  to phase 2.
- `/tmp/installer-fix.done` only once the fix is committed
  and the Pi proof has passed.
