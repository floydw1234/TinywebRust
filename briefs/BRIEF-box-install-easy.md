# BRIEF — One-command box installer (phase 1)

Repo: ~/TinywebRust (work in worktree `~/wt-installer`, branch
`wt-installer`, from `main` e0620e4).
Backlog item: box-install-easy, p1 (Dec 11, 2026).

## The rule (William, Dec 11, 2026 — do not relitigate)

Box install must be super easy: one command for sold boxes and
self-hosters. Installers are kept up to date for every test system,
and deploys go through them.

Evidence for the rule: the Dec 11 prod deploy hit arch, glibc, and
linker-shim failures in one afternoon. The install path is where
those failures must be caught, before the node ever starts.

Prod lesson, stated as a hard gate: NEVER copy a spark-built
(Ubuntu 24.04, glibc 2.39) binary to Debian 12 (glibc 2.36).
Binaries are per-platform artifacts or are built on the target
class. An installer that accepts a mismatched binary has failed at
its one job.

## What exists today (surveyed Dec 15, 2026)

- The node is the Rust binary `tinyweb` (`rust/src/main.rs`, a thin
  wrapper over `tinyweb::run()` in `rust/src/lib.rs`). State lives
  relative to the working directory: `state/storage/tinyweb.db`,
  `state/keys/`, `state/blobs/`, plus one store per extra dataset
  under `state/datasets/<name>/`.
- Configuration is defaults, then `TINYWEB_*` environment
  overrides, then CLI flags (`apply_env_overrides` in
  `rust/src/lib.rs`). Ports default to gossip UDP 9000 and HTTPS
  API 8000. The API is HTTPS with a self-signed node identity
  (`tls::ensure_node_tls_identity`); `GET /health` returns 200 with
  `{"status":"healthy","service":"tinyweb",...}`.
- The neighborhood `hood` dataset is structural by default
  (`ensure_structural_hood_dataset`): every box serves
  `/d/hood/...` with no operator dataset config. The installer
  must not reintroduce dataset env vars as a setup requirement.
- First-run household setup already exists:
  `tinyweb bootstrap-founder [--name N] [--label L]` creates the
  founding member, first device, and backup-card recovery key on an
  empty node, printing the secrets once. The node stores only
  public keys.
- There is no installer and no `.node-environ` file in the repo
  today. Lab and scratch boxes are started by hand with inline
  `env TINYWEB_* ... sh -c "cd <dir> && exec <binary>"` lines
  (see `scripts/run_founding_scratch.sh`). That hand-rolled env
  passing is exactly what this phase replaces.
- The box classifier uses in-process ONNX (`ort` crate,
  `download-binaries` feature) over the embedded
  all-MiniLM-L6-v2 model. On spark the release binary links only
  libc, libm, libstdc++, and libgcc: the ONNX Runtime is not a
  host `.so` dependency. When ONNX cannot build or run, the
  scanner falls back to a wordlist classifier and says so
  (`TINYWEB_CLASSIFIER=off` skips ONNX init entirely).

## ROUTES (route gate)

No route is added, removed, renamed, or re-shaped. This phase
touches no Rust handler, record type, or wire shape. The only
route the installer exercises is the existing unauthenticated
first-run probe:

| Method | Route | Use |
| --- | --- | --- |
| GET | `/health` | Self-verify: 200 from a fresh HTTPS connection means the installed node is up. |

Household naming at install time uses the existing setup-time
subcommand `tinyweb bootstrap-founder`, not an HTTP route. The
phone-driven `POST /setup/founder` flow is unchanged and is not
driven by the installer.

## Per-platform artifact plan

Each artifact is built on its target class (or in a sysroot pinned
to that class's glibc), never copied across classes. The installer
names the host platform and refuses anything else.

| Artifact id | Arch | Distro | glibc | Class |
| --- | --- | --- | --- | --- |
| `aarch64-ubuntu-24.04` | aarch64 | Ubuntu 24.04 | 2.39 | spark, sold ARM Ubuntu boxes |
| `aarch64-pios-bookworm` | aarch64 | Pi OS (Debian 12) | 2.36 | Raspberry Pi boxes |
| `x86_64-debian-12` | x86_64 | Debian 12 | 2.36 | floyd-class x86 servers |

Rules:

1. Artifact filenames carry the platform id:
   `tinyweb-<platform-id>` (for example
   `tinyweb-aarch64-ubuntu-24.04`). The installer also verifies the
   binary itself, so a renamed file cannot sneak past the gate.
2. The binary gate checks three things against the live host
   before anything is installed: ELF machine (aarch64 vs x86-64),
   the highest `GLIBC_` symbol version the binary requires (must
   be no newer than the host glibc), and `ldd` unresolved
   libraries. Any failure refuses the install with a message that
   names the binary's requirement, the host's value, and the fix
   (use the artifact built for this platform class).
3. A spark-built binary (glibc 2.39) on a Debian 12 host (glibc
   2.36) fails rule 2 by construction. That refusal is the Dec 11
   prod failure turned into an install-time message.

## How the ONNX link shim gets engineered away

The Dec 11 linker shim existed because a foreign-built binary
needed help finding or loading its libraries on the target. Phase
1 removes the need for it instead of shipping a better shim:

1. Per-platform builds (above) mean the `ort` `download-binaries`
   step fetches the ONNX Runtime build for the target class at
   build time, and the resulting `tinyweb` binary links only the
   target's own system libraries. On the spark release binary
   today, `ldd` shows no ONNX `.so` at all, so there is nothing
   for a shim to point at.
2. The installer's `ldd` gate refuses any binary with unresolved
   libraries on the target host. A binary that would need an
   `LD_LIBRARY_PATH` or loader shim never gets installed.
3. Runtime degradation already exists and stays: if ONNX cannot
   initialise on a given box, the scanner logs the failure and
   falls back to the wordlist classifier, and
   `TINYWEB_CLASSIFIER=off` keeps ONNX entirely out of startup.
   The installer never sets loader overrides to coax ONNX up.

Remaining risk, labeled plainly: the per-platform ONNX claim is
proven only where a per-platform binary has actually been built
and run. Phase 1 proves the ARM Ubuntu class on spark. The Pi OS
and Debian 12 rows are build-and-run work for the next phase; the
installer's refusal path is the protection until then.

## Build

1. `install.sh` at the repo root, runnable as one command:

   ```bash
   ./install.sh --binary artifacts/tinyweb-aarch64-ubuntu-24.04 \
       --household "The Example Family" --founder "Example Founder"
   ```

   It detects the platform (arch, distro, glibc), verifies the
   binary against the host, installs into a prefix
   (`--prefix`, default `~/tinyweb-box`), and self-verifies.

2. Installed layout (the established start pattern):

   ```text
   <prefix>/
     tinyweb          the verified node binary
     start.sh         cds to its own directory, sources
                      .node-environ, then execs ./tinyweb
     stop.sh          stops the node start.sh launched (pidfile)
     .node-environ    the TINYWEB_* operator config for this box
     state/           node state, created by the node itself
   ```

   `start.sh` is the only supported way to launch the installed
   node. No caller hand-rolls env passing: the values live in
   `.node-environ` next to the binary. `.node-environ` carries
   ports, the household and founder names recorded at setup, and
   `TINYWEB_CLASSIFIER` only when the operator chose otherwise.
   It carries no dataset vars: `hood` is structural.

3. Household naming during setup: `--household` and `--founder`
   (prompted when interactive and unset). On a fresh state dir the
   installer runs `tinyweb bootstrap-founder --name <founder>`
   from the prefix and shows its one-time output, with an explicit
   warning that the secrets are not stored and must be moved to
   the founding phone and the backup card kept. An already-founded
   state dir is left untouched (bootstrap refuses on its own).

4. Self-verify at the end: the installer starts the node via
   `start.sh`, then requires the process to be alive and
   `GET /health` to return 200 over a fresh HTTPS connection
   (self-signed node cert, so verification uses `curl -k` against
   the loopback address on the configured API port). Failure
   prints the tail of the node log and exits non-zero; success
   prints the box URL and how to stop the node.

5. Refusals, all before any install write where the check allows:
   unknown arch or distro, binary/host arch mismatch,
   binary-required glibc newer than host glibc, unresolved binary
   libraries, an existing install without `--force` (state is
   never deleted; `--force` replaces binary and scripts and keeps
   `state/`).

## Acceptance

(a) On spark (ARM Ubuntu 24.04, glibc 2.39): the installer runs end
    to end into a throwaway prefix against a locally built release
    binary, `/health` answers 200, and the test node is stopped
    afterwards. Running dev, lab, and Pi nodes are untouched; prod
    (floyd) is untouched.
(b) A binary built for the wrong arch is refused by name before
    install.
(c) Full `cargo test` suite green, with exact pass/fail counts in
    the worker report.
(d) Pi OS and Debian 12 paths that phase 1 cannot prove live on
    spark are labeled never-live-proven in the report, with the
    refusal gate named as the protection in the meantime.

## Report

Write `~/worker-logs/installer-report.md`: what was built, the
test evidence for (a) and (b), exact counts for (c), what remains
for Pi and Debian platforms, and every never-live-proven path
labeled as such.

Commit the brief separately from the implementation. Do not merge
or push.
