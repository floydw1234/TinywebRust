# BRIEF — Reproducible x86_64 bookworm cross-build script

Repo: ~/TinywebRust. Work in worktree `~/tw-wt-bookwormx86`,
branch `wt-bookwormx86`, off `main` `0b1ce8e`. Do not merge,
do not push.

Source evidence (read before starting):
`~/worker-logs/bookworm-x86-proof-report.md` (Dec 15, 2026,
spark ARM host proof) and the one-off driver it left at
`/tmp/bookworm-x86-proof/cross-build.sh`. The native sibling is
`scripts/build-bookworm.sh` with verdict in
`briefs/BRIEF-bookworm-artifact.md` and `docs/bookworm-artifact.md`.

## ROUTES

ROUTES: none — no server routes touched. This is build/packaging
work only: no HTTP route is added, removed, renamed, or
re-shaped, and no Rust handler, record type, or wire shape
changes. Verified against `rust/src/api.rs` (route table in
`pub fn route(path: &str) -> Route`): this task adds no entries
and exercises no route except, optionally, the already-existing
`GET /health` if a smoke check is run. No Rust source changes
are needed; the same `--no-default-features` feature gate that
`scripts/build-bookworm.sh` uses already covers the x86_64
target.

## Background

The Dec 15 proof (`bookworm-x86-proof-report.md`) showed a
bookworm-class x86_64 artifact is achievable, but only through
a one-off script under `/tmp`:

- The literal native path fails on this host: `scripts/build-bookworm.sh`
  hardcodes `tinyweb-aarch64-debian-12`, passes no `--platform`,
  and `rustc` (stable 1.100.1 and 1.81.0) segfaults under QEMU
  user emulation (`exit 139`), so an emulated `linux/amd64`
  container cannot compile here.
- The obtain path passes: cross-compile natively on the ARM
  host inside an `linux/arm64` `debian:bookworm` container with
  `gcc-x86-64-linux-gnu` / `g++-x86-64-linux-gnu`, then
  `cargo build --release --no-default-features --target
  x86_64-unknown-linux-gnu` with
  `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER`,
  `CC_x86_64_unknown_linux_gnu`, and
  `CXX_x86_64_unknown_linux_gnu` pointed at the cross toolchain.
  Result in the proof: `tinyweb-x86_64-debian-12`, ELF x86-64,
  max `GLIBC_2.34` (bookworm ships 2.36), 9.2M,
  sha256 `266b8caf…`, installer end-to-end to `/health` 200
  under QEMU.

`scripts/build-bookworm.sh` covers the native aarch64 case only.
The cross path currently lives only in `/tmp` and will be lost.
This brief turns it into a committed, reproducible repo script.

## Task

Add `scripts/build-bookworm-x86_64.sh` implementing the proven
cross-build path so a bookworm-class x86_64 artifact can be
produced from the repo alone:

1. Run everything in docker containers (`debian:bookworm`);
   never install a toolchain on the host, never touch
   floyd/prod or any running node, containers only.
2. Fail plainly and early — before any build work — if `docker`
   is missing, the daemon is unreachable, or the cross toolchain
   cannot be installed in the container. Plain language, named
   fix, non-zero exit, nothing half-built presented as success.
3. Inside an `linux/arm64` bookworm container on an aarch64 host
   (native platform on an x86_64 host), install the proven
   package set including `gcc-x86-64-linux-gnu` and
   `g++-x86-64-linux-gnu`, install rustup stable, add the
   `x86_64-unknown-linux-gnu` target, and build with
   `cargo build --release --no-default-features --target
   x86_64-unknown-linux-gnu` and the linker/CC/CXX env above.
   Copy sources the same way `scripts/build-bookworm.sh` does
   (`rust/` + `src/` into `/work`).
4. Output `artifacts/tinyweb-x86_64-debian-12` (gitignored,
   built never committed, same convention as the aarch64
   artifact). On success print the artifact path, a `file`
   identification, the glibc ceiling (`readelf -V` max
   `GLIBC_`), an `ldd`-style library check where the host can
   provide one (cross `ldd`/`readelf -d` fallback on ARM), and
   the `sha256`.
5. Keep the script's shape parallel to `scripts/build-bookworm.sh`
   (`set -euo pipefail`, `REPO_ROOT` derivation, `mktemp -d`
   work dir with trap cleanup, inner `build.sh` heredoc, named
   containers removed on exit).

Extend `scripts/test_install.sh` or add a small test script only
if it fits the existing pattern (`ok`/`bad`/`check`, temp dirs,
no host mutation). The installer suite tests `install.sh`, not
the builder; a builder test belongs in its own small script if
one is added at all. Do not force installer cases to cover the
builder.

## Proof (required before done)

- Run the new script end-to-end if docker permits on this host
  and record the artifact path, `file` output, glibc ceiling,
  and sha256. If docker or the cross toolchain is unavailable,
  record the plain failure exactly as the script prints it and
  do not present a stale artifact as fresh.
- Run `cargo test` in `rust/` (default features) to show the
  default build is unchanged; record exact pass/fail counts.
  This task changes no Rust code, so any failure there is
  pre-existing or environmental unless proven otherwise.
- If a builder test script is added, run it and record counts.

## Deliverables (in this worktree)

- This brief, committed first, on its own, before any code.
- `scripts/build-bookworm-x86_64.sh` (plus a small builder test
  script only if it fits; see above).
- Report at `~/worker-logs/bookworm-x86-script-report.md`:
  what was added, exact build/test evidence (commands, artifact
  checks, cargo counts), and any residual gap stated plainly.
  Touch `/tmp/bookworm-x86-script.done` only once the report
  is written and verified on disk and all work is committed.

## Hard rules

- Containers only for builds; no toolchain installs on the host.
- Never touch floyd/prod; do not touch any running node.
- Do not merge. Do not push.
