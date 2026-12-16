# BRIEF — Bookworm-class tinyweb artifact (box-install-easy gap 2)

Repo: ~/TinywebRust. Work in worktree `~/tw-wt-bookwormbuild`,
branch `wt-bookwormbuild`, off `main` `bcedc41`. Do not merge,
do not push.

Source evidence (read before starting):
`~/worker-logs/installer-bookworm-report.md` (Debian 12 proof,
Dec 15, 2026) and `~/worker-logs/installer-pi-report.md`
(Pi proof, Dec 15, 2026).

## ROUTES

None. This is build/packaging work only: no HTTP route is added,
removed, renamed, or re-shaped, and no Rust handler, record type,
or wire shape changes. The only existing route exercised for
verification is `GET /health` (200 means the produced binary
actually runs on bookworm).

## The blocker (gap 2 — the last big box-install-easy blocker)

The one-command install (`install.sh`) works on Debian 12
(bookworm, glibc 2.36) only if a bookworm-class binary is
supplied, but no bookworm-class artifact can be built the
documented way (`cd rust && cargo build --release`, per
`README.md`):

- The `ort` crate (`2.0.0-rc.15`, `download-binaries` feature in
  `rust/Cargo.toml`) fetches a prebuilt ONNX Runtime whose static
  archive needs `__isoc23_strto*` symbols versioned `GLIBC_2.38`
  and GCC 13 libstdc++ symbols (`std::__cxx11::basic_string::
  _M_replace_cold`, `__cxa_call_terminate`). Bookworm ships
  glibc 2.36 and GCC 12 (GLIBCXX max 3.4.30), so the final link
  fails on stock bookworm.
- The installer side is already fixed and is out of scope:
  `wt-installercurl` makes tool-less / too-new-glibc cases fail
  plainly and early, and the install tests pass 41/41. Do not
  rework `install.sh`.
- The Dec 15 bookworm proof produced a running binary only
  through build-container link workarounds (static GCC 13
  libstdc++, `__isoc23_*` aliases, `objcopy` patch of the ONNX
  archive). That is a proof artifact, not a releasable one, and
  the ONNX classifier path was never exercised on glibc 2.36.

Until this gap closes, "use the artifact built for
aarch64-debian-12" names a file nobody can produce the
documented way. The same glibc 2.36 class covers
`x86_64-debian-12` (floyd-class hardware).

## Task

In a Debian 12 (bookworm) container on this host (docker is
available; containers only — never install toolchains on the
host, never touch floyd/prod or the running dev/lab/Pi nodes),
attempt to produce a `tinyweb` binary that actually RUNS on
bookworm. Verify inside the container: the binary starts and
`GET /health` answers 200.

Order of attempts (timebox each route; do not sink the whole
run into one dead end):

1. The documented build first. Record exactly where it fails
   (the failing command and the decisive error lines).
2. Building `ort` from source, or an older compatible
   `ort`/ONNX Runtime version whose prebuilt targets an older
   glibc.
3. A feature-flag build without the ONNX-dependent feature —
   but only if the codebase supports it. Check `rust/Cargo.toml`
   `[features]` first; at brief time there is no `[features]`
   section and `ort` is an unconditional dependency, while
   `rust/src/scanner.rs` already ships a Rust-native
   `WordlistClassifier` fallback behind the same
   `TextClassifier` interface. If a minimal feature gate is the
   winning route, keep the default build's behavior unchanged.
4. Static / musl linking, if the dependency tree allows.

## Deliverables (in this worktree)

- This brief, committed first, on its own.
- Whatever the outcome: documentation plus, if a route works,
  the build script under `scripts/` with the exact commands
  (base image, apt packages, toolchain, cargo invocation), so a
  bookworm artifact can be reproduced from the repo alone.
- This brief updated with the verdict (which route, or the
  precise blocking reason).
- If a route works: a smoke proof (binary starts on bookworm,
  `/health` answers 200) and the resulting binary's test suite
  or at least the smoke evidence, recorded.
- Report at `~/worker-logs/bookworm-artifact-report.md`:
  routes tried, exact failure/success evidence, and the verdict
  — bookworm artifact ACHIEVED via <route>, or STILL BLOCKED
  because <precise reason> plus the decision that forces.
  Touch `/tmp/bookworm-artifact.done` once the report is
  written and verified on disk.

## Verdict (Dec 15, 2026 — filled in by the worker)

**Bookworm artifact ACHIEVED via the feature-flag route.**
`rust/Cargo.toml` gained a default-on `onnx` feature gating
`ort`/`tokenizers`; `cargo build --release --no-default-features`
in a stock `debian:bookworm` container links cleanly (max
`GLIBC_2.34`, no `GLIBCXX_`), and the binary bootstraps a
founder, starts, and answers `/health` 200 on stock bookworm.
Full suite on bookworm: 575 passed, 0 failed. Default (ONNX)
build regression-checked on trixie: builds, scanner tests 12/12
including real ONNX inference. Reproduce with
`scripts/build-bookworm.sh`; full evidence in
`docs/bookworm-artifact.md` and
`~/worker-logs/bookworm-artifact-report.md`. Tradeoff: bookworm
boxes run the shipped wordlist classifier, not ONNX MiniLM —
the open decision is whether that is accepted for the class or
an ONNX-from-source sysroot pipeline is funded. `x86_64-debian-12`
remains never-live-proven.

## Hard rules

- Containers only for builds; no toolchain installs on the host.
- Never touch floyd/prod; do not touch the running dev, lab, or
  Pi nodes.
- Do not merge. Do not push.
