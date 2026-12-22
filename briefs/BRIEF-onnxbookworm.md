# Brief: box-install-easy — ONNX Runtime bookworm build (Wave 6, Dec 22, 2026)

Backlog: box-install-easy (p1), remaining work per its Dec 18, 2026 next step: William answered the open question — the floyd box is plenty powerful for a small classifier model, so fund the ONNX Runtime bookworm build (glibc 2.36) instead of settling for wordlist-only on older boxes. Remaining after this slice: phase 2 polish and a real-hardware bookworm install proof (NOT this slice — do not touch floyd, the prod box, at all).

## ROUTES

None. This slice touches no box routes, no wire formats, and no record formats. ROUTE-GATE: zero rows from rust/src/api/paths.rs are touched; if you find you need a code change outside the build/install surface, stop and say so in the report instead of making it.

## Hierarchy / ownership

- The content scanner (rust/src/scanner.rs) has ONE classifier interface with two implementations behind it: the ONNX MiniLM classifier (feature "onnx", scanner.rs:41, 430+) and the wordlist classifier. The build's job is to make the "onnx" implementation buildable and runnable on Debian 12 (glibc 2.36) — the wordlist path stays exactly as it is for boxes where ONNX genuinely cannot run (that fallback is the scanner module's own documented design, not a new shim).
- The installer/build surface owns compatibility: scripts/build-bookworm.sh and scripts/build-bookworm-x86_64.sh are the existing bookworm build entry points, and install.sh is the one installer. Any fix belongs in those scripts (or in how the ONNX runtime is obtained/linked by them) — one build path per architecture, no second installer, no per-box special cases.
- The existing installer's arch/glibc gate (wrong-arch / too-new-glibc binaries are refused before any write) must keep working and must accept the bookworm ONNX build on a stock Debian 12 target.

## Work

1. Reproduce the current failure: build with --features onnx for the bookworm target (use the existing scripts; a Debian 12 container on spark is the test bench) and record exactly what fails (link, glibc symbol versions, runtime load — whichever it is).
2. Fix the build so the onnx feature produces a binary that runs on stock Debian 12: obtain/build ONNX Runtime against glibc 2.36 as the scripts' design intends, wire it into the bookworm build scripts, and keep the non-bookworm build working unchanged.
3. Verify in a clean bookworm container: the binary starts, ldd shows no symbol requirement above glibc 2.36, the scanner reports the onnx-minilm implementation (not the wordlist) when the model assets are present, and the installer's gate accepts this binary and still refuses a too-new-glibc binary.
4. Run the full cargo test suite (default features and --features onnx where the environment allows) with exact counts.

## Hard rules

- NEVER touch floyd (prod). Containers on spark only.
- No Mac simulator runs (not relevant here, stated for completeness).

## No shortcuts

No shortcuts or weak shims — no special cases fitted to one setup, no cross-scope state borrowed because it is nearby, no second writer or second format for a record, no silent fallback masking a broken path, no copy-pasted rule where one owner belongs; if the only way to make it work is a shortcut, the model is wrong — fix the model (ownership, hierarchy, the shared gate) and say so in the report. In particular: silently dropping to the wordlist classifier on bookworm is NOT a fix for this slice — the point is that ONNX runs there.

## Report

Write ~/worker-logs/onnxbookworm-report.md: the reproduced failure, the fix, container verification evidence (ldd ceiling, scanner implementation reported, installer gate results), and test counts. Touch /tmp/onnxbookworm.done only when the work is complete and verified.
