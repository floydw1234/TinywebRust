# BRIEF — Fix installer gap 1: no download tool on stock Debian 12

Repo: TinywebRust. Work in worktree `~/tw-wt-installercurl`, branch
`wt-installercurl`, base `main` `bcedc41`. Source evidence:
`~/worker-logs/installer-bookworm-report.md` (Dec 15, 2026, the
Debian 12 bookworm proof of `install.sh`), gap 1; style reference:
`~/worker-logs/installer-fix-report.md` (the wt-installer-fix
glibc-probe fix).

## ROUTES

ROUTES: none — install.sh is a shell installer, it adds/changes no server routes, no request/response fields, no record types (verified against rust/src/api.rs route table).

## The blocking gap (must fix)

Stock Debian 12 (bookworm) ships neither `curl` nor `wget`
(bookworm report: MISSING `curl`, `wget`, `python3`, `openssl`).
`verify_health` in `install.sh` shells out to `curl -sk` for the
self-verify probe. On a stock box every probe silently becomes
`000`, so the installer waits the full 60s, then reports
`/health did not answer 200 within 60s` and `self-verify failed`
while the node is in fact healthy and listening. The error blames
the node, not the missing tool, and the failure happens at the
last step, after all install work (prefix, founder, node start)
has already happened. A family member on stock Debian 12 cannot
complete the one command unaided. Same shape as the fixed Pi
binutils gap: a stock-box tool assumption with a misleading
dead end.

## Fix requirements

1. Check early, before doing work. Before any prefix is created,
   any binary is installed, any founder is bootstrapped, or any
   node is started, the installer must confirm that a tool it
   can actually probe the HTTPS `/health` endpoint with is on
   `PATH`. Diagnostics that do no install work (`--help`,
   `--print-platform`) are exempt.
2. If no such tool is present, stop at that early check with a
   plain-language message that names the problem (no tool to
   check that the node came up), names exactly what to install
   (`apt-get install -y curl`), and says that nothing has been
   installed yet and to re-run the same command afterwards.
   No 60-second wait, no message that blames the node.
3. If a usable tool other than `curl` is present, the installer
   may use it for the probe without adding any new dependency —
   a fallback that keeps the one command working unaided beats
   an instruction to install a package. `wget` with
   `--no-check-certificate` can fetch the self-signed HTTPS
   `/health` endpoint on hosts where `curl` alone is missing.
   Probing HTTPS with no TLS-capable client at all (plain
   `/dev/tcp` or process checks) is not an acceptable fallback:
   it would report a healthy node without ever seeing HTTP 200.
4. Keep the fix minimal and in the spirit of the existing
   installer (the wt-installer-fix glibc-probe fix): prefer what
   a stock box already ships, never require a package install
   where a present tool will do, and make a hard failure plain
   and early instead of silent or misleading.
5. Out of scope — do NOT attempt gap 2 (no bookworm-class
   artifact exists and stock bookworm cannot link one; artifact
   production is separate engineering). Note it only. Do not
   touch any running node; never touch floyd (prod).

## Proof (required before done)

- Extend the installer test suite (`scripts/test_install.sh`,
  added by wt-installer-fix) in the same style: restricted-PATH
  runs of the real installer. Cover at least: (a) with neither
  `curl` nor `wget` on `PATH` the installer refuses early,
  names `curl` and the `apt-get install -y curl` fix, and
  installs nothing; (b) with `wget` but no `curl` the early
  check passes; (c) the existing curl/binutils cases still pass.
- Run `bash scripts/test_install.sh` and the full cargo test
  suite (`cargo test` in `rust/`); record exact pass/fail counts.
- Report the exact installer behaviour on a no-curl host
  (message text, exit code, that no prefix was created).

## Deliverables

- This brief, committed on `wt-installercurl` before any code.
- The `install.sh` fix plus the extended installer tests,
  committed on the same branch. Do not merge, do not deploy.
- Report at `~/worker-logs/installer-curlfix-report.md` (files
  changed, test counts, exact behaviour on a no-curl host);
  touch `/tmp/installer-curlfix.done` only when verified complete.
