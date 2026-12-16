# BRIEF — Fix installer gap G7: stop writing dead vars to .node-environ

Repo: TinywebRust. Work in worktree `~/tw-wt-installer-g7`, branch
`wt-installer-g7`, base `main` `02c1cff`. Source evidence:
`~/worker-logs/installer-phase2-audit-report.md` (Dec 16, 2026),
Brief G7, recommended option (i); style reference:
`briefs/BRIEF-installer-curl-gap.md`.

## ROUTES

ROUTES: none — install.sh is a shell installer, it adds/changes no server routes, no request/response fields, no record types (verified against ~/TinywebRust/rust/src/api.rs route table; this change removes two shell echo lines and touches no Rust).

## The gap (must fix)

`install.sh:351-355` (`write_environ`) writes `TINYWEB_HOUSEHOLD_NAME`
and `TINYWEB_FOUNDER_NAME` into the installed `.node-environ`, and
nothing anywhere in the repo reads them. Verified: single writer
(`install.sh:351-355`), zero readers — a repo-wide grep finds only
the two writer lines, and the binary's `TINYWEB_*` reads (env
parsing in `rust/src/`) include neither name.

The file therefore claims operator config that does nothing. The
founder name works today for a different reason: the installer
passes it directly via `tinyweb bootstrap-founder --name`
(`install.sh:490`, handled at `rust/src/lib.rs:1316` and
documented at `rust/src/lib.rs:501,963,991`) — that CLI arg is
the founder name's one real path, and it is unaffected by this
change. The household name is recorded nowhere the node uses.

## Fix requirements

1. Recommended option (i): `install.sh` stops writing both dead
   lines. Delete the two `write_environ` blocks that emit
   `TINYWEB_HOUSEHOLD_NAME` / `TINYWEB_FOUNDER_NAME`. Nothing
   else in `install.sh` changes: keep `--household` / `--founder`
   flags, the interactive prompts, the `household: ...` info log
   (stdout display, not a stored record), and the
   `bootstrap-founder --name` call exactly as they are.
2. Do NOT make the node read them (option (ii) is rejected: env
   config the binary ignores is worse than absent config, and
   inventing new env semantics expands the config surface for no
   product ask). No Rust changes at all.
3. Do NOT record the household name in a second place. If product
   later wants the household name persisted, that goes through
   `bootstrap-founder`/state, owned by the binary — a separate
   decision, not this fix.
4. Add a `scripts/test_install.sh` assertion on `.node-environ`
   contents: an install run with `--household` and `--founder`
   set must produce a `.node-environ` containing neither
   `TINYWEB_HOUSEHOLD_NAME` nor `TINYWEB_FOUNDER_NAME`, while
   still containing the live vars (`TINYWEB_API_PORT`,
   `TINYWEB_GOSSIP_PORT`). Follow the existing farm style.

## Hierarchy fit / state ownership

`install.sh` owns the environ file's contents, so removing lines
it alone writes is its own smallest correct fix — no other layer
is involved. The binary owns the meaning of any config it reads,
so the absence of readers is what makes the lines dead, and only
the binary could ever give such lines meaning (rejected above).
`start.sh` stays the only launch path and still sources
`.node-environ` unchanged; it never hand-rolls env passing.
One writer, one reader, no drift — the dead writer simply stops.

## Rejected shortcuts

- Leaving the dead lines "for future use" (drift between claimed
  and real config — the file would keep promising what the node
  never honors).
- A second household-name record in a second place (second writer
  for a record the binary's state/API domain already owns, e.g.
  the household-name validation at `rust/src/api.rs:15879`).
- Making the node read the vars with ad-hoc semantics to "use"
  them (invented config surface; silent fallback risk if one side
  drifts).
- Fitting the test to one setup (the assertion must run the real
  installer with names set, not grep a fixture).

## Proof (required before done)

- Run `bash scripts/test_install.sh` in the foreground; record
  exact pass/fail tallies (base suite is 41/41 per the phase-2
  audit; the new case raises the count).
- Show a before/after `.node-environ` from a real installer run
  with `--household`/`--founder` set: before contains both dead
  lines, after contains neither.

## Deliverables

- This brief, committed on `wt-installer-g7` before any code.
- The `install.sh` fix plus the extended installer tests,
  committed on the same branch. Do not merge.
- Report at `~/worker-logs/installer-g7-fix-report.md` (files
  changed, test counts, before/after environ contents);
  touch `/tmp/installer-g7-fix.done` only when verified complete.
