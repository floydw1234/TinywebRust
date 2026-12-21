# BRIEF — server-ci-red-on-main DIAGNOSIS (Wave 1, Dec 20, 2026)

Backlog: server-ci-red-on-main (p2). GitHub server-tests CI failed on main twice Dec 19 (c58647d 13:41 MST, 1b87942 14:27 MST) while local merge gates were green. Later main 09476c5 CI result was unknown as of Dec 19 16:01. Find why CI disagrees before trusting either. This is a DIAGNOSIS task — do NOT change product code in this branch.

## Hierarchy / ownership
CI is a reader/verifier of main, not an owner of code. The diagnosis must name which side is wrong (CI environment/workflow vs local gate vs a real test failure) with evidence from the actual workflow runs. If a workflow-file fix is clearly the root cause, describe it precisely in the report for a follow-up brief — do not silently fold code changes in.

## ROUTES
- None. No server route is touched. This task reads GitHub Actions run logs/annotations for the TinywebRust server-tests workflow only.

## Work
1. Use `gh` on spark (authenticated as floydw1234) to list server-tests runs for c58647d, 1b87942, 09476c5 and current main 654aae0; fetch failed-job logs/annotations.
2. Reproduce or refute locally: run the same test command the workflow runs, fresh, on current main; report exact counts.
3. Conclude: real failure / flake (name the test) / environment difference (name it) / since-fixed (name the fixing commit). Cite run IDs and log lines.
4. Write REPORT.md in the worktree root (also copy to ~/worker-logs/ci-red-report.md) + /tmp/cired.done only when the diagnosis is evidence-complete. If gh access fails, report that blocker exactly — do not guess.

## NO SHORTCUTS (verbatim in substance)
No shortcuts or weak shims — no special cases fitted to one setup, no cross-scope state borrowed because it is nearby, no second writer or second format for a record, no silent fallback masking a broken path, no copy-pasted rule where one owner belongs; if the only way to make it work is a shortcut, the model is wrong — fix the model (ownership, hierarchy, the shared gate) and say so in the report.
