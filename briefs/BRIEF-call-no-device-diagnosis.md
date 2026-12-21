# BRIEF — call-no-device-after-join DIAGNOSIS (Wave 2, read-only)

Backlog: `call-no-device-after-join` (p1). DIAGNOSIS ONLY — no code changes
in any repo. Worktree `~/tw-wt-nodevice`, branch `wt-nodevice` (server
repo) exists only to hold the committed diagnosis report.

## The live failure (Dec 16, 2026, dev family, observed)

After the Pixel joined the dev family successfully, voice and video calls
failed in BOTH directions (iPhone→Pixel and Pixel→iPhone). Each app claimed
the other member has no device and refused locally. The box, checked at the
time, had both users active, both devices on record, and both push tokens
registered. In a watched live test, four call attempts produced NOTHING in
the dev box log beyond the join finishing — each app refuses from local
data without asking the box.

## The question

For a member who joined AFTER the app last loaded its roster: where does
each app get the other member's device list when a call starts, why does
that list not contain the new member's device, and what would the fix be?

## Trace all three sides, with file:line evidence

1. iPhone (~/tinywebIosApp, main e4de04ca) — the reference app. Find the
   call-start path (Calls.swift, AppModel) and pin down: what collection
   the "has a device" decision reads, when that collection is loaded, and
   what (if anything) refreshes it when a new member/device appears.
2. Android (~/tinyweb-android, main 25b6b11) — the same trace
   (Calls.kt / CallsController.kt, PhoneModel roster handling,
   NodeClient roster calls).
3. The box (~/TinywebRust, main 7632b19) — what the box serves for
   roster/devices (api.rs roster + membership routes), and whether a
   just-joined member's device is in what the box serves immediately after
   the join completes. Also check the push-device resolution path
   (api.rs resolve_push_device, ~9325-9390): the route audit flags it
   UNVERIFIED for multi-device members.

## The answer the report must give

- The exact lookup each app performs at call start (file:line on both
  apps), what data it reads, and when that data was last refreshed in the
  fresh-join sequence.
- Which side is wrong: stale app-side roster (loaded once, never refreshed
  on join/roster change), a lookup keyed on the wrong thing (member vs
  device), the box not serving the new device yet, or a combination.
- Whether the fix is a one-line lookup fix or a real brief. If a real
  brief: its shape — which files, which side owns the fix, and how it fits
  the existing ownership (the box owns the roster record; the apps read
  it). If the honest answer for any sub-question is "cannot tell from the
  code — needs a live test", say exactly that and name the live test.

## ROUTES (copied from ~/workspace/tinywebrust/ANDROID-ROUTE-AUDIT.md)

| Route | iOS | Android | Box | Status |
|---|---|---|---|---|
| Type 168 signal | Calls.swift:34-127, Client.swift:1915-1916 | Calls.kt:102-168, AppViewModel.kt:1833 | calls.rs:40, api.rs:5715 | MATCH |
| GET /calls/signals | Client.swift:1960-1969 | NodeClient.kt:983-988 | api.rs:942,7564 | MATCH |
| POST /calls/stats | CallReliability.swift:295-340 with device key | CallReliability.kt:196-220 without device key | api.rs:944,9095 fallback | PARTIAL |
| Push multi-device resolution | — | — | api.rs:9325-9390 resolve_push_device — audit open question 5, UNVERIFIED | UNVERIFIED |

## Rules for this diagnosis

- READ-ONLY in the app and server repos: no code edits, no "while I'm here"
  fixes. A tempting one-line fix gets described in the report, not applied.
- NO SHORTCUTS applies to reasoning too: no guessed diagnosis. Every claim
  carries file:line evidence or is labelled unproven. William was promised
  a diagnostic answer, not a guess (Dec 16).
- Do not run any live test against floyd (prod) — do not touch floyd at
  all. Code reading only; dev/lab live checks are out of scope for this
  pass unless the code leaves a question only a log can answer, in which
  case name it in the report instead of running it.

## Deliverable

- `NODEVICE-DIAGNOSIS.md` committed on branch `wt-nodevice` in this
  worktree: the three traces, the verdict, and the fix shape.
- Short summary at `~/worker-logs/nodevice-report.md` pointing at the
  diagnosis file, with the verdict in its first lines.
- Touch `/tmp/nodevice.done` only when the diagnosis is complete and
  committed.
