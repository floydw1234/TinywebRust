# Brief: notifications-coverage-and-controls — SERVER slice (Wave 6, Dec 22, 2026)

Backlog: notifications-coverage-and-controls (p2). Design of record: notifications-design.md (defaults approved by William Dec 17, 2026, plus the four Dec 21, 2026 additions — read it in full before coding; it lives in the project docs, ask for it in your report if you cannot find a copy in this repo).

This wave slice is the BOX side only: one notification decision point on the box, a per-user per-dataset control record, and the box actually sending pushes on non-call events. The app Settings (Utility Room) client that writes the controls is a later slice — do NOT build client UI in this branch. The control record's write/read shape you define here is the contract that client will use, so document it exactly in your report.

## ROUTES (verified against rust/src/api/paths.rs, Dec 22, 2026)

Existing push routes (the only push routes today):
- POST /push/register => Route::PushRegister (paths.rs:166-167, 333)
- POST /push/unregister => Route::PushUnregister (paths.rs:168-169, 334)

Any new route for reading/writing a user's notification controls MUST be added through the same single parser in rust/src/api/paths.rs (enum + match + method table), following the existing pattern exactly. No route may be served outside that parser. Event sources are existing record writes owned elsewhere (messages, announcements, frontdoor/neighborhood founding and knock routes at paths.rs:230-272, games, watch) — this brief adds NO new event routes and changes NO event record format.

## Hierarchy / ownership

- Owner of the state touched: the push module (rust/src/push.rs, rust/src/push/routes.rs, rust/src/push/tables.rs) already owns push registrations per device. It becomes the single owner of the notification decision: "should this event notify this user/device, and how (instant / digest / off)". Every non-call event that should notify goes through that one decision point — no per-feature ad-hoc push sends.
- The control record is per user, per dataset: a family dataset's controls and a neighborhood dataset's controls are separate records owned by that dataset's store, written by the user (later: their app's Settings) and read only by the push decision point. No cross-dataset borrowing: a neighborhood event is judged by the neighborhood record, a family event by the family record.
- Defaults come from notifications-design.md exactly: instant for calls, direct messages, Front Door join requests and neighborhood knocks (founder/super users), game invites and your-turn, announcements (family), watch-together invites; neighborhood scope defaults to the quieter tier (badge/digest) EXCEPT knocks, personally-aimed invites, messages to you, game invites to you, and moves in a game you are playing, which buzz instantly in any scope; digest/off for group chat plain messages (mentions instant), calendar (one reminder, none on add), photo wall (off), bulletin/street (digest). Pushes are content-free wake-ups by default; content preview is a per-family founder-controlled opt-in recorded in the control record. The kid (user) role gets the stricter default bundle; loosening it is a founder/super-user decision, enforced at the write of the record, not by convention. Location is never a notification category.
- Quiet hours hold everything except calls.

## Work

1. Control record: one record per (user, dataset) in the push tables, with per-category Instant/Digest/Off, per-person message mute, quiet hours, and the founder-controlled content-preview opt-in. Reading a missing record yields the decided defaults above (defaults live in ONE place in the push module).
2. Decision point: one function in the push module that, given (dataset, event category, target user/device, personal-involvement flag), returns instant / digest / off, applying role defaults, the control record, quiet hours, and the personal-involvement override. Unit-test the decision table against the design doc.
3. Sending: wire the decision point into the box's existing event paths for at least: direct messages, announcements, Front Door join requests, neighborhood knocks, game invites / your-turn, watch-together invites. Reuse the existing call wake/push transport — do not build a second sender. Digest categories are recorded for digest delivery; if no digest transport exists yet, queue them in the push tables and say so plainly in the report (do not fake a send).
4. Control read/write route(s) through paths.rs, authenticated as the record's own user (founder/super-user may write a kid's record per the design), with request-shape tests.

## Tests

- Full cargo test suite with exact counts, plus new tests: decision-table defaults (family vs neighborhood scope, kid bundle, personal-involvement override, quiet hours except calls), control record round-trip and per-dataset isolation, and at least one end-to-end event -> decision -> push-send per wired category using the existing test transport.

## No shortcuts

No shortcuts or weak shims — no special cases fitted to one setup, no cross-scope state borrowed because it is nearby, no second writer or second format for a record, no silent fallback masking a broken path, no copy-pasted rule where one owner belongs; if the only way to make it work is a shortcut, the model is wrong — fix the model (ownership, hierarchy, the shared gate) and say so in the report.

## Report

Write ~/worker-logs/notifserver-report.md: what was built, the exact control-record shape and routes added, which categories are wired vs queued-for-digest, test counts, and anything unproven. Touch /tmp/notifserver.done only when the work is complete and tests pass.
