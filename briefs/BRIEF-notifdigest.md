# Brief: notifications digest flush — SERVER slice (follow-up to notifications-coverage-and-controls, Dec 22, 2026)

Backlog: notifications-coverage-and-controls (p2). Design of record: notifications-design.md. Premise verified on this branch at `1f3c1c4` (see Evidence).

## Evidence the premise holds

- [rust/src/push.rs](/home/william/tw-wt-notifdigest/rust/src/push.rs:438) `notify_members`: `Decision::Digest` queues into the dataset's digest table via `Store::notification_digest_enqueue`, and the doc comment states plainly "no digest transport exists yet — queued, never faked as sent".
- [rust/src/push/tables.rs](/home/william/tw-wt-notifdigest/rust/src/push/tables.rs:117) `notification_digest_queue`: rows carry `member_pubkey`, `category`, `actor_pubkey`, `created_at`, `delivered`; `notification_digest_pending(member)` lists undelivered rows per member. No drain/mark-delivered and no all-pending listing exists yet.
- [rust/src/push.rs](/home/william/tw-wt-notifdigest/rust/src/push.rs:564) `WakeService`: the existing content-free wake transport. `Instant` wakes through `WakeService::spawn_wake_member` -> `wake_member` -> `WakeSender::send_wake` (hosted control plane `POST /v1/wake`, `{"kind":"call-wake"}` semantics, token prefixes only in logs). No second transport or credential exists, and none is added here.

If any of the above stops matching the code, stop and report instead of inventing work.

## Hierarchy / ownership

- Owner of the state touched: the Store's digest table (`notification_digest_queue`) in each dataset's own store. Its one writer is the one decision point, `notify_members` in [rust/src/push.rs](/home/william/tw-wt-notifdigest/rust/src/push.rs:445), via `Store::notification_digest_enqueue` in [rust/src/push/tables.rs](/home/william/tw-wt-notifdigest/rust/src/push/tables.rs:179). Per-dataset isolation stays as built: a neighborhood event queues in the neighborhood store, a family event in the family store; no cross-dataset borrowing.
- The sender is that same owner's drain: a periodic digest flush owned alongside `notify_members` in `push.rs`. It wakes a member through the existing `WakeService` content-free wake transport exactly like `Instant` does — no new transport, no new credentials, no second queue, no second writer or second format for a digest row.
- The periodic owner is the box's existing background-loop home in [rust/src/lib.rs](/home/william/tw-wt-notifdigest/rust/src/lib.rs:1945) `run()` (cleanup loop every 60s, box-to-box and per-dataset sync loops beside it, all sharing the `cleanup_running` shutdown flag). The digest flush loop is spawned there on that same flag; no second scheduler is invented. It snapshots every dataset the box currently serves (primary plus extras, including runtime-created datasets via the cloned `DatasetRouter`) on each tick, so a dataset created after startup is flushed by the same loop.
- `WakeService::wake_member` is the one wake path for both `Instant` and digest. It gains an outcome (whether at least one token wake was actually handed to the transport and accepted) so the drain can decide; its fire-and-forget caller `spawn_wake_member` ignores the outcome, unchanged in behaviour.

## ROUTES

ROUTES: none — this slice adds, removes, and changes no route, method, or request/response shape.

Evidence, enumerated from the parser (the task text named `rust/src/api.rs`; the single route parser actually lives in [rust/src/api/paths.rs](/home/william/tw-wt-notifdigest/rust/src/api/paths.rs:283) `route()`, with method dispatch in [rust/src/api.rs](/home/william/tw-wt-notifdigest/rust/src/api.rs:852)) — the complete push/wake surface:

- `"/push/register" => Route::PushRegister` ([rust/src/api/paths.rs](/home/william/tw-wt-notifdigest/rust/src/api/paths.rs:335)); dispatch `POST => handle_push_register` ([rust/src/api.rs](/home/william/tw-wt-notifdigest/rust/src/api.rs:852))
- `"/push/unregister" => Route::PushUnregister` ([rust/src/api/paths.rs](/home/william/tw-wt-notifdigest/rust/src/api/paths.rs:336)); dispatch `POST => handle_push_unregister` ([rust/src/api.rs](/home/william/tw-wt-notifdigest/rust/src/api.rs:856))
- `"/push/controls" => Route::PushControls` ([rust/src/api/paths.rs](/home/william/tw-wt-notifdigest/rust/src/api/paths.rs:337)); dispatch `GET => handle_push_controls_get`, `PUT => handle_push_controls_put` ([rust/src/api.rs](/home/william/tw-wt-notifdigest/rust/src/api.rs:860))

There is no wake route on the box: waking is outbound only, from `WakeService` to the hosted control plane (`DEFAULT_WAKE_URL = "https://tinyweb.win/v1/wake"`, [rust/src/push.rs](/home/william/tw-wt-notifdigest/rust/src/push.rs:31)). The digest flush is a background drain of an existing table; it needs no HTTP surface.

## Cadence

The design doc at the task-stated path `~/workspace/tinywebrust/notifications-design.md` does not exist on this box (that directory holds only `backlog.yaml` and `guest-visits-brief.md`); the copy of record found is `~/worker-logs/notifications-design.md`. It specifies no numeric digest interval — only "Digest means a few times a day at most, one combined notice, never a stream" (line 67). Per the task fallback for a silent design, the interval is 15 minutes, as a single named constant at the owner: `DIGEST_FLUSH_INTERVAL` in `push.rs`. The flush wakes a member only when that member has queued rows, once per member per flush, so an empty queue wakes nobody.

## Work

1. Store (push tables, the digest queue's owner): list all undelivered digest rows for a dataset (oldest first) and mark a given set of row ids delivered. Those are the only additions; the row format and the `delivered` flag are the existing single format. Marking delivered is the drain — no deletion, no second queue.
2. `WakeService::wake_member` returns whether a wake was actually handed to the transport (at least one `send_wake` accepted); no-token and all-failed wakes return false. Existing logging and dead-token pruning stay in that one function.
3. Digest flush in `push.rs`, alongside `notify_members`: per dataset, group the queued rows per member, wake each member once through `WakeService`, and drain only the rows included in a wake attempt that was actually handed to the transport. A failed or absent wake service leaves every row queued — never drain on failure, never fake a send. A member whose rows were included but whose wake failed keeps all of those rows for the next flush.
4. Periodic loop in `lib.rs run()`, beside the existing cleanup/sync loops on the same shutdown flag: every `DIGEST_FLUSH_INTERVAL`, snapshot all served datasets from the cloned router and flush each dataset using that dataset's own `ApiState::wake_service` (so a dataset with no wake service configured simply stays queued).
5. Tests: store-level listing/mark-delivered round-trip and per-dataset isolation; flush-level grouping (one wake per member, only that member's rows drained), success drains, failing sender drains nothing, no wake service drains nothing, no tokens drains nothing; the interval constant is 15 minutes.

## No shortcuts

No shortcuts or weak shims (William, Dec 16, 2026) — no special cases fitted to one setup, no cross-scope state borrowed because it is nearby, no second writer or second format for a record, no silent fallback masking a broken path, no copy-pasted rule where one owner belongs; if the only way to make it work is a shortcut, the model is wrong — fix the model (ownership, hierarchy, the shared gate) and say so in the report.

## Tests and report

Run `cargo test --lib` in the foreground with exact counts, plus any relay/bin suites the touched code is covered by. Write `~/worker-logs/notifdigest-report.md` and touch `/tmp/notifdigest.done` only when verified complete. No merges, no pushes.
