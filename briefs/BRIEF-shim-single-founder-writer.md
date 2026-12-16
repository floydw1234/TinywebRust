# BRIEF — Shim single founder writer (shim-single-founder-writer)

Repo: worktree `~/tw-wt-singlefounder`, branch `wt-singlefounder`, from
`main` @ fa87a90.
Audit source: `~/workspace/tinywebrust/shim-audit-2026-12-15.md` was not
present when this brief was written (searched `~/workspace`,
`~/TinywebRust`, this worktree); scope below is from the task text and
code inspection.
Theme: one transactional `founder_setup` writer in `Store` for the HTTP,
CLI, and enroll paths. No merge in this slice.

## Hierarchy fit and ownership

- A **home (primary) dataset** `Store` owns the founding records:
  `users` (founder row: `role = 'founder'`, active), `devices` (first
  device, active, cert stored), `recovery_approvers` (optional backup
  card), and `enrollments` (audit row, `approver_kind = 'founder'`, no
  approver, empty signature). Neighborhood (hood) datasets never take
  these records (`POST /setup/founder` is refused there, CB-1).
- **HTTP path** (`POST /setup/founder`, `handle_setup_founder` in
  `api.rs`): owns wire parsing/validation only (JSON, hex keys, cert
  decode, label/key binding, cert verify → 400s; hood refusal → 409).
  The write already goes through `Store::founder_setup_from_request`,
  one transaction over all four records — but the empty-household guard
  (`user_count() > 0` → 409) is copy-pasted in the handler, outside the
  writer's transaction.
- **CLI path** (`tinyweb bootstrap-founder`,
  `bootstrap_founder_in_store` in `lib.rs`): owns key generation and
  the one-time secret printout only. Today it is a **second,
  non-transactional writer** of the same four records
  (`user_register_with_role` + `device_add` + `recovery_approver_add` +
  `enrollment_insert`, four separate commits), with its own copy of the
  empty-household guard. A crash mid-sequence leaves a partial founding
  a retry can never complete (`user_count > 0` refuses forever).
- **Enroll paths** (`/enroll/approve`, `/enroll/remote-redeem`, via
  `Store::pairing_complete_inner`): own pairing consumption
  (code/presence/invite) plus a non-founder member + device +
  enrollment audit, in one transaction. They must **never** create a
  founder: approve requires an existing enrolled admin approver (so the
  household is non-empty by construction), remote invites refuse the
  founder role at issue, and backup-approve only adds a device to an
  existing member. Today the Founder exclusion lives only in `api.rs`
  parsing (`parse_enroll_member_role` rejects `"founder"`,
  `enroll_role_byte` maps Founder → user byte); `pairing_complete_inner`
  itself accepts `EnrollMemberRole { role: Founder }` from any caller
  and would write a second founder with no recovery approver and no
  empty-household guard — a latent second writer.

## Model

- **Single owner:** `Store::founder_setup` (renamed from
  `founder_setup_from_request`; its only caller is updated) is the one
  writer of the four founding records. It owns, inside its transaction:
  the empty-household guard (typed `Error::FounderHouseholdNotEmpty`),
  cert↔member binding, cert verification, and the atomic commit.
  Handler/CLI pre-checks of `user_count` are deleted; callers map the
  typed error (HTTP → 409 with the existing message; CLI → existing
  refusal message). The non-transactional `enrollment_insert` founding
  path is removed with its last production caller.
- **HTTP and CLI call it.** CLI passes its self-issued cert (bytes +
  hash computed exactly as `device_add` does today); recovery pubkey is
  `Some` from CLI, optional from HTTP.
- **Enroll paths do not call it — by model, not by shortcut.** Making
  `/enroll/approve` or `/enroll/remote-redeem` call `founder_setup`
  would be a dead shim: both require a pre-existing enrolled approver /
  founder-issued invite, so the household is never empty there and the
  writer could only refuse. Instead the single-writer property is
  enforced at the shared gate: `pairing_complete_inner` refuses
  `role == Founder` (typed invalid argument, before any write, pairing
  left pending), so no enroll caller can become a second founder
  writer. This is the model fix the no-shortcuts rule calls for:
  ownership stays in `Store`, the gate is the writer's entry condition,
  not a per-path special case.

State touched: home-dataset `users`, `devices`, `recovery_approvers`,
`enrollments` only — same rows, same values as today; no schema change,
no new tables, no wire-format change (status codes/messages preserved).

## ROUTES

Parser rows copied verbatim from `route()` in
`rust/src/api.rs` in `~/TinywebRust` (identical in this worktree).
Rows whose handling changes in this slice:

```
"/enroll/approve" => Route::EnrollApprove,
"/enroll/remote-redeem" => Route::EnrollRemoteRedeem,
"/setup/founder" => Route::SetupFounder,
```

Unchanged neighbors (same parser; no code change — listed so the slice
boundary is explicit):

```
"/enroll/begin" => Route::EnrollBegin,
"/enroll/backup-approve" => Route::EnrollBackupApprove,
"/enroll/remote-invite" => Route::EnrollRemoteInvite,
"/setup/status" => Route::SetupStatus,
```

The CLI path (`tinyweb bootstrap-founder`) has no `route()` row; it
changes from four separate writes to the one `Store::founder_setup`
call above.

## Verify

`cd rust && cargo test --lib` foreground, exact pass counts in report.
New Store tests: non-empty-household refusal writes nothing;
recovery-insert conflict rolls back all four records; cert-for-another-
member refused; `pairing_complete` with Founder role refused with
pairing left pending.
