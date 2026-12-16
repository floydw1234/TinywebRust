# BRIEF — Hood signals delivery: member-addressed `GET /lobby/signals` fetch

Repo: ~/TinywebRust (work in worktree `~/tw-wt-signalsfix`, branch
`wt-signalsfix`, from `main` bcedc41).
Task: fix a known delivery gap on the tinyweb server (`rust/`).
Source: `~/worker-logs/review-presencefix-packet.md` §4c.
Do NOT merge anything.

## The gap (§4c)

`GET /lobby/signals` on a hood dataset never returns accepted
type-178 signals. `handle_lobby_signals` (`rust/src/api.rs`,
~line 11973 in main bcedc41; line 11937 at this base) enumerates
`store.device_list(&requester)`, which reads the `devices` table.
Hood stores hold no device rows by design, so the loop never runs
on any hood dataset. Submission of 178 works; polling delivery
does not.

Required follow-up (packet §6): a member-addressed signal fetch
for hood datasets.

## ROUTES (copied from the box parser)

From `rust/src/lobby.rs`:

| Type/route | Parser rows |
|---|---|
| Type 177 presence | `lobby.rs:22 CONTENT_LOBBY_PRESENCE=177`; submit dispatch `api.rs:7583` |
| Type 178 signal | `lobby.rs:23 CONTENT_LOBBY_SIGNAL=178`; submit dispatch `api.rs:7608` |

From `rust/src/api.rs`:

| Route | Parser rows |
|---|---|
| `GET /lobby/presence` | Route enum `api.rs:947` (`LobbyPresence`); path map `api.rs:1103` (`"/lobby/presence" => Route::LobbyPresence`); dispatch `api.rs:3461-3464` (`"GET" => handle_lobby_presence`); handler `api.rs:11903` |
| `GET /lobby/signals` | Route enum `api.rs:949` (`LobbySignals`); path map `api.rs:1104` (`"/lobby/signals" => Route::LobbySignals`); dispatch `api.rs:3465-3468` (`"GET" => handle_lobby_signals`); handler `api.rs:11937` |

From `~/tinyweb-android-audit/ANDROID-ROUTE-AUDIT.md` rows 176-179
(## Lobby table):

| Route or type | iOS evidence | Android evidence | Box evidence | Verdict |
|---|---|---|---|---|
| Type 177 presence | Lobby.swift:187-208, LobbySession.swift:60-141 | Absent, group-call facade AppViewModel.kt:330 | lobby.rs:22, api.rs:6446 | KNOWN-GAP |
| GET /lobby/presence | Client.swift:1622-1655 | Absent | api.rs:956,8850 | KNOWN-GAP |
| Type 178 signal | Lobby.swift:210-235, LobbySession.swift:261 | Absent, uses call signals | lobby.rs:23, api.rs:6471 | KNOWN-GAP |
| GET /lobby/signals | Client.swift:1658-1665 | Absent | api.rs:957,8884 | KNOWN-GAP |

Audit line numbers have drifted (the file has grown since the
audit); symbols and route paths match exactly. This fix is
box-side only and touches no client, so no route changes verdict.

## Fix design constraint

Signals are addressed to member+device (`LobbySignalRecord`:
`to_member_pubkey` + `to_device_pubkey`, `rust/src/lobby.rs:49-59`;
stored likewise in `lobby_signals`, fetched per device by
`Store::lobby_signals_for_device`). On a hood dataset the member
set comes from the family roster replication — see how the
presencefix in `~/tw-wt-presencefix` resolved roster membership
(`hood_member_role` / `registered_or_hood_member` /
`device_trusted_for_member` in `rust/src/store.rs`: founder-signed
roster of an `active` member family). Do not copy its uncommitted
code blindly. Keep the fix minimal and consistent with the
existing gate patterns (`authenticate_enrolled` already admits
hood family members).

Scope rule: do NOT claim or change primary-dataset behavior
except where the same code path is shared and the fix is
identical there. The primary (home) path keeps enumerating the
requester's registered devices exactly as today; the
member-addressed fetch applies on neighborhood datasets only.

## Acceptance

- Submit a 178 on a hood store as/for a roster member, then poll
  `GET /lobby/signals` and assert delivery.
- A non-member still gets nothing/refusal.
- Primary-dataset behavior is unchanged.
- Full `cargo test` suite run with exact counts.
- Report to `~/worker-logs/hood-signals-report.md`; commit on
  `wt-signalsfix`; no merge, no push.
