# BRIEF — hood pair-bootstrap hole (Dec 16, 2026)

Base: TinywebRust main `76412dd` · Branch: `wt-hoodpairboot` · Proof:
`~/worker-logs/hoodpresence-proof2-report.md` (read in full; verdict STOPPED
live, lobby gate unit-proven only).

## Hole

On fresh box B, `POST /d/hood/sync/pair/approve` has no authorized approver.
`handle_sync_pair_approve` (`rust/src/api.rs`) calls `authenticate_enrolled`
first; step 6 of request auth on a hood dataset requires
`Store::hood_family_member_authorized(pubkey)`, unless the route is
`NeighborhoodFound`/`NeighborhoodAccept`. On B there is no clan config, no
member row, no family roster, so FA (founder on A) and FB (B's primary-data
founder, not yet replicated into B's hood store) both get
`401 {"error":"User not registered"}`. The parent check
(`hood_member_role == Founder` on hood) is never reached on B. Roster/clan
replication A→B therefore never starts (B node-auth: `node key is not
trusted`). CB-1 (`0517df5`) retired the seeded hood-founder path that Dec 15
used; nothing replaced it as the pairing bootstrap. Chicken-and-egg at the
shared gate: B cannot approve the peer it needs to receive the membership
that would authorize the approver.

Forbidden fixes (no-shortcuts rule, William Dec 16, 2026): re-seeding hood
users / restoring a parallel founder path; founding a second local clan on B
instead of replication; borrowing primary-dataset pair trust into hood;
writing B's store directly. No new parallel auth path, no second writer or
second format for a record, no silent fallback masking a broken path.

## ROUTES (copied from the box parser, `rust/src/api.rs`, `76412dd`)

Route enum doc rows:

```rust
    /// `GET /lobby/presence` — who is in a voice lobby room.
    LobbyPresence,
    /// `GET /lobby/signals` — pending lobby mesh signals.
    LobbySignals,
    /// `POST /sync/pair/request` — a new box introduces itself.
    SyncPairRequest,
    /// `GET /sync/pair/pending` — pending box-pair requests.
    SyncPairPending,
    /// `POST /sync/pair/approve` — parent approves a box pair.
    SyncPairApprove,
    /// `POST /sync/pair/deny` — parent denies a box pair.
    SyncPairDeny,
    /// `GET /sync/pair/status` — requesting box polls approval.
    SyncPairStatus,
    /// `POST /neighborhood/admit` — neighborhood founder admits a household.
    NeighborhoodAdmit,
    /// `POST /neighborhood/accept` — household founder accepts admission.
    NeighborhoodAccept,
    /// `POST /neighborhood/found` — neighborhood founder founds the clan.
    NeighborhoodFound,
```

`route()` path matches:

```rust
        "/lobby/presence" => Route::LobbyPresence,
        "/lobby/signals" => Route::LobbySignals,
        "/sync/pair/request" => Route::SyncPairRequest,
        "/sync/pair/pending" => Route::SyncPairPending,
        "/sync/pair/approve" => Route::SyncPairApprove,
        "/sync/pair/deny" => Route::SyncPairDeny,
        "/sync/pair/status" => Route::SyncPairStatus,
        "/neighborhood/admit" => Route::NeighborhoodAdmit,
        "/neighborhood/accept" => Route::NeighborhoodAccept,
        "/neighborhood/found" => Route::NeighborhoodFound,
```

Method table:

```rust
        "/games" | "/game-chat" | "/photo-comments" | "/photo-posts" | "/events/rsvps" | "/lobby/presence"
        | "/lobby/signals" | "/announcements" | "/chores" => {
            "GET, OPTIONS"
        }
        "/sync/pair/request" | "/sync/pair/approve" | "/sync/pair/deny" => "POST, OPTIONS",
        "/sync/pair/pending" | "/sync/pair/status" => "GET, OPTIONS",
        "/neighborhood/admit" | "/neighborhood/accept" => "POST, OPTIONS",
        "/neighborhood/found" | "/neighborhood/remove" | "/neighborhood/withdraw"
        | "/neighborhood/decline" | "/neighborhood/invite" | "/neighborhood/roster" => "POST, OPTIONS",
```

Dispatch (`handle_request` match arms):

```rust
        Route::SyncPairRequest => match request.method.as_str() {
            "POST" => handle_sync_pair_request(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::SyncPairApprove => match request.method.as_str() {
            "POST" => handle_sync_pair_approve(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodAdmit => match request.method.as_str() {
            "POST" => handle_neighborhood_admit(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodAccept => match request.method.as_str() {
            "POST" => handle_neighborhood_accept(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        Route::NeighborhoodFound => match request.method.as_str() {
            "POST" => handle_neighborhood_found(state, request),
            _ => Response::json_error(405, "Method Not Allowed"),
        },
        // LobbyPresence GET -> handle_lobby_presence; LobbySignals GET -> handle_lobby_signals
        // (both via authenticate_enrolled; see handlers in rust/src/api.rs).
```

Shared gate step 6 (`validate_request_auth_at_for_dataset`), the only
step-6 bootstrap exemptions today:

```rust
    let bootstrap_route = matches!(
        route(&request.path),
        Route::NeighborhoodFound | Route::NeighborhoodAccept
    );
```

## Hierarchy fit (owners, as at `76412dd`)

- Pair-trust owner: per-dataset pair table, written only by
  `handle_sync_pair_approve` → `Store::box_pair_approve` (and deny by
  `handle_sync_pair_deny`). Sync node-auth reads the same dataset store
  (`node_trust_is_pairing_trusted`). No other writer; no cross-dataset read.
- Hood membership owner (one): `Store::hood_member_role` /
  `Store::hood_family_member_authorized` (`rust/src/store.rs`), including
  `hood_replicated_household_founder_authorized` (founder-signed roster
  self-attests its own household founder) and
  `hood_neighborhood_founder_pubkey` (clan config / active member rows).
  Hood `users` rows are never consulted (CB-1).
- Founding owner: `handle_neighborhood_found` / `handle_neighborhood_accept`
  with signed authorization, exempt from step 6 by explicit bootstrap rule;
  empty-hood founding principal already resolved via
  `founding_founder_authorized` (hood founder, else box-local home founder
  through `state.hood_homes` / `HoodHomeStores`, else handler signed proofs).
- Shared gate: `validate_request_auth_at_for_dataset` step 6 →
  `authenticate` → `authenticate_enrolled` (`dataset_is_enrolled`).

## Candidates to verify in code before any implementation

1. B's own primary-enrolled founder through the hood-homes carry the server
   already maintains (`HoodHomeStores::register` wiring in `rust/src/lib.rs`
   / `DatasetRouter::effective_hood_homes`; home-store check
   `Store::member_role_is_founder`). Must verify the carry actually resolves
   a founder created after boot on a fresh box; a snapshot that is empty
   until restart does not count as an existing principal.
2. A neighborhood-founder-countersigned pairing credential presented to B and
   verified by the hood resolver (search `rust/src/identity.rs` digests and
   hood resolver for any existing pairing credential type).

Implement ONLY a bootstrap using a principal and owner that already exist,
at the same shared gate, analogous to the Found/Accept step-6 exemptions.
If neither candidate exists without a shortcut, STOP: no code change; report
the design decision needed, exact options, and their owners.

## Acceptance (handler tests + fresh run)

(a) Legitimate bootstrap approver can approve pairing on an empty hood
store. (b) A stranger still gets 401. (c) After pairing, the Dec 15 two-box
replicated-founder sequence proceeds past pair-approve in-process (pair
approved on B, clan/member/roster replication lands on B, replicated founder
authorizes on B's hood store). Fresh `cargo test --lib` foreground with
exact counts. Report: `~/worker-logs/hoodpairboot-report.md`; done file
`/tmp/hoodpairboot.done` only when verified complete. No merges/pushes;
scratch nodes only on ports >18000; never touch floyd/prod.
