# REPORT — Neighborhood founding flow (`wt-founding`)

## What was built

End-to-end **neighborhood founding** on the tinyweb Rust server, following P2/P3 neighborhood join + roster replication:

- **Create** — neighborhood founder signs clan-config on the hood dataset (`POST /d/<hood>/neighborhood/found`).
- **Invite** — neighborhood founder issues a **remote-intro-shaped** founding invite by **target box URL** (`POST /neighborhood/invite` on primary); optional direct delivery to the invited founder’s **Front Door inbox**.
- **Buy-in** — invited household founder lists/decides in **`GET /frontdoor/inbox`**; **accept** forwards P2/P3 `neighborhood/accept` to the founding hood; **decline** burns the invite and scrubs pending hood admission.
- **Membership** — founder **remove** / household **withdraw** with signed tombstones; roster sync carries `clan_config`, members, and removal state.
- **Replication stop** — founder **remove** drops the removed box’s hood mesh peers (both on the founding box via `peer_node_pubkey` and on the removed box when roster shows `removed` for the local home founder). **Withdraw** does not unpair (rejoin stays possible).
- **Bench** — `scripts/labproof_founding.py` + `scripts/run_founding_scratch.sh` (isolated netns two-box proof; this worktree has no `webui/`).

Badger MCP was not available in this environment; impact analysis used code search and `cargo test` instead.

## Inherited uncommitted work

| Area | Disposition |
|------|-------------|
| `identity.rs` digests (`TWCLANFOUND`, remove/withdraw/decline) | **Kept** |
| `store.rs` clan config, `frontdoor_invites`, neighborhood members + merge | **Kept**; **fixed** accept clears `removed_at`; added `neighborhood_drop_mesh_peers` |
| `sync.rs` roster `clan_config` + member parse/merge | **Kept**; **fixed** clan merge when local JSON invalid/stale; **fixed** removal stops replication for local household |
| `api.rs` founding + Front Door routes | **Kept**; **fixed** unpair on remove only (not withdraw) |
| `labproof_founding.py` | **Kept**; **fixed** pair-before-found order, host parsing |
| `run_founding_scratch.sh` | **Added** (scratch driver) |
| `lib.rs` sync interval | **Fixed** — honor `TINYWEB_SYNC_INTERVAL_SECONDS` ≥ **5** (was effectively 300s minimum 30) |
| Duplicate `#[test]` on founding flow | **Fixed** (removed duplicate) |

Nothing was discarded as unsalvageable.

## Design choices (vs P2/P3)

- **Join path unchanged**: admit + accept signatures on the **hood dataset**; Front Door accept is a primary-box UX wrapper that POSTs to `{founding_box_url}/d/{dataset}/neighborhood/accept`.
- **Clan-config authority**: first verified `TWCLANFOUND` on a hood store wins; roster merge refuses a different neighborhood founder.
- **Member rows**: same `neighborhood_members` table as P2; sync verifies admit/accept/remove/withdraw signatures before merge.
- **Invites**: reuse **remote intro v2** signing (`TWREMOTEINVITE2`, words + verifier); founding invites add neighborhood metadata and Front Door durability (`frontdoor_invites`).
- **Transport**: `POST /neighborhood/invite` sets `transport` to `direct` when `POST /frontdoor/inbox/deliver` to `target_box_url` succeeds; otherwise `words` (link + three words — same machinery as remote intro; redeem via `POST /frontdoor/inbox/redeem`).

## ROUTES (exact contract)

Paths below are shown for hood dataset `hood`. Primary-only routes have no `/d/...` prefix.

### Hood dataset (neighborhood)

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| `POST` | `/d/hood/neighborhood/found` | TWREQUEST enrolled founder | Found clan; create founding member active |
| `GET` | `/d/hood/neighborhood/clan` | TWREQUEST enrolled | Clan-config + all member rows |
| `GET` | `/d/hood/neighborhood/members` | TWREQUEST enrolled | Member list |
| `POST` | `/d/hood/neighborhood/admit` | Self-verifying signatures | Founder admits household (`pending`) |
| `POST` | `/d/hood/neighborhood/accept` | Self-verifying signatures | Household founder accepts (`active`) |
| `POST` | `/d/hood/neighborhood/remove` | Self-verifying signatures | Founder removes household (`removed`) |
| `POST` | `/d/hood/neighborhood/withdraw` | Self-verifying signatures | Household withdraws (`withdrawn`) |
| `POST` | `/d/hood/neighborhood/decline` | Self-verifying signatures | Delete pending row after decline |

#### `POST /d/hood/neighborhood/found`

JSON body (hex pubkeys/signatures unless noted):

- `neighborhood_name` (string)
- `household_id` (string) — must equal founding household id (founder pubkey hex per brief)
- `founding_household_name` (string)
- `founded_at` (u64)
- `signature` — **neighborhood founder** over `TWCLANFOUND` digest
- `admit_signature` — founder over `TWNBHADMIT` (founder admits self)
- `accept_signature` — founder over `TWNBHACCEPT` (founder accepts self)

**`TWCLANFOUND` digest:** `SHA256("TWCLANFOUND\0" ‖ neighborhood_founder(32) ‖ SHA256(household_id) ‖ SHA256(neighborhood_name) ‖ founded_at_le64)`

Response includes `clan_config` object:

- `neighborhood_name`, `neighborhood_founder_pubkey`, `household_id`, `founding_household_name`, `founded_at`, `signature` (hex, 64-byte ed25519)

Persisted under hood `household_config` key `clan_config` and replicated in `GET /sync/roster` field `clan_config`.

#### Member row (admit / accept / roster / API)

`neighborhood_members` / API / roster `neighborhood_members[]`:

- `household_founder_pubkey` (hex)
- `household_name` (string)
- `neighborhood_founder_pubkey` (hex)
- `status`: `pending` | `active` | `removed` | `withdrawn`
- `admitted_at` (u64)
- `admit_signature` (hex) — `TWNBHADMIT`: `SHA256("TWNBHADMIT\0" ‖ nf(32) ‖ hf(32) ‖ admitted_at_le64 ‖ SHA256(household_name))`, signed by **neighborhood founder**
- `accepted_at` (u64, optional until active)
- `accept_signature` (hex) — `TWNBHACCEPT`: `SHA256("TWNBHACCEPT\0" ‖ nf(32) ‖ hf(32) ‖ accepted_at_le64 ‖ SHA256(household_name))`, signed by **household founder**
- `removed_at` (u64, optional)
- `removed_signature` (hex) — for `removed`: `TWNBHREMOVE` digest signed by **neighborhood founder**; for `withdrawn`: `TWNBHWITHDR` signed by **household founder**

#### `POST /d/hood/neighborhood/remove`

- `neighborhood_founder_pubkey`, `household_founder_pubkey`, `removed_at`, `signature` (`TWNBHREMOVE`)
- Optional `peer_node_pubkey` (hex) — removed household’s **node** key; founding hood drops pairing trust + gossip peer (stops pushing to that box)

#### `POST /d/hood/neighborhood/withdraw`

- Same shape as remove; `signature` is **`TWNBHWITHDR`** (household founder). Optional `peer_node_pubkey` is ignored (no unpair on withdraw).

#### `POST /d/hood/neighborhood/decline`

- `invite_id`, `neighborhood_founder_pubkey`, `household_founder_pubkey`, `declined_at`, `signature` (`TWNBHDECLIN`)

### Primary (Front Door)

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| `POST` | `/neighborhood/invite` | TWREQUEST neighborhood founder | Issue founding invite |
| `GET` | `/frontdoor/inbox` | TWREQUEST **family founder** | Incoming + outgoing invites |
| `POST` | `/frontdoor/inbox/deliver` | Unauthenticated — payload is self-verifying (sealed invite; acceptance still requires the invited founder + admit step) | Deliver invite payload to target box |
| `POST` | `/frontdoor/inbox/redeem` | TWREQUEST founder | Words fallback → inbox |
| `POST` | `/frontdoor/inbox/accept` | TWREQUEST invited founder | Buy-in → forward hood accept |
| `POST` | `/frontdoor/inbox/decline` | TWREQUEST invited founder | Decline + hood cleanup |
| `POST` | `/frontdoor/inbox/declined` | Founding box callback | Mark outgoing declined |

#### `POST /neighborhood/invite` (founding invite record)

Body fields include:

- `invite_id` (16-byte hex), `neighborhood_name`, `neighborhood_dataset`, `neighborhood_founder_pubkey`, `neighborhood_household_id`
- `founding_box_url`, `target_box_url`, `invited_household_founder_pubkey`, `invited_household_name`
- `member_families` (array of `{household_founder_pubkey, household_name}`)
- `expires_at`, `verifier_hash`, `sealed_payload`, `signature` (**remote intro v2** over `TWREMOTEINVITE2` with neighborhood founder as sponsor)

Response adds `transport` (`direct` | `words`), `delivered` (bool), `direction` (`outgoing` on issuer).

#### `GET /frontdoor/inbox`

- `incoming[]` / `outgoing[]` — durable `frontdoor_invites` rows (founders only; others **401**).

### Roster replication (unchanged wire, extended body)

`GET /d/hood/sync/roster` snapshot adds:

- `clan_config` — JSON object or null
- `neighborhood_members` — array as above

Merge rules: verify all signatures; tombstone wins by timestamp; active resurrects after withdraw/remove when newer admit/accept timestamps beat `removed_at`.

## Tests

```
cargo test (lib):   535 passed, 0 failed, 2 ignored
cargo test (relay): 9 passed
```

In-process API test: `founding_flow_found_invite_inbox_decline_burn_remove_withdraw` in `api.rs`.

## Two-box live proof

Command (from worktree):

```bash
scripts/run_founding_scratch.sh
```

Environment: isolated netns `twfounda` / `twfoundb`, `TINYWEB_DATASETS=hood`, `TINYWEB_NEIGHBORHOOD_DATASETS=hood`, `TINYWEB_FULL_DATASETS=hood`, `TINYWEB_SYNC_INTERVAL_SECONDS=5`.

**Result:**

```
FOUNDING LIVE: 35/35 passed
```

(Full step log captured in `/tmp/founding-proof-final.log` on the proving host.)

## Risks / not proven

- **Words-only transport** for founding invites is implemented via redeem path but the live proof uses **direct** delivery only.
- **Re-pair after founder remove** — removed box drops hood peers; re-admit would require pairing again (not exercised after remove in the proof).
- **Multi-hood / multi-clan** on one box — one verified clan founder per hood store; conflicting founders are refused.
- **Phone UI** — contract only; no `webui/` in this worktree.