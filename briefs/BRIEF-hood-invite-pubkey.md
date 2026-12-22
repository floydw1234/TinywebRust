# BRIEF — the invited founder pubkey reaches the founding box through the delivery response (hood-founder-admission-missing-step)

Date: Dec 22, 2026. Repo: TinywebRust (server only). Branch: wt-hoodpubkey.
Backlog: hood-founder-admission-missing-step (the sole remaining blocker for the Dev↔Lab join).

## Live evidence (verified from stored rows + logs, Dec 22, 2026)

William's fresh invite `04f34c0d00aae9f7aa4824795bb5f13e` (sent 12:31:30 MST from iOS
main b6ba1003 against server main fe3cb60) recorded `invited_household_name` "Lab" on
the dev box's outgoing row — the delivery-time name recording works live. But
`invited_household_founder_pubkey` on that row is NULL, the lab inbox copy also stores
it null, and the phone's admission step needs BOTH fields from the outgoing row (it
signs the admit digest over the invited founder pubkey), so no admission was
attempted: the dev hood dataset still holds only the Dev founding row, and the dev
log has zero admit lines.

## Why the pubkey never arrives — two sources checked against the code

1. **Target validation (founding side, `frontdoor/routes.rs` `handle_neighborhood_invite`
   + `founding_validate_box`)**: before insert, the founding box fetches the target's
   `GET /datasets` and fills `invited_household_founder_pubkey` from `rows.first()`'s
   `founder_pubkey`. But `handle_datasets` (`api/datasets.rs`) emits the PRIMARY
   dataset first, then the extras — the first row is the primary dataset's founder,
   which is the invited household's founder ONLY when the invited home happens to be
   the primary dataset. On the live lab box the invited home (`parents`) is not the
   primary, the first row carries no founder pubkey for it, and validation yields
   None → the outgoing row is NULL. Validation is therefore NOT the owner of this
   fact: it guesses at another scope's state (whatever dataset is listed first)
   instead of learning the invited household's founder from the invited household.
   It also poisons the correct path: a validation guess travels in the delivery
   payload, and the invited box's insert-time resolution (below) fills only when
   absent — a wrong-scope guess would stick.
2. **Delivery (invited side)**: the invited box IS the authority for its household's
   founder pubkey, resolved in the same act as the household name. `handle_frontdoor_deliver`
   routes the invite to the resolved home dataset (`frontdoor_home_state` → the target
   store), and `founding_invite_create` (`frontdoor/tables.rs`) already fills
   `invited_household_name` from that store's own record (`household_name()`) in its
   incoming branch. The same store yields its household founder through the existing
   accessor `member_role_founders_pubkey()` — the very source `dataset_founder_pubkey`
   (`api/datasets.rs`) uses for a home dataset's `GET /datasets` entry. The delivery
   200 response is `founding_invite_json(&invite)`, which ALREADY carries
   `invited_household_founder_pubkey` — today it just echoes the sender's null,
   because create never fills the pubkey the way it fills the name.

## The fix (one owner, one writer, no new state, no format change)

- **Invited side**: in `founding_invite_create`'s incoming branch, alongside the
  existing name resolution, fill `invited_household_founder_pubkey` from the target
  store's own record (`member_role_founders_pubkey()`) when the delivered payload
  carries none. Same place, same pattern, same store as the name. The delivery 200
  response (fresh insert AND the idempotent re-delivery branch, which returns the
  stored row) then hands the pubkey back with no response-format change.
- **Founding side**: at the single delivery-200 handling site in
  `handle_neighborhood_invite` (`frontdoor/routes.rs`, where the name is read out of
  the response today), also read `invited_household_founder_pubkey` out of the same
  response and record BOTH fields on the outgoing row through the one writer in
  `frontdoor/tables.rs` (extend `founding_invite_record_household_name` so one call
  records both fields the delivery response hands back; the invite record keeps this
  one writer module). The in-memory invite and the invite response to the phone then
  carry both fields, exactly as the name flows today.
- **Validation stops sourcing the field**: `founding_validate_box` keeps its real
  jobs — proving the target is a tinyweb box and learning the TLS pin for
  non-public-name routes — and `handle_neighborhood_invite` no longer fills
  `invited_household_founder_pubkey` from the `/datasets` first row. A value the
  inviting client itself supplies in the invite body (the documented optional field)
  is untouched; only the box's wrong-scope guess goes. Check the remaining readers
  of the field (`frontdoor_home_state` routing hint, the accept/decline paths) and
  confirm each behaves correctly when the sender supplies no pubkey — that is the
  live behavior today (the lab invite routed by name to the right inbox), so this
  makes every box take the proven path.

## Hierarchy fit / ownership

- The invited household's name and founder pubkey are facts OF the invited household;
  their owner is the invited box's home store. They are resolved once, at delivery
  insert, in the module that already resolves the name (`frontdoor/tables.rs`).
- The outgoing invite row on the founding box is a record OF what the delivery
  exchange handed back; its one writer module stays `frontdoor/tables.rs`, written
  from the one call site that handles the delivery response.
- No new state owner, no second writer or second format for the invite record, no
  new endpoint, no response-format change (the field already exists in
  `founding_invite_json`). The admission gate itself is untouched.

## Apps: no changes expected — verify, don't assume

iOS (`~/tinywebIosApp`: `NeighborhoodModel.swift`, `NeighborhoodFounding.swift`) and
Android (`~/tinyweb-android`: `NeighborhoodController.kt`) already read BOTH fields
off the outgoing invite and sign the admit digest when both are present — that is
exactly why the live flow stopped (name present, pubkey absent). This brief changes
no app code. The review packet must confirm this from the app sources and say so
explicitly; if either app actually needs a change, that is a blocker for a follow-up
slice, NOT scope to absorb here.

## Required test rework (the point of the exercise)

The existing end-to-end test `phone_invite_names_household_admits_and_accepts_end_to_end`
(`rust/src/api/tests.rs`) PASSED on main fe3cb60 while the live flow failed: its
invited box has the invited home AS its sole primary dataset — the one shape where
validation's first-row guess coincides with the invited household's founder, a path
the live flow does not have.

Rework the test so it can only pass through the real flow:

- The invited box's PRIMARY dataset is not the invited home (an unfounded primary,
  mirroring the live lab box, where validation's first-row read yields no pubkey),
  and the invited home is a founded home dataset on the same box, reached through
  the real `frontdoor_home_state` delivery resolution.
- The founding side learns the household name AND founder pubkey ONLY through the
  delivery exchange between the two served box instances: no seeding the outgoing
  row's fields, no reading the invited founder key from the test's own variables
  to fill anything on the founding side, no calling validation shortcuts. (The
  test of course knows hb's key to sign the admit/accept — what it must not do is
  use that knowledge to STOCK the founding box's records; the admit step must take
  the pubkey from the outgoing invite row / invite response, the way the phone does.)
- Then walk the full chain as today: invite → invite reply and stored outgoing row
  carry BOTH the name and the invited founder's pubkey → hood accept without
  admission still 404s → founder-signed admit (digest over the pubkey learned from
  the row) → frontdoor inbox accept → member row active + boxes paired.
- RED FIRST: run the reworked test against the UNMODIFIED code and record the
  failure output in the coder report (expected: the outgoing row's pubkey stays
  null and the chain stops there). Only then implement the fix and show it green.

## ROUTES (copied from the box parser, rust/src/api/paths.rs)

- `POST /neighborhood/invite` => Route::NeighborhoodInvite — "neighborhood founder issues a founding invite (Front Door, primary)" (paths.rs route table; handler `handle_neighborhood_invite`, frontdoor/routes.rs)
- `POST /frontdoor/inbox/deliver` => Route::FrontdoorDeliver — "box-to-box invitation delivery" (handler `handle_frontdoor_deliver`, frontdoor/routes.rs)
- `POST /neighborhood/admit` => Route::NeighborhoodAdmit — "neighborhood founder admits a household" (walked by the test; unchanged)
- `POST /frontdoor/inbox/accept` => Route::FrontdoorAccept — "founder buy-in from the inbox" (walked by the test; unchanged)
- `GET /datasets` — node-level listing (api/datasets.rs handle_dispatch / handle_datasets; read by target validation; the fix removes validation's founder-pubkey read of its first row)

## Gate

`cargo test --manifest-path rust/Cargo.toml` fully green, including the reworked
end-to-end test. Coder report at ~/worker-logs/hoodpubkey-report.md with the red
output, the green output, and the gate counts; /tmp/hoodpubkey.done marker when
verified complete.

## Out of scope / unchanged

- Words-transport invites (no delivery response) still record neither field — the
  previously recorded open edge on the backlog item; not absorbed here.
- No merge, no redeploy (Muse merges from the review packet). No floyd. No app repos.
