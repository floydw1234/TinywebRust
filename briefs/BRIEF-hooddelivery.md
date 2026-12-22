# Brief: hood-invite-delivery-primary-inbox-multidataset (Wave 5, Dec 21, 2026)

Backlog: hood-invite-delivery-primary-inbox-multidataset. Neighborhood invite delivery lands in the box's PRIMARY frontdoor inbox when the invited family lives in a sub-dataset (e.g. lab box family lives in the "parents" dataset), so the founder cannot see or accept it there (root inbox read with that founder key returns 401, a different store). Live evidence Dec 21, 2026: invite 8f5c1bde381d687e5e804c4c4e6bea78 delivered into lab PRIMARY inbox while the parents founder inbox sat empty; the only bridge was the link+3-words redeem, which the sender never sees when delivery "succeeds".

## Routes (verified against rust/src/api/paths.rs lines 262-272, 381-386)

- POST /frontdoor/inbox/deliver => FrontdoorDeliver
- POST /frontdoor/inbox/redeem => FrontdoorRedeem
- GET /frontdoor/inbox => FrontdoorInbox
- POST /frontdoor/inbox/accept => FrontdoorAccept
- POST /frontdoor/inbox/decline => FrontdoorDecline
- POST /frontdoor/inbox/declined => FrontdoorDeclined

Delivery is issued at rust/src/frontdoor/routes.rs:411 (target_box_url + /frontdoor/inbox/deliver).

## Hierarchy / ownership

- Hierarchy on a box: `DatasetRouter` (rust/src/api/datasets.rs) serves the primary home dataset at root paths and every additional dataset under `/d/<name>/` — additional home datasets (non-neighborhood) each hold their own family, founder, and store; neighborhood datasets serve no Front Door at all (`frontdoor_refuse_neighborhood`). Addressed dispatch (`/d/<name>/frontdoor/...`) already reaches the right dataset's store; the root box-to-box delivery endpoint is the one entry point that cannot name a dataset, because dataset names are box-local and the sending box neither knows nor should know them.
- Owner of the state touched: the frontdoor invite store / delivery routing in rust/src/frontdoor/routes.rs is the owner. A `frontdoor_invites` row belongs to exactly one home dataset's store — the store of the family the invite names — and the sole writer of a new row stays `Store::founding_invite_create` (rust/src/frontdoor/tables.rs), which already resolves a nameless invited household from that store's own household record. No second writer, no second format, no cross-dataset copy: the fix chooses *which* owner's store the one writer writes to.
- The router owns the enumeration of datasets this box serves, so the frontdoor routing code asks the router for the box's home datasets (primary + non-neighborhood extras) and resolves the invite's home from the invite itself: the invited household founder pubkey when it names a family on this box, else a unique household-name match, else the box's sole founded home when there is only one. No match keeps today's addressed-store behaviour exactly (the accept path's founder/name gates still refuse mismatches honestly). This is a positive-identification rule, not a lab/"parents" special case: it works for any box whose family lives in any non-primary dataset, and single-dataset boxes (and dataset-addressed `/d/<name>/` delivery) behave exactly as today.
- Authenticated inbox routes (GET inbox, accept, decline, declined) stay dataset-addressed as every other family route is: a sub-dataset founder reads and answers through `/d/<their dataset>/frontdoor/...`, where that dataset's own auth/store apply. Delivery (and redeem, the other incoming-invite writer, through the same resolver) is routed at the root so box-to-box senders need no box-local dataset name.

## Fix

At the delivery/routing owner in rust/src/frontdoor/routes.rs: pass the `DatasetRouter` (already carried as `on_box` by `handle_box_request`) into `handle_frontdoor_deliver` and `handle_frontdoor_redeem`; resolve the target home dataset from the parsed, signature-verified invite before any store access, and run all invite-store reads/writes against that dataset's store. `DatasetRouter` exposes the home-dataset enumeration and whether the addressed state is its primary (explicit `/d/<name>/` addressing is never rerouted).

## Tests

- Delivery to a box whose family is in a sub-dataset lands in that family's inbox (store-level: absent from primary, present in the sub-dataset), is readable by that founder via the sub-dataset inbox (and not readable at root), and is acceptable by that founder (accept passes its gates; decline completes locally); redeem through the root lands in the same family's inbox through the same resolver.
- Primary-dataset delivery unchanged: an invite naming the primary founder lands in primary, readable/acceptable at root exactly as today.
- Full `cargo test --lib` suite with exact counts.

## No shortcuts

No shortcuts or weak shims — no special cases fitted to one setup, no cross-scope state borrowed because it is nearby, no second writer or second format for a record, no silent fallback masking a broken path, no copy-pasted rule where one owner belongs; if the only way to make it work is a shortcut, the model is wrong — fix the model (ownership, hierarchy, the shared gate) and say so in the report. Do NOT special-case the lab box or the "parents" name.
