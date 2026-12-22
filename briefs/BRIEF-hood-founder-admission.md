# BRIEF — the missing founder-admission step in the neighborhood join flow

Backlog: `hood-founder-admission-missing-step` (p1). Branch: `wt-hoodadmission`
in each repo (TinywebRust, tinywebIosApp, tinyweb-android).

## The live failure (Dec 22, 2026, server main 1a23e85)

The lab founder's accept of invite 465d275c passed the household-name gate
and the certificate gate, then the founding (dev) box refused the forwarded
acceptance: 404 `{"error":"No pending admission for this household"}` —
"accept without prior admission". Nothing in the phone-initiated join flow
ever records the admission the founding box requires.

## Diagnosis — what the admission record is

The admission is a `pending` row in the neighborhood dataset's
`neighborhood_members` table (rust/src/neighborhood/tables.rs), carrying the
neighborhood founder's member-key signature over
`identity::neighborhood_admit_digest(neighborhood_founder,
household_founder, household_name, admitted_at)`. It is the
founder-approval half of the two-signature join protocol (cross-family
build plan P2: "the clan founder admits the household, the household's
founder accepts"; William, Dec 15, 2026: "founder invites, founder admits,
founder accepts"; Dec 18, 2026: only the neighborhood founder approves
joins). The household founder's accept (`POST /neighborhood/accept`) only
flips an existing pending admission to active, and roster sync re-verifies
the admit signature on ingest (rust/src/sync.rs, verify_neighborhood_admit)
— so the signature must be genuinely the neighborhood founder's. The record
is written by exactly one endpoint, `POST /neighborhood/admit`
(body-signed, no TWREQUEST), plus the founding self-admission pair when a
neighborhood is founded.

## Diagnosis — who was supposed to write it, and why nobody does

The Dec 13 founding-flow review already recorded it: "invite does not
hood-admit (separate admit step before inbox accept)". The step belongs to
the neighborhood founder's phone — the only holder of the founder's member
key. It was never wired into any flow:

- Neither app has a membership-admit call. iOS/Android contain only the
  founding self-admission signing (NeighborhoodFounding) and the unrelated
  guest-visit admission. `inviteFamilyToNeighborhood` ends at invite
  creation.
- The founding box cannot record it instead: a box holds only its node
  key, not the founder's member key. The only founder signature the box
  holds is the invite signature, which is over the remote-intro digest,
  not the admit digest — passing it off as an admit signature would fail
  verification at accept and at sync, and inventing a box-written
  admission would be a second, weaker proof format for the same record.
  That path is a shortcut and is forbidden by this brief.

So the founder's phone app is the rightful owner of the step. It could not
perform it at invite creation for one concrete reason: in the settled
box-URL-only invite flow (William, Dec 15, 2026 — the app sends a box URL
and nothing else) the phone knows neither the invited household's founder
pubkey nor its household name when it sends the invite. Both become known
on the founding side during that same request, but the second one is
thrown away:

- The founding box learns the invited founder pubkey in target validation
  (`founding_validate_box`) and already stores/returns it on the outgoing
  invite (`invited_household_founder_pubkey`).
- The invited box resolves the household name from its own household
  record at delivery insert (`founding_invite_create`, the Wave 4 fix)
  and returns the fully-named invite in the delivery 200 response
  (`handle_frontdoor_deliver` returns `founding_invite_json` after
  create) — but `handle_neighborhood_invite` discards that body
  (`Ok((200, _))`), so the outgoing invite row on the founding box keeps
  an empty `invited_household_name` and the app never learns the name.

The existing server test `nameless_phone_invite_resolves_to_own_household_and_accepts`
(api/tests.rs) proves the gap by hand: it performs the admit itself,
out of band, between the failed frontdoor accept (502) and the hood
accept. Production has no actor for that step. This brief wires it.

## The fix (at the owner, in hierarchy order)

### 1. Server — the founding box keeps the name it is handed

In `handle_neighborhood_invite` (rust/src/frontdoor/routes.rs): when
direct delivery returns 200, read `invited_household_name` from the
delivery response body; when it is a non-empty trimmed string, record it
on the outgoing invite row before the invite response is built, so the
response to the app names the household (founder pubkey + name). The
write goes through the frontdoor tables module next to
`founding_invite_mark_delivered` (extend that call or add its sibling in
the same module — the invite record keeps one writer). The idempotent
re-delivery response (existing-row JSON) is handled the same way, since
it is the same 200 body. No other behavior changes: no change to the
admit endpoint, no change to the accept gate, no new writer for
`neighborhood_members`.

Trust note: the name is the invited box's own statement of its household
name, carried over the delivery channel, and it is the same value the
invited founder will sign their accept over. If it were wrong, the
accept's match against the pending admission fails honestly. No extra
verification is added and none is removed.

### 2. Apps (iOS + Android, parity — iPhone is the reference)

In `inviteFamilyToNeighborhood` (iOS NeighborhoodModel.swift; Android
NeighborhoodController.kt): after invite creation succeeds, if the
returned invite names a household (`invited_household_founder_pubkey`
and `invited_household_name` both present and non-empty), the founder's
app completes the approval in the same action:

- sign `neighborhood_admit_digest` with the neighborhood founder
  identity (the digest and signing pattern already exist in both apps
  for the founding self-admission — reuse them; do not add a second
  digest or signing path);
- POST the admit body (`neighborhood_founder_pubkey`,
  `household_founder_pubkey`, `household_name`, `admitted_at`,
  `admit_signature`) to `/neighborhood/admit` on the neighborhood
  dataset (the hood client the invite flow already holds).

Rules for the step:

- If the invite names no household (direct delivery failed; words
  transport), no admission is attempted and the existing honest words
  UX stands unchanged.
- If the admission POST fails after the invite was sent, surface an
  honest error that says the invite was sent but the admission did
  not complete — never fold it into the success notice.
- Completion on load: when the founder's app loads the Front Door
  outgoing invites / neighborhood members and finds an outgoing
  delivered invite that names a household with no member row in the
  hood yet, it issues the same admission then (same owner, same step —
  this is the retry for a half-finished invite action, not a second
  mechanism). `neighborhood_member_admit` already refreshes a
  still-pending row, so re-issuing is safe.

### 3. What is NOT in this fix

- The admission check itself is untouched. An accept with no prior
  admission still 404s.
- Words-transport invites whose delivery failed still cannot be
  admitted until the founding side can name the household; that edge
  stays open on the backlog item and must be named in the worker's
  report, not silently absorbed.

## ROUTES (copied from rust/src/api/paths.rs)

- `POST /neighborhood/invite` — NeighborhoodInvite — neighborhood founder issues a founding invite (Front Door, primary).
- `POST /frontdoor/inbox/deliver` — FrontdoorDeliver — box-to-box invitation delivery.
- `POST /neighborhood/admit` — NeighborhoodAdmit — neighborhood founder admits a household.
- `POST /neighborhood/accept` — NeighborhoodAccept — household founder accepts admission.
- `POST /frontdoor/inbox/accept` — FrontdoorAccept — founder buy-in from the inbox.
- `GET /frontdoor/inbox` — Front Door inbox (the outgoing list the app reads).

Dataset addressing: hood routes are served under `/d/<neighborhood_dataset>/`.

## Proof required

Server (gate: `cargo test --manifest-path rust/Cargo.toml`):

- A NEW API-level test walking the phone-shaped flow end to end, in
  the exact order that failed live: founding box founds a hood;
  founder creates an invite via `POST /neighborhood/invite` with only
  a target box URL (nameless, app-shaped body) against a real second
  box served over localhost HTTP (TcpListener harness precedent in
  api/tests.rs and frontdoor tests); assert the invite response and
  the outgoing invite row now name the invited household (founder
  pubkey + household name); then the app-shaped admission (founder
  signs the admit digest, `POST /d/<hood>/neighborhood/admit`) → 200
  and a pending member row exists; then the invited founder's
  `POST /frontdoor/inbox/accept` on the invited box → 200 (not 502);
  the founding hood's member row is active and the boxes are paired
  for that neighborhood.
- The pre-existing no-admission refusal stays proven (accept without
  admission → 404 at the hood accept) and
  `nameless_phone_invite_resolves_to_own_household_and_accepts` stays
  green.
- Full suite green with exact counts reported.

iOS (gate: GitHub CI on the branch — no Mac simulator): FoundingTests
cover the new step — a household-naming invite reply produces exactly
one admit POST to the hood dataset's `/neighborhood/admit` with the
admit body fields above; a reply naming no household produces no admit
call (the existing URL-only assertion's premise, preserved).

Android (gate: `./gradlew testDebugUnitTest --console=plain -q`): the
mirror test for the same behavior.

## NO SHORTCUTS (standing rule)

No weakening, skipping, or auto-satisfying of the admission check; no
special case for the Dev/lab test pair; no second writer for the
admission record (the admit endpoint stays its only writer); no second
digest/signing path in the apps; no silent fallback — a failed
admission is a surfaced error. If the only way to make a step work is
a shortcut, stop and report instead.
