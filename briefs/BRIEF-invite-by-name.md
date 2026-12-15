# BRIEF — Invite by family name (server half)

Repo: ~/TinywebRust (work in worktree wt-invitebyname from main).
Task: INVITE-BY-FAMILY-NAME, server half of the founding next build.

Note on sources: the task named `~/workspace/tinywebrust/founding-next-build.md`
and `~/workspace/tinywebrust/self-hosting-principle.md`. Neither file exists on
this machine (checked 2026-12-15; there is no `~/workspace` directory). This
brief is therefore written from the task text itself plus the current code in
`rust/src/api.rs`. If the named files appear later and disagree, this brief
must be updated before the phone slices are written from it.

## Principle (from the task text — do not relitigate)

1. Works for ALL URLs, not just tinyweb.win. No directory host, directory
   path, or box URL is ever hardcoded. The directory is whatever the
   operator of the inviting box configured.
2. A family (household) name is unique WITHIN A DIRECTORY: the operator's
   own directory — a self-hoster's own domain/directory, or William's
   hosted registry on the paid tier. The same name may exist in different
   directories; it never has to be globally unique.
3. A name lookup is only a HINT. The inviting box always verifies the
   household name and the founder key against the candidate box itself
   before anything is sent. A directory answer alone never causes a send.
4. No directory configured = name invites are unavailable, and URL invites
   still work (self-host posture). Nothing falls back to a default
   directory.
5. Unknown name, ambiguous name, or key/name mismatch fails loudly with a
   clear error. Name resolution never fails silently, and on any
   resolution or verification failure nothing is persisted and nothing
   is sent.

## Current state (copied against the api.rs parser)

The existing route stays exactly as it is:

- `POST /neighborhood/invite` — `Route::NeighborhoodInvite` in
  `rust/src/api.rs`, handled by `handle_neighborhood_invite`. It is served
  on the primary dataset only (`frontdoor_refuse_neighborhood` refuses it
  on neighborhood datasets) and requires the primary household founder
  (`require_primary_founder`).
- Request body is parsed by `parse_founding_payload`. Required fields:
  `invite_id` (32 lowercase hex chars, `is_valid_invite_id`),
  `neighborhood_name` (non-empty after trim), `neighborhood_dataset`
  (non-empty after trim), `neighborhood_founder_pubkey` (64 hex; must equal
  the requester when present, and is overwritten with the requester),
  `neighborhood_household_id` (non-empty after trim), `expires_at`
  (unix seconds; must satisfy `now < expires_at <= now +
  REMOTE_INVITE_TTL_SECONDS + 60`), `verifier_hash` (64 hex),
  `sealed_payload` (non-empty, at most 8192 chars), `signature` (128 hex;
  verified by `verify_founding_invite` over
  `identity::remote_invite_digest`).
  Optional fields: `founding_box_url` (trimmed, trailing `/` stripped;
  default `""`), `founding_tls_cert_sha256` (string or absent),
  `invited_household_founder_pubkey` (64 hex or null/absent; learned from
  the target box when omitted on the URL path),
  `invited_household_name` (trimmed; default `""`), `member_families`
  (JSON array; default `[]`), `target_box_url` (trimmed, trailing `/`
  stripped; default `""`), `transport` (default `"words"`).
- With a non-empty `target_box_url` the handler validates the target with
  `founding_validate_box` (`GET {url}/node/info` must answer
  `"service": "tinyweb"`, then `GET {url}/datasets`; the primary entry's
  `founder_pubkey` is learned when the invite names none), stores the
  outgoing invite (`direction: "outgoing"`, `status: "pending"`), then
  tries direct delivery with `POST {target_box_url}/frontdoor/inbox/deliver`
  (`founding_post_json`). Direct success marks the invite delivered
  (`transport: "direct"`); failure leaves the words transport in place.
  The response is `founding_invite_json` plus `"delivered": bool`.
- With an empty `target_box_url` nothing is fetched and the link + 3 words
  remain the transport (`transport: "words"`, `"delivered": false`).

`GET /datasets` (node-level, `DatasetRouter::handle_datasets`) returns one
object per dataset, primary first, each `{"id", "founder_pubkey",
"posture", "kind"}`. `GET /node/info` returns `node_info_body` including
`"service": "tinyweb"`. Neither exposes the household (family) name today;
the name lives in the primary store (`Store::household_name`,
`household_config` key `household_name`) and is only served to enrolled
members by `GET /household/config`. Name verification therefore needs the
candidate box to publish its family name in its identity answer (see the
candidate-identity contract below).

## Build

### 1. Operator configuration (never hardcoded)

- `NodeConfig` gains `directory_url: String` (empty = no directory).
  Env override `TINYWEB_DIRECTORY_URL` in `apply_env_overrides`: a
  non-empty trimmed value wins; there is no default value anywhere.
- `ApiState` gains `directory_url: Option<String>` (trimmed, trailing
  `/` stripped; `None` when unconfigured) with builder
  `with_directory_url`, wired from `NodeConfig` for every dataset state
  in `build_dataset_api_state` (the invite handler runs on the primary
  dataset, but the field is box-global like the wake/TURN services).
  Startup logs whether a directory is configured, and never logs a
  default that was not configured.

### 2. Name addressing on the existing route

`POST /neighborhood/invite` gains ONE optional body field:

- `target_family_name` (string; trimmed; absent, null, or blank after
  trim means "not a name invite"). When non-empty it must be at most 80
  chars (`HOUSEHOLD_NAME_MAX_LEN`) or the request fails 400
  `"target_family_name is too long"`.

Rules, in handler order (after founder, payload, expiry, and signature
checks, exactly where the URL validation sits today):

1. `target_family_name` and `target_box_url` both non-empty →
   400 `"Specify either target_box_url or target_family_name, not both"`.
   Nothing is persisted or sent.
2. `target_family_name` non-empty and no directory configured →
   503 `"Family-name invites are unavailable: no directory is configured on this box (set TINYWEB_DIRECTORY_URL); invite by box URL instead"`.
3. Otherwise resolve and verify (section 3). On success the handler sets
   `target_box_url` to the verified box URL and
   `invited_household_founder_pubkey` to the verified founder key, sets
   `invited_household_name` to the canonical directory family name when
   the body left it empty, and then runs the EXISTING store + direct
   delivery flow unchanged. The response additionally carries
   `"resolved_box_url"`, `"resolved_family_name"`, and
   `"resolved_founder_pubkey"` (the verified values) so the phone can
   show exactly who was invited. URL and words invites return these
   fields as `null`.

### 3. Resolution and verification (hint, then verify)

Step A — directory lookup (the hint). The inviting box calls the
configured directory (contract in section 4) and parses the reply
strictly:

- 404 from the directory → 404
  `"Family name not found in the configured directory: \"<name>\""`.
- 409 from the directory, or a 200 whose match count is not exactly
  one → 409
  `"Family name is ambiguous in the configured directory: \"<name>\" matches more than one box; invite by box URL instead"`.
- Any other status, unreachable directory, or malformed record
  (missing/empty `family_name` or `box_url`, or a `founder_pubkey`
  that is not 64 hex) → 502
  `"Family directory lookup failed; try again or invite by box URL instead"`
  with the detail logged via `founding_reject`.

Step B — candidate verification (the truth). The inviting box fetches
the candidate box's own identity from the candidate `box_url` (never
from the directory): `GET {box_url}/node/info` must answer
`"service": "tinyweb"` and `GET {box_url}/datasets` must answer, reusing
the `founding_validate_box` fetch discipline (10s timeout, observed TLS
pin). The candidate's primary identity is:

- `founder_pubkey`: the `founder_pubkey` of the `primary` entry (the
  first entry) of `GET /datasets`, and
- `household_name`: the `household_name` of that same entry. Every box
  therefore adds `"household_name"` (its `Store::household_name`,
  `""` until set) to home-dataset entries in `GET /datasets`;
  neighborhood entries keep `""`. This is the only new field on an
  existing route, and it is additive.

Verification, all required before anything is stored or sent:

- Candidate unreachable or not a tinyweb box → 502
  `"Resolved box for family \"<name>\" could not be verified; nothing was sent"`.
- Candidate `household_name` (trimmed) != directory `family_name`
  (trimmed), or candidate has no founder key → 409
  `"Directory record for family \"<name>\" does not match the box at <box_url> (household name mismatch); nothing was sent"`.
- Candidate `founder_pubkey` (lowercase hex) != directory
  `founder_pubkey` (lowercase hex), or the invite body already named an
  `invited_household_founder_pubkey` that differs from the verified key
  → 409
  `"Directory record for family \"<name>\" does not match the box at <box_url> (founder key mismatch); nothing was sent"`.
- Body `invited_household_name` non-empty and != directory
  `family_name` → 409 with the household-name-mismatch error above.

Only after all checks pass does the existing flow continue. The TLS pin
is taken from the candidate fetch, exactly as on the URL path; a
directory-supplied `tls_cert_sha256` is never trusted for pinning (the
pin is observed from the candidate box itself, and the delivery fetch
pins/observes again as today).

### 4. Directory contract (what a directory operator must implement)

A directory is any HTTPS service the operator points
`TINYWEB_DIRECTORY_URL` at. One endpoint:

`GET {directory_url}/v1/lookup?family_name=<url-encoded family name>`

- `family_name` is the exact family (household) name, URL-encoded. The
  directory matches it exactly after trimming (its registration rules
  decide case handling, but it must return the canonical registered
  spelling in `family_name`).
- Exactly one match → 200 with ONE JSON object:
  `{"family_name": "<canonical name>", "box_url": "https://<box base URL, no trailing slash>", "founder_pubkey": "<64 lowercase hex>", "tls_cert_sha256": "<64 lowercase hex or null>"}`
  `tls_cert_sha256` is advisory only; clients ignore it for trust.
- No match → 404 with `{"error": "<human-readable>"}`.
- More than one match (registration allowed a duplicate, or the name
  is a prefix/alias for several) → 409 with
  `{"error": "<human-readable>"}`. A directory must never return a
  list and let the client pick; ambiguity is an error by design.
- Names are unique only within this directory. Registration, accounts,
  fees, and availability are the operator's own concern and are out of
  scope for the box. William's hosted registry (paid tier) and a
  self-hoster's own directory implement this same contract.

Every box also serves the candidate-identity half: `GET /node/info`
(`"service": "tinyweb"`) and `GET /datasets` whose primary entry carries
`founder_pubkey` (64 lowercase hex or null) and `household_name`.

### 5. Tests (two-store harness, stub directory)

In the `api.rs` test module, with a stub directory/candidate transport
injected into `ApiState` (no real network):

1. Happy path: name invite resolves through the stub directory, the
   candidate identity (second store) verifies, the invite is stored
   outgoing with the resolved `target_box_url`/founder, and the
   response carries the `resolved_*` fields.
2. Wrong-key directory record (directory founder != candidate founder)
   is rejected 409 and no invite is stored.
3. Unknown name (directory 404) errors 404 with the clear message and
   no invite is stored; ambiguous (409/multi-match) errors 409.
4. Both-fields 400, no-directory 503, household-name mismatch 409.
5. URL invite path unchanged: the existing founding flow suite passes
   untouched, and a URL invite stores/delivers exactly as before.
6. Full `cargo test` suite green with exact counts reported.

## Out of scope

- Directory registration/admin, paid-tier billing, and the hosted
  registry service itself.
- Phone (iOS) UI; it is written later against this brief and the report.
- Any change to the sealed invite, words transport, inbox, accept, or
  decline flows.
