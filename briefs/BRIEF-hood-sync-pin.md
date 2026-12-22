# BRIEF — roster sync must follow the address-kind certificate rule

Date: 2026-12-22. Backlog: new item `hood-sync-roster-public-name-pin`
(follow-on of `hood-founder-admission-missing-step`). Branch:
`wt-hoodsyncpin` off main 1266d85.

## The live failure

The full neighborhood join flow completed live on 2026-12-22
(invite `1ea76d88` 13:33:29 MST → phone admission in the same
second → lab accept 200 at 13:35:01 → box pairing APPROVED on
both sides, scoped to that neighborhood only → dev roster lists
Lab ACTIVE). The one remaining failure is the final roster
delivery: the lab box's sync loop cannot fetch the roster from
the dev box. Lab node log, exact:

```
sync: roster fetch failed: sync GET /sync/roster: https://devbox.tinyweb.win/d/hood-1dab3e16a834/sync/roster: Connection Failed: tls connection init failed: unexpected error: certificate pin mismatch
sync: devbox.tinyweb.win — refused: TLS certificate pin mismatch (stored pin no longer matches peer certificate)
```

The lab's joined dataset (`hood-1dab3e16a834`) therefore holds
no roster: the roster never arrived. The roster fetch is the
first call of every sync round, so this peer's whole round is
dead, not just the roster step.

## Diagnosis (verified in the code on main 1266d85)

The settled rule (William, Dec 22 cert audit; Wave 8): **a
public hostname gets normal web trust; a stored pin is used
only when system trust fails on a direct route; the verifier is
chosen by address kind at ONE owner.**

- Founding transport obeys it. `founding_agent(url, pin)` in
  `rust/src/frontdoor/routes.rs` is the founding transport's
  single verifier decision: `is_public_hostname_url(url)` →
  `crate::tls_ureq::ca_client_config()` (webpki roots; the pin
  is not consulted); otherwise the direct route →
  `pinned_client_config(pin)`, and a direct route with no valid
  pin fails plainly. Wave 8 (wt-certfounding) put founding
  traffic under this owner.
- Sync transport does not. `HttpSyncTransport::new_https` in
  `rust/src/sync.rs` builds
  `crate::tls_ureq::pinned_client_config(tls_cert_sha256)`
  **unconditionally** — there is no address-kind decision
  anywhere in the sync data path. Both production callers
  (`HttpSyncTransport::for_peer` and the peer round in
  `run_dataset_sync_rounds_with_home_validator`) construct the
  base URL from the gossip peer record as
  `https://{hostname}:{api_port}` and gate on
  `resolve_peer_tls_pin` before constructing the transport.
- For a neighborhood pairing, the peer record's hostname is the
  founding box's **public name** (`devbox.tinyweb.win`, port
  443) — the box-URL the invite named — and the stored pin is
  the dev node's own self-signed certificate fingerprint,
  learned in the pairing exchange. The public name is served
  through the Cloudflare tunnel, which presents the tunnel
  edge certificate, never the node's own cert. The pinned
  verifier therefore rejects every dial, forever. Same root
  class Wave 8 fixed in the founding transport, surfacing in
  the sync transport, which pins by its own unconditional rule.
- The pin gate has the same defect one step earlier:
  `run_dataset_sync_rounds_with_home_validator` calls
  `resolve_peer_tls_pin` for every peer ("Single pin gate for
  every path") and fails the round if it errors. For a public
  hostname there is no pin to resolve — and its bootstrap
  cross-check (observed fingerprint vs the peer's `/node/info`
  self-report) can never pass for a tunnel-fronted box
  (observed = edge cert, claimed = node cert). In the live case
  the pairing-supplied pin let the gate pass and the dial
  failed instead; a public peer without a pairing-supplied pin
  would die at the gate. Both spots must follow the one rule.

## The fix — one owner, both transports

Move the address-kind verifier decision into the shared TLS
layer (`rust/src/tls_ureq.rs`), which already owns the ureq
client configs (`pinned_client_config`, `ca_client_config`,
`observed_client_config`). The shared owner exposes the ONE
decision — dial address (host or URL) + optional stored pin →
the ureq TLS config:

- public hostname → CA config (normal web trust); the stored
  pin is not consulted;
- direct route (IP literal, single-label, `host:port`
  pairing-style, special-use suffix) → pinned config;
- direct route with no valid pin → plain error, exactly as
  `founding_agent` behaves today.

Requirements:

- `is_public_hostname_url`'s test moves to the shared owner (or
  the owner exposes the decision over the address forms both
  transports actually hold: founding holds a URL; sync holds a
  hostname + port and a base URL). ONE implementation of the
  address-kind test, moved — never copied. `founding_agent`
  delegates to the shared owner and keeps its current
  semantics; its existing tests
  (`the_address_kind_test_separates_public_names_from_direct_routes`,
  `a_public_hostname_never_consults_the_pin`,
  `a_direct_route_without_a_valid_pin_fails_plainly`,
  `a_direct_route_post_verifies_the_stored_pin`) stay green
  and keep their meaning.
- `HttpSyncTransport` builds its agent through the same shared
  decision. Direct-route behavior is unchanged: the existing
  sync tests (`https_sync_two_nodes_replicate_with_correct_pins`,
  `https_sync_refuses_wrong_pin_and_logs`,
  `https_sync_bootstrap_path_persists_pin`) stay green and keep
  their meaning.
- The sync round's pin handling follows the same decision:
  a pin is resolved (stored, or the pairing-grade bootstrap in
  `resolve_peer_tls_pin`) only for direct-route peers. For a
  public-hostname peer no pin is resolved, bootstrapped, or
  required. This must be driven by the shared address-kind
  test — not a second hostname check written in sync.rs.
- Hierarchy fit: `tls_ureq.rs` is the box's one owner of ureq
  TLS client construction (it already owns all three config
  builders); the verifier *decision* joins the config
  *builders* there. Frontdoor keeps owning founding policy
  (what a founding post is, when it is sent); sync keeps owning
  sync policy (rounds, peers, ingest). Neither transport keeps
  a private pinning rule. State touched: none — no record, no
  writer, no stored format changes; the stored pin stays stored
  and stays authoritative for direct routes.

## NO SHORTCUTS (William, Dec 16, 2026)

No special cases fitted to one setup (no "if the host is
devbox.tinyweb.win" anything), no cross-scope state borrowed
because it is nearby, no second writer or second format for a
record, **no second pinning/verifier implementation beside the
founding one**, no silent fallback masking a broken path (a
public dial that fails web trust fails; a direct dial with a
bad pin fails; neither falls back to the other verifier), no
copy-pasted rule where one owner belongs. If the only way to
make it work is a shortcut, the model is wrong — fix the model
(ownership, hierarchy, the shared gate) and say so in the
report.

## The two brief answers

**(1) Does the lab sync loop retry on its own after the fix
deploys?** Yes — no nudge needed. Both sync loops
(`start_dataset_sync_loop` for per-dataset stores and the
primary box-to-box loop, `rust/src/lib.rs`) run rounds on
`TINYWEB_SYNC_INTERVAL_SECONDS` (default 300, minimum 5) and
early when `ApiState::request_sync` marks a round due
(`take_due_sync`). Every round re-reads the peer list and
begins with the roster fetch. After the fixed build restarts
the lab node, the next round — within one interval, 5 minutes
by default — dials the founding box under web trust and pulls
the roster.

**(2) The outgoing frontdoor row asymmetry.** Invite
`1ea76d88`'s outgoing row on the founding (dev) box still shows
`delivered` with `resolved_at` NULL, although the member and
pair rows recorded the resolution. **This is a missed write,
not the model's intent.** Evidence: the invite record carries
`status` + `resolved_at` precisely to hold resolution, and its
one writer `founding_invite_set_status`
(`rust/src/frontdoor/tables.rs`) is called for every other
terminal transition — "accepted" on the invited box's incoming
row (`frontdoor/routes.rs` inbox accept), "declined" (both
decline paths), "expired" (the inbox read-path sweep). The
acceptance that resolves the founding box's OUTGOING row
arrives at `POST /neighborhood/accept`
(`rust/src/neighborhood/routes.rs`), which records the member
acceptance and the pairing and never touches the frontdoor
invite row — no caller anywhere moves an outgoing row to
accepted. The visible consequence is worse than a stale label:
when the invite's expiry passes, the inbox read-path sweep
will flip this **completed** invite's row to "expired".
Named here as a follow-up (backlog
`hood-outgoing-invite-row-never-resolved`); **out of scope for
this fix** — do not absorb it.

## Tests

Gate: `cargo test --manifest-path rust/Cargo.toml` fully
green. New coverage, which must FAIL on current main 1266d85
(demonstrate the red state in the report before fixing):

- A sync dial against a **public hostname** whose presented
  certificate differs from the stored pin succeeds by web
  trust: the roster/fingerprint exchange completes and the
  stored pin is never consulted. (The live shape: tunnel edge
  cert vs the node's stored pin.)
- A **direct-route** peer with a bad cert still fails (the
  existing wrong-pin test covers the IP-literal shape; keep it
  exercising the shared owner).

Test-seam rule: making the public dial testable will need the
test to stand in for public trust (a test root) and/or public
name resolution. Any such injection lives at the shared owner
behind `#[cfg(test)]` only; production callers get the webpki
roots and system DNS, always. A production-reachable trust or
resolver override is a blocker, not a seam.

## ROUTES (copied from the box parser, rust/src/api/paths.rs)

The sync transport's routes — the fix changes only the TLS
client the transport dials them with; no route, handler, or
wire shape is touched.

```
    /// `GET /sync/fingerprint` — this box's household sync fingerprint.
    SyncFingerprint,
    /// `POST /sync/checkin` — compare a peer's fingerprint against ours.
    SyncCheckin,
    /// `GET /sync/digests` — every record digest this box holds.
    SyncDigests,
    /// `POST /sync/pull` — serve the records a peer lacks, by digest.
    SyncPull,
    /// `GET /sync/blob-fingerprint` — this box's blob-set fingerprint.
    SyncBlobFingerprint,
    /// `GET /sync/blob-ids` — every blob id this box holds.
    SyncBlobIds,
    /// `GET /sync/blob?id=` — one blob's ciphertext, raw.
    SyncBlob,
    /// `GET /sync/roster` — node-signed household roster snapshot.
    SyncRoster,
    /// `GET /sync/message-digests` — every chat message digest held.
    SyncMessageDigests,
    /// `POST /sync/message-pull` — serve chat messages by digest.
    SyncMessagePull,
```

Path table (same file): `"/sync/roster" => Route::SyncRoster`,
and likewise for each `/sync/...` path above.
