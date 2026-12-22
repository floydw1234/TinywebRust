# Brief — Wave 8 member 2: sync pin bootstrap must cross-check the peer's node public key

Repo: TinywebRust (server) · Branch: wt-certsync · Backlog: cert-check-audit-all-clients
Source of truth: ~/workspace/tinywebrust/cert-check-audit-2026-12-22.md, finding S9 (fix list #4).

## What is wrong today (audit, quoted in substance)

- **S9 (low, legacy-only):** `bootstrap_peer_tls_pin` in `rust/src/sync.rs` (~line 1971), reached via `resolve_peer_tls_pin` (~line 2036). When a gossip peer has no stored cert pin, the box fetches `GET /node/info` over an accept-any (observed) connection and persists a pin if the observed fingerprint matches the `tls_cert_sha256` the SAME connection self-reports. That is self-consistency only: a MITM on that one fetch presents its own cert and its own matching hash and is pinned permanently. The code's own comment already flags this ("SECURITY: This is unauthenticated TOFU … see review finding 11").
- Reach is legacy-only: pins normally arrive through the authenticated pairing exchange (audit S12, RIGHT). Bootstrap exists for peers paired before pins were stored. Pinning itself on these direct routes is correct (audit S10, RIGHT) — the flaw is only the pin's provenance.

## The change — at the owner, sync pin resolution

In `bootstrap_peer_tls_pin` / `resolve_peer_tls_pin` (the one place a bootstrapped pin is born):

1. Before persisting any bootstrapped pin, cross-check the node public key claimed by the fetched `/node/info` against the peer's ALREADY-TRUSTED record — the `node_trust` / pairing record this box already holds for that peer. The self-reported hash match stays necessary but is no longer sufficient.
2. Persist the pin only when the claimed node pubkey matches the trusted record for that peer.
3. When there is NO trusted record to check against, refuse the bootstrap: persist nothing, fail plainly, and log the refusal. No silent fallback, no persist-on-self-consistency path left behind it.
4. The normal paths are untouched: peers with a stored pin (pairing provenance, S12) and the pinned sync transport (S10) behave exactly as before. The relay's home-box resolution (audit S15) inherits this rule through the same `resolve_peer_tls_pin` — do not fork a second resolver for it.

## Hierarchy fit / ownership

- Pin provenance belongs to pin resolution (`sync.rs` bootstrap + the peer trust store it already reads); the trust record is the authority for who the peer is, the fetched `/node/info` is only a claim. This change makes the bootstrap read from that one authority instead of trusting the connection it is trying to verify.
- State touched: `gossip_peers` TLS pin storage (existing writer `gossip_peers_tls_pin_set`) — same writer, now gated on the cross-check. No new store, no second writer.

## ROUTES (copied from rust/src/api/paths.rs)

- `GET /node/info` — node identity incl. TLS cert pin. (Route::NodeInfo) — the bootstrap fetch; its node pubkey field is the claim being cross-checked.

## NO SHORTCUTS (standing rule, William Dec 16, 2026)

No shortcuts or weak shims: no special cases fitted to one setup, no cross-scope state borrowed because it is nearby, no second writer or second format for a record, no silent fallback masking a broken path, no copy-pasted rule where one owner belongs. If the only way to make something work is a shortcut, the model is wrong — fix the model (ownership, hierarchy, the shared gate) and say so in the report. If you hit that wall, stop and report instead of shipping a shim.

## Tests required

- Bootstrap with a fetched pubkey matching the trusted record → pin persisted.
- Bootstrap with a mismatched pubkey → refused, nothing persisted.
- Bootstrap with no trusted record for the peer → refused, nothing persisted.
- Peer with an existing stored pin → unchanged behavior (no bootstrap fetch needed).
- Full gate green.

## Gate

`cargo test --manifest-path rust/Cargo.toml` — all green, exact counts in the report.

## Report

Write ~/worker-logs/certsync-report.md (diff summary, where the trusted record is read from, test counts, risks/unproven paths) and create /tmp/certsync.done when finished. Do NOT merge, do NOT deploy.
