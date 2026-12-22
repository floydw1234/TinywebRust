# BRIEF — Wave 8 member 2: sync pin bootstrap cross-check (server)

Backlog: cert-check-audit-all-clients (audit finding S9). Source of truth:
~/workspace/tinywebrust/cert-check-audit-2026-12-22.md (read it first).

## The change and its owner
Owner: server sync/pairing — rust/src/sync.rs `bootstrap_peer_tls_pin`
(~line 1971) / `resolve_peer_tls_pin` (~line 2036). Today the bootstrap
persists a pin when the observed fingerprint merely matches the hash the SAME
accept-any connection self-reports (unauthenticated TOFU; in-code review
finding 11). Fix at that owner:
- Before persisting a bootstrapped pin, cross-check the /node/info node
  pubkey against the peer's already-trusted record (node_trust / pairing
  record).
- Refuse the bootstrap when there is no trusted record to check against.
Hierarchy fit: pins' designed provenance is the authenticated pairing exchange
(audit S12, RIGHT); the bootstrap is a legacy fallback and must borrow that
same trust root, not invent its own. Direct-route pinning itself (S10) is
correct and unchanged.

## ROUTES (box parser)
- GET /node/info (bootstrap fetch only). No payload shapes change; no new
  routes; sync transport behavior otherwise unchanged.

## NO SHORTCUTS (William, Dec 16, 2026)
No shortcuts or weak shims — no special cases fitted to one setup, no
cross-scope state borrowed because it is nearby, no second writer or second
format for a record, no silent fallback masking a broken path, no copy-pasted
rule where one owner belongs; if the only way to make it work is a shortcut,
the model is wrong — fix the model (ownership, hierarchy, the shared gate)
and say so in the report.

## Verify
cargo test (full lib + relay) green; add tests: bootstrap persists only when
the node pubkey matches the trusted record; refuses with no trusted record;
mismatched pubkey refuses. Write REPORT.md in the worktree root + write
/tmp/certsync.done when verified.
