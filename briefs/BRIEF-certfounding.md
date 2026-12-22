# BRIEF — Wave 8 member 1: founding transport cert trust by address kind (server)

Backlog: cert-check-audit-all-clients (fixes audit findings S4–S8); also closes
hood-accept-forward-cert-pin-vs-public-name. Source of truth:
~/workspace/tinywebrust/cert-check-audit-2026-12-22.md (read it first).

## The change and its owner
The box-to-box founding transport has ONE owner for the TLS trust decision:
`founding_agent` in rust/src/frontdoor/routes.rs, with client configs in
rust/src/tls_ureq.rs. Today it pins first on every route. Fix it at that one
owner, not per call site:
- Add a CA-trusting client config beside the pinned/observed pair in tls_ureq.rs.
- In founding_agent, choose the verifier by ADDRESS KIND: a public hostname
  gets normal CA validation; a direct route keeps the stored pin.
- S7/S8: accept + decline forwarding to the founding box stop pinning the
  founding box's self-signed cert against its public name.
- S6/S5: invite delivery to a public-name target uses CA trust; the validate
  fetch (founding_validate_box) keeps box/founder discovery but learns no pin
  for public names.
- S4: no founding post may run with accept-any TLS. No pin + not a public
  hostname = fail the post plainly. Never fail open.
Hierarchy fit: the apps already implement this exact rule in one owner each
(system trust wins on public names; pin is the direct-route anchor). The
server founding transport is the only surface written the other way; this
change brings it under the same settled rule (Dec 15, 2026 setup design:
public hostname = normal web trust; pinning only on direct routes).

## ROUTES (box parser, rust/src/frontdoor/routes.rs)
- POST /frontdoor/inbox/deliver (invite delivery)
- POST /d/{dataset}/neighborhood/accept (accept forwarding)
- POST /d/{dataset}/neighborhood/decline (decline forwarding)
- POST /frontdoor/inbox/declined (decline notice)
- GET /node/info + GET /datasets (validate fetch; discovery only)
No request/response payload shapes change; only TLS verification choice.

## NO SHORTCUTS (William, Dec 16, 2026)
No shortcuts or weak shims — no special cases fitted to one setup (no
devbox/lab special case), no cross-scope state borrowed because it is nearby,
no second writer or second format for a record, no silent fallback masking a
broken path, no copy-pasted rule where one owner belongs; if the only way to
make it work is a shortcut, the model is wrong — fix the model (ownership,
hierarchy, the shared gate) and say so in the report.

## Verify
cargo test (full lib + relay) green; add tests proving: public-name route uses
CA config, direct route uses pin, no-pin direct post fails plainly. Write
REPORT.md in the worktree root + write /tmp/certfounding.done when verified.
