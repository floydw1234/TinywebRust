# Brief — Wave 8 member 1: server founding transport verifies by address kind

Repo: TinywebRust (server) · Branch: wt-certfounding · Backlog: cert-check-audit-all-clients (also closes the evidence on hood-accept-forward-cert-pin-vs-public-name)
Source of truth: ~/workspace/tinywebrust/cert-check-audit-2026-12-22.md, findings S4–S8 (fix list #1–#3).

## The design rule (settled Dec 15, 2026)

"A public hostname is trusted the normal web way — any properly issued certificate for that exact hostname, no pinning; box identity is proven by the box key in the setup code; pinning belongs only on direct routes with no public name."

## What is wrong today (audit, quoted in substance)

All five findings sit in ONE transport family: `founding_agent` in `rust/src/frontdoor/routes.rs` and the client configs in `rust/src/tls_ureq.rs`.

- **S7 (highest):** accept forwarding (`handle_frontdoor_accept`, ~lines 904–909) posts the founder-signed acceptance to `{founding_box_url}/d/{dataset}/neighborhood/accept` verifying against `invite.founding_tls_cert_sha256` — the founding box's OWN self-signed fingerprint — while `founding_box_url` is its PUBLIC hostname. Dialing a tunnel-served public name presents the edge's CA cert, which can never match. Proven live Dec 22, 2026: `502 Founding box unreachable`, "certificate pin mismatch". This blocks neighborhood joins on the hosted path.
- **S8 (high):** decline forwarding (~lines 1085, 1097) — same pin, same public name, two posts (`/d/{dataset}/neighborhood/decline` and `/frontdoor/inbox/declined`). Latent twin of S7; fails silently (best-effort, log only).
- **S6 (high):** invite delivery (~lines 374–412) pins the target's cert — specifically the fingerprint observed seconds earlier by the validation fetch. On a public-name target that "pin" is the tunnel edge cert of the moment; an edge rotation between validation and delivery breaks delivery exactly like S7.
- **S5 (low):** `founding_validate_box` (~line 226) fetches the target's `GET /node/info` + `GET /datasets` over accept-any TLS and returns the observed fingerprint, which becomes the delivery pin (S6), plus the invited-founder hint. The founder hint fails closed later; the harm is the pin's provenance.
- **S4 (medium):** `founding_agent` (~line 163): when a caller passes no valid pin, the agent is built with the observed/accept-any config and the observed fingerprint is thrown away — the post runs with NO verification at all, including on public hostnames where CA trust was available.

## The change — one decision at the one owner

The founding transport gets ONE address-kind decision at its single owner, `founding_agent` — not patches at the five call sites:

1. Add a CA-trusting client config in `rust/src/tls_ureq.rs` beside the existing pinned/observed pair (normal web trust, the same construction the box already uses for its hosted control-plane calls — audit S13/S14: plain ureq agent, webpki roots). Reuse that construction; do not invent a second CA stack.
2. `founding_agent` chooses the verifier by the kind of address being dialed:
   - **Public hostname** (the box's published public URL — a DNS name) → the CA-trusting config. Any pin argument a caller passes is NOT consulted on this kind of route.
   - **Direct route** (IP literal or host:port pairing-style address, no public name) → the existing pinned config with the caller's stored pin.
   - **No valid pin and not a public hostname** → the post FAILS PLAINLY with an honest error. Never accept-any, never a discarded observed fingerprint. (Fixes S4.)
3. `founding_validate_box` keeps its discovery job (confirm a tinyweb box, learn the invited founder) but learns NO pin for public-name targets — there is no pin to learn on that kind of route. For direct-route targets the existing pin flow is unchanged.
4. Every founding post flows through this one decision: invite delivery, accept forwarding, decline forwarding (both posts), and the direct-route removal notice (audit S11 — `tell_removed_family` posts via `founding_post_json` with the pairing pin to a direct `https://{address}:{api_port}`; that path must keep working on the pinned config).

State the exact address-kind test you implement in your report, and cover it with tests.

## Hierarchy fit / ownership

- The verifier choice belongs to the transport owner (`founding_agent` + `tls_ureq.rs` configs) because every founding call site shares it; call sites keep supplying the address and (for direct routes) the pin, and own nothing about TLS.
- State touched: none persisted. The invite record keeps its `founding_tls_cert_sha256` field (it is the founding box's fingerprint, still meaningful for direct routes); this change governs which verifier a dial uses, not what records mean.

## ROUTES (copied from rust/src/api/paths.rs)

- `GET /node/info` — node identity incl. TLS cert pin. (Route::NodeInfo) — validation fetch target.
- `POST /frontdoor/inbox/deliver` — box-to-box invitation delivery. (Route::FrontdoorDeliver)
- `POST /neighborhood/accept` — household founder accepts admission. (Route::NeighborhoodAccept) — dialed as `{founding_box_url}/d/{dataset}/neighborhood/accept`.
- `POST /neighborhood/decline` — decline cleanup on the founding hood. (Route::NeighborhoodDecline)
- `POST /frontdoor/inbox/declined` — founding box learns of a decline. (Route::FrontdoorDeclined)
- The validation fetch also reads the target's `GET /datasets` (per audit S5).

## NO SHORTCUTS (standing rule, William Dec 16, 2026)

No shortcuts or weak shims: no special cases fitted to one setup (no devbox/tinyweb.win special case), no cross-scope state borrowed because it is nearby, no second writer or second format for a record, no silent fallback masking a broken path, no copy-pasted rule where one owner belongs. Do NOT disable pinning wholesale and do NOT special-case any hostname. If the only way to make something work is a shortcut, the model is wrong — fix the model (ownership, hierarchy, the shared gate) and say so in the report. If you hit that wall, stop and report instead of shipping a shim.

## Tests required

- Public-hostname accept forwarding succeeds against a CA-trusted cert that does NOT match the stored pin (the S7 regression test).
- Public-hostname invite delivery does not consult the observed pin (S6).
- Direct-route founding post still verifies the stored pin and refuses a mismatch (S11 path included).
- No-pin, non-public-hostname founding post fails plainly and sends nothing (S4).
- Validation fetch returns no pin for a public-name target (S5).
- Full gate green.

## Gate

`cargo test --manifest-path rust/Cargo.toml` — all green, exact counts in the report.

## Report

Write ~/worker-logs/certfounding-report.md (diff summary, the address-kind test you implemented, test counts, risks/unproven paths) and create /tmp/certfounding.done when finished. Do NOT merge, do NOT deploy.
