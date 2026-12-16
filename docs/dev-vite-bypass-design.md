# Design — dev-vite-bypass: node serves the bench + dev gate (tunnel bypasses Vite)

Status: design only (Dec 2026). Implementation brief: `briefs/BRIEF-dev-vite-bypass.md`. This document changes no production code and no tunnel config. The Cloudflare ingress split in §7 is a separate later step: it is described here so it can be approved on its own, and nothing in §§1–6 does it.

## 0. Verified current state (from this worktree, `main` `bcedc41`)

Checked in code, not assumed:

- The node serves **HTTPS API only**. `ApiServer::start_with_router` (`rust/src/api.rs:1574`) binds `0.0.0.0:<port>`, wraps each connection in rustls (`crate::tls::accept_tls_connection`), then `handle_router_connection` → `DatasetRouter::handle` (`rust/src/api.rs:1951`) → `handle_request` (`rust/src/api.rs:3086`). Default API port is 8000 (`NodeConfig::default`, `rust/src/lib.rs:141`; env `TINYWEB_API_PORT`, `rust/src/lib.rs:422`). TLS identity is the box's self-signed identity under `state/keys` (`tls::ensure_node_tls_identity`, `rust/src/lib.rs:1362`), advertised for pinning as `tls_cert_sha256`.
- There is **no static file serving and no dev gate** in the node. `route()` (`rust/src/api.rs:1039`, copied verbatim into the brief) has no `/`, `/index.html`, or `/assets/*` arm; unmatched paths fall to `Route::NotFound` → `Response::json_error(404, "Not Found")` (`rust/src/api.rs:3633`). Every response already carries `Access-Control-Allow-Origin: *` on the wire (`write_response`, `rust/src/api.rs:2728`), and global `OPTIONS` is answered first in `handle_request` (`rust/src/api.rs:3088`).
- The `Response` type (`rust/src/api.rs:746`) already has what static serving needs: `status`, `content_type`, raw `body: Vec<u8>`, `extra_headers`, and `suppress_body` for `HEAD`. No new dependency is needed; `std::fs` suffices. `Cargo.toml` does not change.
- The bench is **not in this worktree**. It is `webui/` on `origin/port/webui` (Vite 8 + React, `npm run build` = `tsc -b && vite build` → `webui/dist/`). Its API client defaults to base `/api` (`webui/src/api.ts`: `localStorage` key `tinyweb_node_base`, default `"/api"`), and signing always uses the path the node sees, never the `/api`-prefixed URL. Vite's dev server (`webui/vite.config.ts`, read verbatim for this design) binds `0.0.0.0:5173`, allows host `dev.tinyweb.win`, proxies `/api` → `https://localhost:8000` with `secure: false` and the `/api` prefix stripped, and installs the key gate as a `configureServer` middleware ahead of the proxy.
- The gate today (Vite, verbatim semantics): allow on `X-Api-Key` header equal to the key, or `tw_dev_key` cookie equal to the key; `GET /?key=<key>` sets `tw_dev_key=<key>; Path=/; HttpOnly; Secure; SameSite=Lax` and 302-redirects to `/`; no key configured → 401 for everything (fail closed). One exemption: a path starting `/api/blobs/` with a `stream_token` query parameter passes to the node untouched.
- Blob playback node-side: `POST /watch/stream-token` issues a 32-byte token (only its SHA-256 is stored, 6 h TTL — `STREAM_TOKEN_TTL_SECONDS`, `rust/src/api.rs:8028`). `GET /blobs/:id` accepts `?stream_token=` only when no `X-User-Pubkey` header is present (`has_auth_headers`, `rust/src/api.rs:8038`; token branch `rust/src/api.rs:8238`), validates it for that one blob (`stream_token_member`, `rust/src/api.rs:8048`), and serves bytes with `Range` support (`blob_bytes_response`, `rust/src/api.rs:8336`). `HEAD` is `GET` with `suppress_body` (`rust/src/api.rs:3331`).

Consequence: pointing the tunnel at `:8000` today gives the phone a JSON 404 at `/`, no bench, no gate, and `/api/*` unstripped (also 404, since `route()` never sees an `/api` prefix). The node work below removes exactly those three gaps.

## 1. Shape of the change (additive layer, nothing re-routed)

One new node-level layer in front of `DatasetRouter`, active only when an operator enables it:

```
HTTPS :8000 (existing listener, unchanged)
  └─ DatasetRouter::handle            (rust/src/api.rs — gains an optional bench layer)
       ├─ 1. bench-surface normalise:  /api/<p>  → <p>   (bench surface only, §2)
       ├─ 2. dev gate                    (bench surface only, §3)
       ├─ 3. existing dispatch:         /datasets, /neighborhoods/create,
       │                                 /d/<name>/..., root routes (§0)
       └─ 4. bench static + SPA fallback (gated GET/HEAD only, §2)
```

Design rules:

- **Disabled by default.** With no bench config, `DatasetRouter::handle` behaves byte-for-byte as today. Family/prod boxes never serve the bench and never see the gate.
- **No route, record, digest, or auth changes.** `route()`, every handler, the store, sync, gossip, and TLS are untouched. The layer only (a) strips one `/api` prefix for bench-surface requests, (b) 401s gated requests, and (c) answers static files after API dispatch misses.
- **No new crates, no Node/Vite at runtime.** The bench is a directory of built files on disk. The node reads from disk per request, so a bench rebuild refreshes without a node restart (§5).
- **One listener.** The bench surface rides the existing HTTPS listener, so the later tunnel step (§7) is an origin change only — tunnel straight to the node process, like prod. No second port, no plain-HTTP listener.

## 2. Node-side static serving — exact work

New code, all in `rust/src/api.rs` unless noted (keep `Request`/`Response` reuse; a small `bench.rs` module is acceptable if it only uses `api::{Request, Response}`):

1. **Config plumbing** (`rust/src/lib.rs`, following `NodeConfig` + `apply_env_overrides` + `parse_args`):
   - `NodeConfig.bench_dir: Option<PathBuf>` — env `TINYWEB_BENCH_DIR`, flag `--bench-dir <path>`. Unset = bench disabled.
   - `NodeConfig.dev_key: Option<String>` — env only, §4. Never a CLI flag (flags leak into process listings and shell history).
   - `run()` passes both into the router via a builder in the existing style, e.g. `DatasetRouter::with_dev_bench(bench_dir, dev_key)`. Startup logs one line: bench dir + `gate: enabled|fail-closed (no key)` — never the key, never the dir's file contents.
   - The bench dir is operator-chosen (recommended: `state/bench/`, sibling of `state/blobs` from `blob_dir()`, `rust/src/lib.rs:615`). It is node state, never inside the git tree; startup refuses (fatal, logged) if `bench_dir` is set but missing or has no `index.html`, rather than serving a half-bench.
2. **Static handler** `fn bench_static(bench_dir, request) -> Option<Response>`:
   - Only `GET`/`HEAD`; anything else → `None` (falls through to existing dispatch, which 405s/404s as today). `HEAD` returns the `GET` headers with `suppress_body = true`, mirroring the blob `HEAD` arm.
   - `GET /` and `GET /index.html` serve `<bench_dir>/index.html`. Any other path is percent-decoded, joined under `bench_dir`, and rejected (→ `None` → JSON 404) when the canonicalised result escapes `bench_dir`, names a dotfile, or is a directory. No directory listing, ever.
   - `Content-Type` from extension only: `.html`, `.js`/`.mjs`, `.css`, `.json`, `.svg`, `.png`, `.jpg`, `.ico`, `.woff2`, `.wasm`, `.map`, else `application/octet-stream`.
   - Caching: `index.html` → `Cache-Control: no-cache`; files whose name contains a build hash (Vite emits hashed names under `assets/`) → `Cache-Control: public, max-age=31536000, immutable`; everything else → `no-cache`. Conditional requests: honour `If-Modified-Since`/`ETag` (mtime-based) with 304.
   - SPA fallback: a gated `GET` whose path is not an API route, not `/datasets`, not under `/d/`, and not an existing file still returns `index.html` (200) so client routing works — **but** unknown `/api/*` paths return the JSON 404 from dispatch, never HTML. API wins over fallback; a typo'd API call must not silently become a bench page.
3. **`/api` prefix compatibility.** At the top of `DatasetRouter::handle`, when the bench layer is enabled: a path equal to `/api` or starting `/api/` is bench-surface; strip exactly one leading `/api` (`/api/d/<name>/...` → `/d/<name>/...`, `/api/health` → `/health`) and remember the surface for the gate. Root paths are node-surface and dispatch exactly as today. When the bench layer is disabled, `/api/*` keeps today's behaviour (404) — no prod box grows a compat shim by accident. TWREQUEST digests are computed over the stripped node path, exactly as the bench already signs (`webui/src/api.ts`), so no signing change on either side.

## 3. Dev gate — exact work and scope

Implementation: `fn dev_gate_allows(key: Option<&str>, request, surface) -> GateDecision`, evaluated after `/api` normalisation and before dispatch, only when `bench_dir` is set.

Semantics copied from the Vite gate (§0), with one scoped decision:

| Request | Decision |
|---|---|
| Blob path (`/blobs/<id>` after stripping) with `?stream_token=` present | Pass (gate exemption). The node validates the token; bad/expired/wrong-blob token → node 401. |
| `X-Api-Key` header == key, or `tw_dev_key` cookie == key | Pass. |
| `GET /?key=<key>` (bench root, exact path `/`) | 302 to `/` + `Set-Cookie: tw_dev_key=<key>; Path=/; HttpOnly; Secure; SameSite=Lax`. Wrong key → 401, no cookie. |
| `/api/*` API call carrying TWREQUEST headers (`X-User-Pubkey` + `X-Signature` + `X-Timestamp`) | Pass. The node's existing TWREQUEST verification still runs in the handler; the gate only checks presence, so API auth is not weakened — it stops the dev phone (which cannot do the `?key=` browser bootstrap) breaking at cutover while unsigned probing still 401s. |
| Static or `/api/*`, none of the above | 401, `text/plain` body `Unauthorized: a valid API key is required.` (same wording as Vite). |
| Root (non-`/api`) node paths (`/health`, `/sync/*`, signed calls direct to `:8000`) | Not gated. This is today's direct/LAN + box-to-box surface with its own auth; gating it would break dev↔lab sync and LAN health checks. |
| Bench enabled, no key configured | Fail closed: every static + `/api/*` request 401s (TWREQUEST-header pass still applies to signed API calls; static never passes). Startup logs the fail-closed state loudly. |

Notes and deliberate deviations from Vite:

- **Global `OPTIONS` stays first** (`handle_request`, `rust/src/api.rs:3088`). Vite gated preflights too, but bench and phone traffic to `dev.tinyweb.win` is same-origin, so no CORS preflight occurs on the gated path; keeping node preflight behaviour avoids changing any existing client contract.
- The `?key=` value and the cookie carry the raw key in a URL/browser history. That is Vite's existing bootstrap, kept for parity; §6 requires confirming the key never lands in node logs (log method + path without query for gated routes — audit `eprintln!` paths touched).
- Comparison is constant-time (small local helper, no new crate), on bytes, after trimming nothing. Keys are never trimmed, lowercased, logged, or echoed in errors.
- Gate state is per-process config; there is no per-dataset gate. `/d/<name>` bench calls go through `/api/d/<name>` and are gated as `/api/*`; direct `/d/<name>` root calls stay node-surface, as today.

## 4. Supplying the gate key without baking secrets into code

- **Source of truth stays outside the repo.** The value is the existing `TW_DEV_KEY` from `webui/.env.local` (gitignored today). The node reads the same value from its operator environment as `TINYWEB_DEV_KEY` — named to match both the Vite variable and the `TINYWEB_*` family (`TINYWEB_WAKE_SECRET` precedent, `rust/src/lib.rs:466`: `Option<String>`, `None` disables, never logged).
- **Delivery:** the dev node's systemd unit (or its start script's `EnvironmentFile`, mode `0600`, outside any git tree) exports `TINYWEB_DEV_KEY`. Parity with `webui/.env.local` is checked by hash comparison only (`sha256sum` of each value, compare hashes, never print values).
- **Never:** in code, in `NodeConfig::default`, in tests (tests use a fixed dummy like `test-dev-key`), in the bench bundle, in briefs/reports/logs, or as a CLI flag. A repo-wide search for the real value must return nothing (§6, V7).
- **Rotation:** replace the env file value, restart the dev node only. Browsers re-bootstrap via `/?key=`; the old cookie value stops passing immediately. No lab/Pi/prod restart, no bench rebuild.

## 5. Bench build & refresh workflow

1. On spark: `cd webui && npm ci && npm run build` (from `origin/port/webui`) → `webui/dist/`.
2. Copy `dist/` into the dev node's `state/bench/` (or `TINYWEB_BENCH_DIR`). The node serves from disk per request, so asset/`index.html` updates need **no restart**; only first enable and key changes need a dev-node restart.
3. Vite remains installed and runnable. Until §7 is approved and proven, `npm run dev` on `:5173` is the rollback path and the daily driver — this design does not remove it.

## 6. Verification plan — scratch node only, before any tunnel change

All proof runs against a **scratch node**: fresh temp `state/` dir, `TINYWEB_API_PORT=18000`, gossip on an alternate port, `TINYWEB_BENCH_DIR=<scratch>/bench`, `TINYWEB_DEV_KEY=<dummy test key>`, bench built from `webui/`. Never dev/lab/Pi/floyd, never `dev.tinyweb.win`. `curl -k` throughout (self-signed). Each row names its pass condition; any failure stops the plan.

- **V0 — phone-path evidence (before implementation sign-off).** Establish how the dev phone reaches the node today through the proxy: exact base URL (`/api` vs root), and whether it sends `X-Api-Key`, a cookie, or only TWREQUEST headers. Evidence from the app config / bench `api.ts` / proxy behaviour, not inference. If the phone sends only TWREQUEST on `/api/*`, the §3 TWREQUEST-header pass is required; if it does the key bootstrap, that pass can be dropped. Record the finding in the implementation REPORT.
- **V1 — static bench.** No key: `GET /` → 401; `GET /?key=<dummy>` → 302 + correct `Set-Cookie`; with cookie: `GET /` → 200 `index.html` (`no-cache`); a hashed asset → 200 with immutable caching; `GET /some/spa/route` → 200 `index.html`; `GET /../state/storage/tinyweb.db`-style traversals and `/%2e%2e/` → 404/401 with no file bytes; `POST /` → 405/404, never a file write.
- **V2 — gate matrix.** Wrong key (header, cookie, `?key=`) → 401 with no cookie set; `X-Api-Key: <dummy>` → pass without cookie; key unset (restart scratch without `TINYWEB_DEV_KEY`) → static + unsigned `/api/*` all 401, startup log shows fail-closed; `OPTIONS` preflight still answered as today.
- **V3 — API compat.** With key: `GET /api/health` and `GET /health` → 200, identical bodies; `/api/d/<scratch-dataset>/health`-equivalent dispatches to that dataset; `GET /api/definitely-not-a-route` → JSON 404 (assert `Content-Type: application/json`, body is not HTML); a TWREQUEST-signed bench call through `/api/messages/recent` succeeds and the same call's digest verifies against the stripped path.
- **V4 — blob exemption.** On the scratch node, enrol a member, announce + `PUT` a small blob, mint `POST /watch/stream-token`. Then with **no key**: `GET /api/blobs/<id>?stream_token=<t>` → 200 with exact bytes; `Range: bytes=0-99` → 206 with `Content-Range`; `HEAD` same URL → 200 headers, empty body. Negatives: same URL without `stream_token` → gate 401; token for a second blob used on the first → node 401; token after expiry (scratch TTL manipulation / expired row) → 401; `stream_token` on `/api/messages/recent` → no exemption (401 without key). Repeat the positive case on root `/blobs/<id>?stream_token=<t>`.
- **V5 — no regression.** Full `cargo test` green (report the count); bench `npm run test` (vitest) + `npm run build` green; with the gate enabled, a root-path signed call and a `/sync/*` node call behave exactly as with the gate disabled (same status/body), and a second scratch node can still pair/sync with the first.
- **V6 — soak the surface.** Load the bench through the scratch node in a real browser (assets, SPA navigation, a signed API call, a watch item playing via the V4 exemption). A dead stream must surface the bench's visible error, never a silent black screen.
- **V7 — secret hygiene.** `git grep` + filesystem search for the dummy key and for the real `TW_DEV_KEY` value (by hash) across the repo and node logs: zero hits. Node log contains no `key=` query strings from gate traffic.

Exit criterion: V1–V7 all pass on the scratch node. Only then may §7 be proposed for approval. Unit tests cover the gate decision table, prefix stripping (strip once, `/api` alone, `/api/d/...`), traversal rejection, and content-type/cache mapping; the curl/browser runs above are the proof, not the unit tests.

## 7. Cloudflare ingress split — separate later step (describe only, DO NOT DO)

Prerequisite: §6 exit criterion met + William's explicit approval. Performed by whoever owns the tunnel, in a maintenance moment, with Vite still running:

1. **Pre-flight:** confirm the dev node runs the new build with `TINYWEB_BENCH_DIR` + `TINYWEB_DEV_KEY` set, bench in place, and `https://localhost:8000/` answers gated-200 with the key from the box itself. Confirm `npm run dev` (Vite `:5173`) is still up as rollback.
2. **Ingress change (the only tunnel edit):** in the `dev.tinyweb.win` tunnel config, change that hostname's origin from Vite (`http://localhost:5173`) to the node (`https://localhost:8000`), with TLS verification off for the self-signed origin (`noTLSVerify: true` — the node's `state/keys` cert is stable, and clients pin `tls_cert_sha256` through `/health`, not through the tunnel). No other hostname, no other tunnel, no DNS change: `dev.tinyweb.win` already resolves to the tunnel. Restart/reload only `cloudflared` for the dev tunnel, only when approved.
3. **Post-change proof:** re-run V1–V4 and V6 through `https://dev.tinyweb.win` from a browser and from the dev phone (bench load, `?key=` bootstrap, signed API call, watch playback, founding-flow smoke). Root `/health` direct to `:8000` unchanged.
4. **Rollback:** revert the one ingress origin line to `http://localhost:5173` and reload the dev tunnel. No node rollback needed (the bench layer is additive and idle when unrequested); Vite serves again immediately.
5. **Aftermath (separate decision):** only after a soak period does anyone propose retiring the Vite dev process for the dev path. That proposal is not part of this design.

## 8. Risks to `dev.tinyweb.win`

| Risk | Impact | Mitigation |
|---|---|---|
| Gate scope too wide | Dev↔lab sync, LAN health checks, or signed direct calls 401 after enable | Gate is bench-surface only (§3); V5 proves root/sync parity; enable on scratch first, never first on dev. |
| Gate scope too narrow (TWREQUEST-header pass) | Unsigned probing of signed `/api/*` endpoints reaches handlers without the key | Handlers still verify TWREQUEST; unsigned `/api/*` without key still 401s; V0 may show the pass is unnecessary, in which case drop it. Residual accepted only with V0 evidence. |
| `/api` stripping bug (double-strip, `/d/` mangling) | Bench calls 404 or hit the wrong dataset | Strip exactly once at one place; V3 covers `/api`, `/api/d/<name>`, nested paths; unit tests pin the table. |
| SPA fallback swallows API 404s | Bench bugs become silent HTML 200s | API dispatch precedes fallback; V3 asserts JSON 404 for unknown `/api/*`. |
| Static path traversal | Node state (`state/storage`, keys) readable over the tunnel | Canonicalise under `bench_dir`, reject escapes/dotfiles; V1 traversal cases; bench dir holds only built public assets. |
| Key leakage (`?key=` in logs/history, key in repo) | Public bench + API access | §4 hygiene, V7 search, query-free gate logging, rotation procedure. The bootstrap URL is shared only over private channels, as today. |
| Bench staleness (no HMR, manual rebuild) | Dev tests run old bench code and mislead debugging | Disk-served refresh without restart (§5); bench page should show build identity; Vite remains available for bench development. |
| Tunnel → HTTPS self-signed origin (§7) | `cloudflared` TLS verify failure takes `dev.tinyweb.win` down at flip time | `noTLSVerify` in the same change; pre-flight from the box; Vite rollback is one ingress line. |
| Blob playback regression | Phone/bench video black-screens (the standing never-fail-silently rule) | V4 Range/HEAD/token matrix on scratch + V6 real playback before any tunnel talk; bench must surface stream errors visibly. |
| Cloudflare caching of gated content | Cached bench/`index.html` served without gate, or stale bench after rebuild | `no-cache` on `index.html`; hashed immutable assets are safe to cache; purge/verify through §7 post-change proof. |
| Downtime during §7 flip | `dev.tinyweb.win` briefly unavailable | Single-line ingress change with instant rollback; done only in an approved moment, never bundled with node deploys. |

## 9. Non-goals

No production/floyd/Pi/lab/dev restarts or reconfigures in this design's execution; no tunnel/DNS/Cloudflare edits (§7 only); no phone app changes (V0 may produce a spec for one — written in the implementation REPORT, not coded here); no Vite removal; no new crates; no changes to routes, records, signing, sync, or TLS.

## 10. Open questions (resolve in V0 / implementation REPORT)

1. How does the dev phone authenticate through the proxy today — key, cookie, TWREQUEST only, or `/api` vs root base? (§3 scope depends on it.)
2. Does anything besides the bench rely on Vite's `allowedHosts`/HMR websocket on `:5173`? If yes, it stays on Vite; the bypass covers the phone/bench path only.
3. Bench dir location on the dev box (`state/bench/` recommended) and who owns the rebuild copy step.
