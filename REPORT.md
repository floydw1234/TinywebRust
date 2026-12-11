# Watch playback stuck at 0:00 — lab reproduction, failing hop, fix

Brief: [BRIEF-watch-playback.md](briefs/BRIEF-watch-playback.md). Lab only.
Nothing was deployed to the dev or prod nodes, and the dev box was not tested.

## Verdict — which side the fault was on

The box's stream chain that AVPlayer actually uses (signed list, signed
token mint, unsigned token fetch with GET byte ranges) is clean end to end
on the lab, before and after this change. One server-side defect was found
and fixed: a HEAD probe on the stream URL returned 405, which a player
reads as a dead stream. The live phone failure itself is not reproduced by
the lab server chain, so on this evidence it sits on the phone/front side,
not in the box's stream handler — see "What the phone must be doing" below,
including the one server behaviour that exactly produces a silent dead
stream when the phone builds its URL inconsistently.

## Lab setup

- Fresh lab node from this worktree's binary
  (`rust/target/debug/tinyweb`, branch `wt-watchplayback`) in its own
  network namespace `twwatch`, state at `~/tinyweb-node-lab-watch/`,
  `TINYWEB_DATASETS=parents`, API on `https://127.0.0.1:18011`
  (`/d/parents` is Family A). Started with
  `~/tinyweb-node-lab-watch/start-lab-watch.sh`; it is still running
  (pid found via `ss -tlnp` on port 18011 inside `twwatch`).
- The running shared lab node (`~/tinyweb-node-lab`) was only read, never
  restarted or written. Its `parents` dataset has 0 watch items and its
  founder keys are not ours, so the test family was founded fresh on the
  new lab node instead.
- Test media: `ffmpeg` testsrc + sine, H.264/AAC, `+faststart`
  (moov at the front, same shape as the reported file), 55,293 bytes,
  sha256 `d395b523a44329103144ab584a629fe4daa511840f1a74b434a417da7b3b75b7`.
  Added the way a client adds it: library blob announcement (content
  165) → `PUT /blobs/<id>` → watch item envelope (content 166).

## Scripted client chain — proof

Script: [labproof_watchplayback.py](scripts/labproof_watchplayback.py)
(reuses the signed-request helpers from
[labproof_p2p3.py](scripts/labproof_p2p3.py)). Final run against the
fixed lab node: **20/20 passed.**

| Step | Result |
| --- | --- |
| Founder setup at `/d/parents` | 200 (409 on re-run, already founded) |
| Member enrolled | 200 |
| Library blob announcement (165) | 202 accepted |
| `PUT /blobs/<id>` mp4 bytes | 200 stored, 55,293 bytes |
| Watch item envelope (166) | 202 accepted |
| `GET /d/parents/watch/items` as member | 200, count=1, all fields incl. `media_blob_id`, `format=mp4` |
| `POST /d/parents/watch/stream-token` | 200, 64-hex token, `expires_at` = +6h |
| Probe `Range: bytes=0-1` (AVPlayer's first probe) | 206, `Content-Range: bytes 0-1/55293`, `Accept-Ranges: bytes`, `Content-Type: video/mp4`, `Content-Length: 2`, 2 bytes |
| Probe `Range: bytes=0-0` | 206, 1 byte |
| Sequential 16 KiB range GETs, reassembled | 206 each, 55,293/55,293 bytes, sha256 matches the mp4 exactly |
| Open-ended `bytes=55283-` / suffix `bytes=-10` | 206, last 10 bytes |
| Unsatisfiable `bytes=55293-` | 416 |
| Full GET, no Range | 200, 55,293 bytes |
| HEAD `Range: bytes=0-1` | **before fix: 405** → after fix: 206, 0 body bytes, `Content-Length: 2` |
| Two range GETs on one keep-alive connection | 2×206, bodies byte-exact |
| Bad token / no auth at all | 401 / 401 |
| Same stream URL without the `/d/parents` prefix | 401 (token and blob unknown to the primary dataset) |

Route gate, checked in code before testing: `/watch/items`,
`/watch/progress`, `/watch/stream-token`, `/watch/tv`, `/watch/couch`,
`/watch/chat`, prefix `/watch/items/<id>` and `/blobs/<id>` all match
`route()` in [api.rs](rust/src/api.rs:899), and range serving is
`blob_bytes_response` in [api.rs](rust/src/api.rs:7163). Every field
above was contract-checked against those handlers, not just unit tests.

## Fix landed (server side, this worktree)

[api.rs](rust/src/api.rs:2332): `HEAD` on `/blobs/<id>` now answers
exactly like GET — same status, `Content-Range`, `Accept-Ranges`,
`Content-Type`, and the GET `Content-Length` — with no body on the
wire (`Response.suppress_body`, honoured in `write_response`,
[api.rs](rust/src/api.rs:1733)). Before this, HEAD returned
`405 Method Not Allowed`, a dead-stream answer to any player or proxy
that probes with HEAD. The OPTIONS allow-list for `/blobs/` now
includes HEAD. New committed test
`head_blob_answers_like_get_without_body_on_the_wire` covers ranged
and full HEAD, bad token (401), and that other methods stay 405.

## What the phone must be doing (evidence-based, not a guess)

The GET-range chain AVPlayer uses (it probes with
`GET Range: bytes=0-1`, then ranged GETs) passes completely on the
lab, so the box is not refusing or corrupting the phone's playback
requests. Two live-path differences remain, neither reachable from
the lab and neither in this repo:

1. **URL consistency through the front.** The phone's signed calls and
   its playback URL share one base
   (`TinyWebClient.playbackURL` in `TinyWeb/Protocol/Client.swift:1834`,
   base `https://dev.tinyweb.win/api` from `Config.xcconfig`). On the
   lab we proved the exact failure this produces when it goes wrong:
   list and token-mint succeed, but if the URL AVPlayer loads drops
   the dataset/base segment that the item lives under, the fetch is
   401 and the player sits on a black frame forever. The check for the
   live build is to log the final playback URL's host and path (never
   the token) next to the base used for `/watch/items`, and confirm
   they carry the same prefix end to the box.
2. **A stall never surfaces.** In the iOS TV player
   (`TinyWeb/UI/WatchViews.swift`, `TVPlayerView.startPlayerForCurrentItem`,
   around line 1006 in `tinywebIosApp` and line 477 in
   `tinywebIosApp-work`), `errorText` is only set when the item reaches
   `.failed` or the token mint throws. An item stuck in `.unknown`
   (server accepts, player never ready) shows the reported symptom
   exactly: black screen, "Playing" from TV state, 0:00, no error.
   The exact iOS change needed: in `startPlayerForCurrentItem`, also
   observe the item's `error` and add a not-ready timeout that sets
   `errorText` (for example "Playback never started — the stream did
   not answer") when status is still not `.readyToPlay` after a few
   seconds, and log `playerItem.error`'s domain, code and the failing
   URL path. That log is the evidence that will name the live hop;
   without it the failure stays invisible, which is how this report
   arrived with no error attached.

The iOS app lives outside this worktree, so per the worktree-only
instruction only the server fix was landed here; the two phone items
above are stated precisely instead of being edited elsewhere.

## Second bug — dead stream must never be a silent black screen (bench)

Confirmed on the bench: in `webui/src/pages/Watch.tsx`
(`port/webui` worktree, `TinyWebC-wt-webui`), `play()` sets
`playErr` only when the stream-token request throws. The `<video>`
element (around line 489) has no `onError` handler, so once a token
is minted, a dead stream (401, 404, network) fails silently — the
exact black screen from the report. The exact bench change needed,
in that worktree, is to add to the `<video>` element:

```tsx
onError={() => setPlayErr('Playback failed — the stream did not answer. Try again.')}
```

and likewise surface `video.error` on `onStalled` if desired. The
bench is not part of this worktree or branch (it was merged
separately to `port/webui`), so this fix is specified here rather
than landed; no bench files were touched, so bench vitest was not run.

## Suites

- `cargo test` (this worktree): **528 passed, 0 failed** (plus 9 in
  the second test target), including the new HEAD test and all
  existing watch, stream-token, and range tests.
- Lab proof after rebuilding and restarting the lab node:
  20/20 passed (table above).
- Bench vitest: not run — no webui files in this worktree were changed.

## Notes and limits

- The shared lab node's `parents` dataset holds no watch item and
  could not be signed into, so the chain was proven on a fresh lab
  node under the same dataset name and prefix shape. The dev and
  prod nodes were not touched, per the brief.
- The earlier finding that a played item reached 85s on the dev box
  is consistent with this result: token mint and progress work
  there, and only the AVPlayer fetch leg is unproven live.
