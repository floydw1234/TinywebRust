# BRIEF: Watch playback stuck at 0:00 on the phone — reproduce on the lab, find the failing hop, fix it

## Symptom (live report, William, Dec 10, 2026)
On the iPhone, opening the watch item "Goldilocks" shows the player with state
"Playing", position stuck at 0:00 of 5:36, black screen, the system's no-video
glyph, and NO error. Verified read-only on the dev box (do NOT test there —
William's household): the mp4 blob is intact (9,973,924 bytes, ftyp+moov at the
front), the box is healthy, and watch_progress shows an earlier play reached 85s.
So the break is in the phone-side stream fetch chain. Bench playback was also
never click-through verified (Dec 7 note) — treat phone playback as never
live-proven on any client.

## ROUTES (from the box parser, api.rs — verify against the code, ROUTE-GATE)
- /watch/items (GET) and /watch/items/<id> prefix routes
- /watch/stream-token (Route::WatchStreamToken)
- /watch/progress, /watch/tv, /watch/couch, /watch/chat
The stream bytes move through blob_bytes_response with Range support
(api.rs:7146). AVPlayer is the real client on iOS: it probes with byte ranges
and requires correct 206/Content-Range/Accept-Ranges behavior.

## Task
1. Reproduce against the LAB node only (~/tinyweb-node-lab on spark; Family A).
   Add a short test mp4 watch item if the lab has none. Drive the exact client
   chain with a script: list items, mint a stream token as a lab member, fetch
   the stream the way AVPlayer does (initial probe + sequential Range GETs).
2. Find the failing hop and fix it on the server side if the fault is there
   (token shape, route matching, range handling, content type, auth).
   Contract-check every request/response field against api.rs — unit tests on
   one side are NOT verification.
3. If the server chain proves clean end to end, produce a precise iOS failure
   report instead: what the phone must be doing wrong, with the server evidence,
   and the exact iOS change needed (file + function). Do not guess — evidence.
4. Second bug, in scope on the bench: a dead stream must surface a visible
   error in the player, never a silent black screen (standing rule: never fail
   silently). If the bench player swallows stream errors, fix that too.
5. Suites green: cargo test for the server; bench vitest if you touch the webui.

## Proof required in your report
The scripted client chain against the lab, step by step with status codes and
byte counts, ending in a full successful stream fetch (or the exact failing
step with the server's response). State plainly which side the fault was on.
