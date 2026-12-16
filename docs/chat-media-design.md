# Chat media messages — design note

Status: design only (backlog `chat-media-messages`, queued behind the
audit fixes). No production code changes. Sources: the box parser
`~/TinywebRust/rust/src/api.rs`, `~/TinywebRust/src/proto/{content,
message,envelope}.proto`, `rust/src/blobs.rs`, `rust/src/photoposts.rs`,
`rust/src/photocomments.rs`, `rust/src/scanner.rs`. The matching brief
is `briefs/BRIEF-chat-media-design.md`; its ROUTES section quotes the
parser rows this note builds on.

## 1. Record shape: reuse the blob plumbing, add no new record

A media message is an ordinary chat message whose payload references
one already-announced blob. Nothing new is allocated: no new content
type, no new route, no new table.

**The reference (already in the schema).** `DirectMessage.media_ref`
(field 2) and `GroupMessage.media_ref` (field 3) already exist as
optional `bytes`. Proposal: when a message carries media, `media_ref`
holds exactly the 32-byte `blob_id` (SHA-256 of the ciphertext) of a
`BlobAnnouncement`. `text` stays the caption (possibly empty). The
transport is unchanged: the payload rides inside the existing
`Message` (header / payload_nonce / ephemeral_pubkey /
payload_ciphertext / keywraps / signature / session_id /
message_index), submitted via `POST /messages/submit` and read back
via `/messages/recent`, `/messages/conversation`,
`/messages/conversations`. Group media uses the session path exactly
like group text (non-empty `session_id`, ratchet index); direct media
uses per-recipient wraps exactly like direct text.

**The blob (already built).** The media bytes follow the Phase D1
flow end to end:

1. The sending device prepares the media (see §2), encrypts it under
   a fresh per-blob key, and computes `blob_id = SHA256(ciphertext)`.
2. It submits a `BlobAnnouncement` (content type 165) via
   `POST /content/submit` with `kind` = `"photo"` or `"video"`,
   `filename` as captured, `group_id` = the conversation id (16
   bytes; empty for a direct thread, matching how the announcement
   already scopes group posts), and key distribution by exactly one
   of the two existing modes: `key_wraps` (one `BlobKeyWrap` per
   recipient device, the `sessions::compute_distribution` set) or
   `session_id` + `group_id` referencing the sender session. The
   record is signed (`TWBLOB` digest, fields 1–15) and carried in
   the clear, as today.
3. It uploads the ciphertext with `PUT /blobs/:id`; the box checks
   hash, announced size, and the size cap, and stores the bytes
   under `state/blobs` named by hex id.
4. It then sends the chat message above referencing that `blob_id`.
   Ordering rule: announce → PUT → message. A message must never
   reference a blob whose bytes the sending box does not yet hold
   (the Watch precedent: `handle_content_submit` refuses a watch
   item whose media blob bytes are not held).

**Receiving.** A client that decrypts a payload with a non-empty
`media_ref` fetches `GET /blobs/:id` (enrolled-member auth; the key
wrap is the decryption gate, the box never inspects bytes), unwraps
the blob key from its `BlobKeyWrap` (or derives it via the session),
decrypts, and renders inline (§3). Sync needs no change: messages
already replicate via `/sync/message-digests` + `/sync/message-pull`,
announcements are ordinary gossiped envelopes (type 165), and blob
bytes replicate via `/sync/blob-fingerprint`, `/sync/blob-ids`,
`/sync/blob`.

**Deletion.** Reuse the existing tombstone: a later
`BlobAnnouncement` version with `deleted = true` (sender, or a
recorded parent of the sender) sweeps the bytes on submit and lazily
on blob access. The message itself remains as history with a dead
reference; clients render a "media removed" placeholder (§3). No
message-edit semantics are introduced.

**What is genuinely new:** only client behavior — media preparation,
the `media_ref = blob_id` convention, and inline rendering. If a
future need appears (multiple attachments, explicit width/height/
duration metadata), the honest extension is new optional fields on
`DirectMessage`/`GroupMessage`, not a parallel record; v1 does not
need them because clients can read dimensions from the decrypted
bytes.

## 2. Preparation model: the photo wall, on the client

The photo wall is the model: a photo blob is announced (165), its
bytes move via `PUT /blobs/:id`, a signed `PhotoPostRecord` (184)
points at the `blob_id`, and comments (`PhotoCommentRecord`, 176)
hang off the same id. Chat media is the same shape with the chat
message playing the post's role.

One fact to state plainly: **there is no server-side downscale or
transcode anywhere today, and this design adds none.** The blob
layer is deliberately format-agnostic (`rust/src/blobs.rs`: "`kind`
is only the coarse class (`photo`/`video`/`file`) the sender claims,
and no filename extension or media format is ever inspected here"),
and Watch stores library bytes "byte for byte (no transcoding,
ever)". So preparation — downscale, re-encode, thumbnail — is
client-side, on the sending device, before encryption, following
the photo-wall flow:

- **Photo:** decode → downscale to the §5 cap → re-encode JPEG →
  encrypt → announce → PUT → message. The announced `size` is the
  prepared ciphertext size, so every client can show progress and
  enforce the cap before downloading.
- **Video:** trim/re-encode to the §5 cap on device where the OS
  offers it; otherwise send the original if it is under the cap and
  refuse (visibly) if it is not. No box-side transcoding, ever —
  the box holds ciphertext only and must stay that way.
- **Thumbnail:** v1 derives it at render time from the decrypted
  bytes (bench: canvas/object URL; iPhone/Android: platform image
  APIs). A separate thumbnail blob is a v2 optimization, not v1
  scope; it would be a second announcement + `media_ref`-adjacent
  field and is explicitly deferred.

## 3. Inline rendering (one record, three renderers)

The thread renders messages in timestamp order today; a media
message is one bubble in that same stream on every client:

- **Bench (web UI, `ConversationView`):** after decrypting the
  payload, if `media_ref` is non-empty, fetch the blob, decrypt,
  and render an `<img>` (photo) or `<video controls preload=
  "metadata">` (video) inside the bubble, caption text below it.
  While bytes are missing (announced, not yet synced) show a
  sized placeholder with a retry; on tombstone show "media
  removed". Blob GET already answers `Range` with 206/
  `Content-Range`/`Accept-Ranges` (`blob_bytes_response`), so
  video seeking works without a stream token; the
  `/watch/stream-token` path stays Watch-only.
- **iPhone:** same flow with platform types — `UIImage` view for
  photos, `AVPlayer` for video (it probes with byte ranges, which
  the 206 behavior above already satisfies). Fetch is on scroll
  into view, cached decrypted in memory/app cache keyed by
  `blob_id`; never write plaintext media to shared storage.
- **Android:** mirrors iPhone exactly (Coil/Glide-style image
  loading from decrypted bytes, ExoPlayer/Media3 for video), same
  placeholder and removed states, same cache discipline.

All three clients must handle the same four states identically:
ready, bytes-not-yet-held (placeholder), tombstoned (removed), and
decrypt-failed (visible error — never a silent blank bubble; the
standing never-fail-silently rule).

## 4. Monitoring: the gap, stated plainly

**Today the box classifier is text-only, and a media-only message
is invisible to it.** Evidence: `rust/src/scanner.rs` defines
`TextClassifier::classify(&self, text: &str)`; `BoxScanner::
scan_message` (called from `scan_stored_message` in api.rs at
ingest, forward-only) opens the message with the box's shares,
extracts only `DirectMessage.text` / `GroupMessage.text`, and
returns early — no scan, no flag — when `text.trim().is_empty()`.
It never looks at `media_ref`, and the box cannot see media
plaintext anyway unless it holds a blob key wrap, which the
monitoring share distribution does not grant. The monitoring read
APIs (`/monitoring/thread`, `/monitoring/messages`) return the
stored records, so a parent at Full level sees that a message
exists, but nothing classifies its picture or video. Shipping
chat media without saying this would quietly widen the exact
surface monitoring exists to cover.

**Proposal (in order):**

1. **v1 (with the first slice): caption + metadata honesty.** The
   caption `text` is classified exactly as today (no scanner
   change). In the monitoring thread/messages responses, a message
   with non-empty `media_ref` is marked as media-carrying with its
   `kind`/`size` from the announcement, labelled "media — not
   auto-scanned". Monitoring UI shows the same label. This is a
   small server change (join the blob projection when serializing
   monitoring records) plus client labeling — no classifier change,
   no new record.
2. **v2 (separate brief, not this feature): an image classifier**
   behind the same flag pipeline — either on the key-holder box
   (requires deliberately wrapping blob keys to the box reader for
   monitored kids' conversations, a visibility decision William
   must approve explicitly) or on-device on the kid's phone with
   flags reported up. Until William picks one, media content is
   **not** auto-scanned and the design says so in the UI, in this
   note, and in the release notes. Video scanning is out of scope
   for both options until an image path proves itself.

## 5. Size / type limits proposal

- **Where checks live:** the box stays format-agnostic (hash +
  size only). Allowlist and dimension/duration caps are enforced
  on the sending client at preparation time — the Watch precedent
  (`WatchLibraryItem.format` is "client-enforced"). The one
  server-side change: chat-referenced announcements get a tighter
  size cap than the library's 2 GiB.
- **Proposal:** photos — JPEG/PNG/WebP/HEIC, max 2048 px on the
  long edge after downscale, ciphertext ≤ 10 MiB. Videos —
  MP4 (H.264/AAC) or WebM, ≤ 60 s, ≤ 720p, ciphertext ≤ 50 MiB.
  Announce-time rule: a `BlobAnnouncement` with `kind` photo/video
  whose `group_id` names a conversation and whose `size` exceeds
  the chat cap is refused at `verify_blob_envelope` time (logged,
  400) — this needs a named constant beside `MAX_BLOB_BYTES`
  (which stays 2 GiB for library/file blobs). Everything else
  (`file` kind in chat, other formats, oversize) is refused by the
  sending client with a visible reason, never silently dropped.
- These numbers are a starting proposal for William to tune, not
  derived from a parser constant; the parser's only hard numbers
  today are `MAX_BLOB_BYTES` = 2 GiB and the photo-wall text caps
  (`MAX_CAPTION_BYTES` 2000, `MAX_TEXT_BYTES` 4096), which captions
  inherit unchanged.

## 6. Build slices and exact proof steps

Ordering is fixed: **bench first, iPhone second, Android mirrors
iPhone.** The server needs only the §5 announce-cap change (and
the §4 monitoring label) before slice 1; everything else already
exists. All proof is on the lab fixture only — never floyd/prod,
never a running node, no Mac simulator (iPhone proof is a physical
device or an explicitly approved alternative, else the slice is
reported unproven on device).

**Slice 0 — server cap + monitoring label (Rust).**
Proof: `cargo test` green in `rust/`; a unit/integration test
submits an oversize chat announcement and observes the logged 400,
and a monitoring thread read for a media message shows the
"not auto-scanned" marker while its caption still flags.

**Slice 1 — bench (web UI).**
Send path (prepare → encrypt → announce → PUT → message) and
inline rendering with the four states of §3.
Proof, scripted against the lab box, step by step with status
codes: announce (200 via `/content/submit`), PUT bytes (200,
`status: stored`), message submit (202 `accepted`), second lab
member fetches the thread (`/messages/conversation`), GETs the
blob (200; a `Range` request returns 206 with `Content-Range`),
decrypts, and the bytes hash-match the original prepared file.
Then: tombstone the blob and observe the "media removed" state;
send an oversize photo and observe a visible client refusal.
Bench vitest + build green.

**Slice 2 — iPhone.**
Same send/receive flow in the iOS client; Android does not start
until this slice's proof passes.
Proof: on a physical iPhone on the lab, send a photo and a short
video to the bench client and receive one of each back; each
renders inline, video plays and seeks; tombstoned media shows
"removed"; a media-only message from a monitored lab kid shows
the §4 "not auto-scanned" label in the parent's monitoring view
while a flagged caption still produces a flag.

**Slice 3 — Android mirrors iPhone.**
Same record, same four states, same caps, reusing the iPhone
slice's test media and steps verbatim (substituting the Android
device); cross-client proof: Android ↔ bench and Android ↔ iPhone
media exchange on the lab, plus the same tombstone and monitoring
-label checks. Any platform difference found is written back into
this note before the slice is called done.

**Regression gate for every slice:** full `cargo test` for the
server, bench vitest + build when the web UI changes, and the
existing text-only chat, photo-wall (`/photo-posts`,
`/photo-comments`), and Watch flows re-run on the lab to show the
shared blob plumbing did not move under them.
