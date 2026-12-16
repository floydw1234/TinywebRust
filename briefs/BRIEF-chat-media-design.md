# BRIEF: Chat media messages — design note first (chat-media-messages)

## Context (William, Dec 15, 2026)

Backlog item `chat-media-messages`: send a picture or video inside a chat
thread, on all clients (bench web UI, iPhone, Android). William queued it
behind the audit fixes and said it needs a short design note first. This
brief is DESIGN ONLY: no production code changes. The deliverable is
`docs/chat-media-design.md` in this worktree, committed, covering the
record shape, inline rendering, monitoring interaction, size/type limits,
build-slice ordering, and exact proof steps (see Task below).

Hard rules for this task: never touch floyd/prod or running nodes; no Mac
simulator; do not merge or push. Worktree `~/tw-wt-chatmedia` (branch
`wt-chatmedia`, off TinywebRust main `bcedc41`) was verified clean before
this brief was written.

## ROUTES (from the box parser, `~/TinywebRust/rust/src/api.rs` — copied verbatim, ROUTE-GATE)

Route enum rows (api.rs, `pub enum Route`):

```rust
    /// `POST /messages/submit` (messagesApi.c)
    SubmitMessage,
    /// `GET /messages/recent` (userMessagesApi.c)
    RecentMessages,
    /// `GET /messages/conversation` (userMessagesApi.c)
    Conversation,
    /// `GET /messages/conversations` (userMessagesApi.c)
    Conversations,
    /// `GET /users` (userMessagesApi.c)
    Users,
    /// `POST /content/submit` (Phase C2, DESIGN.md §5)
    ContentSubmit,
    /// `GET /content/recent` (Phase C2, DESIGN.md §5)
    ContentRecent,
    /// `PUT|GET /blobs/:id` — blob ciphertext transfer (Phase D1).
    Blob { blob_id: String },
    /// `GET /monitoring/conversations` — a kid's conversations (metadata).
    MonitoringConversations,
    /// `GET /monitoring/thread` — one thread's stored records (Full).
    MonitoringThread,
    /// `GET /monitoring/messages` — recent records across a kid's threads (Full).
    MonitoringMessages,
    /// `GET /monitoring/flags` — a kid's flag inbox (metadata).
    MonitoringFlags,
    /// `GET|PUT /family/monitoring` — founder-only monitoring switch.
    FamilyMonitoring,
    /// `POST /watch/stream-token` — issue a playback token.
    WatchStreamToken,
    /// `GET /photo-comments` — comments on one photo blob.
    PhotoComments,
    /// `GET /photo-posts` — photo-wall posts (live photo blobs + posts).
    PhotoPosts,
    /// `GET /sync/blob-fingerprint` — this box's blob-set fingerprint.
    SyncBlobFingerprint,
    /// `GET /sync/blob-ids` — every blob id this box holds.
    SyncBlobIds,
    /// `GET /sync/blob?id=` — one blob's ciphertext, raw.
    SyncBlob,
    /// `GET /sync/message-digests` — every chat message digest held.
    SyncMessageDigests,
    /// `POST /sync/message-pull` — serve chat messages by digest.
    SyncMessagePull,
```

Path-to-route rows (`pub fn route(path: &str) -> Route`, exact matches):

```rust
        "/messages/submit" => Route::SubmitMessage,
        "/messages/recent" => Route::RecentMessages,
        "/messages/conversation" => Route::Conversation,
        "/messages/conversations" => Route::Conversations,
        "/users" => Route::Users,
        "/content/submit" => Route::ContentSubmit,
        "/content/recent" => Route::ContentRecent,
        "/monitoring/conversations" => Route::MonitoringConversations,
        "/monitoring/thread" => Route::MonitoringThread,
        "/monitoring/messages" => Route::MonitoringMessages,
        "/monitoring/flags" => Route::MonitoringFlags,
        "/family/monitoring" => Route::FamilyMonitoring,
        "/watch/stream-token" => Route::WatchStreamToken,
        "/photo-comments" => Route::PhotoComments,
        "/photo-posts" => Route::PhotoPosts,
        "/sync/blob-fingerprint" => Route::SyncBlobFingerprint,
        "/sync/blob-ids" => Route::SyncBlobIds,
        "/sync/blob" => Route::SyncBlob,
        "/sync/message-digests" => Route::SyncMessageDigests,
        "/sync/message-pull" => Route::SyncMessagePull,
```

Prefix route (`route()`, fallback arm):

```rust
            if let Some(rest) = path.strip_prefix("/blobs/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return Route::Blob {
                        blob_id: rest.to_string(),
                    };
                }
            }
```

Allowed-methods rows (`allowed_methods_for`):

```rust
        _ if path.starts_with("/blobs/") => "GET, HEAD, PUT, OPTIONS",
        "/monitoring/conversations" | "/monitoring/thread" | "/monitoring/messages"
        | "/monitoring/flags" => "GET, OPTIONS",
        "/family/monitoring" => "GET, PUT, OPTIONS",
        "/watch/stream-token" => "POST, OPTIONS",
        "/games" | "/game-chat" | "/photo-comments" | "/photo-posts" | "/events/rsvps" | "/lobby/presence"
        | "/lobby/signals" | "/announcements" | "/chores" => {
            "GET, OPTIONS"
        }
        "/sync/blob-fingerprint" | "/sync/blob-ids" | "/sync/blob" => "GET, OPTIONS",
        "/sync/message-digests" => "GET, OPTIONS",
        "/sync/message-pull" => "POST, OPTIONS",
```

Blob transfer handlers (api.rs doc comments, verbatim):

```rust
/// `PUT /blobs/:id` — upload one blob's ciphertext. The id
/// is the SHA-256 of the ciphertext: the node recomputes it,
/// checks the length against the signed announcement, and
/// refuses (logged) a hash mismatch, a size mismatch, an
/// oversize body, an unknown/tombstoned announcement, or a
/// collision with different existing bytes. Re-uploading
/// identical bytes is idempotent. The node never inspects
/// the bytes beyond hashing them.
```

```rust
/// `GET /blobs/:id` — download one blob's ciphertext.
/// Enrolled members only; an unknown (or tombstoned, or
/// announced-but-never-uploaded) id is a 404. Possession of
/// a key wrap is the decryption gate, exactly as with
/// messages: the node cannot tell whether the caller can
/// decrypt, and does not try.
```

Content-submit row for blobs (api.rs, `handle_content_submit` doc):

```rust
/// - 165 (`CONTENT_BLOB_ANNOUNCEMENT`): a blob announcement
///   version, verified in full by
///   [`crate::blobs::verify_blob_envelope`]; the requester
///   must be the record's acting member. The stored envelope
///   is folded into the blobs projection before replying,
///   and a tombstone sweeps the blob's bytes. (Signed but
///   not encrypted, like events/reactions/locations; the
///   blob bytes themselves move via `PUT /blobs/:id`.)
```

### Proto / content types (verbatim from `~/TinywebRust/src/proto/`)

Chat message payloads (`content.proto`):

```proto
message DirectMessage {
  string text = 1;
  bytes media_ref = 2;             // Optional reference id or small blob
  uint64 reply_to_timestamp = 3;  // Optional: reference to message being replied to
}

message GroupMessage {
  string text = 1;
  bytes group_id = 2;              // 16 bytes
  bytes media_ref = 3;             // Optional
  uint64 reply_to_timestamp = 4;
}
```

Chat transport (`message.proto`):

```proto
message MessageHeader {
  uint32 version = 1;              // Protocol version (currently 1)
  uint64 timestamp = 2;            // UNIX epoch seconds
  bytes sender_pubkey = 3;         // 32 bytes Ed25519 public key
  repeated bytes recipients_pubkey = 4; // 32 bytes each - all recipients (for group messages)
  bytes group_id = 5;              // Optional: 16 bytes group identifier (empty if direct message)
}

message Message {
  MessageHeader header = 1;                    // Message metadata
  bytes payload_nonce = 2;                      // 24 bytes nonce for payload encryption
  bytes ephemeral_pubkey = 3;                   // 32 bytes ephemeral Ed25519 public key
  bytes payload_ciphertext = 4;                 // Encrypted payload + MAC
  repeated MessageRecipientKeyWrap keywraps = 5;      // Per-recipient encrypted keys (for multi-recipient)
  bytes signature = 6;                         // 64 bytes Ed25519 signature over header + payload
  bytes session_id = 7;                        // Optional: 16 bytes sender-session id (DESIGN.md §9).
  uint64 message_index = 8;                    // Sender-session ratchet index (session messages only)
}
```

Blob announce type 165 (`envelope.proto` + `content.proto`):

```proto
  CONTENT_BLOB_ANNOUNCEMENT = 165;

message BlobKeyWrap {
  bytes recipient_member_pubkey = 1; // 32 bytes Ed25519
  bytes recipient_device_pubkey = 2; // 32 bytes Ed25519 (wrap target)
  bytes ephemeral_pubkey = 3;        // 32 bytes, per-wrap ephemeral
  bytes key_nonce = 4;               // 24 bytes nonce for the key box
  bytes wrapped_key = 5;             // Sealed blob key + MAC (48 bytes)
}

message BlobAnnouncement {
  bytes blob_id = 1;               // 32 bytes: SHA-256 of the ciphertext
  uint64 size = 2;                 // Ciphertext size in bytes
  string kind = 3;                 // "photo" | "video" | "file" (coarse class, not a format)
  string filename = 4;             // Original filename (metadata; may be empty)
  bytes sender_member_pubkey = 5;  // 32 bytes: member who sent the blob
  bytes sender_device_pubkey = 6;  // 32 bytes: device that sent it
  uint64 created_at = 7;           // Seconds since epoch
  uint64 updated_at = 8;           // Seconds since epoch; the version clock
  bool deleted = 9;                // Tombstone: this version deletes the blob
  bytes group_id = 10;             // 16 bytes conversation id, or empty
  bytes session_id = 11;           // 16 bytes sender-session id, or empty
  repeated BlobKeyWrap key_wraps = 12; // Per-device blob-key wraps (empty in session mode)
  bytes signature = 13;            // 64 bytes Ed25519, by the actor device key
  bytes actor_member_pubkey = 14;  // 32 bytes: member issuing this version
  bytes actor_device_pubkey = 15;  // 32 bytes: that member's device (signer)
  bool library = 16;               // Watch library media: raw file bytes, no key wraps
}
```

Blob constants (`rust/src/blobs.rs`, verbatim):

```rust
pub const CONTENT_BLOB_ANNOUNCEMENT: u32 = 165;
pub const MAX_BLOB_BYTES: u64 = 2 * 1024 * 1024 * 1024;
```

Photo-wall types (`envelope.proto`, `rust/src/photoposts.rs`,
`rust/src/photocomments.rs`):

```proto
  // Photo-wall comment on one blob (signed JSON payload).
  CONTENT_PHOTO_COMMENT = 176;
```

```rust
/// `CONTENT_PHOTO_POST`.
pub const CONTENT_PHOTO_POST: u32 = 184;

pub struct PhotoPostRecord {
    pub post_id: [u8; POST_ID_SIZE],
    pub blob_id: [u8; 32],
    pub caption: String,
    pub poster_member_pubkey: [u8; PUBKEY_SIZE],
    pub poster_device_pubkey: [u8; PUBKEY_SIZE],
    pub created_at: u64,
    pub signature: [u8; 64],
}
```

```rust
/// `CONTENT_PHOTO_COMMENT`. Next free after `CONTENT_GAME_CHAT` (175).
pub const CONTENT_PHOTO_COMMENT: u32 = 176;

pub struct PhotoCommentRecord {
    pub photo_blob_id: [u8; 32],
    pub comment_id: [u8; COMMENT_ID_SIZE],
    pub text: String,
    pub actor_member_pubkey: [u8; PUBKEY_SIZE],
    pub actor_device_pubkey: [u8; PUBKEY_SIZE],
    pub created_at: u64,
    pub signature: [u8; 64],
}
```

Photo-wall reads (api.rs doc comments, verbatim):

```rust
/// `GET /photo-comments?photo=<hex>&since=<unix seconds>` —
/// comments on one photo blob, posting order (envelope ingest
/// order). Any enrolled member may read.
```

```rust
/// `GET /photo-posts` — every live photo blob left-joined
/// with its post (if any), newest first. Any enrolled
/// member may read.
```

## Task

Write `docs/chat-media-design.md` in this worktree (DESIGN ONLY — no
production code changes) covering:

1. The record shape for a media message, reusing the existing blob
   plumbing above (announce 165 + `PUT|GET /blobs/:id` transfer, with
   the photo-wall prep/downscale flow as the model). Name the exact
   existing fields reused; flag anything genuinely new.
2. How a media message renders inline in a thread on bench, iPhone,
   and Android (same record, per-client rendering).
3. How it interacts with monitoring. The box classifier today is
   text-only (`rust/src/scanner.rs`, `TextClassifier::classify(&str)`,
   called from `scan_stored_message` in api.rs) — state the gap for
   media plainly and propose how to close it. Do not hide it.
4. A size/type limits proposal (the blob layer cap today is
   `MAX_BLOB_BYTES` = 2 GiB and the layer is format-agnostic; say
   what chat media should allow and where the check lives).
5. Ordering of build slices: bench first, iPhone second, Android
   mirrors iPhone.
6. The exact proof steps for each slice (commands + observable
   outcomes), lab-only, never floyd/prod.

Commit the brief and the design note as separate commits on
`wt-chatmedia`. Do not merge or push.

## Proof required in your report

- `git log` / `git status` showing both commits on `wt-chatmedia`,
  worktree otherwise clean, no production files changed
  (`git diff --stat` against `bcedc41` lists only the brief and the
  design note).
- The design note exists at `docs/chat-media-design.md` and covers
  all six Task items.
- Report written to `~/worker-logs/chatmedia-design-report.md`, then
  `touch /tmp/chatmedia-design.done`.

## Out of scope

Any production code change (server, bench, iPhone, Android), any new
content type allocation, any test run against floyd/prod or a running
node, and any Mac simulator work.
