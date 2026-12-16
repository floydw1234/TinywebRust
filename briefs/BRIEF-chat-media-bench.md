# BRIEF: Chat media messages — bench-first slice (chat-media-messages)

## Context

Backlog item `chat-media-messages`: send a picture or video inside a
chat thread. The design note `~/tw-wt-chatmedia/docs/chat-media-design.md`
(read-only reference; do NOT merge that branch) fixes the record shape,
the four render states, the monitoring honesty rule, the size/type caps,
and the slice order: **bench first, iPhone second, Android mirrors
iPhone**. This brief covers ONLY the bench-first slice (design Slice 0
server minimum + Slice 1 bench). iOS/Android are out of scope here.

Worktree `~/tw-wt-chatmedia-bench` (branch `wt-chatmedia-bench`, off
TinywebRust main `bcedc41`). Never touch floyd/prod, dev/lab/Pi nodes,
or the Mac simulator. No merge, no push.

## Scope (this slice)

1. Bench web UI (`client/web-ui`): composer attach button, pick
   photo/video, prepare on device (downscale photo, cap checks with
   visible refusal), encrypt under a fresh per-blob key, announce via
   content type 165 + `POST /content/submit`, upload bytes via
   `PUT /blobs/:id`, then send the chat message referencing the blob
   (`media_ref` = 32-byte `blob_id`), ordering announce → PUT → message.
2. Inline render in `ConversationView`: `<img>` / `<video controls>` in
   the bubble, caption below, with the design's four states handled
   identically: ready, bytes-not-yet-held (placeholder + retry),
   tombstoned ("media removed"), decrypt-failed (visible error, never
   a silent blank bubble).
3. Server changes ONLY where the design proves one is required, kept
   minimal and noted plainly in the report: the design §5 chat
   announce size cap (Slice 0). The §4 monitoring label needs the
   decrypting client (the box stores ciphertext only and never
   decrypts monitoring records), so no classifier is invented and
   caption scanning stays exactly as today; media stays labelled
   not auto-scanned. See the report for the plain statement.
4. Proof: relevant `cargo test` + webui tests/build with exact counts
   recorded. Lab-fixture end-to-end steps from the design are NOT
   live-proven unless a lab box is actually driven; the report says
   what is not live-proven.

## ROUTES (from the box parser, `rust/src/api.rs` — copied verbatim, ROUTE-GATE)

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
```

Path-to-route rows (`pub fn route(path: &str) -> Route`, exact matches):

```rust
        "/messages/submit" => Route::SubmitMessage,
        "/messages/recent" => Route::RecentMessages,
        "/messages/conversation" => Route::Conversation,
        "/messages/conversations" => Route::Conversations,
        "/content/submit" => Route::ContentSubmit,
        "/content/recent" => Route::ContentRecent,
        "/monitoring/conversations" => Route::MonitoringConversations,
        "/monitoring/thread" => Route::MonitoringThread,
        "/monitoring/messages" => Route::MonitoringMessages,
        "/monitoring/flags" => Route::MonitoringFlags,
        "/family/monitoring" => Route::FamilyMonitoring,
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
        "/messages/submit" | "/gossip/message" | "/location/update" | "/enroll/begin"
        | "/enroll/approve" | "/enroll/presence-challenge" | "/enroll/backup-approve"
        | "/setup/founder" | "/devices/revoke"
        | "/content/submit" | "/push/register" | "/push/unregister" => {
            "POST, OPTIONS"
        }
        "/monitoring/conversations" | "/monitoring/thread" | "/monitoring/messages"
        | "/monitoring/flags" => "GET, OPTIONS",
        "/family/monitoring" => "GET, PUT, OPTIONS",
        _ if path.starts_with("/blobs/") => "GET, HEAD, PUT, OPTIONS",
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

Blob constants (`rust/src/blobs.rs`, verbatim):

```rust
pub const CONTENT_BLOB_ANNOUNCEMENT: u32 = 165;
pub const MAX_BLOB_BYTES: u64 = 2 * 1024 * 1024 * 1024;
```

## Proof required in the report

- Brief committed FIRST, before any code commit.
- `cargo test` (rust/) and webui test/build results with exact counts.
- Commits listed; what is NOT live-proven stated plainly (no lab box,
  no device, and bench demo keys are not enrolled device keys are
  expected gaps — say so, do not hide them).
- Report at `~/worker-logs/chatmedia-bench-report.md`, then
  `touch /tmp/chatmedia-bench.done` only when verified complete.

## Out of scope

iPhone/Android work, any new content type, any media classifier,
any test against floyd/prod or a running node, Mac simulator work,
merge, and push.
