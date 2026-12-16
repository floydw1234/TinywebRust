# Brief: fix chat-media decode strictness (bench JS)
Source defect: ~/worker-logs/chatmedia-crossproof-report.md (steps 4 and 9 FAIL).
The bench decodeChatPayload strict check reports strict=false on valid Android media
payloads (only a loose protobuf parse finds media_ref). Make the bench decode accept
valid payloads regardless of explicit-vs-omitted zero default fields, while still
rejecting truly malformed payloads. Add/run bench tests covering an Android-shaped
payload. No server (Rust) changes. Commit on wt-decodefix-bench. Report to
~/worker-logs/decodefix-bench-report.md and write /tmp/decodefix-bench.done only when
verified complete.
ROUTES (no new routes): POST /messages/submit; POST /content/submit type 165; GET /blobs/<id>
