# Brief — bench requestAuth fix (chat-media live-proof blocker)

## Why
The chat-media live proof (~/worker-logs/chatmedia-liveproof-report.md) found the bench slice cannot complete ANY signed request as coded: bench client/web-ui/src/utils/requestAuth.js signs the legacy TWREQUEST digest (method+uri+query+timestamp+pubkey only), while the current server verifies only the body-bound digest (SHA256(body), nonce when sent) and explicitly rejects the legacy form (rust test legacy_twrequest_signature_rejected). With only that util corrected in a scratch copy, the full photo+video chat-media flow passed end to end byte-for-byte.

## Task
1. Update bench requestAuth.js to sign the current body-bound TWREQUEST digest with a fresh 16-byte nonce and send X-Nonce, matching rust/src/api.rs compute_request_digest_with_nonce exactly (read that function and its tests first; do not change any server code).
2. Check every bench caller of requestAuth for body/no-body cases (GET with empty body must hash the empty body exactly as the server does).
3. Add/extend bench unit tests pinning the digest against a known vector computed from the Rust spec.
4. Re-run: bench chatMedia tests + the full bench test suite (note pre-existing App.test.js / eslint drift failures if they reproduce on base), cargo test for the server (no server changes expected).
5. Live proof: stand up ONE scratch node in /tmp (never touch dev/lab/Pi nodes or their ports' processes), enroll founder+2 members, and run the bench chat-media flow AS CODED (announce 165 -> PUT blob -> message with media_ref -> second identity fetch/decrypt) for a photo and a short video; byte-compare decrypted output. Stop the scratch node after.
6. Commit on branch wt-chatmedia-authfix when green. No merges, no pushes, no simulator, never touch floyd/prod.

## ROUTES (copied from box parser rust/src/api.rs route table)
- POST /content/submit => Route::ContentSubmit (api.rs:1067)
- PUT|GET /blobs/:id — blob ciphertext transfer (api.rs:885, 1147)
- POST /messages/submit => Route::SubmitMessage (api.rs:1045)
- GET /messages/conversation => Route::Conversation (api.rs:1047)
Request auth: compute_request_digest_with_nonce in rust/src/api.rs; legacy digest rejected.

## Report back
Write ~/worker-logs/chatmedia-authfix-report.md with exact fresh test counts, the live-proof step table (PASS/FAIL per step), and only when fully done write /tmp/chatmedia-authfix.done.
