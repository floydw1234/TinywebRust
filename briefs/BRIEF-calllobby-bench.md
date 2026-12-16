# Brief: call-lobby decision, bench slice
Backlog call-lobby-decision: DECIDED Dec 10 — a call while in the lobby auto-leaves
the lobby. Android slice merged Dec 12 (packet contract-clean: 177 leave before
168 invite/accept). iOS slice is Mac-gated and out of scope here. This slice: the
bench (client/web-ui). Mirror the Android behavior (read ~/wt-calllobby REPORT /
briefs/BRIEF-call-lobby-android.md on spark and the iPhone/bench lobby+call code):
when the bench user starts or accepts a call while present in a lobby room, first
submit the lobby-leave, then proceed with the call invite/accept. Add/run bench
tests covering the ordering. No Rust/server changes.
ROUTES (copied from box parser rust/src/api.rs route table):
- POST /content/submit type 177 (lobby presence/leave envelope)
- GET /lobby/presence ; GET /lobby/signals
- POST /content/submit type 168 (call invite/accept envelope)
Commit on wt-calllobby-bench. Report to ~/worker-logs/calllobby-bench-report.md
and write /tmp/calllobby-bench.done only when verified complete.
