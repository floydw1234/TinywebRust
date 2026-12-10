# Brief: iOS box-share lab live proof (backlog ios-boxshare-live-proof) — Dec 10 overnight

Goal: prove that a monitored kid's message sent from the iOS app (app code,
simulator) is box-scanned and flagged by the lab box, like bench-sent ones.
Two workers coordinate loosely; each reports honestly and claims only its half.

## Spark side (coordinator) — spark muse worker

Work in ~/TinyWebC (merged tree). Reuse the labproof helper module and flows
from scripts/labproof_remote_intro.py (setup_founder, approve_presence /
approve_no_presence) and scripts/labproof_p2p3.py as needed.

Write scripts/labproof_boxshare_coord.py which, against the LAB node
(http://localhost:8001, dataset /d/bs1):

1. Restarts the lab node (~/tinyweb-node-lab) with bs1 added:
   start-lab-bs1.sh modeled on start-lab-rem3.sh with
   TINYWEB_DATASETS=parents,rem3a,rem3b,rem3hood,bs1. Kill and start MUST be
   separate commands (never pkill + start in one script whose text contains
   the pattern). Verify the node answers healthy after restart and the log
   has no new errors. Lab2 and dev nodes untouched.
2. setup_founder on /d/bs1 with deterministic identity "boxshare-founder".
3. Turns the household monitoring master switch ON via the founder's signed
   calls (find the exact routes in the Rust source: /family/monitoring,
   visibility PUT — read the box parser code, exact field names).
4. Writes /tmp/boxshare-coord/ready.txt once founder + monitoring-on are done.
5. Polls /d/bs1/enroll/pending for ~30 min; approves any pending enrollment
   (presence flow first, no-presence fallback; log which worked) with role
   "user". When the kid (display name "BoxShare Kid") is enrolled, sets the
   kid's visibility: level full, monitored=true (founder signed calls).
6. Polls /monitoring/flags and /monitoring/messages for member=kid: PASS when
   a flag exists for the kid AND/OR the monitored message copy shows the
   exact marker text the iOS test sent (test uses a marker beginning
   "BOXSHARE PROOF" plus a scanner-trigger word chosen from rust/src/scanner.rs).
   Writes verdict JSON to /tmp/boxshare-coord/verdict.json
   ({result, flag_evidence, message_evidence, kid_member_hex, timestamps})
   and a full log to /tmp/boxshare-coord/coord.log.

Run the coordinator detached (nohup, own log). Write
~/TinyWebC/REPORT-boxshare-coord.md: what was staged, the exact routes/fields
used, ready state, and any blocker found. Do NOT merge or commit anything;
the script stays in the tree uncommitted. Do NOT delete anything.

## Mac side (iOS test) — Mac worker job 18, tag boxshareproof18

Worktree ~/Documents/codingProj/tinywebIosApp-boxshareproof from iOS main
76bb594, branch feat/ios-boxshare-proof. TEST CODE ONLY — no app changes,
no merge, no device install.

First investigate how the merged iOS box-share works (ios-boxshare-finish):
trace the exact send path the app UI uses for a DM, including any box-share
step (Client / FamilyStore / view model). The test MUST send through that
same path; if the box-share step lives in a view model, drive that layer.
Record what you found in the report — if the send path cannot be driven
from a test, stop and report that as the blocker, with evidence.

Add BoxShareLiveProofTests to the TinyWebLiveProof target:

- Config built directly (not fromInfoPlist, so no skip):
  TinyWebClientConfiguration(baseURL: http://100.122.205.122:8001/d/bs1,
  apiKey: "") — spark's tailnet IP, lab node port, bs1 dataset.
- Enroll "BoxShare Kid" via EnrollmentManager (print the pairing code),
  pollUntilApproved up to 540s (the spark coordinator approves).
- From getUsers, find the founder member (display name from setup_founder,
  e.g. "BoxShare Founder" — match loosely on "Founder" if needed) and send
  them a DM through the app's real send path. Text: "BOXSHARE PROOF <uuid>
  <trigger>" where <trigger> is a word the server scanner flags (read
  scanner.rs on the spark mirror / in the server repo docs available to
  you; if unsure, include the word "bomb" — verify from source if you can).
- Assert the conversation readback (as sender) contains the exact text.
- Print "BOXSHARE SENT: <exact text>" and "BOXSHARE KID MEMBER: <hex>".

Run ONLY this test, foreground, on sim-lab-b; log /tmp/boxshare-test.log.
Write REPORT-boxshareproof.md in the MAIN repo root
(~/Documents/codingProj/tinywebIosApp/): send-path findings, exact text
sent, test outcome. Write /tmp/boxshareproof18.done ONLY if enrollment +
send + readback all passed. The flag verdict is the coordinator's file —
do not claim it.
