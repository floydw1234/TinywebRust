# REPORT — Remote intro, UX revision 2 (link + 3 words, no approval)

Branch: `feat/remote-intro` in this worktree (`~/TinyWebC-wt-remintro`).
This is a rework of the first build (commits `9c234bc`, `2e34bbc`,
`c387466`) to the final UX William settled on Dec 9, 2026, per
[BRIEF-remote-intro-ux2.md](BRIEF-remote-intro-ux2.md). The design doc
named in the brief (`remote-pairing-design.md` in
`~/workspace/tinywebrust/`) does not exist on this machine, so the
brief text was implemented exactly as written. Server (Rust) plus
bench test UI (React in `webui/`) only; iOS and Android are later
slices against these same routes and record shapes.

The invite is now **a link plus 3 random words**. The founder sends
the link; the words are told by voice. The link payload is sealed so
that without the words it is undecryptable ciphertext. Redemption
enrolls the joiner automatically — there is **no founder approval
step** any more.

## Contract checks (done first, before client code)

Re-read before this pass, in [api.rs](rust/src/api.rs),
[store.rs](rust/src/store.rs), and [identity.rs](rust/src/identity.rs):

- **Enrollment begin** `POST /enroll/begin` (unauthenticated):
  `member_pubkey`, `device_pubkey` (64 hex), `display_name` (trimmed,
  capped), `device_cert` (hex of the member-signed `DeviceCertificate`
  protobuf; cert fields must equal the body's keys), optional
  `invite_id` (identification only), optional `is_fledgling` plus
  `fledgling_sponsor_member_pubkey`. Remote redemption reuses exactly
  these cert and key checks.
- **Enrollment approve** `POST /enroll/approve`: exactly one of
  `code` or `code_hash`, `timestamp` in the request window,
  `signature` (approver device key over the v1, v2, or v3 enrollment
  approval digest), `approver_member_pubkey` and
  `approver_device_pubkey` (enrolled admin behind a trusted device),
  and a Bluetooth presence proof. After this pass, an approval with
  no presence proof is always refused; the old remote branch is gone.
- **Presence challenge** `POST /enroll/presence-challenge`
  (TWREQUEST, household admin): one of `code`, `pairing_code`, or
  `code_hash`; stores only `SHA256(nonce)`, single-use, 120 seconds.
  This path is unchanged and still clears the roster remote-added
  mark when a remotely added member later enrolls in person.
- **Family config**: `PUT /family/monitoring` is the founder-only
  switch pattern (founder exactly, not `super_user`, refusals
  logged); the remote-add switch follows it. `GET|POST
  /household/config`, `GET|PUT /neighborhood/organizer` (dataset
  founder designates the organizer; default is the neighborhood
  founder) are unchanged.
- **Neighborhood** `POST /neighborhood/admit` and
  `POST /neighborhood/accept`: self-verifying founder member
  signatures over `TWNBHADMIT` and `TWNBHACCEPT` digests, optional
  `remote` flag and `organizer_pubkey`. Unchanged in this pass.

## What changed (UX revision 2)

### Words, sealed link, verifier (new)

1. **Words at creation.** The founder's bench client picks 3 words
   at random from a 2,048-word wordlist
   ([wordlist.ts](webui/src/utils/wordlist.ts), sampled from the
   system English dictionary, so the list is well above the 1,024
   word floor). Words are shown only to the founder, with the
   instruction to tell them by voice. They are never in the link,
   never sent to the box, and never stored anywhere.
2. **Sealed payload.** The word key is
   `SHA256("TWREMOTEWORDS1\0" || invite_id || words)` with the words
   normalized to lowercase joined by one space
   ([remote.ts](webui/src/utils/remote.ts) mirrors
   [identity.rs](rust/src/identity.rs)). The invite payload (invite
   id, household, role, kind, sponsor, issuer, expiry, founder
   signature) is sealed with AES-GCM under that key. The link is
   `#/remote/<invite_id>/<sealed>`; without the words it is
   undecryptable ciphertext (a wrong key fails the GCM tag, which
   the bench tests prove).
3. **Verifier only on the box.** Registration sends
   `verifier_hash = SHA256("TWREMOTEVERIFIER\0" || word_key)`. The
   box stores only that hash and the sealed payload, so it can check
   a redemption without ever holding the words or the word key. The
   lab proof reads the lab database directly and proves the stored
   verifier equals the hash and differs from the word key.

### No approval, no pre-bound joiner (removed and rebuilt)

4. **The remote-approve flow is removed** (see Removed below).
   Redemption is a new route: `POST /enroll/remote-redeem` with
   `invite_id`, `word_key`, and the normal begin fields
   (`member_pubkey`, `device_pubkey`, `display_name`, `device_cert`).
   The box checks, in order, each logged and returned plainly:
   switch ON (403), invite known (404), not used (400), not
   cancelled (400), not burned (400), not expired (400, stored row
   marked expired), word key against the verifier (401, counted,
   see below), household match (403), daily cap (429), founder
   signature valid (401), fledgling sponsor enrolled, device not
   already enrolled (400). On success the joiner's key is bound at
   that moment: the server opens and completes the pairing in one
   atomic store transaction that writes the user, the device, the
   enrollment record, the invite's used mark, and the roster
   remote-added mark together.
5. **No joiner pre-bind.** Invites no longer name a joiner key.
   Any joiner with the link and the words redeems; their generated
   key is bound at redemption. There is no joiner-key field in the
   invite, the registration body, or the bench UI.
6. **Wrong words burn the invite.** Each failed redemption
   increments `failed_attempts` on the invite row. Attempts 1 to 4
   return 401 with the attempt count (`Wrong invite words (failed
   attempt N of 5).`); the 5th burns the invite (status `burned`)
   and even the correct words are then refused. The founder sees the
   count on the waiting card and reissues (a burned or cancelled
   invite frees the one-outstanding slot).
7. **Expiry is 24 hours** (`REMOTE_INVITE_TTL_SECONDS = 86400`,
   plus the existing 60 second issue tolerance). Single-use and
   founder-cancellable stay: `POST /enroll/remote-invite/cancel`
   (founder exactly) moves a pending invite to `cancelled`, and a
   cancelled invite refuses redemption. One outstanding invite per
   household stays.

### Founder signature and the signed record (kept, updated digest)

8. The founder still signs every invite with their member key, now
   over the v2 digest in [identity.rs](rust/src/identity.rs):
   `SHA256("TWREMOTEINVITE2\0" || invite_id || role_byte || sponsor
   || kind_byte || SHA256(household_id) || expires_at (u64 LE) ||
   verifier_hash)`. Role and kind bytes are the existing enrollment
   bytes. The signed invite row remains the visible in-house record
   of the remote add: the enrollment row written at redemption
   carries `approver_kind = "remote_invite"`, the issuing founder as
   approver, and the invite signature as the approval signature.

### Bench UX (per the design)

9. **Founder** (Enroll page, `FounderRemotePanel`): remote-add
   switch with a deliberate turn ON and OFF, role picker (`user`,
   `super_user`, `fledgling`), membership-kind picker (`resident`,
   `helper`), and a sponsor picker from the roster shown for the
   fledgling role. On create she sees the link (with a Copy link
   button) and the 3 words in large type with a tell-by-voice
   warning, then a waiting card: expiry countdown ticking each
   second, role, kind and sponsor, wrong-words attempt count, a
   Re-send link (copy) button, and Cancel. The words are not
   recoverable after a reload (nothing stores them), and the card
   says so plainly: cancel and reissue if they are lost.
10. **Joiner** (Enroll page, `JoinerRemotePanel`): the link opens
    (or is pasted into) the panel, giving one prompt of three word
    boxes. Correct words open the sealed payload locally and move
    to the normal first-run display-name step, then Join enrolls
    automatically and this browser activates the new member
    identity. Wrong words are still sent to the box (with the wrong
    word key) so the box counts and can burn the invite, and the
    box's refusal text is shown verbatim. No QR is offered anywhere
    in the remote flow.

## What was removed

- **The remote-approve flow, server and bench.** `POST
  /enroll/approve` no longer has a remote branch: no-presence
  approvals are refused with `Missing presence proof`, the pending
  list no longer marks entries remote, and the bench Approve
  remotely button and `submitRemoteEnrollmentApproval` are deleted.
  There is no founder approval state for remote joins to wait on.
- **The joiner pre-bind.** The invite no longer binds a joiner
  member key at issue; the different-joiner refusal is gone with
  it. `joiner_member_pubkey` is gone from the issue body, the
  invite JSON, and the founder form.
- **The 15 minute expiry** (now 24 hours) and the **v1 invite
  digest** `TWREMOTEINVITE` (now v2 above).
- **The pasted JSON payload joiner flow** (`parseRemoteInvitePayload`
  and the payload-from-the-founder text box). The link replaces it.
- **QR for remote invites.** The first build had no remote QR, and
  none was added: there is no QR rendering or generation anywhere
  in the remote invite flow. (The unrelated setup QR in
  `Setup.tsx` is not part of the remote flow.)

Server state removed with the approve flow: the `remote_invite_id`
attached to a pending pairing at begin is no longer written or
read, and `beginEnrollment` no longer takes an invite argument. The
`pairing_codes.remote_invite_id` column itself stays in the schema
for database compatibility; it is simply unused now.

## What was kept unchanged

- The founder-signed remote-add switch, default OFF, founder exactly
  (`GET|PUT /family/remote-add`), every refusal logged.
- The organizer-gated two-signature neighborhood pairing: a remote
  admit or accept is refused unless the designated organizer
  (`/neighborhood/organizer`, default the neighborhood founder) is
  one of the two approving founders.
- The signed in-house record of every remote add (founder-signed
  invite row plus the enrollment record above) and the roster
  remote-added mark, cleared with `remote_cleared_at` stamped by a
  later in-person presence-verified enrollment.
- Per-day caps: max 1 outstanding invite (409), max 3 remote
  enrollments per rolling 24 hours (429, checked at issue and at
  redemption).
- Never fail silently: every refusal is logged on the node
  (`remote: rejected ...`) and returned as a real error the bench
  shows verbatim.

## Record-shape changes (plain list)

The sealed-payload change **does** alter the invite record shape, so
both sides were updated in the same pass (server parser, store, and
bench):

- `remote_invites` table: new columns `issuer` (the issuing founder
  key), `verifier_hash` (32 bytes; hash only, never the word key),
  `sealed_payload` (the link ciphertext), `failed_attempts`
  (wrong-words count). New rows store `joiner_member_pubkey` as
  NULL; the column remains so first-build databases keep working,
  and the new columns are added by the same duplicate-column-tolerant
  migration pattern the store already uses. Status gains
  `cancelled` and `burned` next to `pending`, `used`, `expired`.
- `POST /enroll/remote-invite` body: `joiner_member_pubkey` removed;
  `verifier_hash` and `sealed_payload` added (both required);
  `fledgling_sponsor_member_pubkey` names the founder-picked
  sponsor for a fledgling invite (other roles are sponsored by the
  issuing founder). Expiry window is 24 hours.
- Invite JSON (`POST` reply and `GET /enroll/remote-invite`):
  `joiner_member_pubkey` removed; `issuer`, `sealed_payload`,
  `failed_attempts`, and `failed_attempts_max` added. The verifier
  hash is never returned.
- New routes: `POST /enroll/remote-redeem` (joiner, unauthenticated,
  word key plus device certificate as the authorization) and
  `POST /enroll/remote-invite/cancel` (founder). Reply of a redeem
  is `{status: "enrolled", member_pubkey, device_pubkey, role,
  membership_kind, sponsor, household_id, remote: true,
  remote_added: true}`.
- `remote_invite_id` removed from the `POST /enroll/begin` body,
  the `POST /enroll/approve` body, pending entries, and the approve
  reply's remote flags (in-person approvals now always report
  `remote: false`).

## Tests

- **Cross-language vectors.** The word key, verifier hash, and v2
  invite digest in [remote.test.ts](webui/src/utils/remote.test.ts)
  are the exact values the Rust functions produce for the same
  inputs (computed independently in Python from the spec).
- **Rust** (`cargo test`, repo `rust/`): library **525 passed, 0
  failed, 2 ignored** (521 before this slice, plus the reworked
  remote tests: switch founder-only and default OFF; redeem happy
  path with no approval step and a reused refusal; wrong words
  counted and burning after 5, then cancel, expire, and switch-OFF
  refusals; neighborhood organizer gate), relay binary **9 passed**.
  A store re-lock deadlock in the new redeem handler was found by
  these tests and fixed (the household id is computed before the
  store lock is taken).
- **Bench** (`npm test`, vitest): **126 passed** (121 before, with
  the remote tests replaced by wordlist, word-key, sealing, and
  link tests: wordlist has 2,048 unique words; the sealed link
  contains neither the words nor the plaintext; wrong words cannot
  open it; an expired payload is refused). `npm run build` passes.

## Lab proof (live, two-family fixture)

Command: `python3 scripts/labproof_remote_intro.py`
([labproof_remote_intro.py](scripts/labproof_remote_intro.py)),
driving the exact bench routes and signing from the host against
both lab boxes running this branch's binary (box A twlab
10.99.1.2:8001 with fresh datasets `/d/rem2a`, `/d/rem2b`,
`/d/rem2hood` created for this run; box B twlab2 10.99.2.2:8002;
lab only, never the dev household). The harness seals the link
payload with real AES-GCM in Python, the same construction as the
bench.

**Result: 42/42 PASS**, including:

- Happy path: founder creates an invite (sealed link, 24 hour
  expiry asserted) → a joiner whose key was unknown at issue
  redeems with the correct words → enrolled automatically
  (`status: enrolled`, `remote_added: true`), **no pending entry
  created and no approval call made**, roster marks the member
  remote-added. A separate check proves the approval route itself
  refuses an approval without a presence proof.
- Wrong words: attempts 1 to 4 each refused 401 with the count,
  the founder waiting-card state shows `failed_attempts: 4`, the
  5th attempt burns the invite, and the correct words are then
  refused as burned. The lab database row is read directly: it
  holds only the verifier hash (not the word key) and the sealed
  payload, with status `burned`. The founder reissues after the
  burn.
- Refusals, each with the client-visible error and the refusal in
  `~/tinyweb-node-lab/node.log`: switch OFF at issue and at
  redemption (403), second outstanding invite (409), cancelled
  invite (400 after the founder cancels), expired invite (400; the
  stored invite was aged past expiry in the lab fixture database),
  reused invite (400), a family A invite presented in family B
  (404 on `/d/rem2b`), and a non-founder switch change (403).
- A later in-person presence approval (second device) clears the
  remote mark: `remote_added: false` with `remote_cleared_at` set.
- Neighborhood: remote admit refused with a third-party organizer
  (403, logged), accepted when the organizer is the neighborhood
  founder; remote accept refused after designating a third-party
  organizer, accepted after designating the household founder.

Both lab boxes were left running on this branch's binary, with box
A serving the additive `rem2a`, `rem2b`, and `rem2hood` lab
datasets.

## Out of scope / notes

- iOS and Android clients, prod, and the in-person flow are
  untouched. The phone slices are pure client work against the
  routes and shapes above.
- No new content type: the signed invite record plus the roster
  field carry visibility.
- The founder's words exist only in the founder client's memory at
  creation time. This is deliberate (nothing can leak what is not
  stored), and the cost is that lost words mean cancel and
  reissue — the waiting card says exactly that.
