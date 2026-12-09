# REPORT — Guarded founder-only remote introduction (server + bench)

Branch: `feat/remote-intro` in this worktree (`~/TinyWebC-wt-remintro`).
Built from [BRIEF-remote-intro.md](BRIEF-remote-intro.md). The design doc
named in the brief (`remote-pairing-design.md` in `~/workspace/tinywebrust/`)
does not exist on this machine, so the design was taken from the brief
itself and from the code's own existing patterns. This is flagged here
because one brief sentence ("read it first") could not be followed.

## What was built

### Server (Rust, `rust/`)

1. **Remote-add switch.** `GET|PUT /family/remote-add`, the same trust
   path as `PUT /family/monitoring`: `PUT` is founder exactly (not
   `super_user`), any enrolled member may `GET`. Default OFF. Stored as
   `household_config` key `remote_add_enabled` (`"0"`/`"1"`), so it is a
   household config flag on the existing config table — no new config
   record shape. Non-founder changes are refused 403 and logged
   (`remote: rejected switch: ... is not the founder`).
2. **Remote invite.** `POST /enroll/remote-invite` (TWREQUEST-signed by
   the founder) issues a single-use invite with a 900 second lifetime
   (plus 60 s issue tolerance). `GET /enroll/remote-invite` (admin only)
   returns the outstanding invite, the switch state, the count used in
   the last 24 hours, the daily cap, and the household id — the bench
   founder view. The invite carries a founder member-key signature over
   the new digest in [identity.rs](rust/src/identity.rs):
   `SHA256("TWREMOTEINVITE\0" || invite_id (16 raw bytes) ||
   joiner_member_pubkey || role_byte || sponsor || kind_byte ||
   SHA256(household_id) || expires_at (u64 LE))`. Role and kind bytes
   are the existing enrollment-approval bytes
   (`ENROLL_ROLE_BYTE_*`, `ENROLL_KIND_BYTE_*`). `sponsor` is the
   issuing founder member key (for a `fledgling` invite it is also the
   fledgling sponsor). `household_id` is this dataset's founder member
   pubkey hex — the unique per-household id the box already serves on
   `GET /datasets` — because a per-dataset store has no dataset name.
   The stored invite row (`remote_invites` table) with its signature
   is the visible signed record of the remote add; **no new content
   type was invented** (the brief's fallback: a roster-visible field
   is enough for this slice).
3. **Remote redemption.** `POST /enroll/begin` accepts an optional
   `remote_invite_id` (32 lowercase hex) next to the existing fields.
   While the switch is OFF, or when the invite names a different
   joiner, begin is refused and logged. `POST /enroll/approve` keeps
   the normal flow: when a presence proof is present the in-person
   path is unchanged; when it is absent, the remote path requires a
   valid invite (attached at begin or carried as `remote_invite_id`
   on approve) and then, in order, refuses and logs: switch OFF (403),
   unknown invite (404), already used (400), expired (400 — the stored
   invite is marked expired), different joiner key (403), different
   household (403), approver is not the invite sponsor (403), approved
   role/kind or fledgling sponsor differs from what the founder signed
   (403), daily cap reached (429), bad invite signature (401). The
   joiner still proves possession of their private key the existing
   way: the member key signs the device certificate verified at begin
   and again at completion. Completion is atomic in the store
   (`pairing_complete_remote`): pairing, user, device, enrollment and
   the invite's `used` mark commit or roll back together.
4. **Caps.** Max 1 outstanding invite (a second issue is 409) and max
   3 remote enrollments per rolling 24 hours (checked at issue, 429,
   and again at redemption, 429). Every refusal is logged on the node
   and returned as a real error to the client — nothing fails silently.
5. **Visible and reversible.** The enrollment reply carries
   `remote`/`remote_added`. `GET /family/roles` (the existing roster
   shape, extended) now also returns `remote_added` (bool) and
   `remote_cleared_at` (epoch or `null`) per member, from new
   `users.remote_added` / `users.remote_cleared_at` columns. A later
   in-person presence-verified enrollment for that member (for
   example a second device approved with a Bluetooth presence proof
   through the unchanged presence path) clears the mark and stamps
   `remote_cleared_at` in the same transaction that consumes the
   presence challenge.
6. **Neighborhood pairing unlock.** The existing admit/accept flow is
   unchanged for in-person. Both bodies accept an optional `remote`
   bool and admit also accepts `organizer_pubkey` to designate the
   organizer. `GET|PUT /neighborhood/organizer` is the named config on
   the neighborhood dataset (`household_config` key
   `neighborhood_organizer_pubkey`); `PUT` is dataset-founder only, and
   when nothing is configured the neighborhood founder (the dataset
   founder who founded the neighborhood) is the organizer — no person
   is hardcoded. When `remote` is true on admit or on accept, the
   pairing is refused 403 and logged unless the effective organizer
   equals one of the two approving founder keys
   (`neighborhood_founder_pubkey` or `household_founder_pubkey`).
   `GET /neighborhood/members` also returns `organizer_pubkey`.

### Bench (`webui/`, React test UI)

The bench base was imported from the `port/webui` branch (it includes
the p4 multi-family slice), then extended here:

- **Founder view** (Enroll page, `FounderRemotePanel`): switch state
  with a deliberate turn ON/OFF action, remote enrollments used in the
  last 24 hours against the cap of 3, the outstanding invite (id,
  joiner, role, expiry), an issue form (joiner member pubkey + role)
  that builds the payload, signs it with the founder member key
  (`issueRemoteInviteFor` + the digest in
  [remote.ts](webui/src/utils/remote.ts), which mirrors the Rust
  digest), and shows the payload JSON to hand to the joiner.
- **Joiner view**: a paste box for the invite payload. It is parsed
  and validated client-side (malformed, incomplete, expired, or
  wrong-joiner payloads each show their reason), then redeemed through
  the normal `beginEnrollment` flow with the invite attached, landing
  on the existing waiting/approval screens. The founder then approves
  from the pending list with **Approve remotely** on entries marked
  with their remote invite — no presence challenge is minted for
  those. In-person approvals are untouched.
- **Roster marks**: pending entries show their remote invite, and the
  Dashboard people list shows `remote-added (until an in-person
  presence handshake)` and, after clearing, the cleared timestamp.
- API/types: `getRemoteAdd`/`putRemoteAdd`, `getRemoteInvite`/
  `issueRemoteInvite`, `remote_invite_id` on begin/approve,
  `remote`/`remote_added` on the approve result, and
  `remote_added`/`remote_cleared_at` on `FamilyRoleMember`. Routes and
  record shapes are the ones iOS/Android will consume later; the
  phone slices are pure client work against these shapes.

## Contract checks (done first, before client code)

Read before writing any client code, in [api.rs](rust/src/api.rs) and
[store.rs](rust/src/store.rs):

- **Enrollment begin** `POST /enroll/begin` (unauthenticated):
  `member_pubkey`, `device_pubkey` (64 hex), `display_name` (trimmed,
  capped), `device_cert` (hex of the member-signed `DeviceCertificate`
  protobuf; cert fields must equal the body's keys), optional
  `invite_id` (32 lowercase hex, identification only), optional
  `is_fledgling` + `fledgling_sponsor_member_pubkey`.
- **Presence challenge** `POST /enroll/presence-challenge`
  (TWREQUEST, household admin with a trusted device): exactly one of
  `code` / `pairing_code` / `code_hash` (64 lowercase hex of
  `SHA256(normalized code)`); stores only `SHA256(nonce)`, single-use,
  120 s. The joiner device key signs
  `SHA256("TWPRESENCE\0" || nonce || code_hash || parent_device_pubkey)`.
- **Enrollment approve** `POST /enroll/approve`: exactly one of
  `code`/`code_hash`, `timestamp` (inside the request window),
  `signature` (64-byte hex, approver **device** key), plus
  `approver_member_pubkey` + `approver_device_pubkey` (approver must
  be an enrolled admin behind a trusted device; `super_user` needs
  the founder). Digests: v1 `SHA256("TWENROLLAPPROVE\0" || member ||
  device || cert_hash || timestamp LE)`; v2 (domain
  `TWENROLLAPPROVE2\0`) adds role byte + sponsor-or-zero; v3
  (`TWENROLLAPPROVE3\0`) adds kind byte. `cert_hash` is
  `SHA256(serialized device certificate)`. `approval_version`
  absent/`1`/`2`/`3`; helper requires v3.
- **Household/family config**: `GET|POST /household/config`
  (`enabled_apps`, `household_name`; `household_config` table, admin
  gate `member_is_admin`); `PUT /family/monitoring` (founder exactly,
  body `{"enabled": bool}`, `household_settings` key
  `monitoring_enabled`); `PUT /family/box-capabilities` (founder
  exactly). The remote switch follows the monitoring pattern.
- **Neighborhood**: `POST /neighborhood/admit` (fields
  `neighborhood_founder_pubkey`, `household_founder_pubkey`,
  `household_name`, `admitted_at`, `admit_signature`; signature by the
  neighborhood founder member key over
  `SHA256("TWNBHADMIT\0" || neighborhood_founder || household_founder
  || admitted_at LE || SHA256(household_name))`, and the signer must
  be this dataset's founder) and `POST /neighborhood/accept` (same
  fields with `accepted_at`/`accept_signature` over
  `TWNBHACCEPT\0`, household founder signs, must match the pending
  admission). No TWREQUEST auth: both approvals travel as
  self-verifying member signatures.
- All new write paths were checked against both ends (bench signing
  code versus these parsers) and reuse these shapes; the only new
  digest is the invite digest above, documented in both languages.

## Test suites

- Rust: `cargo test` — **525 passed, 0 failed, 2 ignored** in the lib
  (521 before + 4 new remote tests), 9 passed in the relay binary.
  The 4 new tests cover: founder-only switch defaulting OFF, the
  remote happy path plus reused/different-joiner refusals and the
  roster mark, no-invite/expired/switch-OFF-at-redemption refusals,
  and remote neighborhood pairing refused/accepted by organizer.
- Bench: `npm test` (vitest) — **121 passed** (117 before + 4 new
  remote payload/digest tests); `npm run build` passes.

## Lab proof (two-family fixture, live)

Command: `python3 scripts/labproof_remote_intro.py`
([labproof_remote_intro.py](scripts/labproof_remote_intro.py)) after
restarting both lab boxes on this branch's binary (box A twlab
10.99.1.2:8001 with fresh datasets `/d/rema`, `/d/remb`, `/d/remhood`;
box B twlab2 10.99.2.2:8002; lab only, never the dev household).
It drives the exact bench routes and signing from the host.
**Result: 32/32 PASS**, including:

- Remote add completes end to end with a valid founder invite
  (begin with invite, approve with no presence proof,
  `remote_added: true`, roster marks the member).
- Refused, each with the error visible to the client and the refusal
  in `~/tinyweb-node-lab/node.log`: switch OFF at issue and at
  redemption (403), second outstanding invite (409 cap), no invite on
  the remote path (400), expired invite (400; the stored invite was
  aged past expiry in the lab fixture database), reused invite (400),
  invite for a different joiner key (403 at begin), and a family A
  invite presented in family B (404 on `/d/remb`).
- Non-founder switch change refused (403) and logged.
- A later in-person presence approval (second device) clears the
  remote mark: `remote_added: false` with `remote_cleared_at` set.
- Neighborhood: remote admit refused with a third-party organizer
  (403, logged), accepted when the organizer is the neighborhood
  founder; remote accept refused after designating a third-party
  organizer, accepted after designating the household founder.

Both lab boxes were left running on this branch's binary, with box A
also serving the additive `rema`/`remb`/`remhood` lab datasets.

## Out of scope / notes

- iOS/Android clients, prod, and the in-person flow are untouched.
- No new content type: the signed invite record plus the roster field
  carry visibility, as the brief allows for this slice.
- The invite's `remote` flag on neighborhood admit/accept is not
  itself inside the existing admit/accept digests (the gate keys off
  the signature-verified founder keys, so flipping `remote` can only
  make a pairing stricter); binding it into a future digest version
  is a phone-slice decision to make with the coherence rule in mind.
- Not merged; left for review.
