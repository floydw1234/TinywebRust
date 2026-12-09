# BRIEF — Remote intro, UX revision 2 (rework of feat/remote-intro)

The first build on this branch (commits 9c234bc, 2e34bbc, c387466) implemented
the original brief. William settled the final UX on Dec 9, 2026 — full text in
`remote-pairing-design.md` (~/workspace/tinywebrust/), UX section. Rework the
build to match it. Keep what the design keeps; remove what it removes.

## What changes

1. **The invite is a link + 3 random words. No QR anywhere** (remove any QR
   rendering/generation for remote invites).
2. **Words are generated at invite creation** (founder's client asks the box,
   or generates and registers — follow the existing invite-issuance path) from
   a proper wordlist (≥1024 words). The words are shown ONLY to the founder,
   with the instruction to tell them by voice. The words are NEVER in the link.
3. **The invite payload in the link is sealed with a key derived from the
   words** (KDF over the 3 words + invite id). Without the words the link is
   undecryptable ciphertext. Server side: the box must be able to verify a
   redemption without storing the words in plaintext — if the current design
   stores a verifier, store only a hash of the word-derived key.
4. **No founder approval step.** Remove the remote-approve flow (server state
   and bench screens). Redemption = the joiner taps the link, types the 3
   words, and is enrolled automatically with the role/sponsor the founder
   picked at creation. The joiner's key is bound at redemption (drop the
   requirement that the invite pre-bind a joiner key; keep optional pre-bind
   only if it falls out naturally — do not build UI for it).
5. **Wrong-words protection:** the box counts failed redemption attempts per
   invite and burns (invalidates) the invite after 5 failures; refusal is
   logged on the node and shown plainly in the client. Founder reissues.
6. Expiry is **24 hours** (supersedes the earlier ~15 min). Single-use and
   founder-cancellable stay. One outstanding invite per household stays.
7. **Keep unchanged:** the founder-signed remote-add switch (default OFF);
   the organizer-gated two-signature neighborhood pairing; the signed
   in-house record of every remote add; the roster remote-added mark and its
   clearing by a later in-person handshake; per-day caps; never fail
   silently (log on node, show in client).
8. **Bench UX per the design doc:** founder — create invite (role/sponsor
   pickers), see link + words + waiting card (expiry countdown, cancel,
   re-send); joiner — open link, one prompt for the 3 words, then in.
   Joiner display-name step stays as normal first-run, after joining.

## Contract checks

Re-read the enrollment/config parsers you touched in the first build; list
any record-shape changes in your report. If the sealed-payload change alters
the invite record shape, say so plainly and update both sides (server parser
+ bench) in the same pass.

## Proof (lab two-family fixture, update the existing harness)

- Happy path: founder creates invite → joiner redeems with correct words →
  enrolled automatically, NO approval step anywhere.
- Refusals, each logged + shown: switch OFF; expired invite; reused invite;
  wrong words (and invite burned after 5 wrong attempts); cancelled invite.
- Neighborhood remote pairing still refused without the organizer key as one
  of the two approvers; accepted with it.
- Full cargo suite green; bench vitest + build green.

## Report

Update REPORT-remote-intro.md: what you removed, what you kept, record-shape
changes, and the new lab proof results. Commit on this branch.
