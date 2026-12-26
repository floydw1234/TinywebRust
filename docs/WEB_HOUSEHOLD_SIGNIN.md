# Signing a computer in for the whole house

Dec 25, 2026. What a phone does when a computer asks to use the family's
house: the Kitchen, the Game Room and the Living Room, without anything
encrypted. The box side is `rust/src/webpass.rs` (`Scope::Household`), the
page is `webui/src/signin/`, and Android does it in
`wire/.../WebSignin.kt` and `app/.../WebSignin*.kt`. The iPhone app must do
exactly the same; this page is what it has to match.

## What the computer shows

The QR code is the same as for Living Room uploads, with one more field:

    tinyweb://web-signin?box=<origin>&request=<32 hex>&browser=<64 hex>&label=<text>&scope=household

- `scope` absent: the computer asks for `living-room-uploads`, as the first
  pages did. Sign-ins made that way keep working unchanged.
- `scope=household`: the whole house, below.
- `scope=` anything else, or empty: refuse the code. Never sign a scope the
  phone doesn't know as another one. Tell the person:
  "That computer is asking for something this version of TinyWeb can't
  give. Update TinyWeb on this phone, then scan again."

All other checks stay as they are: the code must be complete, and `box` must
be this family's box.

## What the phone signs

The same pass as today, with the scope string the code named:

    digest = SHA256("TWWEBPASS\0" || member_pubkey(32) || browser_pubkey(32)
                    || u64le(issued_at) || u64le(expires_at)
                    || SHA256(scope) || SHA256(label))

signed with the member key, `expires_at = issued_at + 30 days`. The body for
`POST /web/signin/approve` (member-signed TWREQUEST, as today) carries
`"scope": "household"`.

Test vector (pinned in the box, the page and Android): member = 32 × `0x03`,
browser = 32 × `0x01`, label `Firefox on Linux`, issued 1800000000, expires
1802592000:

- `living-room-uploads`: `68ff548c0681cb8d2194c90d120bf47a849abd21a87a8c8193a8cc2f57716d7d`
- `household`: `8680ad89f89ffa16f8f5c96997f2268575551847c27e6cb686f15e85a265ca31`

## What the person is told before saying yes

Title: "Sign in on a computer?"

1. "<label> wants to sign in as you to <family name> until <date>."
2. What it can do:
   - household: "It can do what you do in the Kitchen, the Game Room, the
     Living Room and on the photo wall: events and answers, chores, house
     announcements, games and their chat, movies and shows, the TV and couch
     chat, family photos and their comments."
   - uploads: "It can add movies and shows to the Living Room."
3. What it can't:
   - household: "It can't read your messages or group chats, make calls, or
     let anyone or any phone into the family."
   - uploads: "It can't read your messages."
4. In bold: "Only say yes if you just opened the sign-in page on a computer in
   front of you."

Buttons: "Sign in" and "Cancel".

After yes: "<label> is signed in. It can use the Kitchen, the Game Room, the
Living Room and the photo wall for 30 days." (uploads: "… It can add to the Living Room for
30 days.")

## The list of computers signed in

`GET /web/passes` rows carry `scope`. Show it next to the date:
"Kitchen, Game Room, Living Room and Photos · signed in until <date>" or "Living Room
uploads · signed in until <date>". Keep a row whose scope the phone doesn't
know, with just the date, so it can still be signed out.

The card's text: "Open your family's TinyWeb page on a computer, then scan
the code it shows. You'll see what the computer is asking to do before you
say yes. A computer can never read messages or let anyone into the family."

## What the box holds a computer to

Whatever the phone signs, the box itself refuses every browser on any route
a pass can't cover (`Scope::covers_route`; `api::handle_box_request` turns
them away before any handler). That includes enrollment and its approvals,
invitations, join codes, the remote-add switch, neighborhood admission,
member and backup keys, approving or listing other computers, device
revocation, family settings and roles, messages, locations, calls and
monitoring. A household pass reaches: the family directory (users, the
device list, household config, roles, family id and neighborhoods, all read
only), records addressed to the member, events and their answers, chores,
announcements, games and game chat, the Living Room (library, uploads,
progress, the TV, couch chat, playback), and the photo wall (photos, their
posts and comments: all three travel in the clear; the phones' key wrap on a
photo is to their own device only, so the bytes are plain). A browser may add
a photo as a library-style blob (`library: true`, kind `photo`, no wraps), as
the test UI does, or as the phones do (kind `photo`, one wrap, no group or
session); a pass for Living Room uploads only may add no photo at all. Records it may sign are listed in
`webpass::HOUSEHOLD_CONTENT_TYPES`; none is encrypted.

A record a computer signed counts if its pass covered the moment it was
signed, so signing a computer out stops new records and keeps the old ones,
which stay the member's. A computer's key belongs to the member who first let
it in: the box refuses a pass for that key from anyone else, and the page
makes a new key at every sign-out.

## Changed Dec 25, late: photos are in

Will's note: photos and photo comments aren't encrypted, so they belong in
the household pass. The signed digest and both vectors are unchanged (the
scope string is still `household`); only the words shown before yes changed,
as above. An iPhone that still shows the old words ("can't … see family
photos") should switch to these before it offers the household pass.
