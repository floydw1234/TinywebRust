# The neighborhood board was empty for a joined member (Dec 25, 8:33 to 8:40 PM)

What happened: on the iPhone in the android family (member `3f9893e1`, device
`0cffaf46`, not a founder), the neighborhood board said "No Group Messages",
and sending looked like it failed. Founders were fine: the Pixel (android
family founder `e89f3acc`) and the iPhone in the Dev family (neighborhood
founder `2d2aaf85`).

## What the boxes had (read-only, from family2 and dev, Dec 25 ~9:30 PM)

Both boxes hold the same 12 board posts (`user_messages`, group
`733e37f1…`, the Bulletin Board), and the same 16 key-share envelopes
(content type 25).

- **Every post since 6:17 PM lists `3f9893e1` as a recipient**
  (`message_session_recipients`), on both boxes. The three posts the Pixel
  made in the window (8:33:54, 8:34:32, 8:35:28) list it too.
- **`3f9893e1` holds a key for every sender session it needs.** The Pixel
  rotated its sender session at 8:33:54 (`2420c4a6…`) and gave it to
  `22ce459c`, `2d2aaf85` and `3f9893e1`. The Dev founder's session
  (`1cf25233…`, 6:17 PM) went to `3f9893e1` too.
- **The iPhone's own send got through.** At 8:36:32 the box stored its
  post (message 12, listed for all four members) and its new sender
  session `fc439766…`, shared with the other three.
- **Neither box refused it anything.** family2 and dev log every refusal
  (authentication, `content recent` "may not fetch", house-only routes,
  failed family lookups). There is none for `3f9893e1` or `0cffaf46` in
  that window, and no "neighborhood people: family … did not answer".
- Both boxes restarted at 6:49 PM (the c39e795 deploy), well before the
  window. family2 runs the neighborhood "light" since then; light only
  stops the box accepting box-reader key shares, not reading the board.

So the two leads from the code do not explain it:

1. *A non-founder counts only while their family's answer is fresh.* On
   family2 the android family lives on the same box, so it is asked
   directly on every request, never over the network. No failed lookup
   was logged on either box.
2. *A post reaches a member only if the sender listed them.* Every post
   lists `3f9893e1`.

## Where it points: the iPhone

In `TinyWeb/UI/MessagesModel.swift`, `loadGroupThread`:

- `groupThread` is only set at the end, on success. If anything before it
  throws (`acceptPendingShares` → `getContentRecent`, or
  `getRecentMessages`, or decoding their answers), `groupThread` keeps its
  old value, empty on a fresh open, and the view shows "No Group
  Messages". The error goes to `host.surface(error)`.
- `sendGroupMessage` calls `loadGroupThread` after the box took the post,
  inside the same `request { … }`. So if the reload throws, the send looks
  failed even though the box stored it. That matches message 12.
- An undecryptable message would still show, with its reason, so "No
  Group Messages" means the load threw, or no message matched the group.

What the Mac session needs to find (the iPhone's log for 8:33 to 8:40 PM):

1. The error `host.surface` showed while the board was open: which call
   threw (`getContentRecent` for device `0cffaf46`, type 25, limit 200, or
   `getRecentMessages`, limit 100, on `/d/hood/`), and the HTTP status.
   The Mac session saw family2 send about 3 KB of board messages at 8:34,
   so the box answered `getRecentMessages`; check whether decoding that
   answer threw.
2. Which box and dataset path the iPhone used for the board in that
   window.
3. Whether the group id the view passed matched `733e37f1d6fb0cf8d88b7e98080fc874`.

Suggested iPhone changes, for the Mac session to judge:

- Keep the thread shown (with a "couldn't refresh" note) when a reload
  fails, rather than leaving it empty.
- After a send, report the send by the box's answer to the submit, not by
  whether the following reload worked.
- Let one message that fails to decode be shown as undecryptable instead
  of failing the whole load.

Nothing was changed on the boxes for this.
