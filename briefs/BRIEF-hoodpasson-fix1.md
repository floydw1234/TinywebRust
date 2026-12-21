# FIX BRIEF — hood-passon-rsvp-device-lookup (Wave 2, fix-first after review BLOCKER)

Re: review packet ~/worker-logs/review-hoodpasson-report.md — verdict DO NOT MERGE.
Branch wt-hoodpasson, worktree ~/tw-wt-hoodpasson, commit under fix: 222856a.

## The blocker (reviewer, Dec 21)
Store::hood_passed_on_device_actor is a FAIL-OPEN SHORTCUT: when a hood box holds
no device binding, it attributes a passed-on record to its signing device key,
checking only has_active_hood_families() (any active family exists). It never
consults the roster for this signer, writes the DEVICE key into
actor_member_pubkey (format drift: one column, two meanings), and for
announcements skips may_post_announcement. Any stranger keypair signing a
well-formed type 179/180 envelope is accepted on any non-empty hood. The
acceptance tests cannot detect it (they never remove the author from the roster,
and the refusal tests exercise only the held-binding path). There is no test for
an unknown-device signer on an active hood — the exact fail-open input.

## Fix direction (model, not shim — from the review packet §1/§6)
- The no-binding branch must resolve device -> member from evidence the
  roster/paired-family data actually carries on this box (e.g. roster-replicated
  device bindings or roster sender-trust — the same evidence roster_merge_device
  already writes when present) and then run check_actor.
- When no such evidence exists, REFUSE with ActorNotEnrolled — honest refusal,
  exactly as the family path does. If the binding genuinely cannot survive
  pass-on in the live topology, say so plainly in the report instead of inventing
  an actor; do NOT reintroduce device-as-member attribution in any form.
- Announcements keep may_post_announcement on every arrival path.
- actor_member_pubkey always holds a MEMBER key from every writer.
- Remove or fully supersede the divergent pre-existing announcement fallback
  hood_house_announcement_record if it remains a second attribution path.

## Tests required
- Unknown-device signer on an active hood (no binding, not on roster): REFUSED
  for both RSVP and announcement — new regression tests that FAIL on 222856a.
- Roster member whose binding evidence IS held: accepted (existing tests, kept).
- Roster-removal case: author removed from roster -> refused.
- Non-parent announcement via passed-on path: may_post_announcement enforced.
- Full gate: cargo test --lib + relay tests, exact counts in report.

## Hierarchy / ownership (unchanged from the original brief)
Membership on a neighborhood is owned by Store::membership() /
NeighborhoodMembership from neighborhood_members + verified family rosters,
never a hood users/devices table. Device trust is owned by Store::check_actor,
the one shared actor gate. ContentKind::check_record is the one shared gate for
a record whichever way it arrived. The fix stays inside that gate's verify
path; no gossip/transport special cases, no route/wire changes (ROUTES in the
original brief BRIEF-hood-passon-rsvp-device-lookup.md are unchanged: types
179/180, no phone-facing route or wire shape changes).

## NO SHORTCUTS (verbatim in substance)
No shortcuts or weak shims — no special cases fitted to one setup, no
cross-scope state borrowed because it is nearby, no second writer or second
format for a record, no silent fallback masking a broken path, no copy-pasted
rule where one owner belongs; if the only way to make it work is a shortcut,
the model is wrong — fix the model (ownership, hierarchy, the shared gate)
and say so in the report.
