# BRIEF — NEIGHBORHOOD GUEST VISITS

**Decision of record:** William's FINAL knock model (Dec 15, 2026), settled in `cross-family-plan.md`, sections "Knock = request; being let in = for the day" and the neighborhood-visits section. On this machine that file was not present at `~/workspace/tinywebrust/` at amend time. This brief follows the settled model as commissioned, verbatim in substance:

- A knock is a **REQUEST only**. It grants nothing until a host approver lets the visitor in.
- Knocks are **same-neighborhood families only**: visitor family and host family must both be active member families of this one neighborhood.
- A knock is **routed to ALL super users of the host family plus the founder of the house**. Any one of them may approve.
- Approval is **REMOTE**: a signed request from anywhere. No presence, pairing, or being at the house is required or checked.
- Being let in **lasts for the day**: admission auto-expires at the next **~2:00 a.m. local** time, with no host action needed.
- **Join-as-guest is separate**: the standing fledgling path through the Front Door (long-lived guest membership of a household) is a different mechanism. A knock visit is a one-day pass into a neighborhood home; it never enrolls anyone anywhere.

If the named decision file disagrees with this brief, the decision file wins on review.

**Code of record read:**

- Server: `TinywebRust/rust/src/api.rs` (`Route` enum, `route()`, `allowed_methods_for()`, `handle_request()` dispatch, `authenticate()` / `validate_request_auth_at_for_dataset()`, `neighborhood_refuses_route()`, `neighborhood_member_json()`, `clan_config_json()`, `handle_neighborhood_admit()` / `handle_neighborhood_accept()` / `handle_neighborhood_members()`), `TinywebRust/rust/src/store.rs` (`NeighborhoodMember`, `NeighborhoodFamilyRoster`, `hood_family_member_authorized()`, `VisibilityLevel`, `visibility_effective_get()`), and the fledgling enrollment markers in `api.rs` (`parse_fledgling_marker()`, `parse_enroll_role()`).
- iOS: `ios-founding-review/TinyWeb/UI/House.swift` (`NeighborhoodPolicy`, Dec 3 rule and Dec 9 carry rule), `TinyWeb/Protocol/FamilyPermissions.swift` (`FamilyRole` incl. `fledgling`, `canManage`, `canChangeVisibility`, `showsMonitoringControls`, `canRemove`), `TinyWeb/Protocol/Enrollment.swift` (`isFledgling`, `fledglingSponsorMemberPubkey`).
- Street: `~/ios-street/briefs/BRIEF-street-ui.md` (street, houses, shared spaces, roster-to-houses mapping, CONTRACT style).

No code is written by this brief. It is the build brief for two slices: server and iOS.

---

## 1. Visit lifecycle

A visit moves one person from their own family into another family's neighborhood home as a **guest**. The guest stays a member of their home family. The visit never merges the two families and never touches either family's private dataset.

### States

1. **No visit (home)**: the person only acts on their own family's datasets. If they belong to a neighborhood, they already have the normal hood-dataset access of a member-family key (see access matrix).
2. **Knock (requested)**: the visitor, or their parent/sponsor where the visitor is a kid, sends a knock that names the host family and the neighborhood. A knock is a **request only**: it creates a pending visit record on the neighborhood (hood) dataset only, grants nothing by itself, and the visitor cannot read any new content because of it. The pending knock is **routed to all host approvers** — the founder of the house plus every super user of the host family — through the host's visits list (`GET /neighborhood/visits` by host family). Any one approver may act on it.
3. **Admitted as guest (let in for the day)**: any host approver (host founder, or any super user of the host family) admits the knock **remotely** — a signed request from anywhere, with no presence at the house required or checked. Admission creates an active visit record with `visit_id`, visitor member pubkey, visitor home-family founder pubkey, host-family founder pubkey, admit time, the server-set day expiry (next ~2:00 a.m. local; see Section 3.2), and the approver's admitting signature. From this moment the visitor is a **guest in the host family's neighborhood home** with fledgling-equivalent access (Section 2), for the day only.
4. **Guest present**: while the record is active and not expired, the visitor's signed requests to the hood dataset are authorized as a guest for the shared spaces only, scoped to the host family's neighborhood home. The guest shows as present in that home (guest row in the home's visitor list). Activity the guest does in the visited home lives entirely on the neighborhood dataset.
5. **Visit ends**: any of these closes the visit, in time order of effect:
   - **Guest leaves**: the visitor ends the visit themselves (leave action).
   - **Host revokes**: any host approver revokes the visit. Revocation is immediate for new requests; in-flight reads already served are not recalled.
   - **Day expiry (auto-expire)**: every admission carries the day expiry (next ~2:00 a.m. local). When it passes, the record reads `expired` and grants nothing, with no host action and no background sweep needed (Section 3.2). An approver may set an earlier end at admission; nothing may extend a visit past the day boundary.
   - **Membership ends**: if either the visitor's family or the host family leaves the neighborhood (`removed` / `withdrawn` in `neighborhood_members`), active visits between them end at once.
6. **Closed (ended / revoked / expired / denied)**: the record is kept as a tombstone on the hood dataset for audit (visitor, host, times, closer, reason class). A closed visit grants nothing. A new visit needs a new knock and a new admission; a closed record is never reactivated. A knock that the host refuses becomes a denied record and also grants nothing.

### Rules that bind every step

- **Same neighborhood only.** Only a member family of that neighborhood can knock, be knocked on, or host. A knock that names a family with no `active` row in `neighborhood_members` for that hood fails. Cross-neighborhood knocks do not exist; the visit record lives on the one shared hood dataset, so there is no route by which two families without a shared neighborhood can knock at all.
- **Approvers are the host founder plus all host super users.** No smaller or larger set approves: not the visitor's family, not a plain (`user`) member of the host family, not a guest, and not the neighborhood founder acting for the house. Approval is remote (signed request, no presence).
- A kid visitor still needs the same knock and admit steps. A parent cannot admit their own kid into another family's home in place of the host; a host approver admits.
- One active visit per visitor per host family at a time. A second knock while a visit is active returns the active visit.
- Deny, revoke, and expiry never delete neighborhood content the guest already posted while admitted. That content stays on the neighborhood dataset under the same rules as any other neighborhood content (see open questions for the CTO).

---

## 2. Access matrix

Fledgling-equivalent means the guest gets the same ceiling a fledgling gets at home in the shared spaces, and none of the powers above it. The existing fledgling shape in the code is: role `fledgling` with a required sponsor (`HouseholdMemberRole::Fledgling`, `fledgling_sponsor_member_pubkey`), no member management (`canManage` returns false for `user` and `fledgling` viewers), no visibility changes, no monitoring controls, and removable by admins. A guest carries all of that, plus the guest-only limits below.

**At home** the visitor keeps their normal home role and home access. Visiting does not change it.

| Capability | At home (own family) | As guest in a visited home |
|---|---|---|
| Bulletin / porch (clan chat, `GET /groups`) | Per home role | Read and post, shared rooms only |
| Direct and group messages in shared rooms | Per home role | Yes, shared rooms only |
| Photo wall / community board (`GET /photo-posts`, photo comments) | Per home role | Read and post |
| Events / block-party board (`GET /events`, RSVPs) | Per home role | Read, create, and RSVP |
| Announcements (`GET /announcements`) | Parents may post at home | Read only; guests never post announcements (host `canPostAnnouncement` needs a host admin role, which a guest never has) |
| Chores, lists, bedrooms, utility room, monitoring, visibility | Per home role | Never. These routes already refuse on the hood dataset (`neighborhood_refuses_route`) and stay refused for guests |
| Member powers: admit, remove, role change, visibility change, monitoring change | Per home role | Never in the visited home |
| Host family's private (home) dataset | N/A | Never. No route, no read, no copy |
| Visitor's own home private dataset from the visited home | N/A | Never. The visit grants nothing toward home |
| Location, household devices | Per home role | Never for the visited home |

**Hard boundaries (server must enforce, not just hide in the UI):**

- **Shared rooms only.** A guest reaches only the neighborhood shared spaces listed above. Any room or record that is not a neighborhood shared space is refused.
- **No member powers.** A guest cannot admit, remove, invite, change roles, change visibility, change monitoring, or manage any member or guest in any home.
- **Nothing from the host family's private dataset.** Visits live entirely on the neighborhood dataset. No visit record, message, photo, or event may be written to, copied to, or read from the host family's home store. The one allowed copy is the existing P5 monitoring carry-over in Section 5, which copies the *visitor kid's own* neighborhood messages into the *visitor's own home* store under the Dec 9 rule. It never copies into the host's home store.
- **Guest identity is always visible.** Every guest post carries the guest's own member pubkey and home-family founder pubkey, so the host can tell guest content from member content. There is no anonymous guest mode.

---

## 3. Server slice

Repo: `~/TinywebRust`. All new state lives on the neighborhood (hood) dataset. No change to any home dataset schema.

### 3.1 Records needed

One new table on the hood store, beside `neighborhood_members` and `neighborhood_family_rosters`:

- **`neighborhood_guest_visits`** — one row per visit:
  - `visit_id` (text, primary key)
  - `visitor_member_pubkey` (blob, 32 bytes)
  - `visitor_household_founder_pubkey` (blob, 32 bytes)
  - `host_household_founder_pubkey` (blob, 32 bytes)
  - `status`: `pending` (knocked), `active`, `denied`, `ended` (guest left), `revoked` (host), `expired`, `closed_membership` (either family left the hood)
  - `knocked_at` (integer), `admitted_at` (integer, nullable), `expires_at` (integer, nullable while pending; **always set at admission** to the day boundary, next ~2:00 a.m. local — an approver-sent earlier end is honored, a later one is capped at the boundary), `closed_at` (integer, nullable)
  - `knock_signature` (blob, 64 bytes; visitor or, for a kid, the sponsoring parent's member key), `admit_signature` (blob, nullable; the admitting host approver's own member key — host founder or a host super user)
  - `closed_by` (blob, nullable) and `close_reason` (text, nullable)

One new store struct mirrors `NeighborhoodMember`:

- **`NeighborhoodGuestVisit`** with the fields above, plus store methods that follow the existing `neighborhood_member_*` pattern: knock (insert `pending`), admit (pending to `active`, host-signed), deny, leave, revoke, expire sweep, close-on-membership-change, get by `visit_id`, list active by host family, list active by visitor.

**Auth helper:** a guest-aware extension of the hood check. Today `Store::hood_family_member_authorized` grants a hood key when it is a member household founder, the neighborhood founder, or a key in an active member family's stored roster. Guest access adds exactly one more way to pass, and only for the shared-space routes: the key is the `visitor_member_pubkey` of an `active`, unexpired `neighborhood_guest_visits` row whose host family is still `active` in `neighborhood_members`. Call this check `hood_guest_authorized`. It must not be folded into `hood_family_member_authorized` for all routes, because a guest must fail on everything outside the shared spaces even on the hood dataset (for example any future hood admin route). The guest check is per-route: shared-space handlers accept member **or** active guest; every other hood handler keeps today's member-only gate.

### 3.2 ROUTES

Copied against the parser in `rust/src/api.rs` at write time. Existing style: `Route` enum variant with a doc comment, a `route()` match arm, an `allowed_methods_for()` arm, and a `handle_request()` dispatch arm with a method match. The two existing reads the iOS slice reuses are shown first so the new rows sit in context.

**Existing (already shipped, no change):**

| Path (hood dataset base) | Methods | Handler in `api.rs` | Returns |
|---|---|---|---|
| `GET /neighborhood/members` | GET | `handle_neighborhood_members` | `{ members: [NeighborhoodMemberRow], count, organizer_pubkey }` |
| `GET /neighborhood/clan` | GET | `handle_neighborhood_clan` | `{ clan_config: ClanConfig \| null, members: [NeighborhoodMemberRow], count }` |
| `POST /neighborhood/admit` | POST | `handle_neighborhood_admit` | One `NeighborhoodMemberRow`. Body: `neighborhood_founder_pubkey`, `household_founder_pubkey`, `household_name`, `admitted_at`, `admit_signature` (hex). Host admits a *household*, not a person. Guest visits do not reuse this route. |
| `POST /neighborhood/accept` | POST | `handle_neighborhood_accept` | One `NeighborhoodMemberRow` |

**New routes to add (this slice).** New `Route` variants: `NeighborhoodVisitKnock`, `NeighborhoodVisitAdmit`, `NeighborhoodVisitDeny`, `NeighborhoodVisitLeave`, `NeighborhoodVisitRevoke`, `NeighborhoodVisits`. New `route()` arms and `allowed_methods_for()` arms follow the neighboring `"/neighborhood/*"` arms exactly. New dispatch arms follow `Route::NeighborhoodMembers` style. Auth column names the gate each handler runs first.

| Path (hood dataset base) | Methods | `Route` variant | Auth gate (first check) | Body / query | Returns |
|---|---|---|---|---|---|
| `POST /neighborhood/visit/knock` | POST | `NeighborhoodVisitKnock` | Signed member-signature body (no TWREQUEST member yet for the visitor in the host home, so follow `handle_neighborhood_admit`: self-verifying signature, no `authenticate()`). Signature is the visitor's member key, or the sponsoring parent's member key for a kid visitor | `visitor_member_pubkey`, `visitor_household_founder_pubkey`, `host_household_founder_pubkey`, `knocked_at`, `knock_signature` (hex) | One visit row (see below), `status: "pending"`. Request only: grants nothing, carries no expiry |
| `POST /neighborhood/visit/admit` | POST | `NeighborhoodVisitAdmit` | **Host approver, remotely**: TWREQUEST `authenticate()` on the hood dataset **and** signer is a host approver — the host household founder, or any key in the host family's stored hood roster with a founder/super-user role (on the host family's own box, the same standing proven against its home store also counts). No presence is required or checked. Signature is the approver's own key over the admit digest, which names the host family by its founder | `visit_id`, `admitted_at`, optional earlier `expires_at`, `admit_signature` | One visit row, `status: "active"`, `expires_at` always set to the day boundary (next ~02:00 local; earlier client end honored, later capped) |
| `POST /neighborhood/visit/deny` | POST | `NeighborhoodVisitDeny` | Same as admit (any host approver, remote) | `visit_id`, `closed_at` | One visit row, `status: "denied"` |
| `POST /neighborhood/visit/leave` | POST | `NeighborhoodVisitLeave` | TWREQUEST `authenticate()` on the hood dataset; signer must be the visit's `visitor_member_pubkey` or that visitor's sponsoring parent | `visit_id`, `closed_at` | One visit row, `status: "ended"` |
| `POST /neighborhood/visit/revoke` | POST | `NeighborhoodVisitRevoke` | Same as admit (any host approver, remote) | `visit_id`, `closed_at` | One visit row, `status: "revoked"` |
| `GET /neighborhood/visits` | GET | `NeighborhoodVisits` | TWREQUEST `authenticate()` on the hood dataset (member of any member family, or an active guest may read their own visits) | Query: `host_household_founder_pubkey` or `visitor_member_pubkey` (exactly one) | `{ visits: [VisitRow], count }` |

**Visit row JSON** (new `neighborhood_guest_visit_json()`, mirrors `neighborhood_member_json()`): `visit_id`, `visitor_member_pubkey`, `visitor_household_founder_pubkey`, `host_household_founder_pubkey`, `status`, `knocked_at`, `admitted_at`, `expires_at`, `closed_at`, `knock_signature`, `admit_signature`, `closed_by`, `close_reason`. All pubkeys and signatures are lowercase hex; times are integer epoch seconds; missing times are null.

**Shared-space handlers to widen (no new paths):** the hood handlers behind `GET /groups`, `GET /photo-posts`, `GET /events`, `GET /announcements`, and their existing hood-legal writes must accept `hood_guest_authorized` in addition to today's member gate. The refused set in `neighborhood_refuses_route()` (chores, locations, household devices, monitoring, family visibility, family monitoring) stays refused for everyone on the hood, guests included. No home-dataset handler changes.

**Expiry (for the day, until ~2:00 a.m. local):** admission always ends at the next ~02:00 local time after `admitted_at` (box-local wall clock; the day rolls over at 02:00, so a 01:30 admission still ends at that morning's 02:00). The server computes this boundary at admit time (`guest_visit_day_expiry`); an approver-sent earlier `expires_at` is honored, a later one is capped at the boundary, and no admission is ever open-ended. No background timer is required for correctness: every guest-authorized check treats `expires_at <= now` as inactive, and the visit list reports such rows as `expired`. A sweep that stamps the stored status may be added but must not be load-bearing.

### 3.3 Server notes for the builder

- Do not extend `/neighborhood/admit` to people. Households join neighborhoods; people visit homes. Keeping the two apart keeps `hood_family_member_authorized` honest.
- **Join-as-guest stays separate.** The standing fledgling path through the Front Door enrolls a long-lived guest *member of a household*, with a sponsor, until removed. A knock visit enrolls nobody: it is a one-day, auto-expiring pass for a person who stays a member of their own home family. Never implement one in terms of the other, and never let a visit record create or imply an enrollment (or the reverse).
- The knock mirrors the admit/accept pattern: the visitor is not yet authorized in the host home, so the knock must be a self-verifying signed body, not a TWREQUEST-gated call.
- **Approver routing is the whole host approver set.** The founder alone is too narrow (the original slice's default): a knock must be actionable by the host founder and by *every* super user of the host family, each approving **remotely** with their own key — no presence challenge, no pairing step, no "must be at the house" check anywhere on the admit/deny/revoke path. A plain `user` of the host family, anyone in the visitor's family, and any current guest must all fail these routes.
- Kid knocks: where the visitor's home role is `fledgling`, or the visitor is a kid (`user` role with a parent link), the `knock_signature` must be by the sponsoring parent's member key (`fledgling_sponsor_member_pubkey` for a fledgling; the linked parent otherwise). The server checks that sponsor key against the visitor's home-family roster held on the hood dataset.

---

## 4. iOS slice

Repo lineage: the street worktree (`~/ios-street`, branch `wt-street`, founding lineage) plus `~/ios-founding-review` for the guest and fledgling handling of record. Follow the street brief's design language: Liquid Glass (`glassEffect`, `GlassCard`, `AppBackground`), rooms metaphor, no new tabs.

### Screens and states

1. **Street (existing, extended).** The street already lists each member family as a house. Each house other than your own gains a **Knock** action. Your own house gains no knock. A house whose family you already have an active visit to shows "Visiting" and taps straight into the visited home. Pending knock shows "Knock sent". This extends the street brief's roster-to-houses mapping; the mapping rules (active rows only, founding first, your house, ordering, duplicates) do not change.
2. **Knock sheet.** Names the host family and the visitor (yourself, or your kid when you knock as a parent). For a kid visitor the sheet names the sponsoring parent, because the server requires that signature. One confirm action sends the knock. States: ready, sending, sent (pending), failed with a plain retry.
3. **Host door (admit queue).** In your own house on the street, a "Visitors at the door" list shows pending knocks for your family, each with visitor name, visitor's home family, and knock time. **Admit** and **Deny** actions. This list is the knock routing surface: it is shown to **every host approver — the founder and all super users of the family** — and any of them may act, from anywhere (approval is remote; the app must not ask for presence, pairing, or being home). Admit lets the visitor in **for the day**: the sheet says the visit ends at ~2:00 a.m. and may offer an earlier end time, never a later one. Only host approvers see enabled actions; everyone else sees the list read-only or not at all, matching `FamilyPermissions` (viewers with role `user` or `fledgling` manage nobody).
4. **Visited home (guest view).** Tapping a house you are visiting opens that family's neighborhood home as a guest: bulletin/porch, photo wall (community board), events (block-party board), and announcements, headed by the host family's name and a clear "Visiting" marker with the host family name. It reuses the existing `HouseDestination.livingRoom`, `.photoWall`, and `.kitchen` destinations on the clan dataset, exactly as the street detail does today. It must never show chores, bedrooms, lists, utility room, monitoring, Watch/TV, or the game room (the `NeighborhoodPolicy` home-only set), and it must never claim to show the host family's private household data.
5. **Guest presence.** The visited home shows a visitors strip: active guests with name, home family, and (for the host) a **End visit** action per guest. The guest sees their own "Leave visit" action in the same place. When a visit ends, is revoked, or expires, the visited home closes back to the street with a short "Visit ended" note.
6. **Kid on a visit.** When the visitor is a kid, the visited home looks the same, but the parent's visibility rule in Section 5 applies with no extra screen. The kid's parent does not get a live view into the host home; any copy follows the existing home monitoring path only.

**Client state to add:** one visits list per active hood record (`GET /neighborhood/visits` for your family as host, and for you as visitor), a knock/admit/deny/leave/revoke call set beside `getNeighborhoodMembers()` in the client, and a `GuestVisit` row model that mirrors the server `VisitRow` field for field. No new server writes beyond Section 3.

---

## 5. Parents' visibility on a visit (Dec 9, 2026 rule)

The Dec 9 rule in the code of record is: a kid's home visibility level carries into the neighborhood only when surveillance is enabled for that kid — household monitoring master **on** and the kid's own Monitored switch **on** (`NeighborhoodPolicy.carriedVisibilityLevel`, and on the server `Store::visibility_effective_get`, which returns a real level only when the master is on, the kid is monitored, and a level is stored; helpers always read `None`). Otherwise nothing carries, and the neighborhood has no monitoring surface of its own.

Applied to a kid on a visit:

- **The kid's parents keep exactly the Dec 9 carry, no more.** If the kid is at effective `Full` at home, the kid's neighborhood group messages — now including messages posted as a guest in the visited home, because those are neighborhood-dataset messages by the same sender — are copied to the kid's **own home** store by the existing P5 carry-over (`carry_neighborhood_message_to_home`), where the home monitoring pipeline already works. At `RecipientsAndTimes`, parents get the same content-free metadata the home rule gives. At effective `None`, nothing is copied.
- **The host family gets no visibility into the kid.** Hosting a guest kid grants the host no monitoring, no visibility setting, and no copy. `FamilyPermissions.canChangeVisibility` already limits visibility changes to admin viewers acting on `user` targets in their own family; a guest kid is not a member of the host family, so there is nothing to set.
- **No new surface.** The visited home adds no parent view, and the host home adds no kid view. If the Dec 9 conditions are not met, the visit is invisible to the kid's parents beyond the knock the sponsoring parent signed.

---

## 6. Acceptance tests

### Server slice

1. Knock by a member-family key creates a `pending` visit; a knock naming a non-member or non-`active` host family fails (same-neighborhood gate); a second knock during an active visit returns the active visit. A pending knock grants nothing.
2. Admit by the host founder **or by any super user of the host family** activates the visit, remotely (signed request only, no presence step); admit by a plain `user` of the host family, a non-host signer, a guest, or a kid fails; deny by any host approver closes the knock with no access granted at any point.
3. Every admission carries an `expires_at`: the next ~02:00 local after `admitted_at` by default; an earlier approver-sent end is honored; a later one is capped at the boundary; there is no open-ended admission.
4. An active guest can read and post in the hood shared spaces (groups, photo posts, events, announcements read) and is refused on every route in `neighborhood_refuses_route()` and on every home-dataset route for the host family.
5. A guest cannot admit, deny, revoke another guest, remove, invite, or change any role, visibility, or monitoring setting. Each returns a refusal.
6. Leave ends the visit; revoke (by any host approver) ends it at once for the next request; an expired visit fails authorization without any sweep running; removal or withdrawal of either family closes the visit.
7. Nothing is written to the host family's home store during knock, admit, guest posting, leave, and revoke (assert the home store digest is unchanged).
8. ROUTES conformance: `route()` maps all six new paths, `allowed_methods_for()` returns the right methods, wrong-method calls return 405, and every new JSON row matches the field list in Section 3.2.
9. Dec 9 carry: a guest kid at home effective `Full` has their visited-home group message copied to their own home store; at `None` or with monitoring off, nothing is copied; nothing is ever copied to the host's home store.

### iOS slice

1. Street mapping: knock action only on other families' houses; "Visiting" on a house with an active visit; "Knock sent" on a pending knock; pending/removed/withdrawn families still never appear (street rules unchanged).
2. Knock sheet sends one knock, shows pending, and for a kid visitor names and uses the sponsoring parent; a failed send shows a retry and sends nothing twice.
3. Host door: pending knocks list with visitor, home family, and time; Admit and Deny are enabled for every host approver (founder and all super users, acting remotely) and disabled or absent for `user` and `fledgling` viewers. Admit states the day end (~2:00 a.m.) and offers no later end.
4. Visited home shows only bulletin, photo wall, events, and announcements, with the host name and "Visiting" marker, and never shows chores, bedrooms, lists, utility, monitoring, Watch/TV, or game room.
5. Leave and host End visit both close the visited home back to the street with the visit-ended note; an expired visit does the same on next load.
6. No screen in the visited home claims to show the host family's private household data, and no host screen offers visibility or monitoring controls for a guest kid.

Note the street brief's proof bar: `xcodebuild` runs only on macOS. If the build machine has no `swift`/`xcodebuild`, say so plainly in the slice report rather than claiming green.

---

## Out of scope

- Any change to household joining (admit/accept of families), Front Door, or enrollment — including join-as-guest (standing fledgling via the Front Door), which stays a separate mechanism from knock visits.
- Guest access to Watch/TV, games, calls, or location, in either direction.
- Cross-neighborhood visits, and visits where the two families share no neighborhood.
- Push notifications for knocks (poll on street load is enough for the first cut).
- Merging to Mac/main, install, or release work.
