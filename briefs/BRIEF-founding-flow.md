# BRIEF — Neighborhood founding flow (server + bench)

Repo: ~/TinywebRust (work in a fresh worktree wt-founding from main).
Design of record: ~/workspace/tinywebrust/neighborhood-founding-ux.md — READ IT FIRST.
Backlog item: cf-founding-flow.

## The problem

The Neighborhood (clan/hood dataset) works once a phone holds a clan
record, but neighborhoods today only exist because an operator created
the dataset in box config. There is no product path: no founder can
create one, invite another family, or accept an invitation. Build that
path on the server, proven in the bench/test UI. Phone slices follow
later against this contract — keep every shape you add parser-exact and
documented in the REPORT.

## Settled rules (William, Dec 13, 2026 — do not relitigate)

1. A founder founds a neighborhood from their own household. Founding
   grants NO membership and NO visibility into any other household.
2. There is a NEIGHBORHOOD FOUNDER (the creating member) with
   family-founder-like authority over the neighborhood: they alone
   amend the member-family list and make the important decisions.
3. Every family must ALREADY EXIST as its own household to join.
   Creating a neighborhood never creates a family.
4. A family joins ONLY with its own founder's explicit buy-in: their
   founder accepts on their own box/phone. Decline = nothing shared,
   nothing persisted about that family in the clan.
5. Individuals never join a neighborhood directly — families join;
   members of a member family get the shared spaces (existing P5
   behavior). Kid-visibility carry-over unchanged.

## Build

A. **Create**: an authenticated household founder creates the
   neighborhood on their box: the hood dataset is created locally (no
   operator config), with a signed clan-config record: neighborhood
   name, neighborhood founder's member key + household id, member
   households = [their own]. Follow the existing dataset/record
   patterns (store.rs, sync.rs, api.rs neighborhood code from P2/P3).
B. **Invite**: the neighborhood founder issues a family invitation
   using the settled remote-intro machinery (founder-only, link + 3
   words, sealed, single-use, 24h expiry, burned after 5 wrong
   guesses — reuse, do not reinvent) addressed to another household.
C. **Buy-in**: the invited household's founder redeems the invite on
   THEIR box; the box shows a pending join (neighborhood name, founding
   founder/household, current member families). Accept → the box joins:
   hood dataset replication is established with the founding box and
   the household is added to the clan-config member list (signed by the
   neighborhood founder or countersigned per existing sync rules —
   follow the P2/P3 join precedent and document your choice). Decline →
   invite burned, nothing stored.
D. **Membership changes**: only the neighborhood founder adds/removes
   families (a removal stops replication to that family's box and drops
   it from the member list). A family's own founder may withdraw their
   family at any time.
E. **Bench/test UI**: build the whole flow into the bench (and the dev
   test UI hooks the bench uses): create, invite, accept, decline,
   withdraw, remove — so it is provable without phones.

## ROUTES (route gate)

List every route/record this touches in the REPORT, copied from the
actual handlers you add/change in api.rs, plus the record types used.
If you add a record type, say so explicitly with its number and full
field list (exact JSON field names, digest/signature requirements) —
the phone briefs will be written from your REPORT.

## Proof bar

Automated proof on two scratch boxes (the P5 replication-proof
pattern): founder creates on box A; family on box B is invited, sees
the pending join, declines → nothing replicates; re-invited, accepts →
bulletin post on A appears on B; a third household never invited gets
401/nothing; neighborhood founder removes B → replication stops.
Full test suite green. Never present unit-green as live proof — the
two-box run is the proof.

## Report

Write REPORT.md in the worktree root: what was built, the route/record
contract (exact), design choices vs the P2/P3 precedent, test counts,
the two-box proof output, risks and anything unproven.

## AMENDMENT (William, Dec 13, 2026, 02:45 — supersedes B/C where they conflict)

F. **Front Door inbox (founders only)**: invitations live in a
   requests inbox at the Front Door, visible ONLY to family founders.
   Server side: pending neighborhood invitations are durable records
   the founder's box holds and lists for its founder — incoming
   invitations (accept/decline from the inbox) and the state of
   invitations this founder has sent. The one-off redeem screen in
   section C becomes: redeeming delivers the invitation INTO the
   target founder's inbox; the buy-in decision happens there.
G. **Families are addressed by BOX URL**: the neighborhood founder
   invites a family by entering/searching that family's box URL.
   Server side: an invitation can be issued against a target box URL
   and delivered box-to-box to that box's founder inbox when the boxes
   can reach each other; the link + 3 words machinery (section B)
   remains the fallback transport when direct delivery is impossible.
   Validate the target URL resolves to a tinyweb box and record which
   transport was used; document both in the REPORT.
