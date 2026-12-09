# BRIEF — Cross-family P4: app multi-family completion

Authorization: William's overnight queue instruction (Dec 8, 2026).
This is P4 of cross-family-build-plan.md; read its P4 section,
multifamily-plan.md (the governing spec), and the P2/P3 briefs
before coding. P2 (neighborhood dataset + joins + replication)
and P3 (helper membership) are merged on rust-port and live-proven
in the lab (Dec 9, all 10 criteria PASS).

## What P4 adds (from the build plan)

1. **Hosted-base family records.** A family record's node address
   may be a hosted base — the hosting box's URL + `/d/<name>`
   (P1 routing). Join/setup flows on ALL clients (bench, iPhone,
   Android) must carry that base through enrollment unchanged.
2. **Record kind.** Each family record knows its kind
   (home / hosted / clan) for display. Clan records arrive with
   P5, but the field lands now — no second migration later.
3. **Helper display.** Helper memberships (P3) display as
   "you help run this house," with no room tab/bedroom for the
   helper in that family.
4. **Household display names.** Names stop being optional: the
   node-side household name (multifamily-plan's `/household/config`
   field) lands in this phase, is served by the box, and is shown
   in the family switcher on every client.

## Coherence rule (Dec 8)

Same routes, same record shapes on bench, iPhone, and Android.
Bench first, iPhone is the reference, Android mirrors iPhone
(read the iPhone source first — standing rule). State in the
report, per client, how the rule is satisfied.

## Standing rules

- Never fail silently: a bad hosted base or an unknown record kind
  logs on the node and shows a real error in the client.
- Field-check every new/changed write path against the box's
  actual parser code (exact field names, digests, signatures)
  before calling it done — unit tests on one side are not proof.
- Test on the test net only: lab two-family fixture on spark
  (~/tinyweb-node-lab / lab2), bench at dev.tinyweb.win, lab
  simulators on the Mac. NEVER William's dev household.
- Keep every suite green (Rust, bench vitest, iOS Xcode suite —
  the one known CallTests failure aside); remove verifiably dead
  code in areas touched.
- Fold switcher-clarity in if it lands naturally here: switching
  is a labeled, deliberate action; the current family is always
  visible. (Separate backlog item; do not expand scope beyond
  that sentence.)

## Proof criteria

From multifamily-plan's test list, plus P4's own:

1. Two-family fixture: a phone holds two families, switches both
   ways, per-family signing stays correct (no cross-family sends).
2. A hosted family added from its `/d/<name>` base enrolls and
   works end to end (House loads, chat sends).
3. Helper membership in the second family displays as helper
   ("you help run this house"), no room tab.
4. Household names set on the box appear in the switcher on
   bench, iPhone, and Android.
5. Migration: an existing single enrollment becomes record #1 on
   first launch — nobody re-enrolls.

## Definition of done

- All proof criteria pass live in the lab, per criterion, with
  commands/observed output recorded in the report.
- Suites green on every touched client; diffs reviewed by Muse
  before merge; deploys per standing rules (dev/lab freely,
  prod never).
- Backlog item cf-p4-app-multifamily updated in the same pass.
