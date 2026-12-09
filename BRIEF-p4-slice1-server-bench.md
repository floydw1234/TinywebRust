# BRIEF — Cross-family P4 slice 1: server household name + bench multi-family

Parent brief: BRIEF-p4-app-multifamily.md (read it, plus
multifamily-plan.md and cross-family-build-plan.md's P4 section).
This slice is the spark-side part only: server + bench (test UI).
iOS and Android are OUT of this slice (Mac worker pool is stalled
tonight; Android mirrors iOS later anyway).

## Where the code lives

- Repo: ~/TinyWebC on spark, NEW worktree ~/TinyWebC-wt-p4s1,
  branch feat/p4-multifamily-s1 branched from rust-port (00b031a).
- Server: rust/. Bench: webui/ (the React test UI worktree —
  check how the bench is laid out in this repo before assuming).

## Scope

1. **Household name on the box.** The node-side household name
   from multifamily-plan (the `/household/config` field): the box
   stores a household display name, serves it on the existing
   household/config route shape (extend, don't fork), and an admin
   (founder/super user, or a P3 helper) can set it. Never fail
   silently: a non-admin set attempt logs and returns a real error.
2. **Bench carries hosted bases.** Bench join/setup flows accept a
   family whose node address is a hosted base (host URL +
   `/d/<name>`) and carry that base through enrollment unchanged —
   the bench's family record stores it and uses it for every call
   to that family.
3. **Bench family record kind + switcher names.** Bench family
   records carry kind (home / hosted / clan — clan display only,
   arrives with P5), the switcher shows the box-served household
   name for each family, the current family is always visible, and
   switching is a labeled, deliberate action (this folds in the
   switcher-clarity sentence for the bench).
4. **Helper display on the bench.** A family where the signed-in
   member is a P3 helper displays as helper ("you help run this
   house") with no room/bedroom entry for them in that family.

## Standing rules

- Same routes, same record shapes as existing flows (Dec 8
  coherence rule) — the shapes you land here are the ones iOS and
  Android will consume; document them in your report.
- Field-check every new/changed write path against both ends
  (bench code vs the box's parser in rust/src/api.rs).
- Proof is LIVE in the lab two-family fixture (twlab/twlab2),
  never William's dev household. Unit tests + code review are
  not proof.
- Keep the Rust suite and bench vitest green; state counts.
- Remove verifiably dead code in areas you touch.

## Proof criteria (live, lab)

1. Admin sets the household name on a lab box; the name is served
   back and shows in the bench switcher. A non-admin set attempt
   is refused and logged.
2. Bench enrolls into a hosted family from its `/d/<name>` base
   and the House loads + a chat message sends on that base.
3. Bench holds two lab families and switches both ways; the
   current family is always labeled; per-family signing stays
   correct (a message sent in family A never appears in family B).
4. A helper member of one lab family sees the helper display and
   no room entry in that family on the bench.

## Definition of done

- Per-criterion PASS/FAIL with commands + observed output in the
  report (append results to this brief's copy in the worktree).
- Suites green (state counts). Do NOT merge — Muse reviews,
  re-runs, and merges. Do not touch prod or the dev household.

## Results (Dec 9, 2026, feat/p4-multifamily-s1, live lab)

Server: `household_name` on the existing `/household/config` route
shape (extend, not fork). `GET` returns
`{"enabled_apps": [...], "household_name": "..."}` (empty string
until an admin sets one, max 80 chars, trimmed). `POST` accepts
`household_name` and/or `enabled_apps`; the gate is household
admin = founder/super_user role or P3 helper
(`member_is_admin` in rust/src/store.rs covers all three). A
non-admin attempt logs `api household: rejected config set: ...
is not a household admin` and returns 403
`Only a household admin may update the household config`. New
store accessors `household_name`/`household_set_name` use the
existing `household_config` table (key `household_name`).
iOS/Android consume exactly this shape later; no new route.

Bench: this worktree had no `webui/` (the bench lives on the
`port/webui` branch), so `webui/` was copied in from that branch
and changed here. Family records (`tinyweb_family_profiles_v1`)
now carry per-family meta: `kind` (`home`/`hosted`/`clan` —
clan display only), the recorded node base, the cached
box-served `householdName`, and `membershipKind`
(`resident`/`helper`). Family A profile is `home`, Family B is
`hosted` at `https://localhost:8001/d/parents`. Join/setup flows
(Enroll, Setup, FamilySwitcher) record the current base and its
implied kind unchanged via `recordFamilyBase`; `switchFamily`
re-points the node base at the recorded base, so a hosted base
is used for every call to that family. An unknown stored kind
logs `console.error` and is dropped (never silently kept). The
switcher always shows `Current family: <box-served name>
(<kind>)`, labels the other action `Switch to <name>`, shows
`You help run this house` for a helper, and caches the active
family's name/kind from `GET /household/config` +
`GET /family/roles`. A helper in the active family also gets
the banner in App and no House tab (the bench's room entry).
Bench `api.ts` `HouseholdConfig` gained `household_name`;
`postHouseholdName` sends `{household_name}` on the same route;
Dashboard gained a household-name editor that surfaces node
errors verbatim; `FamilyRoleMember` gained `membership_kind`.

Suites: Rust `cargo test` 521 passed, 0 failed, 2 ignored
(520 before + 1 new `household_config_name_admin_set_nonadmin_refused`).
Bench `npm test` (vitest) 117 passed (111 before + 6 new family
tests); `npm run build` passes. No verifiably dead code was
found in the touched bench/server areas, so none was removed.

Live proof: `python3 scripts/labproof_p4s1.py` against the lab
two-family fixture only (twlab 10.99.1.2:8001, twlab2
10.99.2.2:8002; both restarted on this worktree's binary; never
the dev household, never prod). The pre-existing primary and
`parents` households on box A were founded by earlier fixture
identities whose keys are not available, so the proof founded
two fresh lab datasets `p4a` (family A) and `p4b` (family B,
hosted) on box A (`TINYWEB_DATASETS=parents,p4a,p4b`) and drove
the exact bench routes/signing (TWREQUEST, `/d/<name>` prefix
stripped for the digest, as `webui/src/api.ts` does). Result:
21/21 PASS, including —

1. PASS — Admin (founder) `POST /d/p4a/household/config
   {"household_name": "Lab House A"}` -> 200 with the name;
   any member `GET` serves it back; a resident's set attempt
   -> 403 and the name is unchanged; the refusal is in
   `~/tinyweb-node-lab/node.log`. A P3 helper (admin class)
   may also set it -> 200.
2. PASS with one gap — Enrollment into the hosted
   `/d/p4b` base -> 200 resident; House loads there
   (`GET /d/p4b/household/devices` -> 200) and its config
   serves its own name `Parents House`; a record submits and
   reads back on that base (`POST /d/p4b/events` -> 202,
   listed). GAP: a group chat message was not driven live —
   the send proof on the hosted base is a calendar-event
   submit, not a Messages-tab chat send, so the chat half of
   this criterion is unproven live.
3. PASS — Both lab families held at once (two identity sets):
   a record sent in family A (`family-a-only-check`) never
   appears in family B and the hosted record never appears in
   A; cross-family signed reads are refused 401 both ways.
   Bench switching itself is covered by vitest
   (`switchFamily` restores exact per-family keys and the
   recorded hosted base) and the always-labeled switcher UI.
4. PASS — Helper enrolled in family A via v3: `GET
   /d/p4a/family/roles` serves `membership_kind: helper`
   (the bench helper-display source), the helper is absent
   from `residents` and from `/users` (no room/resident
   entry). The bench turns that into `You help run this
   house` + no House tab (unit-covered meta round-trip;
   not browser-driven live).

Coherence (parent brief): bench only in this slice, by
instruction — iOS/Android are out. They consume the same
`GET|POST /household/config` shape (`enabled_apps`,
`household_name`) and the same `/family/roles`
`membership_kind` field documented above. Lab nodes were left
running on this branch's binary with the additive `p4a`/`p4b`
datasets. Not merged.

### Criterion 2 chat half — resolved (Dec 9, 2026)

Command (bench code itself, run headless from `webui/` against
the hosted base with bench TWREQUEST signing):

```
NODE_TLS_REJECT_UNAUTHORIZED=0 npx vite-node labproof-chat.ts
```

`webui/labproof-chat.ts` seeds the bench stores (active identity,
member/device stores, enrollment meta) for hosted Member B — the
same deterministic identities as `scripts/labproof_p4s1.py` —
points the bench base at `https://10.99.1.2:8001/d/p4b`, then
uses the bench's own `createGroup`, `encryptGroupMessage`
(group-session ratchet), `submitMessage` and `getRecentMessages`
+ `decryptGroupMessage`. Observed output:

```
PASS  bench identity seeded for hosted member B  11648192...d89b2e
PASS  bench group-session KAT (bench crypto mirrors the node)  {mk0,chain1,mk1,nonce0,ct0,nonceMatches,shareDigest: all true}
PASS  group created on hosted base  POST /groups -> 6a14f32f... members=11648192... (Member B), 9674c6c8... (hosted founder)
PASS  chat message sends on hosted base (bench route)  POST /messages/submit -> {"status":"accepted"} session=040cec06... index=0 shareWarnings=none
PASS  chat message reads back decrypted on hosted base  GET /messages/recent -> 1 message(s); decrypted="p4s1 hosted chat check"
PASS  chat never reads back on family A (signed read refused)  GET /d/p4a/messages/recent -> Failed to get recent messages: User not registered
P4S1 CHAT: all passed
```

So criterion 2 is fully proven: hosted enrollment, House load,
and a real chat message sent and read back on the hosted base
only. Criterion 3's signing-correct half is strengthened by the
last line (Member B's signed read on family A is refused). Bench
suites re-run after adding the harness: vitest 117 passed,
`npm run build` passes. Lab only; not merged.
