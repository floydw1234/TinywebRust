# Shim audit consolidation — 2026-12-15

Consolidated from three read-only audits (no product code changed in those passes):

| Source | Path / scope | Commit ref (audit time) |
|--------|----------------|---------------------------|
| **Server** | `TinywebRust/rust/` | `c6a9a27` |
| **iOS** | `tinywebIosApp-wt-hoodtile` | Mac `efa2b92` / worktree `c883bc9` |
| **Android** | `tinyweb-android` (`app/`, `wire/`) | main checkout |

Purpose: one ranked, deduplicated finding list for Muse and engineering — fix the **model** (scope, store boundaries, single owners for gates and pins), not one-off shims.

---

## Cross-cutting themes (shared across stacks)

These are the **same architectural mistakes** appearing on the box, iPhone, and Android — not three unrelated bug lists.

### T1. Neighborhood is modeled as a second “family” instead of a scope on the home family

| Stack | Headline evidence |
|-------|-------------------|
| **iOS** | `FamilyKind.clan`, `ensureClanFamilyRecord` copies home meta/seeds and **switches** the app (`FamilyStore.swift:8`, `AppModel.swift:3572`, `3146`, `3302`). |
| **Android** | `FamilyKind.CLAN` on the same `Family` record; `ClanSpaces.kt:7` vs `FamilyBoxScope` sibling model (`FamilyStore.kt:21`, `AppViewModel.kt:1385`). |
| **Server** | Hood can receive a real `users` Founder via `/setup/founder` with no neighborhood guard (`api.rs:6548`, `store.rs:7127`); `hood_seeded_founder_authorized` consumes it (`api.rs:8551`). Invariant “hood holds families, never hood users” (`api.rs:1843`) is bypassable. |

**Family impact:** Parents open “the neighborhood” and the app talks to the hood dataset with house routes, wrong roles, and missing monitoring — or the box accepts a hood “founder” that does not match clan/roster semantics elsewhere.

**Fix direction:** Neighborhood is a **home-screen tile / hood client** scoped to the active home family (per `briefs/BRIEF-neighborhood-home-tile.md` on iOS). Server: hood auth and enrollment only through clan/roster/member paths; refuse `founder_setup` on neighborhood datasets; one hood founder authority owner.

---

### T2. “Which family am I?” and “which box is home?” leak across scopes

| Stack | Headline evidence |
|-------|-------------------|
| **Server** | Every hood’s `home_store` is **primary** family (`lib.rs:1331`, `api.rs:2615`) — monitoring carry-over, roster seeding, retirement use wrong home (`api.rs:3625`, `1863`, `1546`). |
| **iOS** | Single `enrollmentManager` for active family, rebound by guess (`AppModel.swift:99`, `750`, `1310`); `syncActiveRecordFromManager` silently no-ops on mismatch (`1390`). |
| **Android** | Global `UiState.nodeUrl` / `datasetKind` vs per-`Family` fields (`AppViewModel.kt:287`, `ClanSpaces.kt:88`); blank URL → dev box in three places (`:175`, `:671`, `PushRegistrar.kt:24`). |

**Family impact:** A joined neighborhood’s kid-monitoring, push, or retire decisions run against the **wrong household**; switches leave credentials aimed at the previous family or at `dev.tinyweb.win`.

**Fix direction:** Derive active scope from one source (`activeFamilyId` + explicit hood session URL). Per-family node URL, pin, and enrollment manager with hard failure on blank URL. Server: `home_store` = **sender’s** (or hood’s configured) home, not always primary.

---

### T3. TLS pin and box identity advertised or reused across families

| Stack | Headline evidence |
|-------|-------------------|
| **Server** | `SharedApiServices` stamps one TLS pin, reader key, node key into every dataset (`lib.rs:1222`, `1251`); one global scanner keypair (`lib.rs:1651`, `1317`, `1332`). |
| **iOS** | Pin copied on `withBaseURL`; on store load failure keeps template pin (`Enrollment.swift:462`, `Client.swift:837`); clan record copies source `meta` pin (`AppModel.swift:3594`). |
| **Android** | Per-family pin stored but **never** write-back from traffic (`NodeClient.kt:98`, `AppViewModel.kt:676`); blank URL + pin sent to dev box (`B3`). TURN cache unkeyed (`AppViewModel.kt:2263`, `CallReliability.kt:29`). |

**Family impact:** After a switch or cert rotation, calls and API calls fail mysteriously or trust the wrong box; relay credentials from family A used on family B’s call.

**Fix direction:** Pin lifecycle owned by family record + persisted on verified learn/rotate; server documents box-level vs dataset-level identity honestly; per-family TURN cache keyed by box/family.

---

### T4. Membership / founder / device-trust gates are copy-pasted and disagree

| Stack | Headline evidence |
|-------|-------------------|
| **Server** | Hood-aware `registered_or_hood_member` + `device_trusted_for_member` in events/reactions/games/… vs home-only `user_exists` + `device_is_trusted` in watch/TV/groupcalls/calls/locations/missed (`watch.rs:208` vs `events.rs:374`). Hood “trust” waives device binding (`store.rs:4620`, `4637`). Three parallel hood founder paths (`api.rs:8551`, `8589`, `9921`; `store.rs:4536`). |
| **iOS** | Member = `active \|\| pending` in some paths, `active` only in others (`NeighborhoodFounding.swift:93`, `Street.swift:70`, `AppModel.swift:2855`, `3223`). Three founder shapes (`2482`, `2855`, `992`). |
| **Android** | Fledgling/sponsor/founder rules in four+ UI copies vs wire (`JoinFlow.kt:74`, `AppViewModel.kt:4989`, `5461`, `5520`). Roles fetch log-only (`4701`). |

**Family impact:** The same kid is “in” the neighborhood for events but “not registered” for watch/TV/calls; founders see admin in one screen and not another; revoked devices still work on hood features that use the bent helpers.

**Fix direction:** One store/API **actor gate** (member + device for home; roster member + real device model for hood — no member-as-device). Clients call one membership module; server routes share one `check_actor` implementation.

---

### T5. Silent failure: errors look like “empty,” “not a member,” or success

| Stack | Headline evidence |
|-------|-------------------|
| **Server** | Auth reads `unwrap_or(false)` / `unwrap_or(None)` (`store.rs:4591`, `4849`, `11991`); carry-over / manifest persist log-only (`api.rs:3650`, `2630`); corrupt `enabled_apps` → all apps on (`store.rs:11653`). |
| **iOS** | Keychain fail → in-memory `FamilyStore` (`AppModel.swift:885`); neighborhood delete all `try?` (`3018–3058`); group ratchet `try?` + corrupt file → empty (`GroupSession.swift:137`, `373`). |
| **Android** | Group send with empty recipients on fetch fail (`AppViewModel.kt:4178`, `4337`); `householdConfig` null vs `householdConfigFull` throw (`NodeClient.kt:1851`, `1623`); decrypt fail = empty store (`FamilyStore.kt:199`). |

**Family impact:** Storage or network problems look like permission denial; deletes “succeed” but data returns on relaunch; group messages send but nobody can read them.

**Fix direction:** Propagate `Result` on auth and persistence boundaries; abort sends when audience/session setup fails; fail closed on parent restrictions, fail loud on storage; surface delete/persist errors in UI.

---

### T6. Family switch / forget does not clear scoped UI and secrets

| Stack | Headline evidence |
|-------|-------------------|
| **iOS** | Delete path mutates/deletes wrong records (`AppModel.swift:3018`); caches keyed without family generation on async completion (`4134`, `6382`, `5337`). |
| **Android** | `clearedForFamilySwitch` omits monitoring/TV/games/chat media (`SettingsScoping.kt:136`); `forgetFamily` skips clear (`5793`); `chatMediaCache` survives `resetAll` (`4208`, `5879`). |

**Family impact:** After switching or removing a neighborhood, parents briefly (or persistently) see **another family’s** monitoring, TV, or decrypted chat.

**Fix direction:** Switch/forget clears a single declared manifest of per-family state; async loaders re-check generation; caches keyed by `(familyId, blobId)` (or cleared synchronously before exposing UI).

---

### T7. Config and capabilities: fail-open vs fail-closed split

| Stack | Headline evidence |
|-------|-------------------|
| **Server** | `enabled_apps` parse fail → defaults all apps (`store.rs:11653`); `box_capabilities` opposite (`11653` sibling). Clan JSON in household KV, three parsers (`store.rs:4906`, `api.rs:9921`, `sync.rs:1534`). |
| **iOS** | `refreshFamilyConfig` → `.unrestricted` on fetch fail (`AppModel.swift:2427`); clan name patch (`2367`). |
| **Android** | Same route null vs throw (`NodeClient.kt:1851` / `1623`); `enabledApps = null` ambiguous (`AppViewModel.kt:1380`). |

**Family impact:** When the box is down or data is corrupt, disabled apps and parental gates **silently turn back on**.

**Fix direction:** Typed, signed clan record at store boundary; one config reader contract; on error keep last-known restrictive config or show blocking error — never default to unrestricted.

---

### T8. Layering: API/ViewModel does store surgery with duplicated rules

| Stack | Headline evidence |
|-------|-------------------|
| **Server** | Raw SQL in `api.rs` (`rollback_unfounded` `2671`, dual `/users` listings `4668` / `7135`). |
| **iOS** | `AppModel` edits `FamilyRecord`, Keychain, files (`3018`, `1387`, `2213`) — 7k+ lines. |
| **Android** | VM + `LocationPublisher` + tombstone race whole blob (`AppViewModel.kt:679`, `LocationSharing.kt:70`, `FamilyStore.kt:189`). |

**Family impact:** Half-applied founding rollback, resurrected “forgotten” family after location publish, inconsistent helper filtering.

**Fix direction:** Store layer owns transactions and listings; API/ViewModel calls narrow store APIs only.

---

### T9. Game and ancillary secrets in global prefs (mobile)

| Stack | Evidence |
|-------|----------|
| **iOS** | Battleship/Crazy Eights salts in `UserDefaults` by game id only (`AppModel.swift:6672`, `6763`). |
| **Android** | Same pattern (`AppViewModel.kt:3718`, `3846`); survives `resetAll`. |

**Family impact:** Low probability today, but secrets from an old family can affect a new game with colliding id; “reset phone families” does not clear game secrets.

**Fix direction:** Key secrets by `familyId` or store under per-family encrypted blob; clear on forget/reset manifest.

---

### T10. Hardcoded dev / control-plane hosts

| Stack | Evidence |
|-------|----------|
| **Server** | TURN default URL not env-overridable like wake (`turn.rs:16`, `lib.rs:1967`). |
| **iOS** | `defaultBaseURLString = https://dev.tinyweb.win/api` (`Client.swift:337`, `351`). |
| **Android** | Same dev URL defaults (`AppViewModel.kt:175`, `B3`); `TW_DEV_KEY` from machine-specific path (`app/build.gradle.kts:15`, `55`). |

**Family impact:** Misconfigured builds talk to dev; self-hosted boxes get wake but not TURN; shared dev API key on all installs.

**Fix direction:** No silent dev fallback in release; unified config for wake/TURN/control plane; build-time secrets gated and documented.

---

## Deduplicated findings by severity

Finding IDs are **consolidated** (not 1:1 with per-audit B1/B2 labels). **Sources:** `[S]` server, `[I]` iOS, `[A]` Android.

---

### BLOCKER

#### CB-1. Neighborhood/clan is a fake family record (switcher entry or in-place `Family` mutation)

- **Sources:** [I] B1 · [A] B1 · [S] B5 (server allows hood-as-family rows)
- **Evidence:**
  - [I] `FamilyStore.swift:8`, `148`; `AppModel.swift:3572`, `3146`, `3302`, `1715`
  - [A] `ClanSpaces.kt:7`; `FamilyStore.kt:21`; `AppViewModel.kt:1385–1388`, `751`, `776`
  - [S] `api.rs:6548`, `3600`; `store.rs:7127`; `api.rs:8551`; `api.rs:1843` / `store.rs:4514`
- **Family impact:** Using the neighborhood feels like switching households — house APIs hit the hood dataset, monitoring and chores break, and server can treat a hood like a founded home.
- **Fix:** Hood tile in home context only; separate hood HTTP client + routes; server rejects founder setup on neighborhood datasets and retires seeded-user auth path once roster/clan is sole source.

#### CB-2. Per-surface membership gates reject hood members (or accept fake device trust)

- **Sources:** [S] B3, B1, B2 · [I] S6 (client mirrors server ambiguity) · [A] B1/S3 (wrong dataset until kind settles)
- **Evidence:**
  - [S] `watch.rs:208` vs `events.rs:374`; `store.rs:4620`, `4637`; `store.rs:4501`, `api.rs:19041`
  - [I] `AppModel.swift:2855`, `Street.swift:70`, `NeighborhoodFounding.swift:93`
  - [A] `AppViewModel.kt:1381` (config null delays CLAN kind); `ClanSpaces.kt:88`
- **Family impact:** Kids can post in one neighborhood feature and vanish from watch, TV, group calls, or location on the same box.
- **Fix:** Single server `check_actor` for all ingest modules; hood device model that does not equate member pubkey with device pubkey or skip cert checks; clients do not infer “clan” from global flags.

#### CB-3. Wrong “home” family wired for hood operations (monitoring, roster, retirement)

- **Sources:** [S] B4 · [I] S3 · [A] S3/B3 (global node/dataset kind)
- **Evidence:**
  - [S] `lib.rs:1331`; `api.rs:2615`, `3625`, `1863`, `1546`
  - [I] `AppModel.swift:99`, `750`, `1310`, `1390`
  - [A] `AppViewModel.kt:287`, `ClanSpaces.kt:88`, `JoinFlow.kt:117`
- **Family impact:** Monitored messages from a joined neighborhood may never reach the **your** home feed; clan admin and URLs follow whichever family loaded last.
- **Fix:** Parameterize home store per hood membership graph; client binds enrollment manager and globals from `activeFamilyId` only; no dev URL fallback.

#### CB-4. Neighborhood remove / forget destroys or leaks family state silently

- **Sources:** [I] B2 · [A] B2
- **Evidence:**
  - [I] `AppModel.swift:3018–3058` (`try?` updates/deletes); `2931` stale-reconcile
  - [A] `AppViewModel.kt:5793` (`forgetFamily` without `clearedForFamilySwitch`); `SettingsScoping.kt:136`
- **Family impact:** Tapping “remove neighborhood” can delete a real home, show success when Keychain failed, or leave the **previous** family’s monitoring on screen under the new name.
- **Fix:** One `removeNeighborhood` store API (hood id only, never convert home→clan in place); mandatory error propagation; switch/forget runs full state manifest clear before UI shows new family.

#### CB-5. Primary persistence failure downgrades to volatile or empty without user notice

- **Sources:** [I] B3 · [A] S5 (decrypt null = empty)
- **Evidence:**
  - [I] `AppModel.swift:885`, `752`, `1304`
  - [A] `FamilyStore.kt:176–206`; `AppViewModel.kt:662`
- **Family impact:** A bad launch loses every family’s keys and pins for that session — or looks like “first run” and invites overwrite of recoverable data.
- **Fix:** Block main UI on `FamilyStore` open failure with retry/export path; never substitute in-memory store without explicit user consent.

#### CB-6. Group messaging proceeds when crypto audience is empty

- **Sources:** [A] B4 · [I] S5 (related: ratchet persist swallowed)
- **Evidence:**
  - [A] `AppViewModel.kt:4178`, `4337`
  - [I] `GroupSession.swift:373`, `393`, `648`
- **Family impact:** Parent sends a group chat; message looks sent but **no child can ever decrypt** it.
- **Fix:** Abort send if `groupShareRecipients` fails or is empty; persist ratchet before seal with surfaced error on failure.

#### CB-7. Blank or missing node URL silently uses dev box (push + API)

- **Sources:** [I] L3 · [A] B3
- **Evidence:**
  - [I] `Client.swift:337`, `351`; `FamilyStore.swift:87`
  - [A] `AppViewModel.kt:175`, `671`; `PushRegistrar.kt:24`; `TinyWebMessagingService.kt:84`
- **Family impact:** Family credentials and push tokens register against **dev.tinyweb.win**, not your box.
- **Fix:** Refuse network/push until per-family `nodeBaseUrl` is non-empty and validated; no compile-time dev default in release.

#### CB-8. Hood founder authority has multiple incompatible definitions (server)

- **Sources:** [S] B6 (feeds client founder confusion in T4)
- **Evidence:** `api.rs:8551`, `8589`, `9921`, `528`, `8607`, `5402`; `store.rs:4536`, `4570`
- **Family impact:** Founding parent passes enrollment on one route and gets denied on admin or presence until another replication stage lands.
- **Fix:** One hood founder resolver in store, used by all API auth paths; clan config only via signed sync ingest.

---

### STRUCTURAL

#### CS-1. Box TLS pin, reader key, and scanner shared across all datasets

- **Sources:** [S] S1, S2 · [I] S2 · [A] S8, S1
- **Evidence:**
  - [S] `lib.rs:1222`, `1251`, `1651`, `1317`, `1332`
  - [I] `Enrollment.swift:462`, `Client.swift:837`; `AppModel.swift:3549`, `3594`
  - [A] `NodeClient.kt:98`; `AppViewModel.kt:676`; `NodeTlsPin.kt:79`
- **Family impact:** Pin rotation or hosting move for one family breaks trust for all datasets on the box; phones may never learn a new cert.
- **Fix:** Document box-level vs dataset identity; per-dataset advertisement where policy requires; wire pin write-back on verified rotation; per-family TURN cache.

#### CS-2. Runtime-created hoods differ from startup-restored hoods (server)

- **Sources:** [S] S3
- **Evidence:** `lib.rs:1321` vs `api.rs:2608`; `lib.rs:1391`
- **Family impact:** Same neighborhood works before reboot and behaves differently after — validator, scanner, LIGHT posture ignored for on-demand hoods.
- **Fix:** Single `build_dataset_state` used for manifest and `POST /neighborhoods/create`.

#### CS-3. Clan config as unsigned JSON in household KV with multiple parsers

- **Sources:** [S] S4 · [I] S7 (clan name patch) · [A] S9
- **Evidence:**
  - [S] `store.rs:4906`; `api.rs:9921`; `store.rs:4536`; `sync.rs:1534`
  - [I] `AppModel.swift:2367`, `2427`
  - [A] `NodeClient.kt:1851` / `1623`; `AppViewModel.kt:1380`
- **Family impact:** Unsigned or stale clan JSON can mint founder visibility; config fetch errors widen what kids can see.
- **Fix:** Typed `ClanFounding` record at storage boundary; only sync path may write; single read API with signature verification.

#### CS-4. Auth and config errors reported as “not a member” or “unrestricted”

- **Sources:** [S] S5, S7 · [I] S4, S7 · [A] S9, S5
- **Evidence:**
  - [S] `store.rs:4591`, `4849`, `11991`; `store.rs:11653`
  - [I] `AppModel.swift:1395`, `1677`, `2427`; `Enrollment.swift:390`, `417`
  - [A] `AppViewModel.kt:4701`, `1380`; `FamilyStore.kt:199`
- **Family impact:** Corrupt hood DB locks everyone out with 403s instead of a “box needs attention” state; disabled apps re-enable when JSON breaks.
- **Fix:** Distinguish `StorageError` vs `NotMember` in API; metrics/health for roster read failures; client keeps cached restrictive config on error.

#### CS-5. Side effects after success only logged (monitoring carry, manifest, retirement)

- **Sources:** [S] S6
- **Evidence:** `api.rs:3650`, `2335`, `2630`, `1551`
- **Family impact:** Neighborhood post succeeds but kid’s monitored thread never copies home; new hood disappears after reboot.
- **Fix:** Return partial-success flags or retry queue; health exposes carry/manifest failures.

#### CS-6. `isClan` / `NeighborhoodPolicy` boolean spans entire House UI (iOS)

- **Sources:** [I] S1 · [A] parallel in `ClanSpaces.kt` gates
- **Evidence:** [I] `House.swift:278`; `AppModel.swift:987`; `HouseViews.swift:60`
- **Family impact:** Every new feature must remember the flag or hits wrong dataset (live box refusals).
- **Fix:** Collapse to route-scoped hood module once CB-1 fixed; no kind boolean on family record.

#### CS-7. Caches and media keyed without family owner (mobile)

- **Sources:** [I] L1 · [A] S2, S11
- **Evidence:**
  - [I] `AppModel.swift:4134`, `6382`, `5337`
  - [A] `AppViewModel.kt:4208`, `4419`; game prefs `3718`, `3846`
- **Family impact:** Wrong family’s photo or decrypted video appears after switch; game cheat state survives “forget.”
- **Fix:** Composite cache keys; clear on switch manifest; game secrets under family store.

#### CS-8. Group session: plaintext shadow vs unused export API (Android) / try? persist (iOS)

- **Sources:** [A] S10 · [I] S5
- **Evidence:** [A] `Records.kt:184`; `AppViewModel.kt:4123`, `4193`; [I] `GroupSession.swift:137`, `373`
- **Family impact:** Own messages readable only via duplicated plaintext in family blob; ratchet reuse risk after crash.
- **Fix:** Wire `GroupSessions` export/import per family file; remove `ownTexts` shadow once persistence works.

#### CS-9. Family line codec / multi-writer encrypted blob (Android)

- **Sources:** [A] S4, S5, S6, S7
- **Evidence:** `FamilyStore.kt:100–144`, `176–221`; `IdentityStore.kt:114`; `AppViewModel.kt:679`; `LocationSharing.kt:70`
- **Family impact:** A pipe in a display name corrupts pins for all families; location update resurrects removed family.
- **Fix:** Escape or length-prefix fields; single writer queue for encrypted blob; merge all fields in one store API.

#### CS-10. API layer raw SQL and duplicate listings (server)

- **Sources:** [S] S8
- **Evidence:** `api.rs:2671`, `4668`, `7135`, `9049`
- **Family impact:** Founding rollback leaves half-deleted hood; member lists disagree on helpers.
- **Fix:** Move deletes/listings into `store.rs` transactions with unified filters.

#### CS-11. Three parallel home founding writers with different columns (server)

- **Sources:** [S] L1 (elevated: blocks clean hood/home separation)
- **Evidence:** `store.rs:7111`, `7127`; `lib.rs:970`; `store.rs:7021`, `11949`
- **Family impact:** Crash mid-bootstrap blocks retry; readers rely on column defaults masking incomplete founders.
- **Fix:** One `founder_setup` transactional API for HTTP and CLI.

#### CS-12. Write-path `try?` cluster on registry, pins, names (iOS)

- **Sources:** [I] S4
- **Evidence:** `AppModel.swift:1395`, `1677`, `1687`, `3584`; `Enrollment.swift:390`, `417`
- **Family impact:** Switcher shows old name; TLS pin only in RAM until next mismatch lockout.
- **Fix:** Propagate errors to UI; no silent `try?` on Keychain/family record writes.

---

### LOCAL

#### CL-1. Hardcoded TURN URL without env parity to wake (server)

- **Sources:** [S] L2
- **Evidence:** `turn.rs:16`; `push.rs:26`; `lib.rs:1967`
- **Family impact:** Home/LAN calls fail relay while wake works — video calls flaky with no config knob.
- **Fix:** `TINYWEB_TURN_URL` mirroring wake override.

#### CL-2. Dev API key compiled from developer machine path (Android)

- **Sources:** [A] L2
- **Evidence:** `app/build.gradle.kts:15`, `55`; `NodeClient.kt:105`
- **Family impact:** APK behavior depends on who built it; shared secret across all users if key present.
- **Fix:** Optional local properties only for debug; empty key in CI release.

#### CL-3. WebRTC empty catch — failed ICE/SDP invisible (Android)

- **Sources:** [A] L3
- **Evidence:** `AppViewModel.kt:2294`, `2300`, `2444`, `3200`; `LobbySession.kt:93`, `198`, `261`
- **Family impact:** Calls spin forever; family assumes other side ignored them.
- **Fix:** Surface terminal failure state; log and metrics.

#### CL-4. Fledgling/sponsor/founder rules duplicated in UI (Android)

- **Sources:** [A] L1 · [I] partial overlap in S6
- **Evidence:** `JoinFlow.kt:74`; `AppViewModel.kt:4989`, `5461`, `5520`; wire `Monitoring.kt:232`, `EnrollApprove.kt:71`
- **Family impact:** UI approves invite box rejects (or reverse) — kid stuck mid-enroll.
- **Fix:** All UI paths call wire `EnrollApproval.validate` only.

#### CL-5. `photos_seen` / ancillary prefs not pruned on forget (Android)

- **Sources:** [A] S11 (split local facet)
- **Evidence:** `AppViewModel.kt:1493`; `forgetFamily` `5793`
- **Family impact:** Low severity privacy leak across families on shared device.
- **Fix:** Prune on forget manifest.

---

## Severity rollup (consolidated counts)

| Severity | Count | Notes |
|----------|------:|-------|
| **BLOCKER** | 8 | CB-1–CB-8 |
| **STRUCTURAL** | 12 | CS-1–CS-12 |
| **LOCAL** | 5 | CL-1–CL-5 |

Per-audit originals: Server 6+8+2=16; iOS 3+9+3=15; Android 4+9+3=16 (see source files for category matrices).

---

## Proposed backlog items (for Muse — not in `backlog.yaml`)

1. **Hood-as-tile, not family record** — iOS/Android UX + storage; remove `FamilyKind.clan` switcher; hood HTTP client scoped from home family. (CB-1, CS-6)
2. **Server hood actor gate unification** — Extract shared `check_actor`; migrate watch/TV/calls/groupcalls/locations/missed; remove `*_or_hood_*` device waiver or replace with real hood device enrollment. (CB-2, CB-8)
3. **Correct `home_store` per hood membership** — Design graph (founder vs joined); fix carry, roster seed, retirement. (CB-3)
4. **Block `/setup/founder` on neighborhood datasets** — Migrate off `hood_seeded_founder_authorized`. (CB-1, CB-8)
5. **Safe neighborhood removal API** — Mobile store layer + server tombstone rules; no in-place kind mutation; errors surfaced. (CB-4)
6. **FamilyStore open failure is fatal-visible** — No silent in-memory fallback. (CB-5)
7. **Group send abort if recipients/session fail** — Android + iOS ratchet persist hard errors. (CB-6, CS-8)
8. **Remove dev URL default in release builds** — iOS/Android; validate node URL before enroll/push. (CB-7)
9. **TLS pin lifecycle end-to-end** — Android write-back; iOS fail-path pin; server identity doc + rotation story. (CS-1)
10. **Unify on-demand and startup hood `ApiState` construction** — (CS-2)
11. **Typed signed clan founding record** — Retire triple JSON parsers. (CS-3)
12. **Auth/storage error taxonomy** — 503 vs 403; health metrics; config fail-restrictive. (CS-4, CS-5)
13. **Family switch/forget state manifest** — Monitoring, TV, games, chat media, TURN cache, badges. (CB-4, CS-7)
14. **Android FamilyStore single-writer + codec hardening** — (CS-9)
15. **Move API raw SQL into store transactions** — (CS-10)
16. **Single founder_setup writer** — HTTP/CLI/enroll aligned columns. (CS-11)
17. **TURN URL configuration parity** — (CL-1)
18. **Android BuildConfig dev key policy** — (CL-2)
19. **WebRTC failure surfacing** — (CL-3)
20. **Enroll approval single wire entry** — (CL-4)

---

## Audit lineage

- Server: `~/worker-logs/audit-server.md`
- iOS: `~/worker-logs/audit-ios.md`
- Android: `~/worker-logs/audit-android.md`

Consolidation branch: `wt-shim-consolidate` @ `TinywebRust/SHIM-AUDIT-2026-12-15.md`.