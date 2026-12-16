# BRIEF — Shim actor gate (server, CB-2 / CB-8 / audit T4)

Branch: `wt-shimactor` from `main` @ 2ccb672.

## Hierarchy and ownership

- **Dataset (`Store`)** owns membership facts: `users` on home datasets, `neighborhood_family_rosters` + `hood_family_member_authorized` on hood datasets, and **`devices`** rows (certificate-based trust via `device_is_trusted`) on whichever dataset is ingesting.
- **Feature modules** (`watch`, `tv`, `events`, …) own protobuf/envelope shape, signatures, and authorization rules (parent-only, creator-only, etc.). They do **not** own the member/device enrollment gate.
- **`Store::check_actor`** is the single ingest gate for “may this member act through this device on **this** dataset?” — membership per [`DatasetKind`] (`users` on home, hood roster on neighborhood) + `device_is_trusted` on the local `devices` table. No hood waiver that ignores `device_pubkey`, and no member-as-device resolver (audit CB-2).
- **Overlap with `wt-shimcb1`** (hood founder `/setup/founder` refusal, `hood_seeded_founder_authorized`): not depended on; this slice only touches feature ingest gates and device-trust semantics.

## ROUTES

Parser paths from `rust/src/api.rs` `route()` for routes whose content ingest uses the actor gate:

```
"/location/update" => Route::LocationUpdate,
"/events" => Route::Events,
"/reactions" => Route::Reactions,
"/locations" => Route::Locations,
"/watch/items" => Route::WatchItems,
"/watch/progress" => Route::WatchProgress,
"/watch/stream-token" => Route::WatchStreamToken,
"/calls/signals" => Route::CallSignals,
"/calls/stats" => Route::CallStats,
"/watch/tv" => Route::WatchTv,
"/watch/couch" => Route::WatchCouch,
"/watch/chat" => Route::WatchChat,
"/missed-notes" => Route::MissedNotes,
"/games" => Route::GameChat,
"/game-chat" => Route::GameChat,
"/photo-comments" => Route::PhotoComments,
"/photo-posts" => Route::PhotoPosts,
"/events/rsvps" => Route::EventRsvps,
"/lobby/presence" => Route::LobbyPresence,
"/lobby/signals" => Route::LobbySignals,
"/announcements" => Route::Announcements,
"/chores" => Route::Chores,
"/content/submit" => Route::ContentSubmit,
"/content/recent" => Route::ContentRecent,
```

(`GET` handlers on the same paths read projected state; ingest is via `POST /content/submit` or feature `POST` bodies.)
## AMENDMENT (William, Dec 16, 2026 — supersedes any contrary reading above)

A neighborhood is not a family. Therefore:
- The hood dataset has NO users of its own. Hood membership resolves ONLY from
  neighborhood_members + neighborhood_family_rosters; device trust from the
  member's device records in the hood store. Hood gates never read a
  family-style users table in the hood dataset.
- REMOVE the hood users registration wt-hoodpubkey added (record_family_home
  registering roster members as hood users). Founding/joining writes roster +
  membership only.
- check_actor is parameterized by dataset kind: home -> users table; hood ->
  roster. No *_or_hood_* waiver helpers remain.
