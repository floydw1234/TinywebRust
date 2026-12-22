# Brief: store-permissions-dead-code (Wave 5, branch wt-permdead)

## Goal
Remove verifiably dead code from `rust/src/store/permissions.rs` (258 lines),
left behind as move-only C ports during the split. Nearly all old C
permission flags have no caller; this branch deletes only what is proven
unreferenced, and keeps — with a suspected-dead note — anything doubtful.

## Where this fits in the hierarchy
- `store/permissions.rs` sits in the store layer (`crate::store`), below the
  route/policy layers. It owns the C-derived permission model: permission and
  condition bit flags, `PermissionScope`, `PermissionSet`, `Role`, the role
  SQL strings, and the `Store` methods that evaluate grants
  (`load_role_permission_sets`, `load_user_roles`, `check_user_permission`).
- Production consumers sit above it and must keep working unchanged:
  `locations/routes.rs` (`location_can_view` → `check_user_permission` with
  `PERMISSION_VIEW_LOCATION` + `PermissionScope`) and `family/tables.rs`
  (`SQL_SELECT_USER_BY_PUBKEY`). Tests (`store/tests.rs`, `api/tests.rs`)
  exercise the same chain.
- This change touches no HTTP route and no wire format.
  `rust/src/api/paths.rs` must remain byte-identical.

## State ownership
- `store/permissions.rs` is the single owner of these constants and helpers:
  the permission/condition flags, the scope enum, the permission-set/role
  types, the role SQL, and the grant-evaluation methods all live here and
  nowhere else.
- Removal must not create a second home for any of them: dead items are
  deleted outright, never copied, re-declared, aliased, or re-homed into a
  caller, a test, or a sibling module. Surviving items stay in this file
  under their existing names; no caller grows its own copy of a flag, SQL
  string, or scope bit.
- No new writer, format, fallback, or special case is introduced. If a
  removal only works via a shim or a borrowed cross-scope copy, the model is
  wrong and the item stays (listed as suspected-dead instead).

## Method
1. Enumerate every exported item in `permissions.rs`, plus the named
   suspects `client_request_to_envelope`,
   `location_store_compute_digest_client_request`, and
   `REMOTE_INVITES_OUTSTANDING_MAX` (which live outside this file).
2. Grep each item across all of `rust/` and classify every hit as
   production, test-only, internal-to-file, or definition-only.
3. Remove only items with zero references outside their definition.
   Test-only or production-referenced items are kept; doubtful items are
   kept and listed as suspected-dead in the report.
4. Run `cargo test --lib` before and after; counts must match or every
   difference is explained. Verify `rust/src/api/paths.rs` is unchanged.

## Known live uses to preserve
- `SQL_SELECT_USER_BY_PUBKEY` — `family/tables.rs`
- `PermissionScope` + `PERMISSION_VIEW_LOCATION` — `locations/routes.rs`
- `CONDITION_ALWAYS` — tests
- The `check_user_permission` chain used by `locations/routes.rs`.

## Out of scope
No route, wire-format, schema, or behavior changes. No merging. No Mac
simulator runs. Do not touch floyd/prod.
