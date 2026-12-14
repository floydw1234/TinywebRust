# BRIEF — Hood dataset is structural (always-on neighborhood dataset)

Repo: ~/TinywebRust (work in worktree `~/wt-hoodstructural`, branch
`wt-hoodstructural`, from `main`).
Task: box-setup coherence fix on the tinyweb server (`rust/`).

## The rule (William, Dec 14, 2026 — do not relitigate)

The neighborhood dataset is STRUCTURAL. Today a box only serves the
hood dataset if `TINYWEB_DATASETS` / `TINYWEB_NEIGHBORHOOD_DATASETS`
env vars name it — dev and Pi did not, so in-app founding 404ed.
Every box must be neighborhood-ready out of the box.

In short: after parsing operator config, the server must ALWAYS
ensure a dataset named `hood` is registered as a neighborhood
dataset, whether or not any dataset env var is set.

## The problem

In `rust/src/lib.rs`, `apply_env_overrides` only fills
`NodeConfig.datasets` from `TINYWEB_DATASETS` and
`NodeConfig.neighborhood_datasets` from
`TINYWEB_NEIGHBORHOOD_DATASETS`. `run()` then opens one extra store
per entry in `config.datasets` and builds the `api::DatasetRouter`
with one `with_dataset(name, state)` per extra, marking
`is_neighborhood` only for names in `config.neighborhood_datasets`.

So on a box with neither env var set — the normal dev and Pi setup —
there is no `hood` dataset at all. `POST /d/hood/neighborhood/found`
hits `DatasetRouter::handle`, finds no `hood` extra, and returns
`404 Not Found` before the neighborhood handler or its auth check
ever runs. In-app founding is dead on exactly the boxes that never
had operator dataset config.

## ROUTES (route gate — no contract change)

No route is added, removed, renamed, or re-shaped. The existing
neighborhood routes, served under the `/d/hood/` dataset prefix once
the `hood` dataset exists, are (from `rust/src/api.rs` `route()`):

| Method(s) | Route (under `/d/hood`) |
| --- | --- |
| POST | `/d/hood/neighborhood/found` |
| GET, PUT | `/d/hood/neighborhood/organizer` |
| GET | `/d/hood/neighborhood/members` |
| POST | `/d/hood/neighborhood/admit` |
| POST | `/d/hood/neighborhood/accept` |
| GET | `/d/hood/neighborhood/clan` |
| POST | `/d/hood/neighborhood/remove` |
| POST | `/d/hood/neighborhood/withdraw` |
| POST | `/d/hood/neighborhood/decline` |
| POST | `/d/hood/neighborhood/invite` |

`POST /d/hood/neighborhood/found` is the founding entry point named
in the rule: on a neighborhood dataset its handler
(`handle_neighborhood_found`) is auth-gated — an unauthenticated
request is rejected by `authenticate_enrolled` with a 401-style
response. Before this fix, on an unconfigured box, the same request
never reaches the handler and returns 404 from the router.

Existing per-handler behavior is unchanged: for example the invite
handler keeps its current primary-dataset refusal, and the founding
handler keeps its signed clan-config contract. This brief changes
only whether the `hood` dataset is present, not what any handler
accepts or returns.

## Build

In `rust/src` (config/startup, `lib.rs` `parse_datasets` /
`apply_env_overrides` / router construction in `run()`):

1. After parsing operator config, ALWAYS ensure a dataset named
   `hood` is registered as a neighborhood dataset:
   - add `hood` to `datasets` if absent, and
   - add `hood` to `neighborhood_datasets` if absent.
2. Never remove operator-configured datasets. If the operator set
   `TINYWEB_DATASETS=foo`, the box serves `foo` AND `hood`. If the
   operator already named `hood` in either list, do not duplicate
   it, and do not drop it from the other list.
3. An empty `hood` dataset must initialize cleanly on a fresh
   store: the existing per-dataset `Store::open` + `init_schema`
   path in `run()` must succeed for `hood` with no prior state.
4. Log one startup line noting the `hood` dataset is
   structural/always-on.

Keep the change at the config/startup layer. Do not special-case
`hood` inside `api.rs` handlers, and do not make the primary
dataset a neighborhood dataset.

## Acceptance tests

(a) With NO dataset env set, the built router serves
    `POST /d/hood/neighborhood/found` as auth-gated (401-style
    rejection), NOT 404.
(b) With operator datasets configured (e.g.
    `TINYWEB_DATASETS=foo`), `hood` is still served (same 401-style
    rejection on the founding route) and `foo` still works (its
    routes dispatch to the `foo` dataset, not 404).
(c) Full `cargo test` suite green, with exact pass/fail counts
    reported in the worker report.

## Report

Write `~/worker-logs/hood-structural-report.md`: what changed, the
test counts from (c), and anything about existing boxes that still
needs a deploy step (a box only gains the structural `hood`
dataset when it runs the new binary — say so plainly if true).

Commit the brief separately from the implementation.
