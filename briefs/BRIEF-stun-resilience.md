# BRIEF — STUN bind failure must not kill the node

Repo: ~/TinywebRust (work in worktree `~/wt-stun`, branch `wt-stun`,
from `main`).
Task: small resilience fix on the tinyweb server (`rust/`).

## The problem (live, Dec 14, 2026)

Two nodes on one host cannot both run current `main`. The second
dies at startup with:

```
failed to start STUN server on port 3478: Address already in use
```

In `rust/src/lib.rs` (`run()`, around line 1657), `StunServer::start`
binds UDP `0.0.0.0:3478` (`stun::DEFAULT_STUN_PORT`) and any bind
error is treated as fatal: the API server is stopped, the gossip
service is stopped, and `run()` returns `1`. The first node holds
the port, so every additional node on the same host exits before it
ever serves gossip or HTTPS traffic.

STUN is optional. It is a call helper only: phones learn
`stun_url` from `GET /calls/turn-credentials` (see
`rust/src/stun.rs` module docs and `handle_turn_credentials` in
`rust/src/api.rs`), and calls fall back to TURN and direct paths
when STUN is unreachable. An optional helper must never decide
whether the node lives.

## The fix

In `rust/src/lib.rs` around the `StunServer::start` call:

1. On bind failure, log a clear warning (`stun: unavailable ...
   continuing without it`) and continue startup with STUN
   disabled, instead of stopping the API/gossip services and
   returning `1`.
2. Keep the success path identical: same port, same server, same
   behavior when the bind succeeds.
3. Check every downstream use of the STUN handle and port so the
   disabled case is handled. Today the handle is used only in
   `run()`: the startup banner prints `stun_server.port()`, and
   shutdown calls `stun_server.stop()`. The banner must print
   `stun disabled` (or similar) when STUN is unavailable, and
   shutdown must skip `stop()` cleanly. `stun_url` advertising in
   `handle_turn_credentials` is computed from
   `DEFAULT_STUN_PORT` without a handle; on a shared host that
   address is in fact served by the sibling node that won the
   bind, and otherwise calls fall back to TURN/direct, so no
   API-shape change is needed. If that reasoning is wrong, say
   so in the report rather than changing the route shape.
4. Factor the start attempt into a small helper (for example
   `start_stun_optional(port) -> Option<StunServer>`) so the
   occupied-port path is unit-testable without standing up a
   whole node.

No route is added, removed, renamed, or re-shaped. No config
surface changes: STUN stays on port 3478 when it can bind.

## Acceptance

(a) Two instances on one host: the second instance reaches the
    `TinyWeb Gossip Node Online` banner, prints that STUN is
    disabled, and keeps running instead of exiting with code 1.
(b) Single instance: STUN starts as before and the banner prints
    the bound STUN UDP port.
(c) Full `cargo test` suite green, with exact pass/fail counts
    reported. Add a unit or integration test for the
    port-occupied path if it can be done cheaply (occupy the
    port, attempt the optional start, assert startup continues);
    otherwise state in the report how the path was verified
    (for example a scripted two-instance check on one host).

## Report

Write `~/worker-logs/stun-resilience-report.md`: what changed,
the test counts from (c), and how the occupied-port path was
verified.

Commit the brief separately from the implementation.
