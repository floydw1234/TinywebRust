#!/bin/bash
# Live start/stop test for gap G8: an empty box and a founded box each
# start via the owned path (install.sh + start.sh), answer a fresh HTTPS
# /health 200, and stop via their own stop.sh with SIGTERM only — no
# "sending SIGKILL" line — within the 10s grace, /health 000 after.
# A real binary-side shutdown hang would burn the grace and trip the
# SIGKILL assertion, so this also guards the binary's prompt exit.
#
# Run:  bash scripts/test_stop.sh
# Needs: curl (for the HTTPS health probe), the ports below free.
# Binary: $TEST_STOP_BIN if set, else rust/target/debug/tinyweb,
# built first when missing.
#
# Nothing here touches any real node: both boxes live under a temp dir
# on dedicated high ports and are stopped before the trap removes them.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
INSTALL_SH="$ROOT/install.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); echo "ok $PASS - $1"; }
bad()  { FAIL=$((FAIL + 1)); echo "FAIL - $1" >&2; }
check() { # check <label> <condition...>
    local label="$1"; shift
    if "$@" >/dev/null 2>&1; then ok "$label"; else bad "$label"; fi
}

command -v curl >/dev/null 2>&1 \
    || { echo "test_stop needs curl for the HTTPS health probe; install it, then re-run" >&2; exit 1; }

BIN="${TEST_STOP_BIN:-$ROOT/rust/target/debug/tinyweb}"
if [ ! -x "$BIN" ]; then
    echo "building node binary for the stop test..." >&2
    (cd "$ROOT/rust" && cargo build 2>&1 | tail -3 >&2) \
        || { echo "test_stop: cargo build failed" >&2; exit 1; }
fi
[ -x "$BIN" ] || { echo "test_stop: no executable node binary at $BIN" >&2; exit 1; }

port_free() { # port_free <port> -> 0 when nothing answers on TCP
    ! (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

health_code() { # health_code <api-port> -> 200 or 000
    local code
    code="$(curl -sk --noproxy '*' -o /dev/null -w '%{http_code}' \
        "https://127.0.0.1:$1/health" 2>/dev/null || true)"
    [ "$code" = "200" ] && echo 200 || echo 000
}

wait_healthy() { # wait_healthy <api-port> <deadline-secs>
    local deadline=$((SECONDS + $2))
    while [ "$SECONDS" -lt "$deadline" ]; do
        [ "$(health_code "$1")" = "200" ] && return 0
        sleep 1
    done
    return 1
}

STOP_ELAPSED=0
STOP_RC=1
run_stop() { # run_stop <boxdir> <out> ; sets STOP_ELAPSED / STOP_RC
    local box="$1" out="$2" start
    start="$(date +%s)"
    (cd "$box" && ./stop.sh >"$out" 2>&1)
    STOP_RC=$?
    STOP_ELAPSED=$(($(date +%s) - start))
}

API_EMPTY=18761
API_FOUNDED=18762
port_free "$API_EMPTY" || { echo "test_stop: port $API_EMPTY in use" >&2; exit 1; }
port_free "$API_FOUNDED" || { echo "test_stop: port $API_FOUNDED in use" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Box 1: empty box (no founding). Installed with --no-start, then started
# via the owned start.sh pattern exactly as install.sh starts it.
# ---------------------------------------------------------------------------
BOX_EMPTY="$TMP/box-empty"
"$INSTALL_SH" --binary "$BIN" --prefix "$BOX_EMPTY" \
    --skip-founder --no-start \
    --api-port "$API_EMPTY" --gossip-port 19761 >"$TMP/install-empty.log" 2>&1
RC_EMPTY_INSTALL=$?
[ "$RC_EMPTY_INSTALL" -eq 0 ] && check "empty box installs" test -x "$BOX_EMPTY/tinyweb" \
    || bad "empty box installs (installer exit $RC_EMPTY_INSTALL)"
(cd "$BOX_EMPTY" || exit 1; nohup ./start.sh </dev/null >>node.log 2>&1 & echo $! > tinyweb.pid)
wait_healthy "$API_EMPTY" 30 \
    && ok "empty box answers fresh /health 200" \
    || bad "empty box answers fresh /health 200"
[ "$(health_code "$API_EMPTY")" = "200" ] \
    && ok "empty box health is a fresh connection" \
    || bad "empty box health is a fresh connection"
run_stop "$BOX_EMPTY" "$TMP/stop-empty.log"
ELAPSED_EMPTY="$STOP_ELAPSED"
[ "$STOP_RC" -eq 0 ] && ok "empty box stop exits 0" \
    || bad "empty box stop exits 0 (got $STOP_RC)"
if grep -q 'sending SIGKILL' "$TMP/stop-empty.log"; then
    bad "empty box stops with SIGTERM only (took ${ELAPSED_EMPTY}s)"
else
    ok "empty box stops with SIGTERM only (took ${ELAPSED_EMPTY}s)"
fi
check "empty box stop is within the grace" bash -c "[ '$ELAPSED_EMPTY' -lt 10 ]"
check "empty box ran its own shutdown" grep -q 'Shutdown complete. Goodbye!' "$BOX_EMPTY/node.log"
check "empty box health is 000 after stop" bash -c "[ '$(health_code "$API_EMPTY")' = '000' ]"

# ---------------------------------------------------------------------------
# Box 2: founded box (full customer path: founding + self-verify start).
# ---------------------------------------------------------------------------
BOX_FOUNDED="$TMP/box-founded"
"$INSTALL_SH" --binary "$BIN" --prefix "$BOX_FOUNDED" \
    --household "Stop Test Family" --founder "Stop Founder" \
    --api-port "$API_FOUNDED" --gossip-port 19762 >"$TMP/install-founded.log" 2>&1
RC_FOUNDED_INSTALL=$?
[ "$RC_FOUNDED_INSTALL" -eq 0 ] && check "founded box installs and self-verifies" test -x "$BOX_FOUNDED/tinyweb" \
    || bad "founded box installs and self-verifies (installer exit $RC_FOUNDED_INSTALL)"
[ "$(health_code "$API_FOUNDED")" = "200" ] \
    && ok "founded box answers fresh /health 200" \
    || bad "founded box answers fresh /health 200"
PID_FOUNDED="$(cat "$BOX_FOUNDED/tinyweb.pid" 2>/dev/null || true)"
run_stop "$BOX_FOUNDED" "$TMP/stop-founded.log"
ELAPSED_FOUNDED="$STOP_ELAPSED"
[ "$STOP_RC" -eq 0 ] && ok "founded box stop exits 0" \
    || bad "founded box stop exits 0 (got $STOP_RC)"
if grep -q 'sending SIGKILL' "$TMP/stop-founded.log"; then
    bad "founded box stops with SIGTERM only (took ${ELAPSED_FOUNDED}s)"
else
    ok "founded box stops with SIGTERM only (took ${ELAPSED_FOUNDED}s)"
fi
check "founded box stop is within the grace" bash -c "[ '$ELAPSED_FOUNDED' -lt 10 ]"
check "founded box ran its own shutdown" grep -q 'Shutdown complete. Goodbye!' "$BOX_FOUNDED/node.log"
check "founded box health is 000 after stop" bash -c "[ '$(health_code "$API_FOUNDED")' = '000' ]"
if [ -n "$PID_FOUNDED" ]; then
    if kill -0 "$PID_FOUNDED" 2>/dev/null; then
        ST_F="$(cat "/proc/$PID_FOUNDED/stat" 2>/dev/null || true)"
        ST_F="${ST_F##*) }"; ST_F="${ST_F%% *}"
        [ "$ST_F" = "Z" ] && ok "founded box pid reaped or zombie" \
            || bad "founded box pid still running after stop"
    else
        ok "founded box pid reaped or zombie"
    fi
fi

echo ""
echo "test_stop: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
