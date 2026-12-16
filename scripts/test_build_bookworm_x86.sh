#!/bin/bash
# Shell-level tests for scripts/build-bookworm-x86_64.sh preflight.
#
# The builder must fail plainly — named problem, named fix, non-zero
# exit, no half-built artifact presented as success — when docker
# or the daemon is unavailable. These tests exercise that contract
# without running a real build (no containers are started).
#
# Run:  bash scripts/test_build_bookworm_x86.sh
# Needs: bash and coreutils only; all runs use temp PATH farms.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_SH="$SCRIPT_DIR/build-bookworm-x86_64.sh"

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

check "builder script exists" test -f "$BUILD_SH"
check "builder script is executable" test -x "$BUILD_SH"
check "builder script syntax is valid" bash -n "$BUILD_SH"

OUT_HELP="$TMP/out-help.txt"
bash "$BUILD_SH" --help >"$OUT_HELP" 2>&1
RC_HELP=$?
[ "$RC_HELP" -eq 0 ] && ok "--help exits 0" || bad "--help exits 0 (got $RC_HELP)"
check "--help names the x86_64 artifact" grep -q 'tinyweb-x86_64-debian-12' "$OUT_HELP"

OUT_ARG="$TMP/out-arg.txt"
bash "$BUILD_SH" --bogus >"$OUT_ARG" 2>&1
RC_ARG=$?
[ "$RC_ARG" -ne 0 ] && ok "unknown argument is refused" || bad "unknown argument is refused"
check "unknown-argument refusal is plain" grep -q 'unknown argument' "$OUT_ARG"

# --- Missing docker: PATH farm with every base tool except docker ---
FARM_NODOCKER="$TMP/farm-nodocker"
mkdir -p "$FARM_NODOCKER"
for d in /usr/bin /bin; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do
        name="$(basename "$f")"
        [ "$name" = "docker" ] && continue
        [ -e "$FARM_NODOCKER/$name" ] || ln -s "$f" "$FARM_NODOCKER/$name" 2>/dev/null || true
    done
done
check "no-docker PATH has no docker" bash -c "! env -i PATH='$FARM_NODOCKER' /bin/bash -c 'command -v docker'"
check "no-docker PATH still has bash tools" bash -c "env -i PATH='$FARM_NODOCKER' /bin/bash -c 'command -v grep'"

OUT_NODOCKER="$TMP/out-nodocker.txt"
env -i PATH="$FARM_NODOCKER" HOME="$TMP/home" /bin/bash "$BUILD_SH" >"$OUT_NODOCKER" 2>&1
RC_NODOCKER=$?
[ "$RC_NODOCKER" -ne 0 ] && ok "missing docker refuses (exit $RC_NODOCKER)" \
    || bad "missing docker refuses (got exit 0)"
check "missing-docker message names docker" grep -q 'docker is required' "$OUT_NODOCKER"
check "missing-docker message says containers only" grep -q 'installs nothing on the host' "$OUT_NODOCKER"

# --- Daemon unreachable: stub docker whose `info` fails --------------
STUB_BIN="$TMP/stub-bin"
mkdir -p "$STUB_BIN"
cat > "$STUB_BIN/docker" <<'STUB'
#!/bin/bash
# Minimal stub: `docker info` fails (daemon down); anything else fails too.
echo "Cannot connect to the Docker daemon" >&2
exit 1
STUB
chmod +x "$STUB_BIN/docker"
# PATH keeps real tools but stub docker wins.
OUT_DAEMON="$TMP/out-daemon.txt"
env PATH="$STUB_BIN:/usr/bin:/bin" HOME="$TMP/home" /bin/bash "$BUILD_SH" >"$OUT_DAEMON" 2>&1
RC_DAEMON=$?
[ "$RC_DAEMON" -ne 0 ] && ok "unreachable daemon refuses (exit $RC_DAEMON)" \
    || bad "unreachable daemon refuses (got exit 0)"
check "daemon refusal names the daemon" grep -q 'docker daemon is not reachable' "$OUT_DAEMON"
check "daemon refusal says no build was attempted" grep -q 'no build was attempted' "$OUT_DAEMON"

echo ""
echo "test_build_bookworm_x86: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
