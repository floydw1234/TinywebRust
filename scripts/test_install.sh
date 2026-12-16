#!/bin/bash
# Shell-level tests for install.sh, focused on the glibc gate.
#
# The load-bearing case is a stock Pi OS / Debian box with NO
# binutils (no readelf/objdump/strings): the installer used to die
# there silently (exit 1, no message) because the grep in
# binary_required_glibc's pipeline failed under `set -euo pipefail`
# before the warn-and-continue fallback could print. These tests
# run the installer with a PATH that has every base tool EXCEPT
# binutils, so that failure mode cannot come back unnoticed.
#
# Run:  bash scripts/test_install.sh
# Needs: a dynamically linked system ELF to stand in for the node
# binary (default /bin/true; override with TEST_ELF=/path). All
# installs go to temp prefixes with --skip-founder --no-start, so
# nothing is started and no state is founded.
#
# Cases E-G cover gap 1 (bookworm proof): stock Debian 12 ships
# neither curl nor wget, and verify_health needs one of them. With
# neither, the installer must refuse BEFORE doing any work, naming
# curl and the apt-get fix; with wget only it must use wget.
#
# Cases H-J cover gap G8 (stop path): the generated stop.sh must
# treat a zombie pid (exited but unreaped, as under a PID 1 that
# never reaps) as stopped, while keeping the SIGKILL escalation
# for genuinely-running pids.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SH="$SCRIPT_DIR/../install.sh"
TEST_ELF="${TEST_ELF:-/bin/true}"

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

# ---------------------------------------------------------------------------
# Restricted PATH: every base tool except the binutils package.
# ---------------------------------------------------------------------------
NOBINUTILS="readelf objdump strings nm ar ranlib ld as objcopy strip size addr2line c++filt elfedit gprof"
FARM="$TMP/farm"
mkdir -p "$FARM"
for d in /usr/bin /bin; do
    [ -d "$d" ] || continue
    for f in "$d"/*; do
        name="$(basename "$f")"
        case " $NOBINUTILS " in *" $name "*) continue ;; esac
        [ -e "$FARM/$name" ] || ln -s "$f" "$FARM/$name" 2>/dev/null || true
    done
done

run_nobinutils() { # run_nobinutils <args...> ; installer on stock-Pi PATH
    env -i PATH="$FARM" HOME="$TMP/home" /bin/bash "$INSTALL_SH" "$@"
}

mkdir -p "$TMP/home"
check "restricted PATH has no readelf" bash -c "! env -i PATH='$FARM' /bin/bash -c 'command -v readelf'"
check "restricted PATH has no objdump" bash -c "! env -i PATH='$FARM' /bin/bash -c 'command -v objdump'"
check "restricted PATH has no strings" bash -c "! env -i PATH='$FARM' /bin/bash -c 'command -v strings'"
check "restricted PATH still has od"    bash -c "env -i PATH='$FARM' /bin/bash -c 'command -v od'"
check "restricted PATH still has grep"  bash -c "env -i PATH='$FARM' /bin/bash -c 'command -v grep'"

[ -f "$TEST_ELF" ] || { echo "FAIL - TEST_ELF $TEST_ELF not found" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Case A: probe works without binutils (the old silent death).
# ---------------------------------------------------------------------------
OUT_A="$TMP/out-a.txt"
run_nobinutils --binary "$TEST_ELF" --prefix "$TMP/box-a" \
    --skip-founder --no-start >"$OUT_A" 2>&1
RC_A=$?
[ "$RC_A" -eq 0 ] && ok "no-binutils install exits 0" || bad "no-binutils install exits 0 (got $RC_A)"
check "no-binutils output is not empty (never silent)" test -s "$OUT_A"
check "no-binutils probe finds a required glibc" \
    grep -qE 'binary verified: arch=[^ ]+ requires-glibc=[0-9]+\.[0-9]+' "$OUT_A"
check "no-binutils install lands the binary" test -f "$TMP/box-a/tinyweb"

# Same install WITH binutils must agree on the required glibc.
OUT_A2="$TMP/out-a2.txt"
HOME="$TMP/home" /bin/bash "$INSTALL_SH" --binary "$TEST_ELF" --prefix "$TMP/box-a2" \
    --skip-founder --no-start >"$OUT_A2" 2>&1
V_A="$(grep -oE 'requires-glibc=[0-9.]+' "$OUT_A" | head -1)"
V_A2="$(grep -oE 'requires-glibc=[0-9.]+' "$OUT_A2" | head -1)"
[ -n "$V_A" ] && [ "$V_A" = "$V_A2" ] \
    && ok "no-binutils probe agrees with binutils probe ($V_A)" \
    || bad "no-binutils probe agrees with binutils probe ($V_A vs $V_A2)"

# ---------------------------------------------------------------------------
# Case B: a binary requiring a NEWER glibc is still refused, with a
# plain message (the Dec 11 direction). Patch a copy of the test ELF
# so its highest GLIBC_ minor reads 99: same string length, and no
# real host runs glibc 2.99.
# ---------------------------------------------------------------------------
PATCHED="$TMP/tinyweb-newer-glibc"
cp "$TEST_ELF" "$PATCHED"
PATCHED_ANY=0
while IFS=: read -r off _; do
    printf '99' | dd of="$PATCHED" bs=1 seek=$((off + 8)) conv=notrunc 2>/dev/null
    PATCHED_ANY=1
done <<EOF
$(grep -a -b -o 'GLIBC_[0-9]\.[0-9][0-9]' "$TEST_ELF" || true)
EOF
if [ "$PATCHED_ANY" = "1" ]; then
    OUT_B="$TMP/out-b.txt"
    run_nobinutils --binary "$PATCHED" --prefix "$TMP/box-b" \
        --skip-founder --no-start >"$OUT_B" 2>&1
    RC_B=$?
    [ "$RC_B" -ne 0 ] && ok "newer-glibc binary is refused without binutils" \
        || bad "newer-glibc binary is refused without binutils"
    check "refusal names the glibc mismatch" grep -q 'glibc mismatch' "$OUT_B"
    check "refusal says what the binary requires" grep -q 'requires glibc 2.99' "$OUT_B"
    check "refusal leaves nothing installed" bash -c "! test -e '$TMP/box-b/tinyweb'"
else
    echo "skip - case B: $TEST_ELF has no two-digit GLIBC_ minor to patch" >&2
fi

# ---------------------------------------------------------------------------
# Case C: required glibc undeterminable -> warn and continue.
# A minimal ELF header (right magic, right machine, no GLIBC_
# strings at all) must reach the degrade path, not die silently.
# ---------------------------------------------------------------------------
machine_for() { case "$1" in aarch64) echo 183 ;; x86_64) echo 62 ;; *) echo 0 ;; esac; }
HOST_MACHINE="$(uname -m)"; case "$HOST_MACHINE" in arm64) HOST_MACHINE=aarch64 ;; amd64) HOST_MACHINE=x86_64 ;; esac

make_fake_elf() { # make_fake_elf <out> <machine-number>
    local out="$1" m="$2"
    head -c 64 /dev/zero > "$out"
    printf '\177ELF' | dd of="$out" bs=1 seek=0 conv=notrunc 2>/dev/null
    printf "$(printf '\\%03o' $((m & 255)))"        | dd of="$out" bs=1 seek=18 conv=notrunc 2>/dev/null
    printf "$(printf '\\%03o' $(((m >> 8) & 255)))" | dd of="$out" bs=1 seek=19 conv=notrunc 2>/dev/null
}

FAKE="$TMP/fake-elf"
make_fake_elf "$FAKE" "$(machine_for "$HOST_MACHINE")"
OUT_C="$TMP/out-c.txt"
run_nobinutils --binary "$FAKE" --prefix "$TMP/box-c" \
    --skip-founder --no-start >"$OUT_C" 2>&1
RC_C=$?
[ "$RC_C" -eq 0 ] && ok "undeterminable glibc warns and continues (exit 0)" \
    || bad "undeterminable glibc warns and continues (got exit $RC_C)"
check "degrade path prints the skipping-gate warning" \
    grep -q 'skipping the glibc gate and continuing' "$OUT_C"
check "degrade install still lands the binary" test -f "$TMP/box-c/tinyweb"

# ---------------------------------------------------------------------------
# Case D: wrong-arch binary is refused by name (sibling gate).
# ---------------------------------------------------------------------------
WRONG_MACHINE=62; [ "$(machine_for "$HOST_MACHINE")" = "62" ] && WRONG_MACHINE=183
WRONG="$TMP/fake-wrong-arch"
make_fake_elf "$WRONG" "$WRONG_MACHINE"
OUT_D="$TMP/out-d.txt"
run_nobinutils --binary "$WRONG" --prefix "$TMP/box-d" \
    --skip-founder --no-start >"$OUT_D" 2>&1
RC_D=$?
[ "$RC_D" -ne 0 ] && ok "wrong-arch binary is refused without binutils" \
    || bad "wrong-arch binary is refused without binutils"
check "arch refusal names the mismatch" grep -q 'binary arch mismatch' "$OUT_D"

# ---------------------------------------------------------------------------
# Cases E-G: download-tool gate (gap 1). Farms exclude download
# tools only, so these cases isolate that gate from the binutils one.
# ---------------------------------------------------------------------------
build_farm() { # build_farm <dir> <excluded name...>
    local farm="$1"; shift
    mkdir -p "$farm"
    local excl=" $* " d f name
    for d in /usr/bin /bin; do
        [ -d "$d" ] || continue
        for f in "$d"/*; do
            name="$(basename "$f")"
            case "$excl" in *" $name "*) continue ;; esac
            [ -e "$farm/$name" ] || ln -s "$f" "$farm/$name" 2>/dev/null || true
        done
    done
}
run_farm() { # run_farm <farm> <args...>
    local farm="$1"; shift
    env -i PATH="$farm" HOME="$TMP/home" /bin/bash "$INSTALL_SH" "$@"
}

FARM_NODL="$TMP/farm-nodl"
build_farm "$FARM_NODL" curl wget
check "no-download-tool PATH has no curl" bash -c "! env -i PATH='$FARM_NODL' /bin/bash -c 'command -v curl'"
check "no-download-tool PATH has no wget" bash -c "! env -i PATH='$FARM_NODL' /bin/bash -c 'command -v wget'"
check "no-download-tool PATH still has grep" bash -c "env -i PATH='$FARM_NODL' /bin/bash -c 'command -v grep'"

# Case E: neither curl nor wget -> refuse early, before any work.
# No --no-start here: this is the stock-box customer command shape.
OUT_E="$TMP/out-e.txt"
run_farm "$FARM_NODL" --binary "$TEST_ELF" --prefix "$TMP/box-e" \
    --skip-founder --api-port 18711 --gossip-port 19711 >"$OUT_E" 2>&1
RC_E=$?
[ "$RC_E" -ne 0 ] && ok "no curl/wget install refuses (exit $RC_E)" \
    || bad "no curl/wget install refuses (got exit 0)"
check "refusal says no download tool was found" grep -q 'no download tool found' "$OUT_E"
check "refusal names curl" grep -q 'curl' "$OUT_E"
check "refusal names the apt fix" grep -q 'apt-get install -y curl' "$OUT_E"
check "refusal says nothing was installed yet" grep -q 'Nothing has been installed yet' "$OUT_E"
check "refusal happens before binary verification" bash -c "! grep -q 'binary verified' '$OUT_E'"
check "refusal does not blame the node health" bash -c "! grep -q '/health did not answer' '$OUT_E'"
check "refusal creates no prefix" bash -c "! test -e '$TMP/box-e'"

# --print-platform does no install work, so it stays exempt.
OUT_E2="$TMP/out-e2.txt"
run_farm "$FARM_NODL" --print-platform >"$OUT_E2" 2>&1
RC_E2=$?
[ "$RC_E2" -eq 0 ] && ok "--print-platform works without curl/wget" \
    || bad "--print-platform works without curl/wget (got exit $RC_E2)"

# Case F: wget but no curl -> early check passes and picks wget.
if command -v wget >/dev/null 2>&1; then
    FARM_WGET="$TMP/farm-wget"
    build_farm "$FARM_WGET" curl
    check "wget-only PATH has no curl" bash -c "! env -i PATH='$FARM_WGET' /bin/bash -c 'command -v curl'"
    check "wget-only PATH has wget" bash -c "env -i PATH='$FARM_WGET' /bin/bash -c 'command -v wget'"
    OUT_F="$TMP/out-f.txt"
    run_farm "$FARM_WGET" --binary "$TEST_ELF" --prefix "$TMP/box-f" \
        --skip-founder --no-start >"$OUT_F" 2>&1
    RC_F=$?
    [ "$RC_F" -eq 0 ] && ok "wget-only install exits 0" || bad "wget-only install exits 0 (got $RC_F)"
    check "wget-only install selects wget" grep -q 'download tool: wget' "$OUT_F"
    check "wget-only install lands the binary" test -f "$TMP/box-f/tinyweb"

    # With start enabled it must get past the early gate too (the
    # /bin/true stand-in then exits, which is a different failure).
    OUT_F2="$TMP/out-f2.txt"
    run_farm "$FARM_WGET" --binary "$TEST_ELF" --prefix "$TMP/box-f2" \
        --skip-founder --api-port 18712 --gossip-port 19712 >"$OUT_F2" 2>&1
    check "wget-only started install passes the download-tool gate" \
        grep -q 'download tool: wget' "$OUT_F2"
    check "wget-only started install is not refused for a missing tool" \
        bash -c "! grep -q 'no download tool found' '$OUT_F2'"
else
    echo "skip - case F: no wget on the test host" >&2
fi

# Case G: curl but no wget -> early check passes and picks curl.
if command -v curl >/dev/null 2>&1; then
    FARM_CURL="$TMP/farm-curl"
    build_farm "$FARM_CURL" wget
    OUT_G="$TMP/out-g.txt"
    run_farm "$FARM_CURL" --binary "$TEST_ELF" --prefix "$TMP/box-g" \
        --skip-founder --no-start >"$OUT_G" 2>&1
    RC_G=$?
    [ "$RC_G" -eq 0 ] && ok "curl-only install exits 0" || bad "curl-only install exits 0 (got $RC_G)"
    check "curl-only install selects curl" grep -q 'download tool: curl' "$OUT_G"
    check "curl-only install lands the binary" test -f "$TMP/box-g/tinyweb"
else
    echo "skip - case G: no curl on the test host" >&2
fi

# ---------------------------------------------------------------------------
# Cases H-J: stop.sh liveness probe (G8). Needs a generated prefix,
# so like the cases above it needs a download tool on the host.
# ---------------------------------------------------------------------------
if command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1; then
    gen_stop_box() { # gen_stop_box <boxdir>
        /bin/bash "$INSTALL_SH" --binary "$TEST_ELF" --prefix "$1" \
            --skip-founder --no-start >/dev/null 2>&1
    }
    proc_state() { # proc_state <pid> -> single letter from /proc/pid/stat
        local stat
        stat="$(cat "/proc/$1/stat" 2>/dev/null || true)"
        [ -n "$stat" ] || return 0
        stat="${stat##*) }"
        printf '%s' "${stat%% *}"
    }
    pid_dead() { # pid_dead <pid> -> true when gone or a zombie
        # Fixtures are children of this shell, so after stop.sh kills
        # one it lingers as OUR zombie until wait reaps it; kill -0
        # still succeeds on it. Gone-or-Z is the honest dead check.
        kill -0 "$1" 2>/dev/null || return 0
        [ "$(proc_state "$1")" = "Z" ]
    }

    # Case H: zombie pid stops fast with no SIGKILL escalation.
    # The holder subshell execs into sleep, so its quick-exiting
    # first child is never reaped: a real zombie from pure shell.
    BOX_H="$TMP/box-h"
    if gen_stop_box "$BOX_H"; then
        (sleep 0.05 & exec sleep 30) & HOLDER_H=$!
        sleep 0.5
        ZOMBIE_H="$(ps --ppid "$HOLDER_H" -o pid= 2>/dev/null | head -1 | tr -d ' ')"
        if [ -n "$ZOMBIE_H" ] && kill -0 "$ZOMBIE_H" 2>/dev/null; then
            [ "$(proc_state "$ZOMBIE_H")" = "Z" ] \
                && ok "zombie fixture is really state Z" \
                || bad "zombie fixture is really state Z"
            echo "$ZOMBIE_H" > "$BOX_H/tinyweb.pid"
            OUT_H="$TMP/out-h.txt"
            START_H="$(date +%s)"
            (cd "$BOX_H" && ./stop.sh >"$OUT_H" 2>&1)
            RC_H=$?
            ELAPSED_H=$(($(date +%s) - START_H))
            [ "$RC_H" -eq 0 ] && ok "zombie pid stop exits 0" \
                || bad "zombie pid stop exits 0 (got $RC_H)"
            check "zombie pid stop is fast (took ${ELAPSED_H}s)" \
                bash -c "[ '$ELAPSED_H' -le 5 ]"
            check "zombie pid stop never escalates to SIGKILL" \
                bash -c "! grep -q 'sending SIGKILL' '$OUT_H'"
            check "zombie pid stop prints stopped" \
                grep -q "stop: node $ZOMBIE_H stopped" "$OUT_H"
            check "zombie pid stop removes the pidfile" \
                bash -c "! test -e '$BOX_H/tinyweb.pid'"
        else
            bad "zombie fixture came up (holder $HOLDER_H)"
        fi
        kill "$HOLDER_H" 2>/dev/null || true
        wait "$HOLDER_H" 2>/dev/null || true
    else
        bad "stop.sh fixture prefix generates (case H)"
    fi

    # Case I: normal running pid stops fast via SIGTERM, no SIGKILL.
    BOX_I="$TMP/box-i"
    if gen_stop_box "$BOX_I"; then
        (cd "$BOX_I" && exec -a g8stopfixt sleep 30) & SLEEP_I=$!
        sleep 0.3
        if kill -0 "$SLEEP_I" 2>/dev/null && [ "$(proc_state "$SLEEP_I")" != "Z" ]; then
            ok "running fixture is alive and not a zombie"
            echo "$SLEEP_I" > "$BOX_I/tinyweb.pid"
            OUT_I="$TMP/out-i.txt"
            START_I="$(date +%s)"
            (cd "$BOX_I" && ./stop.sh >"$OUT_I" 2>&1)
            RC_I=$?
            ELAPSED_I=$(($(date +%s) - START_I))
            [ "$RC_I" -eq 0 ] && ok "running pid stop exits 0" \
                || bad "running pid stop exits 0 (got $RC_I)"
            check "running pid stop is fast (took ${ELAPSED_I}s)" \
                bash -c "[ '$ELAPSED_I' -le 5 ]"
            check "running pid stop needs no SIGKILL" \
                bash -c "! grep -q 'sending SIGKILL' '$OUT_I'"
            pid_dead "$SLEEP_I" \
                && ok "running pid is dead after stop" \
                || bad "running pid is dead after stop"
        else
            bad "running fixture came up alive"
        fi
        kill -9 "$SLEEP_I" 2>/dev/null || true
        wait "$SLEEP_I" 2>/dev/null || true
    else
        bad "stop.sh fixture prefix generates (case I)"
    fi

    # Case J: SIGTERM-ignoring pid still gets the SIGKILL backstop.
    # Burns the full grace by design; proves the escalation survives.
    BOX_J="$TMP/box-j"
    if gen_stop_box "$BOX_J"; then
        (cd "$BOX_J"; trap '' TERM; exec -a g8stopign sleep 40) & IGNORE_J=$!
        sleep 0.3
        kill -TERM "$IGNORE_J" 2>/dev/null || true
        sleep 0.3
        if kill -0 "$IGNORE_J" 2>/dev/null; then
            ok "ignorer fixture survives SIGTERM"
            echo "$IGNORE_J" > "$BOX_J/tinyweb.pid"
            OUT_J="$TMP/out-j.txt"
            START_J="$(date +%s)"
            (cd "$BOX_J" && ./stop.sh >"$OUT_J" 2>&1)
            RC_J=$?
            ELAPSED_J=$(($(date +%s) - START_J))
            [ "$RC_J" -eq 0 ] && ok "ignorer stop exits 0" \
                || bad "ignorer stop exits 0 (got $RC_J)"
            check "ignorer stop waits the grace (took ${ELAPSED_J}s)" \
                bash -c "[ '$ELAPSED_J' -ge 9 ]"
            check "ignorer stop escalates to SIGKILL" \
                grep -q 'sending SIGKILL' "$OUT_J"
            pid_dead "$IGNORE_J" \
                && ok "ignorer pid is dead after stop" \
                || bad "ignorer pid is dead after stop"
        else
            bad "ignorer fixture came up TERM-proof"
        fi
        kill -9 "$IGNORE_J" 2>/dev/null || true
        wait "$IGNORE_J" 2>/dev/null || true
    else
        bad "stop.sh fixture prefix generates (case J)"
    fi
else
    echo "skip - cases H-J: no curl or wget on the test host" >&2
fi

echo ""
echo "test_install: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
