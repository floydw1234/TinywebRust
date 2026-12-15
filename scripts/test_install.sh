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

echo ""
echo "test_install: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
