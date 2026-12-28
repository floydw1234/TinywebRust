#!/bin/bash
# TinyWeb one-command box installer (box-install-easy, phase 1).
#
# One command for sold boxes and self-hosters:
#
#   ./install.sh --binary artifacts/tinyweb-aarch64-ubuntu-24.04 \
#       --household "The Example Family" --founder "Example Founder"
#
# What it does, in order:
#   1. Detects this host's platform (arch, distro, glibc).
#   2. Verifies the node binary against the host BEFORE installing:
#      ELF arch must match, the highest GLIBC_ version the binary
#      requires must not exceed the host glibc, and every dynamic
#      library must resolve. A mismatch is refused with the fix
#      named. NEVER install a binary built on another platform
#      class (the Dec 11 prod lesson: a spark-built glibc 2.39
#      binary does not run on Debian 12 glibc 2.36).
#   3. Installs the binary plus start.sh/stop.sh and .node-environ
#      into the prefix. start.sh is the only supported launch path:
#      it cds to the node dir and sources .node-environ. Callers
#      never hand-roll env passing.
#   4. Names the household: on a fresh state dir it runs
#      `tinyweb bootstrap-founder` for the founder name given.
#   5. Self-verifies: starts the node via start.sh and requires
#      GET /health to answer 200 over a fresh HTTPS connection.
#      That probe needs curl (or wget) on PATH; the installer checks
#      for one before doing any work and refuses early with the
#      apt fix named, because stock Debian 12 ships neither and the
#      old failure blamed the node after a 60s wait.
#
# The hood neighborhood dataset is structural in the node binary
# itself; the installer sets no dataset env vars.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PREFIX="${HOME}/tinyweb-box"
BINARY=""
HOUSEHOLD=""
FOUNDER=""
API_PORT=8000
GOSSIP_PORT=9000
CLASSIFIER=""
DO_FOUNDER=1
DO_START=1
FORCE=0

usage() {
    cat <<'EOF'
Usage: install.sh [options]

Options:
  --binary PATH       Node binary built for THIS platform class
                      (default: search ./tinyweb, ./artifacts/,
                      ./rust/target/release/tinyweb)
  --prefix DIR        Install directory (default: ~/tinyweb-box)
  --household NAME    Family name, saved on the box (fresh state only)
  --founder NAME      Founding member display name (default: Founder)
  --api-port N        HTTPS API port (default: 8000)
  --gossip-port N     Gossip UDP port (default: 9000)
  --classifier off    Turn off scanning of monitored kids' messages
  --skip-founder      Do not run bootstrap-founder (fresh state only)
  --no-start          Install and configure, but do not start/verify
  --force             Replace an existing install (state/ is kept)
  --print-platform    Print the detected platform and exit
  -h, --help          Show this help
EOF
}

die() { echo "install: error: $*" >&2; exit 1; }
info() { echo "install: $*"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --binary) BINARY="${2:?--binary needs a path}"; shift 2 ;;
        --prefix) PREFIX="${2:?--prefix needs a dir}"; shift 2 ;;
        --household) HOUSEHOLD="${2:?--household needs a name}"; shift 2 ;;
        --founder) FOUNDER="${2:?--founder needs a name}"; shift 2 ;;
        --api-port) API_PORT="${2:?--api-port needs a port}"; shift 2 ;;
        --gossip-port) GOSSIP_PORT="${2:?--gossip-port needs a port}"; shift 2 ;;
        --classifier) CLASSIFIER="${2:?--classifier needs a value}"; shift 2 ;;
        --skip-founder) DO_FOUNDER=0; shift ;;
        --no-start) DO_START=0; shift ;;
        --force) FORCE=1; shift ;;
        --print-platform) PRINT_PLATFORM=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (see --help)" ;;
    esac
done

# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------

detect_arch() {
    case "$(uname -m)" in
        aarch64|arm64) echo "aarch64" ;;
        x86_64|amd64) echo "x86_64" ;;
        *) echo "" ;;
    esac
}

detect_glibc() {
    local v=""
    if command -v getconf >/dev/null 2>&1; then
        v="$(getconf GNU_LIBC_VERSION 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -1 || true)"
    fi
    if [ -z "$v" ] && command -v ldd >/dev/null 2>&1; then
        v="$(ldd --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+' | head -1 || true)"
    fi
    echo "$v"
}

detect_platform() {
    HOST_ARCH="$(detect_arch)"
    HOST_GLIBC="$(detect_glibc)"
    HOST_DISTRO_ID="unknown"
    HOST_DISTRO_VERSION=""
    HOST_DISTRO_PRETTY="$(uname -s)"
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        HOST_DISTRO_ID="${ID:-unknown}"
        HOST_DISTRO_VERSION="${VERSION_ID:-}"
        HOST_DISTRO_PRETTY="${PRETTY_NAME:-$HOST_DISTRO_PRETTY}"
    fi
    HOST_PLATFORM="${HOST_ARCH}-${HOST_DISTRO_ID}-${HOST_DISTRO_VERSION}"
}

# Compare dotted versions: returns 0 if $1 <= $2.
version_le() {
    local a_major="${1%%.*}" a_minor="${1#*.}"
    local b_major="${2%%.*}" b_minor="${2#*.}"
    a_minor="${a_minor%%.*}"; b_minor="${b_minor%%.*}"
    [ "$a_major" -lt "$b_major" ] && return 0
    [ "$a_major" -gt "$b_major" ] && return 1
    [ "$a_minor" -le "$b_minor" ]
}

# ---------------------------------------------------------------------------
# Binary gate: arch + required glibc + unresolved libraries
# ---------------------------------------------------------------------------

# ELF e_machine (bytes 18-19, little-endian on every supported target).
binary_arch() {
    local path="$1" b18 b19 machine
    b18="$(od -An -tu1 -j18 -N1 "$path" 2>/dev/null | tr -d ' ' || true)"
    b19="$(od -An -tu1 -j19 -N1 "$path" 2>/dev/null | tr -d ' ' || true)"
    [ -n "$b18" ] && [ -n "$b19" ] || { echo ""; return; }
    machine=$(( b18 + b19 * 256 ))
    case "$machine" in
        183) echo "aarch64" ;;
        62) echo "x86_64" ;;
        40) echo "arm" ;;
        3) echo "x86" ;;
        *) echo "unknown($machine)" ;;
    esac
}

# Highest GLIBC_x.y the binary requires. This function must NEVER
# fail: it runs inside a command substitution under
# `set -euo pipefail`, so any non-zero exit here would kill the
# installer silently before the caller can warn and continue (the
# stock-Pi failure this gate exists to prevent). Every probe is
# guarded and the empty result means "could not determine".
#
# Probe order: readelf/objdump/strings when binutils is installed.
# On a stock Pi OS / Debian box there is no binutils, so fall back
# to scanning the raw binary with grep -a: the GLIBC_ version-need
# names are plain ASCII in the ELF string tables, and grep is a
# base tool the installer already needs (same class as the od ELF
# check above). No extra package is ever required to install.
#
# G6: count version NEEDS (.gnu.version_r), not DEFINITIONS
# (.gnu.version_d). A compat-shimmed binary may need max 2.34 while
# defining 2.38; grepping all GLIBC_ strings refuses it as
# "requires 2.38". When binutils can parse sections, scope to needs:
# readelf to the Version needs section, objdump -T to undefined
# (*UND*) symbols. The strings/grep fallbacks cannot be scoped —
# raw strings carry no section info — so they keep today's
# over-count loudly (proven mismatch still refuses; undeterminable
# still warns and continues), never a silent pass.
binary_required_glibc() {
    local path="$1" versions=""
    if command -v readelf >/dev/null 2>&1; then
        versions="$(readelf --version-info "$path" 2>/dev/null \
            | sed -n '/Version needs section/,$p' \
            | grep -oE 'GLIBC_[0-9]+\.[0-9]+' || true)"
    fi
    if [ -z "$versions" ] && command -v objdump >/dev/null 2>&1; then
        versions="$(objdump -T "$path" 2>/dev/null \
            | grep -F '*UND*' \
            | grep -oE 'GLIBC_[0-9]+\.[0-9]+' || true)"
    fi
    if [ -z "$versions" ] && command -v strings >/dev/null 2>&1; then
        versions="$(strings "$path" 2>/dev/null \
            | grep -oE 'GLIBC_[0-9]+\.[0-9]+' || true)"
    fi
    if [ -z "$versions" ]; then
        versions="$(grep -a -oE 'GLIBC_[0-9]+\.[0-9]+' "$path" 2>/dev/null || true)"
    fi
    [ -n "$versions" ] || return 0
    printf '%s\n' "$versions" | sed 's/^GLIBC_//' \
        | sort -t. -k1,1n -k2,2n | tail -n 1 || true
}

verify_binary() {
    local path="$1"
    [ -f "$path" ] || die "binary not found: $path"
    [ -r "$path" ] || die "binary not readable: $path"

    # It must be an ELF executable at all.
    local magic
    magic="$(od -An -tx1 -N4 "$path" 2>/dev/null | tr -d ' \n' || true)"
    [ "$magic" = "7f454c46" ] || die "$path is not an ELF binary (magic: ${magic:-unreadable}); supply the tinyweb binary built for ${HOST_PLATFORM}."

    local bin_arch
    bin_arch="$(binary_arch "$path")"
    if [ "$bin_arch" != "$HOST_ARCH" ]; then
        die "binary arch mismatch: $path is built for '${bin_arch:-unknown}' but this host is '$HOST_ARCH' ($HOST_DISTRO_PRETTY). Use the tinyweb artifact built for ${HOST_PLATFORM}; do not copy a binary across platform classes."
    fi

    # glibc: the binary must not require a newer glibc than the host has.
    # This is the gate that turns the Dec 11 spark->Debian failure into
    # an install-time refusal instead of a loader error after deploy.
    # The probe must never be able to kill the installer: an
    # undetermined requirement degrades to a warning, never to a
    # silent exit. Only a proven mismatch refuses.
    local required
    required="$(binary_required_glibc "$path" || true)"
    if [ -n "$required" ] && [ -n "$HOST_GLIBC" ]; then
        if ! version_le "$required" "$HOST_GLIBC"; then
            die "glibc mismatch: $path requires glibc $required but this host has glibc $HOST_GLIBC ($HOST_DISTRO_PRETTY). A binary built on a newer-glibc platform does not run here. Use the tinyweb artifact built for ${HOST_PLATFORM} (built on this target class), never a copy from a newer platform."
        fi
    elif [ -z "$required" ]; then
        info "warning: could not determine which glibc versions $path requires; skipping the glibc gate and continuing. If the node then fails to start with a GLIBC_ loader error, use the tinyweb artifact built for ${HOST_PLATFORM}."
    elif [ -z "$HOST_GLIBC" ]; then
        info "warning: could not determine this host's glibc version (the binary requires glibc $required); skipping the glibc gate and continuing. If the node then fails to start with a GLIBC_ loader error, use the tinyweb artifact built for ${HOST_PLATFORM}."
    fi

    # Every dynamic library must resolve on THIS host. A binary that
    # would need a loader shim or LD_LIBRARY_PATH hack stops here.
    if command -v ldd >/dev/null 2>&1; then
        local missing
        missing="$(ldd "$path" 2>/dev/null | grep 'not found' || true)"
        if [ -n "$missing" ]; then
            die "binary has unresolved libraries on this host, refusing to install (no linker shims):"$'\n'"$missing"$'\n'"Use the tinyweb artifact built for ${HOST_PLATFORM}."
        fi
    fi
    info "binary verified: arch=$bin_arch requires-glibc=${required:-unknown} host-glibc=${HOST_GLIBC:-unknown}"
}

find_binary() {
    if [ -n "$BINARY" ]; then
        echo "$BINARY"; return
    fi
    local candidate
    for candidate in \
        "$SCRIPT_DIR/tinyweb" \
        "$SCRIPT_DIR/artifacts/tinyweb-$HOST_PLATFORM" \
        "$SCRIPT_DIR/rust/target/release/tinyweb"; do
        if [ -f "$candidate" ]; then echo "$candidate"; return; fi
    done
    # Any single per-platform artifact in artifacts/ is still gated
    # by verify_binary; let it speak for itself.
    for candidate in "$SCRIPT_DIR"/artifacts/tinyweb-*; do
        if [ -f "$candidate" ]; then echo "$candidate"; return; fi
    done
    echo ""
}

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------

write_start_script() {
    cat > "$PREFIX/start.sh" <<'EOF'
#!/bin/bash
# TinyWeb box launcher. The only supported way to start this node:
# it cds to the node directory and sources .node-environ, so state
# paths and TINYWEB_* config always resolve the same way. Callers
# never hand-roll env passing on the command line.
set -euo pipefail
umask 077
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f .node-environ ]; then
    set -a
    # shellcheck disable=SC1091
    . ./.node-environ
    set +a
fi
if [ -f tinyweb.pid ]; then
    old_pid="$(cat tinyweb.pid || true)"
    # The installer writes this pidfile for the start.sh launch
    # itself ($$); that is this process, not a previous node.
    if [ -n "${old_pid:-}" ] && [ "$old_pid" != "$$" ] && kill -0 "$old_pid" 2>/dev/null; then
        echo "start: node already running (pid $old_pid); run ./stop.sh first" >&2
        exit 1
    fi
fi
exec ./tinyweb "$@"
EOF
    chmod 755 "$PREFIX/start.sh"
}

write_stop_script() {
    cat > "$PREFIX/stop.sh" <<'EOF'
#!/bin/bash
# Stop the node start.sh/install.sh launched for THIS box only.
# The pid must come from this directory's pidfile and its working
# directory must be this box, so a sibling node is never killed.
set -uo pipefail
cd "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BOX_DIR="$(pwd)"
if [ ! -f tinyweb.pid ]; then
    echo "stop: no tinyweb.pid here; nothing recorded as running" >&2
    exit 1
fi
pid_state() {
    # Single-letter state from /proc/<pid>/stat (R/S/D/Z/T/...),
    # or empty when unreadable. The comm field may itself contain
    # spaces or parens, so strip through the last ") " first.
    local stat
    stat="$(cat "/proc/$1/stat" 2>/dev/null || true)"
    [ -n "$stat" ] || return 0
    stat="${stat##*) }"
    printf '%s' "${stat%% *}"
}
pid_stopped() {
    # True when the pid is gone, or is a zombie: a zombie has
    # already exited (its shutdown is complete) and lingers only
    # because its parent has not reaped it. kill -0 still succeeds
    # on a zombie, so without this check stop.sh waits the full
    # grace and fires a SIGKILL that can never land (G8).
    kill -0 "$1" 2>/dev/null || return 0
    [ "$(pid_state "$1")" = "Z" ]
}
pid="$(cat tinyweb.pid || true)"
if [ -z "${pid:-}" ] || ! kill -0 "$pid" 2>/dev/null; then
    echo "stop: pid ${pid:-?} is not running; removing stale pidfile"
    rm -f tinyweb.pid
    exit 0
fi
cwd="$(readlink "/proc/$pid/cwd" 2>/dev/null || true)"
if [ -n "$cwd" ] && [ "$cwd" != "$BOX_DIR" ]; then
    echo "stop: pid $pid works from $cwd, not $BOX_DIR; refusing to kill another box" >&2
    exit 1
fi
kill "$pid"
for _ in $(seq 1 50); do
    pid_stopped "$pid" && break
    sleep 0.2
done
if ! pid_stopped "$pid"; then
    echo "stop: pid $pid still up after SIGTERM; sending SIGKILL" >&2
    kill -9 "$pid" 2>/dev/null || true
fi
rm -f tinyweb.pid
echo "stop: node $pid stopped"
EOF
    chmod 755 "$PREFIX/stop.sh"
}

# Escape a value for safe single-quoted shell assignment in .node-environ.
shell_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

write_environ() {
    local f="$PREFIX/.node-environ"
    {
        echo "# TinyWeb box operator config for this node."
        echo "# start.sh sources this file; edit values here, never on"
        echo "# a hand-rolled command line. The hood neighborhood"
        echo "# dataset is structural in the binary: no dataset vars."
        echo "TINYWEB_API_PORT=$API_PORT"
        echo "TINYWEB_GOSSIP_PORT=$GOSSIP_PORT"
        if [ -n "$CLASSIFIER" ]; then
            echo "TINYWEB_CLASSIFIER=$(shell_quote "$CLASSIFIER")"
        fi
        # G7: no TINYWEB_HOUSEHOLD_NAME / TINYWEB_FOUNDER_NAME lines.
        # Nothing in the repo reads them; both names reach the node
        # via `bootstrap-founder`, their one real path.
    } > "$f"
    # Wake secrets and keys end up in here: for this user alone.
    chmod 600 "$f"
}

port_in_use() {
    # Fresh TCP connect probe; 0 = something answers on the port.
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

# ---------------------------------------------------------------------------
# Health probe tool: curl if present, else wget, else refuse early
# ---------------------------------------------------------------------------
# verify_health probes the node's self-signed HTTPS /health endpoint.
# That needs a TLS-capable download tool: curl, or wget (its
# --no-check-certificate accepts the node's self-signed cert, the
# wget spelling of curl -k). Stock Debian 12 ships neither, so main
# checks before doing any work: with no tool the old installer did
# the whole install, started a healthy node, then blamed the node
# ("/health did not answer 200") after a 60s wait of silent 000s.
# A plain /dev/tcp or process probe is not a fallback here: it
# would claim success without ever seeing an HTTP 200 over TLS.
HEALTH_TOOL=""
detect_health_tool() {
    if command -v curl >/dev/null 2>&1; then HEALTH_TOOL="curl"; return 0; fi
    if command -v wget >/dev/null 2>&1; then HEALTH_TOOL="wget"; return 0; fi
    HEALTH_TOOL=""; return 1
}

require_health_tool() {
    detect_health_tool && return 0
    die "no download tool found: this installer needs curl (or wget) to check that the node came up over HTTPS, but neither curl nor wget is installed on this box. Install curl with: apt-get install -y curl (run it with sudo if you are not root), then run this install command again. Nothing has been installed yet."
}

# One fresh HTTPS GET of /health into file $1; prints 200 or 000.
health_http_code() {
    local out="$1" code=""
    if [ "$HEALTH_TOOL" = "wget" ]; then
        if wget -q --no-check-certificate --no-proxy -O "$out" \
            "https://127.0.0.1:${API_PORT}/health" 2>/dev/null; then
            echo "200"
        else
            echo "000"
        fi
    else
        code="$(curl -sk --noproxy '*' -o "$out" -w '%{http_code}' \
            "https://127.0.0.1:${API_PORT}/health" 2>/dev/null || true)"
        echo "${code:-000}"
    fi
}

verify_health() {
    local pid="$1" deadline=$((SECONDS + 60)) code
    if [ -z "$HEALTH_TOOL" ]; then detect_health_tool || true; fi
    while [ "$SECONDS" -lt "$deadline" ]; do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "install: error: node process $pid exited during startup" >&2
            tail -30 "$PREFIX/node.log" 2>/dev/null >&2 || true
            return 1
        fi
        # Fresh connection per attempt: no keep-alive reuse.
        code="$(health_http_code /tmp/.tinyweb-health.$$)"
        if [ "$code" = "200" ]; then
            if grep -q '"healthy"' /tmp/.tinyweb-health.$$ 2>/dev/null; then
                rm -f /tmp/.tinyweb-health.$$
                return 0
            fi
        fi
        rm -f /tmp/.tinyweb-health.$$
        sleep 1
    done
    echo "install: error: /health did not answer 200 within 60s on port $API_PORT" >&2
    tail -30 "$PREFIX/node.log" 2>/dev/null >&2 || true
    return 1
}

# Which message scanner the node says it started, in plain words, from
# the part of its log after line $2. Boxes differ, and parents should
# not have to read a log to learn what theirs does.
scanner_report() {
    local said
    said="$(tail -n "+$(($2 + 1))" "$1" 2>/dev/null \
        | grep -oE 'classifier=[a-z-]+|classifier: disabled by config' | tail -n 1 || true)"
    case "$said" in
        classifier=onnx-minilm)
            echo "full. It flags messages to monitored kids by their meaning." ;;
        classifier=wordlist-fallback)
            echo "word list. It flags messages to monitored kids that use words on its list, and will miss others. The full scanner is not available on this box." ;;
        "classifier: disabled by config")
            echo "OFF, as chosen with --classifier off. Messages to monitored kids are not scanned." ;;
        *)
            echo "NOT RUNNING. Messages to monitored kids are not scanned. See $1." ;;
    esac
}

main() {
    detect_platform
    if [ -z "$HOST_ARCH" ]; then
        die "unsupported arch '$(uname -m)'; supported: aarch64, x86_64"
    fi
    info "platform: $HOST_PLATFORM ($HOST_DISTRO_PRETTY, glibc ${HOST_GLIBC:-unknown}, arch $HOST_ARCH)"
    if [ "${PRINT_PLATFORM:-0}" = "1" ]; then
        echo "$HOST_PLATFORM"
        return 0
    fi

    case "$API_PORT" in *[!0-9]*|'') die "--api-port must be a number, got: $API_PORT" ;; esac
    case "$GOSSIP_PORT" in *[!0-9]*|'') die "--gossip-port must be a number, got: $GOSSIP_PORT" ;; esac

    # Before any work: the self-verify probe needs curl or wget.
    # Stock Debian 12 ships neither; refuse here, not after the
    # whole install has run and the node has started.
    require_health_tool
    info "download tool: $HEALTH_TOOL (for the /health self-check)"

    local bin
    bin="$(find_binary)"
    [ -n "$bin" ] || die "no node binary found; copy the tinyweb artifact built for ${HOST_PLATFORM} to this box first (for example with scp), then pass it with --binary PATH, or place it beside install.sh"
    info "binary: $bin"
    verify_binary "$bin"

    if [ -e "$PREFIX/tinyweb" ] && [ "$FORCE" != "1" ]; then
        die "$PREFIX already has an installed tinyweb; use --force to replace the binary and scripts (state/ is always kept), or --prefix for a fresh box"
    fi

    # Interactive naming: one-command setup still names the family.
    if [ -t 0 ]; then
        if [ -z "$HOUSEHOLD" ]; then
            read -r -p "Household / family name: " HOUSEHOLD || true
        fi
        if [ -z "$FOUNDER" ]; then
            read -r -p "Founder display name [Founder]: " FOUNDER || true
        fi
    fi
    FOUNDER="${FOUNDER:-Founder}"

    # The box directory holds a family's data, its keys and its log:
    # nothing in it is for other people on this machine.
    umask 077
    mkdir -p "$PREFIX"
    install -m 755 "$bin" "$PREFIX/tinyweb"
    # Verify what actually landed, not just what was handed over.
    verify_binary "$PREFIX/tinyweb"
    write_start_script
    write_stop_script
    write_environ
    info "installed: $PREFIX/tinyweb + start.sh + stop.sh + .node-environ"

    # Household founding on a fresh state dir only. bootstrap-founder
    # itself refuses once any member exists, so an already-founded
    # box is never re-founded by a reinstall.
    local fresh=1
    [ -f "$PREFIX/state/storage/tinyweb.db" ] && fresh=0
    if [ "$DO_FOUNDER" = "1" ] && [ "$fresh" = "1" ]; then
        info "founding household founder '$FOUNDER' (one-time secrets follow)"
        local secrets="$PREFIX/FOUNDING-SECRETS.txt"
        local names=(--name "$FOUNDER")
        [ -n "$HOUSEHOLD" ] && names+=(--household "$HOUSEHOLD")
        if (cd "$PREFIX" && ./tinyweb bootstrap-founder "${names[@]}") \
            | tee "$secrets"; then
            chmod 600 "$secrets"
            echo "install: WARNING: move the member/device secrets from the output above"
            echo "install: onto the founding phone, print the backup card, then delete"
            echo "install: $secrets (kept at mode 600 only until you move them)."
        else
            die "bootstrap-founder failed; see output above. State left in $PREFIX/state for inspection."
        fi
    elif [ "$DO_FOUNDER" = "1" ]; then
        info "existing state found; skipping bootstrap-founder (household already founded)"
    fi

    if [ "$DO_START" != "1" ]; then
        info "installed without starting (--no-start). Start it with: $PREFIX/start.sh"
        return 0
    fi

    if port_in_use "$API_PORT"; then
        die "API port $API_PORT is already in use on this host; pick another with --api-port (the installed box is in $PREFIX)"
    fi

    local log_lines=0
    [ -f "$PREFIX/node.log" ] && log_lines="$(wc -l < "$PREFIX/node.log")"
    info "starting node via $PREFIX/start.sh ..."
    (cd "$PREFIX" || exit 1; nohup ./start.sh </dev/null >>node.log 2>&1 & echo $! > tinyweb.pid)
    local pid
    pid="$(cat "$PREFIX/tinyweb.pid")"
    info "node pid $pid; verifying /health on https://127.0.0.1:${API_PORT}/health"
    if verify_health "$pid"; then
        info "self-verify OK: process $pid up and /health answered 200 (fresh connection)"
        echo ""
        echo "TinyWeb box installed and running."
        echo "  Box dir:   $PREFIX"
        echo "  Health:    https://127.0.0.1:${API_PORT}/health"
        echo "  Log:       $PREFIX/node.log"
        echo "  Scanner:   $(scanner_report "$PREFIX/node.log" "$log_lines")"
        if [ -f "$PREFIX/state/setup-code" ]; then
            echo "  Setup code: $(cat "$PREFIX/state/setup-code") (the phone that sets up this family asks for it)"
        fi
        echo "  Stop it:   $PREFIX/stop.sh"
        echo "  Start it:  $PREFIX/start.sh"
    else
        die "self-verify failed; node left as-is for inspection (log: $PREFIX/node.log, pidfile: $PREFIX/tinyweb.pid)"
    fi
}

main "$@"
