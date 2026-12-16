#!/bin/bash
# Build the bookworm-class tinyweb artifact (x86_64-debian-12) by
# cross-compiling natively on the host.
#
# Why this script exists: `scripts/build-bookworm.sh` builds the
# aarch64 artifact natively, but on an ARM host it cannot produce
# an x86_64 artifact — it hardcodes the aarch64 name, passes no
# `--platform`, and `rustc` segfaults under QEMU user emulation
# (proof: ~/worker-logs/bookworm-x86-proof-report.md, Dec 15 2026).
# This script cross-compiles instead: an arm64 `debian:bookworm`
# container with `gcc-x86-64-linux-gnu` builds with
# `cargo build --release --no-default-features --target
# x86_64-unknown-linux-gnu`. `--no-default-features` drops the
# optional `onnx` feature for the same reason as the aarch64
# script (see briefs/BRIEF-bookworm-artifact.md): the prebuilt
# ONNX Runtime needs glibc 2.38 / GCC 13, bookworm ships 2.36.
#
# Everything runs in docker containers (debian:bookworm); no
# toolchain is installed on the host. Output:
#   artifacts/tinyweb-x86_64-debian-12
# On success the script prints the artifact path, `file`
# identification, the glibc ceiling, an ldd-style library check,
# and the sha256.
#
# Usage: scripts/build-bookworm-x86_64.sh [--help]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARTIFACT="$REPO_ROOT/artifacts/tinyweb-x86_64-debian-12"
TARGET="x86_64-unknown-linux-gnu"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    echo "Usage: scripts/build-bookworm-x86_64.sh"
    echo "Cross-build artifacts/tinyweb-x86_64-debian-12 in a debian:bookworm container."
    echo "Requires docker; installs nothing on the host."
    exit 0
fi
if [ $# -gt 0 ]; then
    echo "error: unknown argument: $1 (try --help)" >&2
    exit 1
fi

# --- Preflight: fail plainly before any build work ---------------
command -v docker >/dev/null 2>&1 || {
    echo "error: docker is required but was not found on PATH." >&2
    echo "This script builds only in containers and installs nothing on the host." >&2
    echo "Install Docker, make sure the daemon is running, then re-run." >&2
    exit 1
}
docker info >/dev/null 2>&1 || {
    echo "error: docker daemon is not reachable (docker info failed)." >&2
    echo "Start Docker and re-run; no build was attempted." >&2
    exit 1
}

HOST_ARCH="$(uname -m)"
# On an aarch64 host the build container must run natively (arm64);
# an emulated amd64 container cannot run rustc on this host class.
# On an x86_64 host the native platform already matches.
PLATFORM_ARGS=()
case "$HOST_ARCH" in
    aarch64|arm64) PLATFORM_ARGS=(--platform linux/arm64) ;;
esac

mkdir -p "$REPO_ROOT/artifacts"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"; docker rm -f bw-x86-build >/dev/null 2>&1 || true' EXIT

cat > "$WORK/build.sh" <<'EOF'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
echo "container arch: $(uname -m)"
apt-get update -qq && apt-get install -y -qq \
    curl build-essential pkg-config protobuf-compiler \
    libssl-dev git ca-certificates binutils file \
    gcc-x86-64-linux-gnu g++-x86-64-linux-gnu
command -v x86_64-linux-gnu-gcc >/dev/null 2>&1 || {
    echo "error: cross toolchain unavailable: x86_64-linux-gnu-gcc not found after apt install." >&2
    echo "The gcc-x86-64-linux-gnu package is required to cross-build x86_64-debian-12." >&2
    exit 1
}
command -v x86_64-linux-gnu-g++ >/dev/null 2>&1 || {
    echo "error: cross toolchain unavailable: x86_64-linux-gnu-g++ not found after apt install." >&2
    echo "The g++-x86-64-linux-gnu package is required to cross-build x86_64-debian-12." >&2
    exit 1
}
x86_64-linux-gnu-gcc --version | head -1
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --default-toolchain stable
export PATH="$HOME/.cargo/bin:$PATH"
rustc --version
cargo --version
rustup target add x86_64-unknown-linux-gnu
mkdir -p /work && cp -a /src/rust /work/rust && cp -a /src/src /work/src
cd /work/rust
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc
export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc
export CXX_x86_64_unknown_linux_gnu=x86_64-linux-gnu-g++
cargo build --release --no-default-features --target x86_64-unknown-linux-gnu
cp target/x86_64-unknown-linux-gnu/release/tinyweb /out/tinyweb-x86_64-debian-12
echo "--- artifact checks (in build container) ---"
file /out/tinyweb-x86_64-debian-12
echo "needed libraries:"
readelf -d /out/tinyweb-x86_64-debian-12 | grep NEEDED || true
echo "max required glibc:"
readelf -V /out/tinyweb-x86_64-debian-12 \
    | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1
EOF

echo "== cross-building tinyweb-x86_64-debian-12 in debian:bookworm (host: $HOST_ARCH) =="
# shellcheck disable=SC2086
docker run --name bw-x86-build "${PLATFORM_ARGS[@]}" \
    -v "$REPO_ROOT:/src:ro" -v "$WORK/build.sh:/build.sh:ro" \
    -v "$REPO_ROOT/artifacts:/out" \
    debian:bookworm bash /build.sh

[ -f "$ARTIFACT" ] || {
    echo "error: build finished but artifact was not produced: $ARTIFACT" >&2
    exit 1
}

echo "--- artifact checks (host) ---"
echo "artifact: $ARTIFACT"
if command -v file >/dev/null 2>&1; then
    file "$ARTIFACT"
else
    echo "warning: 'file' not found on host; skipping file check" >&2
fi
# Library check: prefer a real ldd where one can run. On an ARM
# host a native ldd cannot execute an x86_64 binary, so fall back
# to the ELF dynamic section, which shows the same NEEDED set.
if command -v x86_64-linux-gnu-ldd >/dev/null 2>&1; then
    echo "ldd (x86_64-linux-gnu-ldd):"
    x86_64-linux-gnu-ldd "$ARTIFACT" || true
elif [ "$HOST_ARCH" = "x86_64" ] && command -v ldd >/dev/null 2>&1; then
    echo "ldd:"
    ldd "$ARTIFACT" || true
else
    echo "ldd: unavailable for x86_64 binary on $HOST_ARCH host; showing NEEDED libraries via readelf:"
    if command -v readelf >/dev/null 2>&1; then
        readelf -d "$ARTIFACT" | grep NEEDED || true
    else
        echo "warning: readelf not found on host; NEEDED check skipped" >&2
    fi
fi
if command -v readelf >/dev/null 2>&1; then
    MAX_GLIBC="$(readelf -V "$ARTIFACT" 2>/dev/null | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1 || true)"
    echo "max required glibc: ${MAX_GLIBC:-unknown}"
else
    echo "warning: readelf not found on host; glibc ceiling check skipped" >&2
fi
if command -v sha256sum >/dev/null 2>&1; then
    echo "sha256:"
    sha256sum "$ARTIFACT"
elif command -v shasum >/dev/null 2>&1; then
    echo "sha256:"
    shasum -a 256 "$ARTIFACT"
else
    echo "warning: no sha256 tool on host; checksum skipped" >&2
fi
ls -lh "$ARTIFACT" 2>/dev/null || true
echo "done: $ARTIFACT"
