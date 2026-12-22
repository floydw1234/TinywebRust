#!/bin/bash
# Build the bookworm-class tinyweb artifact (x86_64-debian-12) WITH
# the ONNX MiniLM classifier, cross-compiled from the host.
#
# Why this script exists: `scripts/build-bookworm.sh` builds the
# aarch64 artifact natively, but on an ARM host it cannot produce
# an x86_64 artifact — it hardcodes the aarch64 name, passes no
# `--platform`, and `rustc` segfaults under QEMU user emulation
# (proof: ~/worker-logs/bookworm-x86-proof-report.md, Dec 15 2026).
# This script cross-compiles instead: a native `debian:bookworm`
# container with `gcc-x86-64-linux-gnu` cross-builds ONNX Runtime
# 1.20.1 from source (direct CMake with a cross toolchain file and
# the host protoc, since ORT's build.py has no cross mode), merges
# its static archives into one `libonnxruntime.a` (see
# scripts/build-bookworm.sh for why Eigen, RE2 and the merge are
# handled explicitly), and then cross-builds tinyweb with
# ORT_LIB_LOCATION pointing ort-sys at that archive. The prebuilt
# ONNX Runtime (glibc 2.38 / GCC 13) is never used, so the artifact
# runs on stock Debian 12 (glibc 2.36) and its scanner reports
# `classifier=onnx-minilm`. On an x86_64 host the same path runs
# with the native container and the same x86_64 compilers.
#
# Everything runs in docker containers (debian:bookworm); no
# toolchain is installed on the host. Output:
#   artifacts/tinyweb-x86_64-debian-12
# On success the script prints the artifact path, `file`
# identification, the glibc ceiling, an ldd-style library check,
# and the sha256. Note: on an aarch64 host the x86_64 artifact is
# build- and ceiling-verified here but cannot be executed without
# an x86_64 host or emulator; run it on x86_64 hardware to prove
# startup there.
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

cat > "$WORK/build.sh" <<'BUILDEOF'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
echo "container arch: $(uname -m)"
apt-get update -qq && apt-get install -y -qq \
    curl build-essential pkg-config protobuf-compiler \
    libssl-dev git ca-certificates binutils file \
    gcc-x86-64-linux-gnu g++-x86-64-linux-gnu \
    binutils-x86-64-linux-gnu python3 python3-pip wget unzip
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
# ORT 1.20 requires CMake >= 3.26; bookworm ships 3.25.
pip3 install --break-system-packages -q cmake==3.28.3
export PATH="$HOME/.local/bin:$PATH"

ORT_VERSION=1.20.1
EIGEN_COMMIT=e7248b26a1ed53fa030c5c459f7ea095dfd276ac
curl -sL -o /tmp/eigen.zip \
  "https://gitlab.com/libeigen/eigen/-/archive/${EIGEN_COMMIT}/eigen-${EIGEN_COMMIT}.zip"
mkdir -p /tmp/eigen && unzip -q /tmp/eigen.zip -d /tmp/eigen-x \
  && cp -a /tmp/eigen-x/eigen-*/. /tmp/eigen/
test -f /tmp/eigen/Eigen/Core

cat > /tmp/toolchain-x86.cmake <<'EOF'
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_C_COMPILER x86_64-linux-gnu-gcc)
set(CMAKE_CXX_COMPILER x86_64-linux-gnu-g++)
set(CMAKE_FIND_ROOT_PATH /usr/x86_64-linux-gnu)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
EOF

git clone --depth 1 --branch "v${ORT_VERSION}" --recursive \
    --shallow-submodules https://github.com/microsoft/onnxruntime /tmp/ortsrc
cmake -S /tmp/ortsrc/cmake -B /tmp/ortbuild \
    -DCMAKE_TOOLCHAIN_FILE=/tmp/toolchain-x86.cmake \
    -DCMAKE_BUILD_TYPE=Release -Donnxruntime_BUILD_SHARED_LIB=OFF \
    -Donnxruntime_BUILD_UNIT_TESTS=OFF -Donnxruntime_ENABLE_PYTHON=OFF \
    -Donnxruntime_USE_PREINSTALLED_EIGEN=ON -Deigen_SOURCE_PATH=/tmp/eigen \
    -DONNX_CUSTOM_PROTOC_EXECUTABLE=/usr/bin/protoc
cmake --build /tmp/ortbuild -j"$(nproc)"
ORT_LIBDIR=/tmp/ortbuild
test -f "$ORT_LIBDIR/libonnxruntime_common.a"

DEPS="$ORT_LIBDIR/_deps"
cmake -S "$DEPS/abseil_cpp-src" -B /tmp/abslbuild \
    -DCMAKE_TOOLCHAIN_FILE=/tmp/toolchain-x86.cmake \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DABSL_BUILD_TESTING=OFF -DCMAKE_INSTALL_PREFIX=/tmp/abslprefix \
    -DCMAKE_CXX_STANDARD=17 >/dev/null
cmake --build /tmp/abslbuild -j"$(nproc)" >/dev/null
cmake --install /tmp/abslbuild >/dev/null
cmake -S "$DEPS/re2-src" -B /tmp/re2build \
    -DCMAKE_TOOLCHAIN_FILE=/tmp/toolchain-x86.cmake \
    -DCMAKE_BUILD_TYPE=Release -DRE2_BUILD_TESTING=OFF \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DCMAKE_PREFIX_PATH=/tmp/abslprefix -DCMAKE_CXX_STANDARD=17 >/dev/null
cmake --build /tmp/re2build -j"$(nproc)" >/dev/null
cp /tmp/re2build/libre2.a "$DEPS/re2-build/libre2.a"

mkdir -p /tmp/ort-merged
python3 - <<'PYEOF'
import os, subprocess, shutil
def members(path):
    data = open(path, "rb").read()
    assert data[:8] == b"!<arch>\n", path
    off, out, longnames = 8, [], b""
    while off < len(data):
        hdr = data[off:off+60]
        if len(hdr) < 60:
            break
        name = hdr[0:16].decode("ascii", errors="replace")
        size = int(hdr[48:58].decode().strip() or 0)
        body = data[off+60:off+60+size]
        if name.strip() == "//":
            longnames = body
        elif name.strip() != "/":
            if name.startswith("/") and name[1:].strip().isdigit():
                idx = int(name[1:].strip())
                end = longnames.find(b"\n", idx)
                real = longnames[idx:end].rstrip(b"/").decode(errors="replace")
            else:
                real = name.strip().rstrip("/")
            out.append((real, body))
        off += 60 + size + (size & 1)
    return out
srcs = []
for root, _, files in os.walk("/tmp/ortbuild"):
    for f in files:
        if f.endswith(".a"):
            srcs.append(os.path.join(root, f))
flat = "/tmp/ort-flat"
shutil.rmtree(flat, ignore_errors=True)
os.makedirs(flat)
objs = []
for i, s in enumerate(sorted(srcs)):
    for j, (name, body) in enumerate(members(s)):
        if body[:4] != b"\x7fELF":
            continue
        dst = os.path.join(flat, f"{i}_{j}_{os.path.basename(name)}")
        open(dst, "wb").write(body)
        objs.append(dst)
print(f"merging {len(objs)} objects from {len(srcs)} archives")
out = "/tmp/ort-merged/libonnxruntime.a"
for k in range(0, len(objs), 400):
    subprocess.run(["ar", "rcs", out] + objs[k:k+400], check=True)
print("merged libonnxruntime.a:", os.path.getsize(out))
PYEOF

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
export ORT_LIB_LOCATION=/tmp/ort-merged
cargo build --release --target x86_64-unknown-linux-gnu
cp target/x86_64-unknown-linux-gnu/release/tinyweb /out/tinyweb-x86_64-debian-12
echo "--- artifact checks (in build container) ---"
file /out/tinyweb-x86_64-debian-12
echo "needed libraries:"
x86_64-linux-gnu-readelf -d /out/tinyweb-x86_64-debian-12 | grep NEEDED || true
echo "max required glibc:"
x86_64-linux-gnu-readelf -V /out/tinyweb-x86_64-debian-12 \
    | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1
echo "max required GLIBCXX:"
x86_64-linux-gnu-readelf -V /out/tinyweb-x86_64-debian-12 \
    | grep -oE 'GLIBCXX_[0-9.]+' | sort -Vu | tail -1
BUILDEOF

echo "== cross-building tinyweb-x86_64-debian-12 (ONNX) in debian:bookworm (host: $HOST_ARCH) =="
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
