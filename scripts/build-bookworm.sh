#!/bin/bash
# Build the bookworm-class tinyweb artifact (aarch64-debian-12) WITH
# the ONNX MiniLM classifier.
#
# Why this script exists: the documented build
# (`cd rust && cargo build --release`) cannot link on Debian 12 —
# the `ort` crate's prebuilt ONNX Runtime (download-binaries) needs
# GCC 13 libstdc++ symbols (`_M_replace_cold`, `__cxa_call_terminate`)
# and glibc 2.38, while bookworm ships GCC 12 / glibc 2.36. The old
# workaround built with `--no-default-features` and shipped the
# wordlist classifier on bookworm. This script instead builds ONNX
# Runtime 1.20.1 from source with bookworm's own GCC 12, merges its
# static archives into one `libonnxruntime.a`, and points ort-sys at
# it via ORT_LIB_LOCATION (the crate's documented system-library
# path, which takes precedence over download-binaries). The result
# is a single self-contained binary whose scanner reports
# `classifier=onnx-minilm`, with no runtime .so to ship and no
# change to the installer's one-binary model. See
# docs/bookworm-artifact.md and briefs/BRIEF-onnxbookworm.md.
#
# Notes on the ONNX Runtime build, all forced by bookworm:
#  - ORT 1.20 needs CMake >= 3.26; bookworm ships 3.25, so CMake
#    3.28 is installed from PyPI inside the build container only.
#  - ORT pins an Eigen commit whose FetchContent zip hash no longer
#    matches what gitlab serves, and bookworm's libeigen3-dev (3.4.0)
#    is too old for ORT 1.20, so the pinned Eigen archive is
#    downloaded explicitly and passed as a preinstalled Eigen.
#  - ORT's CMake does not produce libre2 (its tokenizer contrib op
#    references RE2 symbols that ort-sys links unconditionally), so
#    RE2 and Abseil are built standalone from the exact sources ORT
#    fetched, and RE2 is folded into the merged archive.
#  - The merge extracts archives member-by-member (plain `ar x`
#    drops same-named members such as onnx's several defs.cc.o) and
#    re-archives every object under a unique name, so the linker
#    rescans one archive and resolves circular references.
#
# Everything runs in docker containers (debian:bookworm); no
# toolchain is installed on the host. Output:
#   artifacts/tinyweb-aarch64-debian-12
# The script then verifies the artifact in a fresh stock
# bookworm container: founder bootstrap, node start, GET /health
# must answer 200, and the log must report classifier=onnx-minilm.
#
# Usage: scripts/build-bookworm.sh [--skip-verify]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARTIFACT="$REPO_ROOT/artifacts/tinyweb-aarch64-debian-12"
VERIFY=1
[ "${1:-}" = "--skip-verify" ] && VERIFY=0

command -v docker >/dev/null || { echo "error: docker is required" >&2; exit 1; }

mkdir -p "$REPO_ROOT/artifacts"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"; docker rm -f bw-artifact-build bw-artifact-smoke >/dev/null 2>&1 || true' EXIT

cat > "$WORK/build.sh" <<'BUILDEOF'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq \
    curl build-essential pkg-config protobuf-compiler \
    libssl-dev git ca-certificates binutils file \
    python3 python3-pip wget unzip
# ORT 1.20 requires CMake >= 3.26; bookworm ships 3.25.
pip3 install --break-system-packages -q cmake==3.28.3
export PATH="$HOME/.local/bin:$PATH"
cmake --version | head -1

ORT_VERSION=1.20.1
EIGEN_COMMIT=e7248b26a1ed53fa030c5c459f7ea095dfd276ac

# Pinned Eigen (see header): download explicitly, do not let
# FetchContent fetch it (its recorded zip hash no longer matches).
curl -sL -o /tmp/eigen.zip \
  "https://gitlab.com/libeigen/eigen/-/archive/${EIGEN_COMMIT}/eigen-${EIGEN_COMMIT}.zip"
mkdir -p /tmp/eigen && unzip -q /tmp/eigen.zip -d /tmp/eigen-x \
  && cp -a /tmp/eigen-x/eigen-*/. /tmp/eigen/
test -f /tmp/eigen/Eigen/Core

git clone --depth 1 --branch "v${ORT_VERSION}" --recursive \
    --shallow-submodules https://github.com/microsoft/onnxruntime /tmp/ortsrc
cd /tmp/ortsrc
python3 tools/ci_build/build.py --build_dir /tmp/ortbuild \
    --config Release --skip_tests --parallel "$(nproc)" \
    --compile_no_warning_as_error --allow_running_as_root \
    --skip_submodule_sync --use_preinstalled_eigen \
    --eigen_path /tmp/eigen \
    --cmake_extra_defines onnxruntime_BUILD_UNIT_TESTS=OFF
ORT_LIBDIR=/tmp/ortbuild/Release
test -f "$ORT_LIBDIR/libonnxruntime_common.a"

# RE2 + Abseil standalone from ORT's fetched sources (see header).
DEPS="$ORT_LIBDIR/_deps"
cmake -S "$DEPS/abseil_cpp-src" -B /tmp/abslbuild \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DABSL_BUILD_TESTING=OFF -DCMAKE_INSTALL_PREFIX=/tmp/abslprefix \
    -DCMAKE_CXX_STANDARD=17 >/dev/null
cmake --build /tmp/abslbuild -j"$(nproc)" >/dev/null
cmake --install /tmp/abslbuild >/dev/null
cmake -S "$DEPS/re2-src" -B /tmp/re2build \
    -DCMAKE_BUILD_TYPE=Release -DRE2_BUILD_TESTING=OFF \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DCMAKE_PREFIX_PATH=/tmp/abslprefix -DCMAKE_CXX_STANDARD=17 >/dev/null
cmake --build /tmp/re2build -j"$(nproc)" >/dev/null
cp /tmp/re2build/libre2.a "$DEPS/re2-build/libre2.a"

# Merge every ORT static archive into one libonnxruntime.a.
# Member-aware extraction: `ar x` silently overwrites same-named
# members, so parse the ar format and keep every member.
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
for root, _, files in os.walk("/tmp/ortbuild/Release"):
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
mkdir -p /work && cp -a /src/rust /work/rust && cp -a /src/src /work/src
cd /work/rust
# System-library path: ort-sys links the merged archive above and
# never downloads the GCC 13 / glibc 2.38 prebuilt.
export ORT_LIB_LOCATION=/tmp/ort-merged
cargo build --release
cp target/release/tinyweb /out/tinyweb-aarch64-debian-12
file /out/tinyweb-aarch64-debian-12
ldd /out/tinyweb-aarch64-debian-12
echo "max required glibc:"
readelf -V /out/tinyweb-aarch64-debian-12 \
    | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1
echo "max required GLIBCXX:"
readelf -V /out/tinyweb-aarch64-debian-12 \
    | grep -oE 'GLIBCXX_[0-9.]+' | sort -Vu | tail -1
BUILDEOF

echo "== building tinyweb-aarch64-debian-12 (ONNX) in debian:bookworm =="
docker run --platform linux/arm64 --name bw-artifact-build \
    -v "$REPO_ROOT:/src:ro" -v "$WORK/build.sh:/build.sh:ro" \
    -v "$REPO_ROOT/artifacts:/out" \
    debian:bookworm bash /build.sh

if [ "$VERIFY" -eq 1 ]; then
    cat > "$WORK/smoke.sh" <<'EOF'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq curl ca-certificates
mkdir -p /tmp/node && cd /tmp/node
cp /bin-in/tinyweb-aarch64-debian-12 ./tinyweb && chmod +x ./tinyweb
echo "ldd:"; ldd ./tinyweb
echo "max required glibc:"
grep -a -oE 'GLIBC_[0-9.]+' ./tinyweb | sort -Vu | tail -1
./tinyweb bootstrap-founder --name "Bookworm Smoke Founder" >/dev/null
./tinyweb --api-port 18000 --gossip-port 19000 >node.log 2>&1 &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT
code=000
for _ in $(seq 1 30); do
    code=$(curl -sk -o /tmp/health.json -w '%{http_code}' \
        https://127.0.0.1:18000/health || true)
    [ "$code" = "200" ] && break
    sleep 1
done
echo "GET /health -> $code"
cat /tmp/health.json; echo
[ "$code" = "200" ] || { echo "SMOKE FAILED"; tail -20 node.log; exit 1; }
grep -q 'classifier=onnx-minilm' node.log \
    || { echo "SMOKE FAILED: scanner is not onnx-minilm"; grep classifier node.log || true; tail -20 node.log; exit 1; }
echo "scanner: classifier=onnx-minilm"
echo "SMOKE OK: bookworm artifact runs ONNX and answers /health 200"
EOF
    echo "== verifying artifact on stock debian:bookworm =="
    docker run --platform linux/arm64 --name bw-artifact-smoke \
        -v "$REPO_ROOT/artifacts:/bin-in:ro" \
        -v "$WORK/smoke.sh:/smoke.sh:ro" \
        debian:bookworm bash /smoke.sh
fi

echo "artifact: $ARTIFACT"
