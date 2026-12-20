#!/bin/bash
# Build the bookworm-class tinyweb artifact (aarch64-debian-12).
#
# Why this script exists: the documented build
# (`cd rust && cargo build --release`) cannot link on Debian 12 —
# the `ort` prebuilt ONNX Runtime needs GCC 13 libstdc++ symbols
# and glibc 2.38, while bookworm ships GCC 12 / glibc 2.36.
# This script builds with `--no-default-features`, which drops
# the optional `onnx` feature (ort + tokenizers) and ships the
# scanner's Rust-native wordlist classifier instead — the same
# classifier the default build falls back to when ONNX cannot
# initialise. See docs/bookworm-artifact.md and
# briefs/BRIEF-bookworm-artifact.md.
#
# Everything runs in docker containers (debian:bookworm); no
# toolchain is installed on the host. Output:
#   artifacts/tinyweb-aarch64-debian-12
# The script then verifies the artifact in a fresh stock
# bookworm container: founder bootstrap, node start, and
# GET /health must answer 200.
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

cat > "$WORK/build.sh" <<'EOF'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq \
    curl build-essential pkg-config protobuf-compiler \
    libssl-dev git ca-certificates binutils file
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --default-toolchain stable
export PATH="$HOME/.cargo/bin:$PATH"
mkdir -p /work && cp -a /src/rust /work/rust && cp -a /src/src /work/src
cd /work/rust
cargo build --release --no-default-features
cp target/release/tinyweb /out/tinyweb-aarch64-debian-12
file /out/tinyweb-aarch64-debian-12
ldd /out/tinyweb-aarch64-debian-12
echo "max required glibc:"
readelf -V /out/tinyweb-aarch64-debian-12 \
    | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1
EOF

echo "== building tinyweb-aarch64-debian-12 in debian:bookworm =="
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
echo "SMOKE OK: bookworm artifact runs and answers /health 200"
EOF
    echo "== verifying artifact on stock debian:bookworm =="
    docker run --platform linux/arm64 --name bw-artifact-smoke \
        -v "$REPO_ROOT/artifacts:/bin-in:ro" \
        -v "$WORK/smoke.sh:/smoke.sh:ro" \
        debian:bookworm bash /smoke.sh
fi

echo "artifact: $ARTIFACT"
