#!/bin/bash
# Start two isolated scratch tinyweb boxes (separate netns, own STUN
# UDP port) and run scripts/labproof_hoodpresence.py (no enrollment
# in a neighborhood on either box; it replaced the replicated-founder
# presence-mint check). Pattern: scripts/run_founding_scratch.sh.
# Does not touch standing scratch pairs (twfounda/b, twpurga/b,
# twhoodpuba/b) or prod. Fresh fixtures: API 18131/18132 (founding
# 18021/18022, purge 18031/18032 untouched); gossip 19021/19022
# isolated per netns. Accepting the invite pairs the boxes.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/rust/target/debug/tinyweb"
NSA=twhoodpa
NSB=twhoodpb
A_IP=10.99.50.2
B_IP=10.99.51.2
A_GW=10.99.50.1
B_GW=10.99.51.1
A_STATE=/tmp/hoodpresence-a
B_STATE=/tmp/hoodpresence-b
A_API=18131
B_API=18132
A_GOSSIP=19021
B_GOSSIP=19022
FOUND_A_BASE="https://${A_IP}:${A_API}"
FOUND_B_BASE="https://${B_IP}:${B_API}"

stop_ns_port() {
  local ns=$1 port=$2
  local pid
  pid=$(sudo ip netns exec "$ns" ss -tlnp 2>/dev/null | grep ":${port} " | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1 || true)
  if [[ -n "${pid:-}" ]]; then
    sudo ip netns exec "$ns" kill "$pid" 2>/dev/null || true
    sleep 1
  fi
}

ensure_ns() {
  local ns=$1
  if ! sudo ip netns list | grep -qw "$ns"; then
    sudo ip netns add "$ns"
  fi
}

setup_veth() {
  local ns=$1 ns_ip=$2 gw_ip=$3 host_if=$4 ns_if=$5 peer_gw=$6
  ensure_ns "$ns"
  if ! ip link show "$host_if" &>/dev/null; then
    sudo ip link add "$host_if" type veth peer name "$ns_if"
    sudo ip link set "$ns_if" netns "$ns"
    sudo ip addr add "${gw_ip}/24" dev "$host_if"
    sudo ip link set "$host_if" up
    sudo ip netns exec "$ns" ip addr add "${ns_ip}/24" dev "$ns_if"
    sudo ip netns exec "$ns" ip link set "$ns_if" up
    sudo ip netns exec "$ns" ip link set lo up
    sudo ip netns exec "$ns" ip route add default via "$gw_ip"
    sudo ip netns exec "$ns" ip route add "${peer_gw%.*}.0/24" via "$gw_ip"
  fi
}

echo "== build =="
(cd "$ROOT/rust" && cargo build -q)

echo "== netns (fresh twhoodpa/twhoodpb; STUN 3478 isolated per netns) =="
setup_veth "$NSA" "$A_IP" "$A_GW" veth-hpla veth-hpla0 "$B_GW"
setup_veth "$NSB" "$B_IP" "$B_GW" veth-hplb veth-hplb0 "$A_GW"

stop_ns_port "$NSA" "$A_API"
stop_ns_port "$NSB" "$B_API"
rm -rf "$A_STATE" "$B_STATE"
mkdir -p "$A_STATE" "$B_STATE"

A_STATE="$A_STATE" B_STATE="$B_STATE" python3 - <<'PY'
import os
from nacl.signing import SigningKey

for root in (os.environ["A_STATE"], os.environ["B_STATE"]):
    keys = os.path.join(root, "state", "keys")
    os.makedirs(keys, mode=0o700, exist_ok=True)
    path = os.path.join(keys, "node_private.key")
    sk = SigningKey.generate()
    with open(path, "wb") as f:
        f.write(bytes(sk) + bytes(sk.verify_key))
    os.chmod(path, 0o600)
PY

start_box() {
  local ns=$1 state=$2 api=$3 gossip=$4 log=$5
  sudo ip netns exec "$ns" setsid runuser -u william -- env \
    TINYWEB_DATASETS=hood \
    TINYWEB_NEIGHBORHOOD_DATASETS=hood \
    TINYWEB_FULL_DATASETS=hood \
    TINYWEB_CLASSIFIER=off \
    TINYWEB_SETUP_CODE=off \
    TINYWEB_SYNC_INTERVAL_SECONDS=5 \
    TINYWEB_API_PORT="$api" \
    TINYWEB_GOSSIP_PORT="$gossip" \
    sh -c "cd '$state' && exec '$BIN'" </dev/null >>"$log" 2>&1 &
}

echo "== start scratch boxes (A $FOUND_A_BASE, B $FOUND_B_BASE) =="
start_box "$NSA" "$A_STATE" "$A_API" "$A_GOSSIP" "$A_STATE/node.log"
start_box "$NSB" "$B_STATE" "$B_API" "$B_GOSSIP" "$B_STATE/node.log"

wait_health() {
  local base=$1 label=$2
  local deadline=$((SECONDS + 90))
  while (( SECONDS < deadline )); do
    if curl -skf "$base/health" >/dev/null 2>&1; then
      echo "  $label up: $base"
      return 0
    fi
    sleep 1
  done
  echo "FAIL: $label did not become healthy ($base)" >&2
  tail -30 "$A_STATE/node.log" "$B_STATE/node.log" 2>/dev/null || true
  return 1
}

wait_health "$FOUND_A_BASE" "box A"
wait_health "$FOUND_B_BASE" "box B"

echo "== hoodpresence live check =="
export FOUND_A_BASE FOUND_B_BASE FOUND_A_STATE="$A_STATE" FOUND_B_STATE="$B_STATE"
export PYTHONUNBUFFERED=1
set +e
PROOF_OUT=$(mktemp)
python3 "$ROOT/scripts/labproof_hoodpresence.py" 2>&1 | tee "$PROOF_OUT"
RC=${PIPESTATUS[0]}
set -e
echo "live-check output saved to $PROOF_OUT"

echo "== scratch boxes still listening in $NSA / $NSB (stop via ss+kill in those netns) =="
exit "$RC"
