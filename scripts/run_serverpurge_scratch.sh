#!/bin/bash
# Start two isolated scratch tinyweb boxes (separate netns, own STUN
# UDP port per netns) from THIS branch's debug build and run the
# serverpurge live proof: scripts/labproof_serverpurge.py main, then
# restart box B only and run restart-check. Does not touch the running
# dev/lab nodes (ports 8000/8001, STUN 3478 on the host netns) or any
# other worktree. Scratch ports: API 18031/18032, gossip 19031/19032.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/rust/target/debug/tinyweb"
NSA=twpurga
NSB=twpurgb
A_IP=10.99.42.2
B_IP=10.99.43.2
A_GW=10.99.42.1
B_GW=10.99.43.1
A_STATE=/tmp/serverpurge-a
B_STATE=/tmp/serverpurge-b
A_API=18031
B_API=18032
A_GOSSIP=19031
B_GOSSIP=19032
PURGE_A_BASE="https://${A_IP}:${A_API}"
PURGE_B_BASE="https://${B_IP}:${B_API}"

stop_ns_port() {
  local ns=$1 port=$2
  local pid
  pid=$(sudo ip netns exec "$ns" ss -tlnp 2>/dev/null | grep ":${port} " | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1 || true)
  if [[ -n "${pid:-}" ]]; then
    sudo ip netns exec "$ns" kill "$pid" 2>/dev/null || true
    sleep 2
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

echo "== build =="
(cd "$ROOT/rust" && PATH="$HOME/.cargo/bin:$PATH" cargo build -q) || exit 1

echo "== netns (fixture-only veth; STUN 3478 isolated per netns) =="
setup_veth "$NSA" "$A_IP" "$A_GW" veth-pga veth-pga0 "$B_GW" || exit 1
setup_veth "$NSB" "$B_IP" "$B_GW" veth-pgb veth-pgb0 "$A_GW" || exit 1

stop_ns_port "$NSA" "$A_API"
stop_ns_port "$NSB" "$B_API"
rm -rf "$A_STATE" "$B_STATE"
mkdir -p "$A_STATE" "$B_STATE"

python3 - <<'PY'
import os
from nacl.signing import SigningKey
for root in ("/tmp/serverpurge-a", "/tmp/serverpurge-b"):
    keys = os.path.join(root, "state", "keys")
    os.makedirs(keys, mode=0o700, exist_ok=True)
    path = os.path.join(keys, "node_private.key")
    sk = SigningKey.generate()
    with open(path, "wb") as f:
        f.write(bytes(sk) + bytes(sk.verify_key))
    os.chmod(path, 0o600)
PY

echo "== start scratch boxes =="
start_box "$NSA" "$A_STATE" "$A_API" "$A_GOSSIP" "$A_STATE/node.log"
start_box "$NSB" "$B_STATE" "$B_API" "$B_GOSSIP" "$B_STATE/node.log"
wait_health "$PURGE_A_BASE" "box A" || exit 1
wait_health "$PURGE_B_BASE" "box B" || exit 1

export PURGE_A_BASE PURGE_B_BASE PURGE_A_STATE="$A_STATE" PURGE_B_STATE="$B_STATE"
export PYTHONUNBUFFERED=1

echo "== serverpurge live proof (main) =="
python3 "$ROOT/scripts/labproof_serverpurge.py" main 2>&1 | tee /tmp/serverpurge-main.log
MAIN_RC=${PIPESTATUS[0]}

echo "== restart box B only (scratch) =="
stop_ns_port "$NSB" "$B_API"
sleep 2
start_box "$NSB" "$B_STATE" "$B_API" "$B_GOSSIP" "$B_STATE/node.log"
wait_health "$PURGE_B_BASE" "box B (restarted)" || exit 1

echo "== serverpurge live proof (restart-check) =="
python3 "$ROOT/scripts/labproof_serverpurge.py" restart-check 2>&1 | tee /tmp/serverpurge-restart.log
RESTART_RC=${PIPESTATUS[0]}

echo "== stop scratch boxes =="
stop_ns_port "$NSA" "$A_API"
stop_ns_port "$NSB" "$B_API"

echo "MAIN_RC=$MAIN_RC RESTART_RC=$RESTART_RC"
if [[ "$MAIN_RC" -eq 0 && "$RESTART_RC" -eq 0 ]]; then
  exit 0
fi
exit 1
