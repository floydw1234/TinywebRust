#!/usr/bin/env python3
"""Six people in the family block world at once, in real browsers.

Block Builder (Will, Dec 27 2026): everyone in the family shares one
world, fully multiplayer, on a fixed size map, built on dev.

Starts one scratch box of its own (127.0.0.1:19381, serving the built
webui/dist with a developer key set, as the real boxes do) and stops only
that box. Founds a family of six (a parent and five kids, as phones do),
then drives Chromium (scripts/labproof_world.mjs): six browsers, one of them
iPhone-sized with touch, each signed in by a different member's phone, all
in the same world. They see each other move, build and break; a browser
that is not signed in is refused; the box is restarted, then killed
outright, and the world is still there each time while the pages join
again on their own. The box's memory, processor time and the socket data
are measured while all six walk and build.

  python3 scripts/labproof_world.py <tinyweb binary> <webui dist> <empty dir> [seconds of play]
"""
import hashlib, json, os, signal, socket, ssl, struct, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h

BIN, DIST, ROOT = (os.path.abspath(a) for a in sys.argv[1:4])
PLAY = int(sys.argv[4]) if len(sys.argv) > 4 else 60
PORT = 19381
BASE = f"https://127.0.0.1:{PORT}"
NAMES = ["Ann", "Ben", "Cal", "Dee", "Eve", "Fay"]
PEOPLE = [h.Ident(f"world-{n.lower()}") for n in NAMES]
RESULTS = []
BOX = {"proc": None}


def check(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)


def start():
    home = f"{ROOT}/box"
    os.makedirs(home, exist_ok=True)
    env = dict(os.environ, TINYWEB_DEV_KEY="world-proof-" + os.urandom(8).hex())
    env.update(TINYWEB_CLASSIFIER="off", TINYWEB_SETUP_CODE="off", TINYWEB_API_PORT=str(PORT), TINYWEB_GOSSIP_PORT=str(PORT + 1), TINYWEB_BENCH_DIR=DIST)
    BOX["proc"] = subprocess.Popen([BIN], cwd=home, env=env, stdout=open(f"{home}/node.log", "a"), stderr=subprocess.STDOUT)
    return until(lambda: h.jhttp("GET", BASE, "/health")[0] == 200, 30)


def until(what, seconds, step=0.2):
    began = time.time()
    while time.time() - began < seconds:
        try:
            if what():
                return True
        except Exception:
            pass
        time.sleep(step)
    return False


def approve(begin, who):
    issued = h.now()
    expires = issued + 30 * 24 * 60 * 60
    browser = bytes.fromhex(begin["browser_pubkey"])
    label, scope = begin["label"], "household"
    digest = hashlib.sha256(b"TWWEBPASS\0" + who.member_pk + browser + struct.pack("<Q", issued)
                            + struct.pack("<Q", expires) + hashlib.sha256(scope.encode()).digest()
                            + hashlib.sha256(label.encode()).digest()).digest()
    body = {"request_id": begin["request_id"], "browser_pubkey": begin["browser_pubkey"], "scope": scope,
            "label": label, "issued_at": issued, "expires_at": expires,
            "signature": who.member.sign(digest).signature.hex()}
    return h.req(who, "POST", BASE, "/web/signin/approve", body)


def proc_stats():
    """The box's resident memory (KiB) and processor time so far (seconds)."""
    pid = BOX["proc"].pid
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    ticks = os.sysconf("SC_CLK_TCK")
    cpu = (int(fields[11]) + int(fields[12])) / ticks
    rss = 0
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
    threads = len(os.listdir(f"/proc/{pid}/task"))
    return {"rss_kib": rss, "cpu_s": cpu, "threads": threads, "at": time.time()}


def raw_socket_refused(ticket):
    """Opens the world's socket by hand with a ticket; returns the status line."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", PORT), timeout=5) as raw:
        with ctx.wrap_socket(raw) as s:
            s.sendall((f"GET /api/world/ws?ticket={ticket} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
                       "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
            return s.recv(200).decode(errors="replace").split("\r\n")[0]


def restart(how):
    proc = BOX["proc"]
    proc.send_signal(signal.SIGKILL if how == "kill" else signal.SIGTERM)
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    return start()


def main():
    try:
        check("box up", start())
        s, _ = h.setup_founder(BASE, "", PEOPLE[0], NAMES[0])
        check("family founded by Ann's phone", s == 200, f"-> {s}")
        for ident, name in zip(PEOPLE[1:], NAMES[1:]):
            s, v = h.enroll(BASE, "", ident, name, PEOPLE[0], role="user")
            check(f"{name}'s phone joins", s == 200, f"-> {s} {v}")
        # Not signed in at all: no ticket, and a made-up ticket opens nothing.
        s, _ = h.jhttp("POST", BASE, "/api/world/ticket", {})
        check("no ticket without signing in", s == 401, f"-> {s}")
        line = raw_socket_refused("00" * 16)
        check("a made-up ticket does not open the world", " 401 " in line + " ", line)
        s, t = h.req(PEOPLE[1], "POST", BASE, "/world/ticket", {})
        check("Ben's phone gets a ticket", s == 200 and len(t.get("ticket", "")) == 32, f"-> {s} {t}")
        if s == 200:
            line = raw_socket_refused(t["ticket"])
            check("a real ticket opens the world's socket", "101" in line, line)
            line = raw_socket_refused(t["ticket"])
            check("and only once", " 401 " in line + " ", line)
        driver = subprocess.Popen(
            ["node", os.path.join(os.path.dirname(os.path.abspath(__file__)), "labproof_world.mjs")],
            env=dict(os.environ, PAGE=f"{BASE}/?worldprobe#world", NAMES=",".join(NAMES), PLAY=str(PLAY), SHOTS=f"{ROOT}/shots"),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        begins = 0
        for line in driver.stdout:
            line = line.rstrip("\n")
            if line.startswith("BEGIN "):
                begin = json.loads(line[6:])
                if begins < len(PEOPLE):
                    s, v = approve(begin, PEOPLE[begins])
                    check(f"{NAMES[begins]}'s phone lets a browser in", s == 200, f"-> {s} {v}")
                begins += 1
            elif line.startswith("ASK "):
                cmd = line[4:].split()
                if cmd[0] == "STATS":
                    reply = proc_stats()
                elif cmd[0] == "RESTART":
                    reply = {"up": restart(cmd[1])}
                elif cmd[0] == "TICKET":
                    # What the iPhone app does: its member signs POST /world/ticket.
                    try:
                        s, t = h.req(PEOPLE[int(cmd[1])], "POST", BASE, "/world/ticket", {})
                        reply = t if s == 200 else {"status": s, "error": str(t)}
                    except Exception as e:  # the box is restarting
                        reply = {"status": 0, "error": f"box not answering: {type(e).__name__}"}
                elif cmd[0] == "HASGAME":
                    who = PEOPLE[int(cmd[1])]
                    s1, info = h.req(who, "GET", BASE, "/world", None)
                    s2, _ = h.req(who, "GET", BASE, "/world/ticket", None)
                    reply = {"info": s1, "game": (info or {}).get("game") if isinstance(info, dict) else None, "ticket_get": s2}
                elif cmd[0] == "WORLDFILE":
                    path = f"{ROOT}/box/state/world/world.bin"
                    reply = {"bytes": os.path.getsize(path) if os.path.exists(path) else -1}
                else:
                    reply = {}
                driver.stdin.write(json.dumps(reply) + "\n")
                driver.stdin.flush()
            elif line.startswith("PAGE "):
                name, _, detail = line[5:].partition("\t")
                ok, _, words = detail.partition(" ")
                check(f"page: {name}", ok == "ok", words)
            else:
                print("   ", line, flush=True)
        driver.wait()
        check("the browsers ran to the end", driver.returncode == 0, f"exit {driver.returncode}")
    finally:
        if BOX["proc"]:
            BOX["proc"].terminate()
            BOX["proc"].wait()
    passed = sum(RESULTS)
    print(f"\n{passed}/{len(RESULTS)} passed", flush=True)
    sys.exit(0 if passed == len(RESULTS) else 1)


main()
