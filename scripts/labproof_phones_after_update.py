#!/usr/bin/env python3
"""A box is updated under its family, then a phone is taken off.

Starts a box on an older program, has a family join it, stops it, starts the
new program on the same files, and asks as older and newer apps do. Then a
second, empty box on the new program is set up with its code. Starts and
stops only its own boxes, on 127.0.0.1.

  python3 scripts/labproof_phones_after_update.py <older tinyweb> <new tinyweb> <empty dir>
"""
import copy, hashlib, json, os, socket, struct, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h
from nacl.signing import SigningKey

OLD, NEW, ROOT = (os.path.abspath(a) for a in sys.argv[1:4])
PORT = 19341
BOX = f"https://127.0.0.1:{PORT}"
RESULTS = []
TAKEN = "This phone's access was taken away"
UPDATE = "Update Tinyweb on this phone to keep using it"

def check(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {'' if ok else detail}", flush=True)

def start(binary, name, **extra):
    home = f"{ROOT}/{name}"
    os.makedirs(home, exist_ok=True)
    env = dict(os.environ, TINYWEB_CLASSIFIER="off", TINYWEB_API_PORT=str(PORT), TINYWEB_GOSSIP_PORT="17341", **extra)
    box = subprocess.Popen([binary], cwd=home, env=env, stdout=open(f"{home}/node.log", "a"), stderr=subprocess.STDOUT)
    end = time.time() + 30
    while time.time() < end and box.poll() is None:
        if h.http("GET", BOX, "/health")[0] == 200: break
        time.sleep(0.3)
    return box

def stop(box):
    box.terminate()
    box.wait(20)

def ask(who, method, path, body=None, proof="none", dataset=""):
    """One request signed by the person; `proof` adds the phone's own signature."""
    data = json.dumps(body).encode() if body is not None else b""
    ts, nonce = str(int(time.time())), os.urandom(16)
    digest = hashlib.sha256(b"TWREQUEST\0" + method.encode() + path.encode() + ts.encode()
                            + who.member_pk + nonce + hashlib.sha256(data).digest()).digest()
    headers = {"X-User-Pubkey": who.member_pk.hex(), "X-Signature": who.member.sign(digest).signature.hex(),
               "X-Timestamp": ts, "X-Nonce": nonce.hex()}
    if proof != "none":
        said = hashlib.sha256(b"TWPHONE\0" + digest + who.device_pk + hashlib.sha256(dataset.encode()).digest()).digest()
        signature = who.device.sign(said).signature
        if proof == "wrong": signature = bytes(64)
        headers |= {"X-Device-Pubkey": who.device_pk.hex(), "X-Device-Signature": signature.hex()}
    status, answer = h.http(method, BOX, dataset + path, headers=headers, raw=data)
    try: return status, json.loads(answer or b"{}")
    except Exception: return status, {"raw": answer.decode(errors="replace")[:300]}

def works(who, proof="none"):
    return ask(who, "GET", "/events", proof=proof)

def revoke(founder, whose):
    now = int(time.time())
    digest = hashlib.sha256(b"TWDEVREVOKE\0" + whose.member_pk + whose.device_pk + struct.pack("<Q", now)
                            + hashlib.sha256(b"lost").digest()).digest()
    return h.jhttp("POST", BOX, "/devices/revoke", {
        "member_pubkey": whose.member_pk.hex(), "device_pubkey": whose.device_pk.hex(), "reason": "lost",
        "founder_member_pubkey": founder.member_pk.hex(), "founder_device_pubkey": founder.device_pk.hex(),
        "timestamp": now, "signature": founder.device.sign(digest).signature.hex()})

def second_phone(who, label):
    other = copy.copy(who)
    other.device = SigningKey(h.seed("labproof device " + label))
    other.device_pk = bytes(other.device.verify_key)
    return other

def refused(answer, text):
    return answer[0] == 401 and text in json.dumps(answer[1])

def run():
    dad, kid = h.Ident("update-dad"), h.Ident("update-kid")
    kid2, dad2 = second_phone(kid, "update-kid-2"), second_phone(dad, "update-dad-2")
    box = start(OLD, "home")
    try:
        check("the older box is set up", h.setup_founder(BOX, "", dad, "Dad")[0] == 200)
        for phone, name in ((kid, "Kid"), (kid2, "Kid"), (dad2, "Dad")):
            s, v = h.enroll(BOX, "", phone, name, dad)
            check(f"{name}'s phone joins", s == 200, f"{s} {v}")
        check("a new app works with the older box", works(dad, "right")[0] == 200, works(dad, "right"))
        s, v = h.create_event(BOX, "", dad, "Before the update", "before")
        check("something is on the calendar", s in (200, 202), f"{s} {v}")
    finally:
        stop(box)

    box = start(NEW, "home")
    try:
        check("the family is there after the update", "Before the update" in h.list_event_titles(BOX, "", kid)[1])
        check("no older app is locked out", [works(p)[0] for p in (dad, dad2, kid, kid2)] == [200] * 4)
        check("a new app works", works(dad, "right")[0] == 200)
        check("a wrong phone signature is refused", works(dad, "wrong")[0] == 401)
        s, v = h.jhttp("GET", BOX, "/setup/status")
        check("a family's box asks for no setup code", not v.get("needs_setup_code"), v)
        check("strangers are not told how many live here", v.get("member_count") == 1, v)
        for path in ("/health", "/node/info", "/setup/status"):
            check(f"{path} does not name the founder", dad.member_pk.hex() not in h.http("GET", BOX, path)[1].decode())

        s, v = revoke(dad, kid)
        check("Dad takes the kid's lost phone off", s == 200 and v.get("status") == "revoked", f"{s} {v}")
        check("the lost phone is told so", refused(works(kid, "right"), TAKEN), works(kid, "right"))
        check("it gets nowhere by leaving its name out", refused(works(kid), UPDATE), works(kid))
        check("the kid's other phone goes on with the new app", works(kid2, "right")[0] == 200, works(kid2, "right"))
        s, v = revoke(dad, dad2)
        check("Dad takes his own old phone off", s == 200, f"{s} {v}")
        check("and it is out", refused(works(dad2, "right"), TAKEN), works(dad2, "right"))
        s, v = revoke(dad, dad)
        check("not the phone in his hand", s == 403 and v.get("code") == "phone_in_hand", f"{s} {v}")

        import ssl
        raw = ssl._create_unverified_context().wrap_socket(socket.create_connection(("127.0.0.1", PORT), 10))
        raw.sendall(b"PUT /blobs/" + b"ab" * 32 + b" HTTP/1.1\r\nHost: x\r\nContent-Length: 400000000\r\n\r\n")
        raw.settimeout(10)
        first = raw.recv(200)
        check("a stranger's huge upload is refused before it is sent", b" 40" in first[:14] or b" 41" in first[:14], first)
        raw.close()
        check("and the box still answers", works(dad, "right")[0] == 200)
    finally:
        stop(box)

    back = start(OLD, "home")
    check("the older program will not open the updated files", back.poll() is not None)
    if back.poll() is None: stop(back)

    box = start(NEW, "fresh", TINYWEB_SETUP_CODE="on")
    try:
        first = h.Ident("fresh-founder")
        s, v = h.jhttp("GET", BOX, "/setup/status")
        check("an empty box asks for its code", v.get("needs_setup_code") is True, v)
        s, v = h.setup_founder(BOX, "", first, "Someone")
        check("nobody can own it without the code", s == 403 and v.get("code") == "setup_code_needed", f"{s} {v}")
        path = f"{ROOT}/fresh/state/setup-code"
        check("only the box's owner can read the code", os.stat(path).st_mode & 0o77 == 0)
        code = open(path).read().strip()
        jhttp = h.jhttp
        h.jhttp = lambda m, b, p, body=None, headers=None: jhttp(m, b, p, dict(body, setup_code=code), headers)
        s, v = h.setup_founder(BOX, "", first, "Someone")
        h.jhttp = jhttp
        check("the one with the code owns it", s == 200, f"{s} {v}")
        check("and the code is gone", not os.path.exists(path))
    finally:
        stop(box)

run()
print(f"PHONES AFTER UPDATE LIVE: {sum(RESULTS)}/{len(RESULTS)} passed")
sys.exit(0 if all(RESULTS) else 1)
