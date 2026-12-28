#!/usr/bin/env python3
"""Two real boxes: what one family posts in a neighborhood reaches the other at once.

Will, Dec 25 2026: "build the system that updates immediately when something
happens". Starts two scratch boxes of its own (127.0.0.1 and 127.0.0.2) and
stops only those. The sync timer is left at five minutes, so anything that
arrives within seconds came from the box telling the other one.

Also proves that a group key share that came by sync can be fetched by its
recipient's phone on the other box (GET /content/recent), "no handler" log
line or not.

  python3 scripts/labproof_neighborhood_news.py <tinyweb binary> <empty dir>
"""
import hashlib, os, struct, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h
import labproof_founding as f
import labproof_hood as hp

BIN, ROOT = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
A, B = "https://127.0.0.1:19351", "https://127.0.0.2:19352"
INTERVAL = 300
FAST = 3.0  # seconds a post may take to show on the other box
FA, FB = f.FA, f.FB
RESULTS = []
MAPLE = os.urandom(32)

def check(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {'' if ok else detail}", flush=True)

def start(name, api, gossip):
    home = f"{ROOT}/{name}"
    os.makedirs(home, exist_ok=True)
    env = dict(os.environ, TINYWEB_CLASSIFIER="off", TINYWEB_SETUP_CODE="off", TINYWEB_API_PORT=str(api),
               TINYWEB_GOSSIP_PORT=str(gossip), TINYWEB_SYNC_INTERVAL_SECONDS=str(INTERVAL))
    return subprocess.Popen([BIN], cwd=home, env=env, stdout=open(f"{home}/node.log", "a"),
                            stderr=subprocess.STDOUT)

def stop(box):
    box.terminate()
    try: box.wait(15)
    except subprocess.TimeoutExpired: box.kill()

def until(what, seconds, step=0.1):
    """Seconds it took, or None."""
    began = time.time()
    while time.time() - began < seconds:
        if what(): return time.time() - began
        time.sleep(step)
    return None

def titles(base, dataset, who):
    return h.list_event_titles(base, f"/d/{dataset}", who)[1]

def post(base, dataset, who, title):
    began = time.time()
    s, v = h.create_event(base, f"/d/{dataset}", who, title, title)
    return s, time.time() - began

def arrives(title, base, dataset, who, seconds=FAST):
    return until(lambda: title in titles(base, dataset, who), seconds)

def share_envelope(sender, recipient, session_id):
    """A group key share from sender's phone to recipient's, signed as phones sign it."""
    ts = h.now()
    group_id = b"\x6b" * 16
    wrap_key = os.urandom(48)
    wrapped_hash = hashlib.sha256(wrap_key).digest()
    digest = hashlib.sha256(b"TWGROUPSHARE\0" + group_id + session_id + sender.member_pk + sender.device_pk
                            + recipient.member_pk + recipient.device_pk + struct.pack("<Q", ts)
                            + wrapped_hash).digest()
    share = h.proto([(1, "b", group_id), (2, "b", session_id), (3, "b", sender.member_pk),
                     (4, "b", sender.device_pk), (5, "b", recipient.member_pk), (6, "b", recipient.device_pk),
                     (7, "v", ts), (8, "b", wrapped_hash), (9, "b", sender.device.sign(digest).signature)])
    rd = recipient.device_pk
    header = h.proto([(1, "v", 1), (2, "v", 25), (3, "v", 1), (4, "v", ts), (5, "b", sender.device_pk),
                      (6, "b", rd), (7, "b", group_id)])
    ed = hashlib.sha256(b"TWENVELOPE\0" + struct.pack("<I", 1) + struct.pack("<I", 25)
                        + struct.pack("<I", 1) + struct.pack("<Q", ts) + sender.device_pk
                        + struct.pack("<I", 1) + rd + struct.pack("<I", len(group_id))
                        + group_id + hashlib.sha256(share).digest()).digest()
    wrap = h.proto([(1, "b", rd), (2, "b", b"\x00" * 24), (3, "b", wrap_key)])
    return h.proto([(1, "b", header), (2, "b", b"\x00" * 24), (3, "b", sender.device_pk),
                    (4, "b", share), (5, "b", wrap), (6, "b", sender.device.sign(ed).signature)])

def shares_for(base, dataset, who):
    s, v = h.req(who, "GET", base, f"/d/{dataset}/content/recent",
                 query=f"for={who.device_pk.hex()}&content_type=25")
    return s, [e["envelope"] for e in v.get("envelopes", [])] if s == 200 else v

def join():
    """A founds Maple; B is invited, approved and accepts, as the phones do."""
    family_b = hp.family_id(B, "", FB)
    s, v, _ = hp.create_neighborhood(A, FA, "Maple", MAPLE)
    check("Maple founded on A", s == 200, f"{s} {v}")
    dataset = v.get("neighborhood_dataset")
    s, v, body = hp.invite(A, FA, "Maple", MAPLE, dataset, B, [(FA.member_pk, "Founding Household")])
    ok = s == 200 and v.get("delivered") is True and v.get("invited_family_id") == family_b.hex()
    s2, v2 = hp.admit_from_reply(A, f"/d/{dataset}", FA, MAPLE, v)
    check("B invited and approved", ok and s2 == 200, f"{s} {v} {s2} {v2}")
    row = {"invite_id": body["invite_id"], "neighborhood_founder_pubkey": FA.member_pk.hex(),
           "neighborhood_id": MAPLE.hex()}
    s, v = hp.accept(B, "", FB, row)
    check("B accepted", s == 200 and v.get("synced") is True, f"{s} {v}")
    return dataset, v.get("neighborhood_dataset")

def run(boxes):
    ready = until(lambda: all(h.http("GET", x, "/health")[0] == 200 for x in (A, B)), 40, 0.5)
    check("both boxes up", ready is not None)
    if ready is None: return
    h.setup_founder(A, "", FA, "Founder A"); h.setup_founder(B, "", FB, "Founder B")
    h.req(FB, "POST", B, "/household/config", {"household_name": "Household B"})
    a_maple, b_maple = join()

    # Each way, with the timer at five minutes.
    s, took = post(A, a_maple, FA, "from A")
    t = arrives("from A", B, b_maple, FB)
    check("A's post shows on B within seconds", s in (200, 202) and t is not None, f"{s} {t}")
    print(f"      A -> B in {t:.2f}s" if t is not None else "      A -> B: not within the time", flush=True)
    s, took = post(B, b_maple, FB, "from B")
    t = arrives("from B", A, a_maple, FA)
    check("B's post shows on A within seconds", s in (200, 202) and t is not None, f"{s} {t}")
    print(f"      B -> A in {t:.2f}s" if t is not None else "      B -> A: not within the time", flush=True)

    # A burst: every post arrives, the last as fast as the first.
    for n in range(5):
        post(A, a_maple, FA, f"burst {n}")
    t = until(lambda: all(f"burst {n}" in titles(B, b_maple, FB) for n in range(5)), FAST)
    check("a burst of five posts all reach B within seconds", t is not None, f"{t}")

    # A key share that came by sync is there for its recipient's phone.
    session = os.urandom(16)
    s, v = h.req(FA, "POST", A, f"/d/{a_maple}/content/submit", raw=share_envelope(FA, FB, session))
    check("A takes a key share from A's phone to B's phone", s in (200, 201, 202), f"{s} {v}")
    def fetched():
        st, got = shares_for(B, b_maple, FB)
        return st == 200 and any(session.hex() in e for e in got)
    t = until(fetched, FAST)
    check("B's phone fetches that share from its own box (GET /content/recent)", t is not None,
          f"{shares_for(B, b_maple, FB)}")
    log = open(f"{ROOT}/b/node.log").read()
    print(f"      B's log has 'no handler for content type 25': {'no handler for content type 25' in log}", flush=True)

    # B goes off. A's phone is not held up, and B catches up when it is back.
    stop(boxes[1])
    s, took = post(A, a_maple, FA, "while B was off")
    check("posting on A is not held up while B is off", s in (200, 202) and took < 2.0, f"{s} {took:.2f}s")
    time.sleep(1)
    boxes[1] = start("b", 19352, 19362)
    up = until(lambda: h.http("GET", B, "/health")[0] == 200, 40, 0.2)
    t = arrives("while B was off", B, b_maple, FB, 15)
    check("B has what was posted while it was off soon after it is back", up is not None and t is not None, f"{up} {t}")
    if t is not None: print(f"      caught up {t:.2f}s after it answered again", flush=True)
    s, took = post(B, b_maple, FB, "after B came back")
    t = arrives("after B came back", A, a_maple, FA)
    check("and B's new posts reach A within seconds again", t is not None, f"{t}")
    s, took = post(A, a_maple, FA, "A after B came back")
    t = arrives("A after B came back", B, b_maple, FB)
    check("and A's reach B within seconds again", t is not None, f"{t}")

os.makedirs(ROOT, exist_ok=True)
if os.listdir(ROOT): sys.exit(f"{ROOT} is not empty")
boxes = [start("a", 19351, 19361), start("b", 19352, 19362)]
try:
    run(boxes)
finally:
    for box in boxes: stop(box)
print(f"NEIGHBORHOOD NEWS LIVE: {sum(RESULTS)}/{len(RESULTS)} passed")
sys.exit(0 if all(RESULTS) else 1)
