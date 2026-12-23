#!/usr/bin/env python3
"""Two real boxes: joining a neighborhood from the Front Door, several at once.

Starts two scratch boxes of its own (127.0.0.1 and 127.0.0.2) and stops only
those. Both families found a neighborhood first, so every box already has a
`hood` of its own. The script never sends a pairing request and never restarts
a box: accepting an invite has to do all of it. Nor does it give the boxes
keys: each makes its own, as a newly installed one does.

  python3 scripts/labproof_neighborhood_join.py <tinyweb binary> <empty dir>
"""
import os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h
import labproof_founding as f

BIN, ROOT = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
A, B = "https://127.0.0.1:19331", "https://127.0.0.2:19332"
# Longer than an accept waits, so a neighborhood that is there when the
# accept returns did not come from the timer.
INTERVAL = 15
FA, FB = f.FA, f.FB
RESULTS = []

def check(name, ok, detail=""):
    RESULTS.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {'' if ok else detail}", flush=True)

def start(name, api, gossip):
    home = f"{ROOT}/{name}"
    os.makedirs(home)
    env = dict(os.environ, TINYWEB_CLASSIFIER="off", TINYWEB_API_PORT=str(api),
               TINYWEB_GOSSIP_PORT=str(gossip), TINYWEB_SYNC_INTERVAL_SECONDS=str(INTERVAL))
    return subprocess.Popen([BIN], cwd=home, env=env, stdout=open(f"{home}/node.log", "w"),
                            stderr=subprocess.STDOUT)

def until(what, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if what(): return True
        time.sleep(0.5)
    return False

# Every neighborhood has its own id; a phone picks it at random.
HOODS = {name: os.urandom(32) for name in ("Maple", "Birch", "Cedar", "Oak", "Rowan")}

def sign(who, domain, *parts):
    return who.member.sign(f.sha(domain + b"\0" + b"".join(parts))).signature.hex()

def node_key(base):
    return bytes.fromhex(h.jhttp("GET", base, "/node/info")[1]["node_pubkey"])

def found(base, who, name):
    at, me, hood = h.now(), who.member_pk, HOODS[name]
    s, v = h.req(who, "POST", base, "/neighborhoods/create", {
        "neighborhood_name": name, "neighborhood_id": hood.hex(), "founded_at": at,
        "signature": sign(who, b"TWCLANFOUND", me, hood, f.sha(name.encode()), f.le64(at)),
        "admit_signature": sign(who, b"TWNBHADMIT", me, hood, me, f.le64(at)),
        "accept_signature": sign(who, b"TWNBHACCEPT", me, hood, me, node_key(base), f.le64(at))})
    check(f"{name} founded", s == 200, f"{s} {v}")
    return v.get("neighborhood_dataset")

def admit_b(name, dataset):
    at = h.now()
    sig = sign(FA, b"TWNBHADMIT", FA.member_pk, HOODS[name], FB.member_pk, f.le64(at))
    s, v = h.jhttp("POST", A, f"/d/{dataset}/neighborhood/admit", {
        "neighborhood_founder_pubkey": FA.member_pk.hex(), "household_founder_pubkey": FB.member_pk.hex(),
        "admitted_at": at, "admit_signature": sig})
    return s, v

def invite_b(name, dataset, label, admitted=True):
    s, v = admit_b(name, dataset) if admitted else (200, None)
    invite, _ = f.make_invite(label, h.now() + 3600, HOODS[name])
    invite.update(neighborhood_name=name, neighborhood_dataset=dataset, founding_box_url=A, target_box_url=B)
    s2, v2 = h.req(FA, "POST", A, "/neighborhood/invite", invite)
    check(f"{name}: invite delivered to B", s == 200 and v2.get("delivered") is True, f"{s} {v} {s2} {v2}")
    return invite["invite_id"]

def accept(name, invite_id):
    at = h.now()
    sig = sign(FB, b"TWNBHACCEPT", FA.member_pk, HOODS[name], FB.member_pk, node_key(B), f.le64(at))
    return h.req(FB, "POST", B, "/frontdoor/inbox/accept", {
        "invite_id": invite_id, "accepted_at": at, "accept_signature": sig})

def join(name, dataset, label):
    invite = invite_b(name, dataset, label)
    s, v = accept(name, invite)
    check(f"{name}: accepted, and already synced when the accept returns", s == 200 and v.get("synced") is True, f"{s} {v}")
    local = v.get("neighborhood_dataset")
    s, v = accept(name, invite)
    check(f"{name}: accepting again, as after a lost reply, gives the same answer",
          s == 200 and v.get("neighborhood_dataset") == local and v.get("synced") is True, f"{s} {v}")
    s, v = h.req(FB, "GET", B, f"/d/{local}/neighborhood/clan")
    check(f"{name}: B's own box shows {name} with both families",
          s == 200 and (v.get("clan_config") or {}).get("neighborhood_name") == name and v.get("count") == 2, f"{s} {v}")
    return local

def sent_status(invite_id):
    _, v = h.req(FA, "GET", A, "/frontdoor/inbox")
    return next(i["status"] for i in v["outgoing"] if i["invite_id"] == invite_id)

def accept_first():
    """B answers before A's founder has approved B; nobody asks B again."""
    dataset = found(A, FA, "Oak")
    invite = invite_b("Oak", dataset, "join-oak", admitted=False)
    s, v = accept("Oak", invite)
    check("Oak: accepting first waits for the founder", s == 200 and v.get("status") == "awaiting_founder", f"{s} {v}")
    check("Oak: no half-filled member row, which the iPhone app cannot read", v.get("member") is None, f"{v}")
    local = v.get("neighborhood_dataset")
    check("Oak: A's sent invite says so", sent_status(invite) == "awaiting_founder")
    check("Oak: B may not sync it yet", node_status(f"/d/{dataset}") == 401)
    s, v = admit_b("Oak", dataset)
    check("Oak: the founder's approval completes it", s == 200 and v.get("status") == "active", f"{s} {v}")
    check("Oak: A's sent invite is accepted", sent_status(invite) == "accepted")
    count = lambda: h.req(FB, "GET", B, f"/d/{local}/neighborhood/clan")[1].get("count")
    check("Oak: it reaches B's box by itself, with both families", until(lambda: count() == 2, 60))
    _, v = h.req(FB, "GET", B, "/frontdoor/inbox")
    mine = next(i["status"] for i in v["incoming"] if i["invite_id"] == invite)
    check("Oak: B's invite is accepted", mine == "accepted", mine)

def take_back():
    """B accepts, then changes its mind before A's founder approves it."""
    dataset = found(A, FA, "Rowan")
    invite = invite_b("Rowan", dataset, "join-rowan", admitted=False)
    s, v = accept("Rowan", invite)
    local = v.get("neighborhood_dataset")
    check("Rowan: accepting first waits for the founder", s == 200 and v.get("status") == "awaiting_founder", f"{s} {v}")
    at = h.now()
    digest = b"TWNBHDECLIN\0" + FA.member_pk + FB.member_pk + f.sha(invite.encode()) + f.le64(at)
    s, v = h.req(FB, "POST", B, "/frontdoor/inbox/decline", {
        "invite_id": invite, "declined_at": at, "signature": FB.member.sign(f.sha(digest)).signature.hex()})
    check("Rowan: taking it back names the neighborhood B gave up", s == 200 and local and v.get("neighborhood_dataset") == local, f"{s} {v}")
    check("Rowan: A's sent invite is declined", sent_status(invite) == "declined")
    s, v = admit_b("Rowan", dataset)
    check("Rowan: approving B afterwards does not make it a member", s == 200 and v.get("status") == "pending", f"{s} {v}")

def node_status(dataset):
    ask = lambda: h.node_req(f"{ROOT}/b/state/keys/node_private.key", "GET", A, f"{dataset}/sync/fingerprint")[0]
    status = ask()
    if status == 401:
        # This signs as B's real box: when B syncs in the same second the
        # two requests are identical and the second is refused as a replay.
        time.sleep(1.1)
        status = ask()
    return status

def titles(base, dataset, who):
    return h.list_event_titles(base, f"/d/{dataset}", who)[1]

def run():
    ready = until(lambda: all(h.http("GET", x, "/health")[0] == 200 for x in (A, B)), 40)
    check("both boxes up", ready)
    if not ready: return
    h.setup_founder(A, "", FA, "Founder A"); h.setup_founder(B, "", FB, "Founder B")
    maple, birch = found(A, FA, "Maple"), found(B, FB, "Birch")
    cedar = found(A, FA, "Cedar")
    check("first neighborhoods are both called hood", maple == birch == "hood" and cedar != "hood", f"{maple} {birch} {cedar}")
    check("B may not sync Maple before accepting", node_status(f"/d/{maple}") == 401)

    b_maple = join("Maple", maple, "join-maple")
    check("Maple did not land on B's own Birch", b_maple not in (None, birch), f"{b_maple}")
    s, v = h.req(FB, "GET", B, f"/d/{birch}/neighborhood/clan")
    check("Birch is untouched", s == 200 and v["clan_config"]["neighborhood_name"] == "Birch" and v["count"] == 1, f"{s} {v}")
    check("B may sync Maple", node_status(f"/d/{maple}") == 200)
    check("B may not sync Cedar or A's home", (node_status(f"/d/{cedar}"), node_status("")) == (401, 401))
    b_cedar = join("Cedar", cedar, "join-cedar")

    accept_first()
    take_back()

    s, _ = h.create_event(A, f"/d/{maple}", FA, "from A", "join-a")
    s2, _ = h.create_event(B, f"/d/{b_maple}", FB, "from B", "join-b")
    check("an event posted on each box", s in (200, 202) and s2 in (200, 202), f"{s} {s2}")
    check("A's event reaches B", until(lambda: "from A" in titles(B, b_maple, FB), 3 * INTERVAL))
    check("B's event reaches A", until(lambda: "from B" in titles(A, maple, FA), 3 * INTERVAL))
    check("neither shows up in Cedar or Birch",
          not {"from A", "from B"} & set(titles(B, b_cedar, FB) + titles(B, birch, FB) + titles(A, cedar, FA)))

    at = h.now()
    sig = sign(FA, b"TWNBHREMOVE", FA.member_pk, HOODS["Cedar"], FB.member_pk, f.le64(at))
    s, _ = h.jhttp("POST", A, f"/d/{maple}/neighborhood/remove", {
        "neighborhood_founder_pubkey": FA.member_pk.hex(), "household_founder_pubkey": FB.member_pk.hex(),
        "removed_at": at, "signature": sig})
    check("a removal signed for Cedar does nothing in Maple", s == 401 and node_status(f"/d/{maple}") == 200, f"{s}")
    sig = sign(FA, b"TWNBHREMOVE", FA.member_pk, HOODS["Maple"], FB.member_pk, f.le64(at))
    s, v = h.jhttp("POST", A, f"/d/{maple}/neighborhood/remove", {
        "neighborhood_founder_pubkey": FA.member_pk.hex(), "household_founder_pubkey": FB.member_pk.hex(),
        "removed_at": at, "signature": sig})
    check("A removes B from Maple, without naming its box", s == 200 and v.get("status") == "removed", f"{s} {v}")
    check("B may no longer sync Maple", node_status(f"/d/{maple}") == 401)
    gone = lambda: h.req(FB, "GET", B, f"/d/{b_maple}/neighborhood/clan")[0] == 404
    check("B's copy of Maple goes", until(gone, 10))
    check("B still syncs Cedar", node_status(f"/d/{cedar}") == 200)
    s, v = h.req(FB, "GET", B, f"/d/{b_cedar}/neighborhood/clan")
    check("Cedar is untouched", s == 200 and v.get("count") == 2, f"{s} {v}")

os.makedirs(ROOT, exist_ok=True)
if os.listdir(ROOT): sys.exit(f"{ROOT} is not empty")
boxes = [start("a", 19331, 19341), start("b", 19332, 19342)]
try:
    run()
finally:
    for box in boxes: box.terminate()
    for box in boxes:
        try: box.wait(15)
        except subprocess.TimeoutExpired: box.kill()
print(f"NEIGHBORHOOD JOIN LIVE: {sum(RESULTS)}/{len(RESULTS)} passed")
sys.exit(0 if all(RESULTS) else 1)
