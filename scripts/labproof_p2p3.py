#!/usr/bin/env python3
"""Live lab proof for Neighborhood P2 + P3 (BRIEF-p2p3-live-lab-proof).

Drives the two lab boxes over HTTPS from the host:
  Box A = twlab  10.99.1.2:8001  (~/tinyweb-node-lab)
  Box B = twlab2 10.99.2.2:8002  (~/tinyweb-node-lab2)
Identities are deterministic (seed = sha256(label)) so re-runs are stable.
Phases: setup | records | light | afterkill | p3 | verify  (see main)
Each phase prints PASS/FAIL lines and exits non-zero on any FAIL.
Lab only: keys under ~/tinyweb-node-lab*/state/keys are read for node auth.
"""
import hashlib, json, os, ssl, struct, sys, time, urllib.request, urllib.error
import sqlite3
from nacl.signing import SigningKey

HOME = os.path.expanduser("~")
A_BASE = "https://10.99.1.2:8001"
B_BASE = "https://10.99.2.2:8002"
A_NODE_KEY = f"{HOME}/tinyweb-node-lab/state/keys/node_private.key"
B_NODE_KEY = f"{HOME}/tinyweb-node-lab2/state/keys/node_private.key"
A_HOOD_DB = f"{HOME}/tinyweb-node-lab/state/datasets/hood/storage/tinyweb.db"
A_LOG = f"{HOME}/tinyweb-node-lab/node.log"
B_LOG = f"{HOME}/tinyweb-node-lab2/node.log"
CTX = ssl._create_unverified_context()
RESULTS = []

def report(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)

def seed(label):
    return hashlib.sha256(label.encode()).digest()

class Ident:
    def __init__(self, label):
        self.member = SigningKey(seed("labproof member " + label))
        self.device = SigningKey(seed("labproof device " + label))
        self.member_pk = bytes(self.member.verify_key)
        self.device_pk = bytes(self.device.verify_key)
        self.label = label
    def cert(self, issued):
        # DeviceCertificate proto: 1 member,2 device,3 label,4 issued,5 expires(0),6 sig
        digest = hashlib.sha256(b"TWDEVCERT\0" + self.member_pk + self.device_pk
                                + struct.pack("<Q", issued) + struct.pack("<Q", 0)
                                + hashlib.sha256(b"phone").digest()).digest()
        sig = self.member.sign(digest).signature
        return proto([(1, "b", self.member_pk), (2, "b", self.device_pk),
                      (3, "b", b"phone"), (4, "v", issued), (6, "b", sig)])

NF = Ident("neighborhood-founder")
HF = Ident("household-a-founder")
HELPER = Ident("helper")
R1 = Ident("resident-one")
R2 = Ident("resident-two")
RECOVERY = SigningKey(seed("labproof recovery"))

def varint(n):
    out = b""
    while True:
        b = n & 0x7F; n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n: return out

def proto(fields):
    out = b""
    for num, kind, val in fields:
        if kind == "v":
            if val == 0: continue
            out += varint(num << 3 | 0) + varint(val)
        elif kind == "b":
            if isinstance(val, str): val = val.encode()
            if len(val) == 0: continue
            out += varint(num << 3 | 2) + varint(len(val)) + val
        elif kind == "i64":
            out += varint(num << 3 | 0) + varint(val & 0xFFFFFFFFFFFFFFFF)
    return out

def http(method, base, path, body=None, headers=None, raw=None):
    url = base + path
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items(): req.add_header(k, v)
    if data is not None and raw is None: req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=20) as r:
            payload = r.read()
            return r.status, payload
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, str(e).encode()

def jhttp(method, base, path, body=None, headers=None):
    s, p = http(method, base, path, body, headers)
    try: return s, json.loads(p or b"{}")
    except Exception: return s, {"raw": p.decode(errors="replace")[:500]}

def now():
    return int(time.time())

_nonce_seq = [0]
def _unused(): return A_BASE
def req(ident, method, base, full_path, body_obj=None, raw=None, query=""):
    stripped = full_path
    if stripped.startswith("/d/"):
        parts = stripped.split("/", 3)
        stripped = "/" + parts[3] if len(parts) > 3 else "/"
    data = raw if raw is not None else (json.dumps(body_obj).encode() if body_obj is not None else b"")
    ts = str(now())
    _nonce_seq[0] += 1
    nonce = hashlib.sha256(f"nonce{_nonce_seq[0]}{time.time_ns()}".encode()).digest()[:16]
    digest = hashlib.sha256(b"TWREQUEST\0" + method.encode() + stripped.encode()
                            + (query.encode() if query else b"") + ts.encode()
                            + ident.member_pk + nonce + hashlib.sha256(data).digest()).digest()
    sig = ident.member.sign(digest).signature
    headers = {"X-User-Pubkey": ident.member_pk.hex(), "X-Signature": sig.hex(),
               "X-Timestamp": ts, "X-Nonce": nonce.hex()}
    status, payload = http(method, base, full_path + (("?" + query) if query else ""), headers=headers, raw=data)
    try: return status, json.loads(payload or b"{}")
    except Exception: return status, {"raw": payload.decode(errors="replace")[:500]}

def node_req(node_key_path, method, base, full_path, body_obj=None):
    raw_key = open(node_key_path, "rb").read()
    node = SigningKey(raw_key[:32])
    node_pk = bytes(node.verify_key)
    stripped = full_path
    if stripped.startswith("/d/"):
        parts = stripped.split("/", 3)
        stripped = "/" + parts[3] if len(parts) > 3 else "/"
    data = json.dumps(body_obj).encode() if body_obj is not None else b""
    ts = now()
    msg = f"TWNODE2\n{method}\n{stripped}\n\n{ts}\n{hashlib.sha256(data).hexdigest()}".encode()
    sig = node.sign(msg).signature
    headers = {"X-Node-Pubkey": node_pk.hex(), "X-Node-Signature": sig.hex(), "X-Node-Timestamp": str(ts)}
    status, payload = http(method, base, full_path, headers=headers, raw=data)
    try: return status, json.loads(payload or b"{}")
    except Exception: return status, {"raw": payload.decode(errors="replace")[:500]}

def setup_founder(base, prefix, ident, name):
    body = {"display_name": name, "device_label": "phone",
            "member_pubkey": ident.member_pk.hex(), "device_pubkey": ident.device_pk.hex(),
            "device_cert": ident.cert(now()).hex(),
            "recovery_pubkey": bytes(RECOVERY.verify_key).hex()}
    return jhttp("POST", base, f"{prefix}/setup/founder", body)

def neighborhood_sig(domain, signer, nf_pk, hf_pk, name, ts):
    digest = hashlib.sha256(domain + nf_pk + hf_pk + struct.pack("<Q", ts)
                            + hashlib.sha256(name.encode()).digest()).digest()
    return signer.member.sign(digest).signature.hex()

def enroll(base, prefix, target, name, approver, role="user", kind="resident", version=3):
    cert_bytes = target.cert(now())
    s, begin = jhttp("POST", base, f"{prefix}/enroll/begin",
                     {"member_pubkey": target.member_pk.hex(), "device_pubkey": target.device_pk.hex(),
                      "display_name": name, "device_cert": cert_bytes.hex()})
    if s != 200: return s, begin
    code = begin["code"]
    s, mint = req(approver, "POST", base, f"{prefix}/enroll/presence-challenge", {"code": code})
    if s != 200: return s, {"mint": mint, "begin": begin}
    nonce = bytes.fromhex(mint["nonce"])
    code_hash = hashlib.sha256(code.strip().lower().encode()).digest()
    pd = hashlib.sha256(b"TWPRESENCE\0" + nonce + code_hash + approver.device_pk).digest()
    pres_sig = target.device.sign(pd).signature.hex()
    ts = now()
    cert_hash = hashlib.sha256(cert_bytes).digest()
    role_byte = {"user": 0, "super_user": 1, "fledgling": 2}[role]
    kind_byte = 1 if kind == "helper" else 0
    sponsor = b"\x00" * 32
    if version == 3:
        digest = hashlib.sha256(b"TWENROLLAPPROVE3\0" + target.member_pk + target.device_pk
                                 + cert_hash + struct.pack("<Q", ts) + bytes([role_byte])
                                 + sponsor + bytes([kind_byte])).digest()
    elif version == 2:
        digest = hashlib.sha256(b"TWENROLLAPPROVE2\0" + target.member_pk + target.device_pk
                                 + cert_hash + struct.pack("<Q", ts) + bytes([role_byte]) + sponsor).digest()
    else:
        digest = hashlib.sha256(b"TWENROLLAPPROVE\0" + target.member_pk + target.device_pk
                                + cert_hash + struct.pack("<Q", ts)).digest()
    sig = approver.device.sign(digest).signature.hex()
    body = {"code": code, "timestamp": ts, "signature": sig,
            "approver_member_pubkey": approver.member_pk.hex(),
            "approver_device_pubkey": approver.device_pk.hex(),
            "presence_nonce": nonce.hex(), "presence_signature": pres_sig,
            "approval_version": version, "role": role, "membership_kind": kind}
    return jhttp("POST", base, f"{prefix}/enroll/approve", body)

def event_envelope(actor, title, tag):
    ts = now()
    event_id = hashlib.sha256(("labproof-event-" + tag).encode()).digest()[:16]
    start, end = ts + 86400, ts + 90000
    # CalendarEvent digest (TWEVENT) then proto, signed by actor device.
    def lp(b): return struct.pack("<I", len(b)) + b
    digest = hashlib.sha256(
        b"TWEVENT\0" + event_id + lp(title.encode()) + lp(b"") + lp(b"")
        + struct.pack("<q", start) + struct.pack("<q", end) + lp(b"UTC")
        + b"\x00" + lp(b"") + actor.member_pk + actor.member_pk + actor.device_pk
        + struct.pack("<Q", ts) + struct.pack("<Q", ts) + b"\x00").digest()
    rec_sig = actor.device.sign(digest).signature
    record = proto([(1, "b", event_id), (2, "b", title), (5, "i64", start), (6, "i64", end),
                    (7, "b", "UTC"), (10, "b", actor.member_pk), (11, "b", actor.member_pk),
                    (12, "b", actor.device_pk), (13, "v", ts), (14, "v", ts), (16, "b", rec_sig)])
    header = proto([(1, "v", 1), (2, "v", 162), (3, "v", 1), (4, "v", ts), (5, "b", actor.device_pk)])
    payload_hash = hashlib.sha256(record).digest()
    edigest = hashlib.sha256(b"TWENVELOPE\0" + struct.pack("<I", 1) + struct.pack("<I", 162)
                             + struct.pack("<I", 1) + struct.pack("<Q", ts) + actor.device_pk
                             + struct.pack("<I", 0) + struct.pack("<I", 0) + payload_hash).digest()
    env_sig = actor.device.sign(edigest).signature
    return proto([(1, "b", header), (2, "b", b"\x00" * 24), (3, "b", actor.device_pk),
                  (4, "b", record), (6, "b", env_sig)])

def create_event(base, prefix, actor, title, tag):
    env = event_envelope(actor, title, tag)
    s, v = req(actor, "POST", base, f"{prefix}/events", raw=env)
    return s, v

def list_event_titles(base, prefix, actor):
    s, v = req(actor, "GET", base, f"{prefix}/events", query="from=0&to=4102444800")
    titles = []
    if s == 200:
        evs = v.get("events", v if isinstance(v, list) else [])
        if isinstance(evs, list):
            titles = [e.get("title", "") for e in evs if isinstance(e, dict)]
    return s, titles, v

def wait_event(base, prefix, actor, title, timeout=180):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        s, titles, v = list_event_titles(base, prefix, actor)
        last = (s, titles)
        if title in titles: return True, last
        time.sleep(5)
    return False, last

def phase_setup():
    print(f"NF={NF.member_pk.hex()}\nHF={HF.member_pk.hex()}", flush=True)
    s, v = setup_founder(B_BASE, "/d/hood", NF, "Neighborhood Founder")
    report("P2 setup: hood founded on B", s in (200, 409), f"POST B /d/hood/setup/founder -> {s} {v}")
    s, v = setup_founder(A_BASE, "/d/hood", NF, "Neighborhood Founder")
    report("P2 setup: hood replica seeded on A (same NF)", s in (200, 409), f"POST A /d/hood/setup/founder -> {s} {v}")
    s, v = setup_founder(A_BASE, "/d/housea", HF, "Household A Founder")
    report("P3/P2 setup: household A founded on A", s in (200, 409), f"POST A /d/housea/setup/founder -> {s} {v}")
    # Pair A->B and B->A for hood dataset.
    _, ha = jhttp("GET", A_BASE, "/health"); _, hb = jhttp("GET", B_BASE, "/health")
    s, v = node_req(A_NODE_KEY, "POST", B_BASE, "/d/hood/sync/pair/request",
                    {"node_pubkey": bytes(SigningKey(open(A_NODE_KEY,'rb').read()[:32]).verify_key).hex(),
                     "address": "10.99.1.2", "api_port": 8001, "gossip_port": 9001,
                     "tls_cert_sha256": ha.get("tls_cert_sha256")})
    report("P2 pair: A->B pair request", s == 200, f"{s} {v}")
    req_id_ab = v.get("request_id")
    if req_id_ab:
        s, v = req(NF, "GET", B_BASE, "/d/hood/sync/pair/pending")
        ids = [r.get("id") for r in v.get("requests", [])]
        s2, v2 = req(NF, "POST", B_BASE, "/d/hood/sync/pair/approve", {"request_id": req_id_ab})
        report("P2 pair: B approves A", s2 == 200, f"pending={ids} approve->{s2} {v2}")
    s, v = node_req(B_NODE_KEY, "POST", A_BASE, "/d/hood/sync/pair/request",
                    {"node_pubkey": bytes(SigningKey(open(B_NODE_KEY,'rb').read()[:32]).verify_key).hex(),
                     "address": "10.99.2.2", "api_port": 8002, "gossip_port": 9002,
                     "tls_cert_sha256": hb.get("tls_cert_sha256")})
    report("P2 pair: B->A pair request", s == 200, f"{s} {v}")
    req_id_ba = v.get("request_id")
    if req_id_ba:
        s2, v2 = req(NF, "POST", A_BASE, "/d/hood/sync/pair/approve", {"request_id": req_id_ba})
        report("P2 pair: A approves B", s2 == 200, f"approve->{s2} {v2}")
    # Join: admit + accept on B.
    name, ts = "Household A", now()
    admit_sig = neighborhood_sig(b"TWNBHADMIT\0", NF, NF.member_pk, HF.member_pk, name, ts)
    s, admit = jhttp("POST", B_BASE, "/d/hood/neighborhood/admit",
                     {"neighborhood_founder_pubkey": NF.member_pk.hex(),
                      "household_founder_pubkey": HF.member_pk.hex(), "household_name": name,
                      "admitted_at": ts, "admit_signature": admit_sig})
    report("P2-1 admit on B", s == 200 and admit.get("status") == "pending", f"{s} {admit}")
    ts2 = now()
    accept_sig = neighborhood_sig(b"TWNBHACCEPT\0", HF, NF.member_pk, HF.member_pk, name, ts2)
    s, accept = jhttp("POST", B_BASE, "/d/hood/neighborhood/accept",
                      {"neighborhood_founder_pubkey": NF.member_pk.hex(),
                       "household_founder_pubkey": HF.member_pk.hex(), "household_name": name,
                       "accepted_at": ts2, "accept_signature": accept_sig})
    ok = s == 200 and accept.get("status") == "active" and bool(accept.get("admit_signature")) and bool(accept.get("accept_signature"))
    report("P2-1 household A (on A) joins hood founded on B, both approvals on B", ok, f"{s} {accept}")

def phase_records():
    # Wait for roster replication to A, then bidirectional event replication.
    deadline = time.time() + 240
    member_ok, last = False, None
    while time.time() < deadline:
        s, v = req(NF, "GET", A_BASE, "/d/hood/neighborhood/members")
        last = (s, v)
        ms = v.get("members", []) if isinstance(v, dict) else []
        if any(m.get("household_founder_pubkey") == HF.member_pk.hex() and m.get("status") == "active"
               and m.get("admit_signature") and m.get("accept_signature") for m in ms):
            member_ok = True; break
        time.sleep(5)
    report("P2-1 roster replicated to A (both signatures)", member_ok, f"last={last}")
    s, v = create_event(B_BASE, "/d/hood", NF, "hood-event-from-b", "from-b")
    report("P2-2 create hood event on B", s in (200, 202), f"{s} {v}")
    ok, last = wait_event(A_BASE, "/d/hood", NF, "hood-event-from-b")
    report("P2-2 hood event B->A replicates", ok, f"wait A: {last}")
    s, v = create_event(A_BASE, "/d/hood", NF, "hood-event-from-a", "from-a")
    report("P2-2 create hood event on A", s in (200, 202), f"{s} {v}")
    ok, last = wait_event(B_BASE, "/d/hood", NF, "hood-event-from-a")
    report("P2-2 hood event A->B replicates", ok, f"wait B: {last}")
    # Home-household record stays home.
    s, v = create_event(A_BASE, "/d/housea", HF, "housea-home-only", "home-only")
    report("P2-3 create home event on A housea", s in (200, 202), f"{s} {v}")
    time.sleep(70)  # at least one sync round
    _, ta, _ = list_event_titles(A_BASE, "/d/hood", NF)
    _, tb, _ = list_event_titles(B_BASE, "/d/hood", NF)
    s_b_housea, vb = jhttp("GET", B_BASE, "/d/housea/setup/status")
    report("P2-3 home event never on other box / hood", "housea-home-only" not in ta and "housea-home-only" not in tb and s_b_housea == 404,
           f"Ahood={ta} Bhood={tb} B /d/housea -> {s_b_housea} {vb}")
    # Cross-dataset isolation.
    s1, v1 = req(HF, "GET", A_BASE, "/d/hood/users")
    s2, v2 = req(NF, "GET", A_BASE, "/d/housea/users")
    s3, v3 = req(NF, "GET", A_BASE, "/users")
    s4, v4 = req(HF, "GET", B_BASE, "/d/hood/users")
    report("P2-6 cross-dataset signed reads refused", all(x == 401 for x in (s1, s2, s3, s4)),
           f"HF->Ahood {s1} {v1}; NF->Ahousea {s2} {v2}; NF->Aprimary {s3} {v3}; HF->Bhood {s4} {v4}")

def box_share_envelope(actor, reader_pk):
    ts = now()
    group_id, session_id = b"\x6a" * 16, b"\x51" * 16
    share = proto([(1, "b", group_id), (2, "b", session_id), (3, "b", actor.member_pk),
                   (4, "b", actor.device_pk), (5, "b", reader_pk), (6, "b", reader_pk),
                   (7, "v", ts), (8, "b", hashlib.sha256(b"\x42" * 48).digest()), (9, "b", b"\x00" * 64)])
    header = proto([(1, "v", 1), (2, "v", 25), (3, "v", 1), (4, "v", ts), (5, "b", actor.device_pk),
                    (6, "b", reader_pk), (7, "b", group_id)])
    ph = hashlib.sha256(share).digest()
    ed = hashlib.sha256(b"TWENVELOPE\0" + struct.pack("<I", 1) + struct.pack("<I", 25)
                        + struct.pack("<I", 1) + struct.pack("<Q", ts) + actor.device_pk
                        + struct.pack("<I", 1) + reader_pk + struct.pack("<I", len(group_id))
                        + group_id + ph).digest()
    sig = actor.device.sign(ed).signature
    wrap = proto([(1, "b", reader_pk), (2, "b", b"\x00" * 24), (3, "b", b"\x42" * 48)])
    return proto([(1, "b", header), (2, "b", b"\x00" * 24), (3, "b", actor.device_pk),
                  (4, "b", share), (5, "b", wrap), (6, "b", sig)])

def phase_light():
    s, ds = jhttp("GET", A_BASE, "/datasets")
    hood = next((d for d in ds if d.get("id") == "hood"), {}) if isinstance(ds, list) else {}
    report("P2-4 A hood posture LIGHT after restart", hood.get("posture") == "light", f"GET A /datasets -> {s} {ds}")
    _, ha = jhttp("GET", A_BASE, "/health"); _, hb = jhttp("GET", B_BASE, "/health")
    reader = bytes.fromhex(ha["reader_pubkey"])
    # Founder marks both boxes key-holders for hood (B first, so the
    # founder-attributed caps roster-syncs to A; A's own reader survives).
    s, v = req(NF, "PUT", B_BASE, "/d/hood/family/box-capabilities",
               {ha["node_pubkey"]: {"key_holder": True}, hb["node_pubkey"]: {"key_holder": True}})
    report("P2-4 setup: NF marks boxes key-holders for hood on B", s == 200, f"{s} {v}")
    caps_ok, caps_last = False, None
    deadline = time.time() + 240
    while time.time() < deadline:
        s, caps = req(NF, "GET", A_BASE, "/d/hood/family/box-capabilities")
        caps_last = (s, caps)
        entry = caps.get(ha["node_pubkey"], {}) if isinstance(caps, dict) else {}
        if entry.get("key_holder") and entry.get("reader_pubkey") == ha["reader_pubkey"]:
            caps_ok = True; break
        time.sleep(5)
    report("P2-4 A hood knows its reader as key-holder (caps synced)", caps_ok, f"last={caps_last}")
    env = box_share_envelope(NF, reader)
    s, v = req(NF, "POST", A_BASE, "/d/hood/content/submit", raw=env)
    report("P2-4 LIGHT member box refuses neighborhood box share (403)", s == 403 and "light" in str(v).lower(), f"POST A /d/hood/content/submit box-share -> {s} {v}")
    counts = {}
    try:
        con = sqlite3.connect(f"file:{A_HOOD_DB}?mode=ro", uri=True)
        for t in ("sessions", "monitoring_flags"):
            try: counts[t] = con.execute(f"select count(*) from {t}").fetchone()[0]
            except Exception as e: counts[t] = f"err:{e}"
    except Exception as e: counts = {"db": str(e)}
    log_tail = ""
    try: log_tail = open(A_LOG, errors="replace").read()[-20000:]
    except Exception: pass
    light_log = ("runs LIGHT" in log_tail or "posture=light" in log_tail or "classifier: disabled" in log_tail)
    report("P2-4 no classification/scan of hood traffic on A", counts.get("sessions") == 0 and counts.get("monitoring_flags") == 0,
           f"hood DB sessions/monitoring_flags={counts} light_log_seen={light_log}")

def phase_afterkill():
    s, v = req(NF, "GET", A_BASE, "/d/hood/neighborhood/members")
    ms = v.get("members", []) if isinstance(v, dict) else []
    report("P2-5 (B killed) hood members readable on A", s == 200 and len(ms) >= 1, f"{s} {v}")
    s, v = create_event(A_BASE, "/d/hood", NF, "hood-event-after-b-kill", "after-kill")
    report("P2-5 (B killed) new hood event created on A", s in (200, 202), f"{s} {v}")
    s, titles, v = list_event_titles(A_BASE, "/d/hood", NF)
    report("P2-5 (B killed) hood usable on A (event listed)", "hood-event-after-b-kill" in titles, f"{s} {titles}")

def phase_p3():
    base, prefix = A_BASE, "/d/housea"
    s, v = enroll(base, prefix, R1, "Resident One", HF)
    report("P3-4 live resident enrollment by founder (housea)", s == 200 and v.get("membership_kind") == "resident", f"{s} {v}")
    s, v = enroll(base, prefix, HELPER, "Helper", HF, kind="helper")
    report("P3 setup: helper enrolled via v3", s == 200 and v.get("membership_kind") == "helper", f"{s} {v}")
    s, v = enroll(base, prefix, R2, "Resident Two", HELPER)
    report("P3-1 helper approves enrollment (resident two)", s == 200, f"helper approve -> {s} {v}")
    s, v = req(HELPER, "POST", base, f"{prefix}/family/roles",
               {"member_pubkey": R1.member_pk.hex(), "role": "fledgling",
                "fledgling_sponsor_member_pubkey": HF.member_pk.hex()})
    report("P3-1 helper changes a role (R1 user->fledgling)", s == 200 and v.get("role") == "fledgling", f"{s} {v}")
    s, users = req(HF, "GET", base, f"{prefix}/users")
    pks = [u.get("pubkey") for u in users.get("users", [])] if isinstance(users, dict) else []
    s2, roles = req(HF, "GET", base, f"{prefix}/family/roles")
    members = roles.get("members", []) if isinstance(roles, dict) else []
    residents = roles.get("residents", []) if isinstance(roles, dict) else []
    helper_in_members = any(m.get("member_pubkey") == HELPER.member_pk.hex() and m.get("membership_kind") == "helper" for m in members)
    s3, locs = req(HF, "GET", base, f"{prefix}/locations")
    loc_pks = [l.get("member_pubkey", l.get("actor_member_pubkey", "")) for l in locs.get("locations", [])] if isinstance(locs, dict) else []
    report("P3-2 helper no room/resident listing", HELPER.member_pk.hex() not in pks
           and HELPER.member_pk.hex() not in [m.get("member_pubkey") for m in residents]
           and helper_in_members and HELPER.member_pk.hex() not in loc_pks,
           f"/users pks={pks}; residents={[m.get('member_pubkey') for m in residents]}; helper_in_members={helper_in_members}; /locations={locs}")
    s, v = req(HF, "PUT", base, f"{prefix}/family/monitoring", {"enabled": True})
    s2, v2 = req(HF, "PUT", base, f"{prefix}/family/visibility",
                 {"member_pubkey": HELPER.member_pk.hex(), "level": "full", "monitored": True})
    time.sleep(1)
    log_tail = open(B_LOG if False else A_LOG, errors="replace").read()[-30000:]
    logged = "helper" in log_tail.lower() and ("monitoring target" in log_tail or "Helper members cannot be" in log_tail or "helper target" in log_tail)
    report("P3-3 helper as monitoring target refused + logged", s2 == 403 and logged,
           f"monitoring enable->{s} {v}; visibility helper->{s2} {v2}; log_has_helper_refusal={logged}")
    s, roles = req(HF, "GET", base, f"{prefix}/family/roles")
    r1 = next((m for m in roles.get("residents", []) if m.get("member_pubkey") == R1.member_pk.hex()), {})
    r2ok = any(u.get("pubkey") == R2.member_pk.hex() for u in (req(HF, "GET", base, f"{prefix}/users")[1].get("users", [])))
    report("P3-4 resident flows unchanged (R1 role held, R2 listed resident)", r1.get("role") == "fledgling" and r2ok,
           f"R1 in roles={r1}; R2 in /users={r2ok}")

PHASES = {"setup": phase_setup, "records": phase_records, "light": phase_light,
          "afterkill": phase_afterkill, "p3": phase_p3}

def main():
    if len(sys.argv) < 2 or sys.argv[1] not in PHASES:
        print(__doc__); return 2
    PHASES[sys.argv[1]]()
    failed = [r for r in RESULTS if not r[1]]
    print(f"PHASE {sys.argv[1]}: {len(RESULTS)-len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())

