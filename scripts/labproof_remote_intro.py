#!/usr/bin/env python3
"""Live lab proof for the remote-introduction slice (BRIEF-remote-intro).

Drives the lab two-family fixture over HTTPS (bench-equivalent signing):
  Box A = twlab 10.99.1.2:8001, fresh datasets /d/rema (family A),
  /d/remb (family B) and /d/remhood (neighborhood) for this proof.
Identities are deterministic. Each check prints PASS/FAIL.
Lab only; never the dev household or prod.
"""
import hashlib, json, os, sqlite3, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h
from nacl.signing import SigningKey

A = h.A_BASE
RESULTS = []
def report(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)

FA = h.Ident("remote-family-a-founder")
FB = h.Ident("remote-family-b-founder")
NF = h.Ident("remote-hood-founder")
HF = h.Ident("remote-household-founder")
THIRD = h.Ident("remote-third-party")
J1 = h.Ident("remote-joiner-1")
J2 = h.Ident("remote-joiner-2")
J3 = h.Ident("remote-joiner-3")
J4 = h.Ident("remote-joiner-4")
JX = h.Ident("remote-joiner-other")

def second_device(ident, tag):
    clone = h.Ident(ident.label)
    clone.device = SigningKey(h.seed("labproof device " + tag))
    clone.device_pk = bytes(clone.device.verify_key)
    return clone
J1B = second_device(J1, "remote-joiner-1-second-device")

def switch(ident, prefix, on):
    return h.req(ident, "PUT", A, f"{prefix}/family/remote-add", {"enabled": on})

def get_switch(ident, prefix):
    return h.req(ident, "GET", A, f"{prefix}/family/remote-add")

def issue(founder, prefix, joiner, tag, role="user"):
    invite_id = hashlib.sha256(("remote-invite-" + tag).encode()).digest()[:16].hex()
    household_id = founder.member_pk.hex()
    expires = h.now() + 900
    digest = hashlib.sha256(
        b"TWREMOTEINVITE\0" + bytes.fromhex(invite_id) + joiner.member_pk
        + bytes([0]) + founder.member_pk + bytes([0])
        + hashlib.sha256(household_id.encode()).digest()
        + struct.pack("<Q", expires)).digest()
    sig = founder.member.sign(digest).signature.hex()
    body = {"invite_id": invite_id, "joiner_member_pubkey": joiner.member_pk.hex(),
            "role": role, "membership_kind": "resident", "expires_at": expires,
            "signature": sig, "household_id": household_id}
    s, v = h.req(founder, "POST", A, f"{prefix}/enroll/remote-invite", body)
    return s, v, invite_id

def begin(ident, prefix, name, invite_id=None):
    body = {"member_pubkey": ident.member_pk.hex(), "device_pubkey": ident.device_pk.hex(),
            "display_name": name, "device_cert": ident.cert(h.now()).hex()}
    if invite_id:
        body["remote_invite_id"] = invite_id
    return h.jhttp("POST", A, f"{prefix}/enroll/begin", body)

def approve_remote(code, approver, target, invite_id=None):
    cert_bytes = target.cert(h.now())
    # Recompute the cert hash from the begin cert: begin used its own
    # issued-at, so fetch cert_hash from the pending list instead.
    s, pending = h.req(approver, "GET", A, "/d/rema/enroll/pending")
    entry = next((e for e in pending.get("pending", []) if e["member_pubkey"] == target.member_pk.hex()
                  and e["device_pubkey"] == target.device_pk.hex()), None)
    if entry is None:
        return 0, {"pending": pending}
    cert_hash = bytes.fromhex(entry["cert_hash"])
    ts = h.now()
    digest = hashlib.sha256(b"TWENROLLAPPROVE\0" + target.member_pk + target.device_pk
                            + cert_hash + struct.pack("<Q", ts)).digest()
    sig = approver.device.sign(digest).signature.hex()
    body = {"code": code, "timestamp": ts, "signature": sig,
            "approver_member_pubkey": approver.member_pk.hex(),
            "approver_device_pubkey": approver.device_pk.hex()}
    if invite_id:
        body["remote_invite_id"] = invite_id
    return h.jhttp("POST", A, "/d/rema/enroll/approve", body)

def approve_presence(code, approver, target, prefix="/d/rema"):
    s, mint = h.req(approver, "POST", A, f"{prefix}/enroll/presence-challenge", {"code": code})
    if s != 200:
        return s, {"mint": mint}
    nonce = bytes.fromhex(mint["nonce"])
    code_hash = hashlib.sha256(code.strip().lower().encode()).digest()
    pd = hashlib.sha256(b"TWPRESENCE\0" + nonce + code_hash + approver.device_pk).digest()
    pres_sig = target.device.sign(pd).signature.hex()
    s, pending = h.req(approver, "GET", A, f"{prefix}/enroll/pending")
    entry = next((e for e in pending.get("pending", []) if e["member_pubkey"] == target.member_pk.hex()
                  and e["device_pubkey"] == target.device_pk.hex()), None)
    cert_hash = bytes.fromhex(entry["cert_hash"])
    ts = h.now()
    digest = hashlib.sha256(b"TWENROLLAPPROVE\0" + target.member_pk + target.device_pk
                            + cert_hash + struct.pack("<Q", ts)).digest()
    sig = approver.device.sign(digest).signature.hex()
    body = {"code": code, "timestamp": ts, "signature": sig,
            "approver_member_pubkey": approver.member_pk.hex(),
            "approver_device_pubkey": approver.device_pk.hex(),
            "presence_nonce": nonce.hex(), "presence_signature": pres_sig}
    return h.jhttp("POST", A, f"{prefix}/enroll/approve", body)

def roles(ident, prefix):
    return h.req(ident, "GET", A, f"{prefix}/family/roles")

def main():
    log_path = os.path.expanduser("~/tinyweb-node-lab/node.log")
    log_start = os.path.getsize(log_path) if os.path.exists(log_path) else 0

    s, v = h.setup_founder(A, "/d/rema", FA, "Remote Founder A")
    report("setup family A founded at /d/rema", s in (200, 409), f"-> {s}")
    s, v = h.setup_founder(A, "/d/remb", FB, "Remote Founder B")
    report("setup family B founded at /d/remb", s in (200, 409), f"-> {s}")
    s, v = h.setup_founder(A, "/d/remhood", NF, "Remote Hood Founder")
    report("setup neighborhood founded at /d/remhood", s in (200, 409), f"-> {s}")

    # Switch: default OFF, issue refused while OFF.
    s, v = get_switch(FA, "/d/rema")
    report("remote-add switch defaults OFF", s == 200 and v.get("enabled") is False, f"GET -> {s} {v}")
    s, v, _ = issue(FA, "/d/rema", J1, "off")
    report("invite issue refused while switch OFF", s == 403, f"POST remote-invite -> {s} {v}")
    s, v = switch(FA, "/d/rema", True)
    report("founder turns remote-add ON", s == 200 and v.get("enabled") is True, f"PUT -> {s} {v}")

    # Valid invite: fields bound.
    s, invite, invite_id = issue(FA, "/d/rema", J1, "happy")
    report("founder issues remote invite", s == 200 and invite.get("invite_id") == invite_id
           and invite.get("sponsor") == FA.member_pk.hex()
           and invite.get("household_id") == FA.member_pk.hex()
           and 0 < invite.get("expires_at", 0) - h.now() <= 900,
           f"POST -> {s} {invite}")
    s, v, _ = issue(FA, "/d/rema", J2, "second-outstanding")
    report("second outstanding invite refused (cap 1)", s == 409, f"-> {s} {v}")
    s, state = h.req(FA, "GET", A, "/d/rema/enroll/remote-invite")
    report("founder sees outstanding invite", s == 200 and (state.get("invite") or {}).get("invite_id") == invite_id,
           f"GET remote-invite -> {s} {state}")

    # Different joiner key + cross-family.
    s, v = begin(JX, "/d/rema", "Other Joiner", invite_id)
    report("begin with invite for a different joiner refused", s == 403, f"begin -> {s} {v}")
    s, vb = switch(FB, "/d/remb", True)
    s, v = begin(J1, "/d/remb", "Cross Family", invite_id)
    report("family A invite does not redeem in family B", s in (403, 404), f"begin on remb -> {s} {v}")

    # Happy path end to end, no presence proof.
    s, begin1 = begin(J1, "/d/rema", "Remote Joiner", invite_id)
    report("joiner begins with remote invite", s == 200, f"begin -> {s} {begin1.get('status')}")
    code1 = begin1.get("code", "")
    s, v = approve_remote(code1, FA, J1)
    report("remote add completes with valid founder invite", s == 200 and v.get("remote_added") is True,
           f"approve (no presence) -> {s} {v}")
    s, r = roles(FA, "/d/rema")
    row = next((m for m in r.get("members", []) if m.get("member_pubkey") == J1.member_pk.hex()), {})
    report("roster marks member remote-added", row.get("remote_added") is True, f"roles row={row}")
    s, v = switch(J1, "/d/rema", False)
    report("non-founder switch change refused", s == 403, f"PUT as member -> {s} {v}")

    # Reused invite (second device, same member).
    s, begin2 = begin(J1B, "/d/rema", "Remote Joiner", invite_id)
    code2 = begin2.get("code", "")
    s, v = approve_remote(code2, FA, J1B)
    report("reused invite refused", s == 400 and "already used" in str(v), f"approve -> {s} {v}")

    # No invite on the remote path.
    s, begin3 = begin(J2, "/d/rema", "No Invite")
    s, v = approve_remote(begin3.get("code", ""), FA, J2)
    report("remote enrollment without invite refused", s == 400 and "remote invite" in str(v), f"approve -> {s} {v}")

    # Expired invite (fixture: age the stored invite past expiry).
    s, invite3, invite3_id = issue(FA, "/d/rema", J3, "expired")
    report("invite issued for expiry check", s == 200, f"-> {s}")
    db = os.path.expanduser("~/tinyweb-node-lab/state/datasets/rema/storage/tinyweb.db")
    con = sqlite3.connect(db)
    con.execute("UPDATE remote_invites SET expires_at = ? WHERE invite_id = ?", (h.now() - 10, invite3_id))
    con.commit(); con.close()
    s, begin4 = begin(J3, "/d/rema", "Expired Joiner", invite3_id)
    s, v = approve_remote(begin4.get("code", ""), FA, J3, invite3_id)
    report("expired invite refused", s == 400 and "expired" in str(v).lower(), f"approve -> {s} {v}")

    # Switch OFF at redemption.
    s, invite4, invite4_id = issue(FA, "/d/rema", J4, "switchoff")
    s, begin5 = begin(J4, "/d/rema", "Switch Off Joiner", invite4_id)
    code5 = begin5.get("code", "")
    switch(FA, "/d/rema", False)
    s, v = approve_remote(code5, FA, J4)
    report("remote enrollment refused while switch OFF at redemption", s == 403, f"approve -> {s} {v}")
    switch(FA, "/d/rema", True)

    # Presence handshake clears the remote mark (J1's second device).
    s, v = approve_presence(code2, FA, J1B)
    report("in-person presence approval for remote member's second device", s == 200, f"approve -> {s} {v}")
    s, r = roles(FA, "/d/rema")
    row = next((m for m in r.get("members", []) if m.get("member_pubkey") == J1.member_pk.hex()), {})
    report("presence handshake clears remote-added mark", row.get("remote_added") is False and row.get("remote_cleared_at"),
           f"roles row={row}")

    # Neighborhood remote pairing: organizer must be an approver.
    def hood_sig(domain, signer, name, ts):
        digest = hashlib.sha256(domain + NF.member_pk + HF.member_pk + struct.pack("<Q", ts)
                                + hashlib.sha256(name.encode()).digest()).digest()
        return signer.member.sign(digest).signature.hex()
    def admit(organizer, remote=True):
        ts = h.now()
        body = {"neighborhood_founder_pubkey": NF.member_pk.hex(), "household_founder_pubkey": HF.member_pk.hex(),
                "household_name": "Remote House", "admitted_at": ts,
                "admit_signature": hood_sig(b"TWNBHADMIT\0", NF, "Remote House", ts), "remote": remote}
        if organizer:
            body["organizer_pubkey"] = organizer.member_pk.hex()
        return h.jhttp("POST", A, "/d/remhood/neighborhood/admit", body)
    def accept(remote=True):
        ts = h.now()
        body = {"neighborhood_founder_pubkey": NF.member_pk.hex(), "household_founder_pubkey": HF.member_pk.hex(),
                "household_name": "Remote House", "accepted_at": ts,
                "accept_signature": hood_sig(b"TWNBHACCEPT\0", HF, "Remote House", ts), "remote": remote}
        return h.jhttp("POST", A, "/d/remhood/neighborhood/accept", body)
    s, v = admit(THIRD)
    report("remote neighborhood admit refused when organizer is not an approver", s == 403, f"admit -> {s} {v}")
    s, v = admit(NF)
    report("remote neighborhood admit accepted when organizer is an approver", s == 200 and v.get("status") == "pending", f"admit -> {s} {v}")
    s, v = h.req(NF, "PUT", A, "/d/remhood/neighborhood/organizer", {"organizer_pubkey": THIRD.member_pk.hex()})
    report("founder designates a third-party organizer", s == 200, f"PUT organizer -> {s} {v}")
    s, v = accept(True)
    report("remote neighborhood accept refused when organizer is not an approver", s == 403, f"accept -> {s} {v}")
    s, v = h.req(NF, "PUT", A, "/d/remhood/neighborhood/organizer", {"organizer_pubkey": HF.member_pk.hex()})
    s, v = accept(True)
    report("remote neighborhood accept accepted when organizer is an approver", s == 200 and v.get("status") == "active", f"accept -> {s} {v}")

    # Node log visibility for the refusals above.
    with open(log_path, errors="replace") as f:
        f.seek(log_start)
        tail = f.read()
    for needle, label in [
        ("remote-add switch is OFF", "switch-OFF refusal in node log"),
        ("remote invite already used", "reused-invite refusal in node log"),
        ("remote invite expired", "expired-invite refusal in node log"),
        ("different joiner", "different-joiner refusal in node log"),
        ("organizer is not one of the two approving founders", "organizer refusal in node log"),
    ]:
        report(label, needle in tail, f"searched node.log tail for {needle!r}")

    failed = [r for r in RESULTS if not r[1]]
    print(f"REMOTE-INTRO LIVE: {len(RESULTS)-len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
