#!/usr/bin/env python3
"""Live lab proof for the remote-introduction UX revision 2.

Drives the lab two-family fixture over HTTPS (bench-equivalent signing):
  Box A = twlab 10.99.1.2:8001, datasets /d/rem2a (family A),
  /d/rem2b (family B) and /d/rem2hood (neighborhood) for this proof.
The invite is a link plus 3 words: the payload in the link is
AES-GCM-sealed with the word key, the box stores only the verifier
hash, redemption enrolls automatically (no approval step), wrong
words are counted and burn the invite after 5 failures.
Identities are deterministic. Each check prints PASS/FAIL.
Lab only; never the dev household or prod.
"""
import base64, hashlib, json, os, sqlite3, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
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
JW = h.Ident("remote-joiner-wrong-words")

def second_device(ident, tag):
    clone = h.Ident(ident.label)
    clone.device = SigningKey(h.seed("labproof device " + tag))
    clone.device_pk = bytes(clone.device.verify_key)
    return clone
J1B = second_device(J1, "remote-joiner-1-second-device")

WORDS = ["apple", "banana", "cherry"]
WRONG_WORDS = ["wrong", "wrong", "wrong"]

def word_key(invite_id_hex, words):
    return hashlib.sha256(b"TWREMOTEWORDS1\0" + bytes.fromhex(invite_id_hex)
                          + " ".join(words).encode()).digest()

def verifier_hash(wk):
    return hashlib.sha256(b"TWREMOTEVERIFIER\0" + wk).digest()

def switch(ident, prefix, on):
    return h.req(ident, "PUT", A, f"{prefix}/family/remote-add", {"enabled": on})

def get_switch(ident, prefix):
    return h.req(ident, "GET", A, f"{prefix}/family/remote-add")

def issue(founder, prefix, tag, role="user", sponsor=None, words=WORDS):
    invite_id = hashlib.sha256(("remote-invite-" + tag).encode()).digest()[:16].hex()
    household_id = founder.member_pk.hex()
    expires = h.now() + 24 * 60 * 60
    wk = word_key(invite_id, words)
    vh = verifier_hash(wk)
    sponsor_key = sponsor.member_pk if sponsor else founder.member_pk
    role_byte = {"user": 0, "super_user": 1, "fledgling": 2}[role]
    digest = hashlib.sha256(
        b"TWREMOTEINVITE2\0" + bytes.fromhex(invite_id) + bytes([role_byte])
        + sponsor_key + bytes([0])
        + hashlib.sha256(household_id.encode()).digest()
        + struct.pack("<Q", expires) + vh).digest()
    sig = founder.member.sign(digest).signature.hex()
    payload = {"v": 2, "invite_id": invite_id, "household_id": household_id,
               "role": role, "membership_kind": "resident",
               "sponsor": sponsor_key.hex(), "issuer": founder.member_pk.hex(),
               "expires_at": expires, "signature": sig}
    iv = os.urandom(12)
    sealed = base64.urlsafe_b64encode(
        iv + AESGCM(wk).encrypt(iv, json.dumps(payload).encode(), None)
    ).rstrip(b"=").decode()
    body = {"invite_id": invite_id, "role": role, "membership_kind": "resident",
            "expires_at": expires, "signature": sig, "household_id": household_id,
            "verifier_hash": vh.hex(), "sealed_payload": sealed}
    if role == "fledgling":
        body["fledgling_sponsor_member_pubkey"] = sponsor_key.hex()
    s, v = h.req(founder, "POST", A, f"{prefix}/enroll/remote-invite", body)
    return s, v, invite_id, wk, sealed

def redeem(ident, prefix, name, invite_id, wk):
    body = {"invite_id": invite_id, "word_key": wk.hex(),
            "member_pubkey": ident.member_pk.hex(), "device_pubkey": ident.device_pk.hex(),
            "display_name": name, "device_cert": ident.cert(h.now()).hex()}
    return h.jhttp("POST", A, f"{prefix}/enroll/remote-redeem", body)

def cancel(founder, prefix, invite_id):
    return h.req(founder, "POST", A, f"{prefix}/enroll/remote-invite/cancel", {"invite_id": invite_id})

def begin(ident, prefix, name):
    body = {"member_pubkey": ident.member_pk.hex(), "device_pubkey": ident.device_pk.hex(),
            "display_name": name, "device_cert": ident.cert(h.now()).hex()}
    return h.jhttp("POST", A, f"{prefix}/enroll/begin", body)

def approve_no_presence(code, approver, target, prefix="/d/rem2a"):
    s, pending = h.req(approver, "GET", A, f"{prefix}/enroll/pending")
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
    return h.jhttp("POST", A, f"{prefix}/enroll/approve", body)

def approve_presence(code, approver, target, prefix="/d/rem2a"):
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

    s, v = h.setup_founder(A, "/d/rem2a", FA, "Remote Founder A")
    report("setup family A founded at /d/rem2a", s in (200, 409), f"-> {s}")
    s, v = h.setup_founder(A, "/d/rem2b", FB, "Remote Founder B")
    report("setup family B founded at /d/rem2b", s in (200, 409), f"-> {s}")
    s, v = h.setup_founder(A, "/d/rem2hood", NF, "Remote Hood Founder")
    report("setup neighborhood founded at /d/rem2hood", s in (200, 409), f"-> {s}")

    # Switch: default OFF, issue refused while OFF.
    s, v = get_switch(FA, "/d/rem2a")
    report("remote-add switch defaults OFF", s == 200 and v.get("enabled") is False, f"GET -> {s} {v}")
    s, v, _, _, _ = issue(FA, "/d/rem2a", "off")
    report("invite issue refused while switch OFF", s == 403, f"POST remote-invite -> {s} {v}")
    s, v = switch(FA, "/d/rem2a", True)
    report("founder turns remote-add ON", s == 200 and v.get("enabled") is True, f"PUT -> {s} {v}")

    # Wrong words: counted, burned after 5, then founder reissues.
    s, invite, burn_id, burn_wk, sealed = issue(FA, "/d/rem2a", "burn")
    report("founder issues invite (link sealed, 24h)", s == 200 and invite.get("invite_id") == burn_id
           and invite.get("sealed_payload") == sealed and "joiner" not in json.dumps(invite)
           and 0 < invite.get("expires_at", 0) - h.now() <= 24 * 60 * 60 + 5,
           f"POST -> {s} {invite}")
    wrong_wk = word_key(burn_id, WRONG_WORDS)
    ok = True
    for attempt in range(1, 5):
        s, v = redeem(JW, "/d/rem2a", "Wrong Words", burn_id, wrong_wk)
        ok = ok and s == 401 and f"failed attempt {attempt} of 5" in str(v)
    report("wrong words refused and counted (attempts 1-4)", ok, f"last -> {s} {v}")
    s, state = h.req(FA, "GET", A, "/d/rem2a/enroll/remote-invite")
    report("founder waiting card shows failed attempts", s == 200
           and (state.get("invite") or {}).get("failed_attempts") == 4, f"GET -> {s} {state}")
    s, v = redeem(JW, "/d/rem2a", "Wrong Words", burn_id, wrong_wk)
    report("5th wrong attempt burns the invite", s == 401 and "burned" in str(v), f"-> {s} {v}")
    s, v = redeem(JW, "/d/rem2a", "Wrong Words", burn_id, burn_wk)
    report("burned invite refuses even the correct words", s == 400 and "burned" in str(v), f"-> {s} {v}")
    db = os.path.expanduser("~/tinyweb-node-lab/state/datasets/rem2a/storage/tinyweb.db")
    con = sqlite3.connect(db)
    row = con.execute("SELECT verifier_hash, sealed_payload, status FROM remote_invites WHERE invite_id = ?",
                      (burn_id,)).fetchone()
    con.close()
    report("box stores only verifier hash + sealed payload (no words, no word key)",
           row is not None and bytes(row[0]) == verifier_hash(burn_wk) and bytes(row[0]) != burn_wk
           and row[1] == sealed and row[2] == "burned", f"db row status={row[2] if row else None}")

    # Cancelled invite refused.
    s, invite, cancel_id, cancel_wk, _ = issue(FA, "/d/rem2a", "cancel")
    report("founder reissues after burn", s == 200, f"-> {s}")
    s, v, _, _, _ = issue(FA, "/d/rem2a", "second-outstanding")
    report("second outstanding invite refused (cap 1)", s == 409, f"-> {s} {v}")
    s, v = cancel(FA, "/d/rem2a", cancel_id)
    report("founder cancels the invite", s == 200 and v.get("status") == "cancelled", f"-> {s} {v}")
    s, v = redeem(J1, "/d/rem2a", "Cancelled Joiner", cancel_id, cancel_wk)
    report("cancelled invite refused", s == 400 and "cancelled" in str(v), f"redeem -> {s} {v}")

    # Happy path: joiner key unknown at issue, redeems, enrolled
    # automatically with NO approval step anywhere.
    s, invite, happy_id, happy_wk, _ = issue(FA, "/d/rem2a", "happy")
    report("founder issues happy-path invite", s == 200, f"-> {s}")
    s, state = h.req(FA, "GET", A, "/d/rem2a/enroll/remote-invite")
    report("founder sees outstanding invite (waiting card)", s == 200
           and (state.get("invite") or {}).get("invite_id") == happy_id, f"GET -> {s}")
    s, v = redeem(J1, "/d/rem2a", "Remote Joiner", happy_id, happy_wk)
    report("joiner redeems with correct words and is enrolled automatically (no approval)",
           s == 200 and v.get("status") == "enrolled" and v.get("remote_added") is True, f"redeem -> {s} {v}")
    s, pending = h.req(FA, "GET", A, "/d/rem2a/enroll/pending")
    report("no pending/approval entry was created for the remote joiner",
           s == 200 and not any(e.get("member_pubkey") == J1.member_pk.hex() for e in pending.get("pending", [])),
           f"pending -> {s}")
    s, r = roles(FA, "/d/rem2a")
    row = next((m for m in r.get("members", []) if m.get("member_pubkey") == J1.member_pk.hex()), {})
    report("roster marks member remote-added", row.get("remote_added") is True, f"roles row={row}")
    s, v = switch(J1, "/d/rem2a", False)
    report("non-founder switch change refused", s == 403, f"PUT as member -> {s} {v}")

    # Reused invite + cross-family.
    s, v = redeem(J2, "/d/rem2a", "Reuse Joiner", happy_id, happy_wk)
    report("reused invite refused", s == 400 and "already used" in str(v), f"redeem -> {s} {v}")
    s, vb = switch(FB, "/d/rem2b", True)
    s, v = redeem(J2, "/d/rem2b", "Cross Family", happy_id, happy_wk)
    report("family A invite does not redeem in family B", s == 404, f"redeem on remb -> {s} {v}")

    # No-approval regression: an in-person begin approved without a
    # presence proof is refused (the remote-approve flow is gone).
    s, begin2 = begin(J2, "/d/rem2a", "No Approval Joiner")
    s2, v = approve_no_presence(begin2.get("code", ""), FA, J2)
    report("enroll approve without presence proof refused (no remote-approve flow)",
           s2 == 400 and "presence" in str(v).lower(), f"approve -> {s2} {v}")

    # Expired invite (fixture: age the stored invite past expiry).
    s, invite, exp_id, exp_wk, _ = issue(FA, "/d/rem2a", "expired")
    report("invite issued for expiry check", s == 200, f"-> {s}")
    con = sqlite3.connect(db)
    con.execute("UPDATE remote_invites SET expires_at = ? WHERE invite_id = ?", (h.now() - 10, exp_id))
    con.commit(); con.close()
    s, v = redeem(J3, "/d/rem2a", "Expired Joiner", exp_id, exp_wk)
    report("expired invite refused", s == 400 and "expired" in str(v).lower(), f"redeem -> {s} {v}")

    # Switch OFF at redemption.
    s, invite, off_id, off_wk, _ = issue(FA, "/d/rem2a", "switchoff")
    switch(FA, "/d/rem2a", False)
    s, v = redeem(J4, "/d/rem2a", "Switch Off Joiner", off_id, off_wk)
    report("remote enrollment refused while switch OFF at redemption", s == 403, f"redeem -> {s} {v}")
    switch(FA, "/d/rem2a", True)
    s, v = redeem(J4, "/d/rem2a", "Switch Off Joiner", off_id, off_wk)
    report("same invite redeems once switch is back ON", s == 200 and v.get("remote_added") is True, f"redeem -> {s} {v}")

    # Presence handshake clears the remote mark (J1's second device).
    s, begin3 = begin(J1B, "/d/rem2a", "Remote Joiner")
    s, v = approve_presence(begin3.get("code", ""), FA, J1B)
    report("in-person presence approval for remote member's second device", s == 200, f"approve -> {s} {v}")
    s, r = roles(FA, "/d/rem2a")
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
        return h.jhttp("POST", A, "/d/rem2hood/neighborhood/admit", body)
    def accept(remote=True):
        ts = h.now()
        body = {"neighborhood_founder_pubkey": NF.member_pk.hex(), "household_founder_pubkey": HF.member_pk.hex(),
                "household_name": "Remote House", "accepted_at": ts,
                "accept_signature": hood_sig(b"TWNBHACCEPT\0", HF, "Remote House", ts), "remote": remote}
        return h.jhttp("POST", A, "/d/rem2hood/neighborhood/accept", body)
    s, v = admit(THIRD)
    report("remote neighborhood admit refused when organizer is not an approver", s == 403, f"admit -> {s} {v}")
    s, v = admit(NF)
    report("remote neighborhood admit accepted when organizer is an approver", s == 200 and v.get("status") == "pending", f"admit -> {s} {v}")
    s, v = h.req(NF, "PUT", A, "/d/rem2hood/neighborhood/organizer", {"organizer_pubkey": THIRD.member_pk.hex()})
    report("founder designates a third-party organizer", s == 200, f"PUT organizer -> {s} {v}")
    s, v = accept(True)
    report("remote neighborhood accept refused when organizer is not an approver", s == 403, f"accept -> {s} {v}")
    s, v = h.req(NF, "PUT", A, "/d/rem2hood/neighborhood/organizer", {"organizer_pubkey": HF.member_pk.hex()})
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
        ("remote invite cancelled", "cancelled-invite refusal in node log"),
        ("invite burned after 5 failed attempts", "burned-invite refusal in node log"),
        ("organizer is not one of the two approving founders", "organizer refusal in node log"),
    ]:
        report(label, needle in tail, f"searched node.log tail for {needle!r}")

    failed = [r for r in RESULTS if not r[1]]
    print(f"REMOTE-INTRO LIVE: {len(RESULTS)-len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
