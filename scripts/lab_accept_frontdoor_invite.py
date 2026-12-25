#!/usr/bin/env python3
"""Lab founder (Muse) accept of a neighborhood Front Door invite.

The updated ~/tinyweb-node-lab/accept_frontdoor_invite.py, signed as the
phones sign today. It does what the founder's phone does:
  GET  /d/parents/frontdoor/inbox             (signed, founder)
  GET  /d/parents/family/id, and if the family has none yet,
  POST /d/parents/family/id                   (the founder gives the
       family its own id, once: TWFAMILYID)
  GET  /health                                (this box's node key)
  POST /d/parents/frontdoor/inbox/accept      (accept_signature over
       identity::neighborhood_accept_digest: the neighborhood's id, this
       family's founder and family id, and this box's node key; no name)
Founder identity comes from founder-state.json.
Default is a dry run (inbox read only; nothing written, no family id
given). Pass --accept to accept the first delivered incoming invite.

  ACCEPT_BASE    default https://127.0.0.1:8001
  ACCEPT_PREFIX  default /d/parents
  ACCEPT_STATE   default ~/tinyweb-node-lab/founder-state.json
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h
import labproof_hood as hp
from nacl.signing import SigningKey

BASE = os.environ.get("ACCEPT_BASE", "https://127.0.0.1:8001")
PREFIX = os.environ.get("ACCEPT_PREFIX", "/d/parents")
STATE = os.environ.get("ACCEPT_STATE", os.path.expanduser("~/tinyweb-node-lab/founder-state.json"))

def founder():
    st = json.load(open(STATE))
    class I: pass
    i = I()
    i.member = SigningKey(bytes.fromhex(st["member_seed_hex"]))
    i.device = SigningKey(bytes.fromhex(st["device_seed_hex"]))
    i.member_pk = bytes(i.member.verify_key)
    i.device_pk = bytes(i.device.verify_key)
    i.cert = lambda issued: h.Ident.cert(i, issued)
    return i

def main():
    ident = founder()
    s, rows = hp.incoming(BASE, PREFIX, ident)
    print(f"{PREFIX} inbox -> {s} {json.dumps(rows)[:300]}")
    rows = [r for r in rows if r.get("status") == "delivered"]
    if not rows:
        print("NO ACCEPTABLE INVITE in the inbox yet. Nothing accepted.")
        return 0
    inv = rows[0]
    s, v = h.req(ident, "GET", BASE, f"{PREFIX}/family/id")
    has_id = s == 200 and bool(v.get("family_id"))
    if "--accept" not in sys.argv:
        print(f"DRY RUN: would accept invite {inv['invite_id']} ({inv.get('neighborhood_name')})"
              + ("" if has_id else ", giving the family its id first") + ". Re-run with --accept.")
        return 0
    s, v = hp.accept(BASE, PREFIX, ident, inv)
    print(f"accept -> {s} {json.dumps(v)[:500]}")
    return 0 if s == 200 else 1

if __name__ == "__main__":
    sys.exit(main())
