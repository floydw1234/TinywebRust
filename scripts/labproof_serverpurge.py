#!/usr/bin/env python3
"""Two-box LIVE proof for the server-side hood removal purge.

Drives two scratch boxes over the real TLS listener (roster sync
included), started by scripts/run_serverpurge_scratch.sh:

  Box A (founding box)  PURGE_A_BASE  default https://10.99.42.2:18031
  Box B (family B box)  PURGE_B_BASE  default https://10.99.43.2:18032

Modes:
  main           found on A, admit family B on A and invite it; B
                 accepts from its inbox, which pairs the boxes; confirm roster
                 + event sync to B, founder-remove B on A, then verify
                 on B: /d/hood/* 404, hood absent from GET /datasets,
                 retired files under state/datasets/hood.retired-<ts>,
                 while A keeps serving its hood normally.
  restart-check  after B's node has been restarted by the runner:
                 verify the retired hood is not revived (no Maple Clan
                 clan-config / members return) and the retired files
                 still exist. A fresh empty structural hood on B is
                 acceptable per the review packet; the retired data
                 must not come back.
"""
import glob, hashlib, json, os, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h

A = os.environ.get("PURGE_A_BASE", "https://10.99.42.2:18031")
B = os.environ.get("PURGE_B_BASE", "https://10.99.43.2:18032")
A_STATE = os.environ.get("PURGE_A_STATE", "/tmp/serverpurge-a")
B_STATE = os.environ.get("PURGE_B_STATE", "/tmp/serverpurge-b")


RESULTS = []
def report(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)

FA = h.Ident("serverpurge-founder-a")
FB = h.Ident("serverpurge-household-b")
MB = h.Ident("serverpurge-household-b-member")
CLAN = "Maple Clan"
HOUSEHOLD_ID = FA.member_pk.hex()

def le64(n): return struct.pack("<Q", n)
def sha(b): return hashlib.sha256(b).digest()

def clan_sigs(name, household_name, at):
    found = FA.member.sign(sha(b"TWCLANFOUND\0" + FA.member_pk + sha(HOUSEHOLD_ID.encode()) + sha(name.encode()) + le64(at))).signature.hex()
    admit = FA.member.sign(sha(b"TWNBHADMIT\0" + FA.member_pk + FA.member_pk + le64(at))).signature.hex()
    accept = FA.member.sign(sha(b"TWNBHACCEPT\0" + FA.member_pk + FA.member_pk + le64(at))).signature.hex()
    return found, admit, accept

def roster_body(founder_ident, members, at):
    sorted_pks = sorted(members)
    digest = sha(b"TWNBHROSTER\0" + founder_ident.member_pk + le64(len(sorted_pks)) + b"".join(sorted_pks) + le64(at))
    sig = founder_ident.member.sign(digest).signature.hex()
    return {"member_pubkeys": [p.hex() for p in sorted_pks], "updated_at": at, "signature": sig}

def clan(base, ident):
    return h.req(ident, "GET", base, "/d/hood/neighborhood/clan")

def datasets(base):
    s, v = h.jhttp("GET", base, "/datasets")
    ids = [d.get("id") for d in v if isinstance(d, dict)] if isinstance(v, list) else []
    return s, ids, v

def members_of(v):
    return v.get("members", []) if isinstance(v, dict) else []

def wait_clan_b(timeout=240):
    deadline, last = time.time() + timeout, None
    while time.time() < deadline:
        s, v = clan(B, MB)
        last = (s, v)
        if s == 200 and (v.get("clan_config") or {}).get("neighborhood_name") == CLAN:
            ms = members_of(v)
            if any(m.get("household_founder_pubkey") == FB.member_pk.hex() and m.get("status") == "active" for m in ms):
                return True, last
        time.sleep(5)
    return False, last

def retired_dirs():
    return sorted(glob.glob(os.path.join(B_STATE, "state", "datasets", "hood.retired-*")))

def make_invite(expires):
    """A box-URL invite for family B (same shape as labproof_founding)."""
    id_bytes = hashlib.sha256(b"serverpurge-invite").digest()[:16]
    word_key = sha(b"TWREMOTEWORDS1\0" + id_bytes + b"maple river stone")
    verifier = sha(b"TWREMOTEVERIFIER\0" + word_key)
    sig = FA.member.sign(sha(b"TWREMOTEINVITE2\0" + id_bytes + bytes([0]) + FA.member_pk + bytes([0])
                             + sha(HOUSEHOLD_ID.encode()) + le64(expires) + verifier)).signature.hex()
    return {
        "invite_id": id_bytes.hex(),
        "neighborhood_name": CLAN,
        "neighborhood_dataset": "hood",
        "neighborhood_founder_pubkey": HOUSEHOLD_ID,
        "neighborhood_household_id": HOUSEHOLD_ID,
        "founding_box_url": A,
        "target_box_url": B,
        "invited_household_founder_pubkey": FB.member_pk.hex(),
        "invited_household_name": "Household B",
        "member_families": [{"household_founder_pubkey": HOUSEHOLD_ID, "household_name": "Founding Household"}],
        "expires_at": expires,
        "verifier_hash": verifier.hex(),
        "sealed_payload": "c2VhbGVkLXNlcnZlcnB1cmdlLWludml0ZQ",
        "signature": sig,
    }

def main_mode():
    s, v = h.setup_founder(A, "", FA, "Founder A")
    report("setup: home founded on A", s in (200, 409), f"-> {s}")
    s, v = h.setup_founder(A, "/d/hood", FA, "Founder A")
    report("setup: hood founded on A", s in (200, 409), f"-> {s}")
    s, v = h.setup_founder(B, "", FB, "Founder B")
    report("setup: home founded on B", s in (200, 409), f"-> {s}")
    s, v = h.setup_founder(B, "/d/hood", FA, "Founder A")
    report("setup: hood replica seeded on B", s in (200, 409), f"-> {s}")

    at = h.now()
    found, admit, accept = clan_sigs(CLAN, "Founding Household", at)
    s, v = h.req(FA, "POST", A, "/d/hood/neighborhood/found",
                 {"neighborhood_name": CLAN, "household_id": HOUSEHOLD_ID,
                  "founding_household_name": "Founding Household", "founded_at": at,
                  "signature": found, "admit_signature": admit, "accept_signature": accept})
    ok = s == 200 and v.get("clan_config", {}).get("neighborhood_name") == CLAN and v.get("member", {}).get("status") == "active"
    report("found: clan founded on A (config + founding household active)", ok, f"-> {s} {v}")

    # Admit family B on A, invite it by box URL, and B accepts from its
    # Front Door inbox. Accepting pairs the two boxes for the hood.
    at = h.now()
    sig = h.neighborhood_sig(b"TWNBHADMIT\0", FA, FA.member_pk, FB.member_pk, at)
    s, v = h.jhttp("POST", A, "/d/hood/neighborhood/admit",
                   {"neighborhood_founder_pubkey": HOUSEHOLD_ID,
                    "household_founder_pubkey": FB.member_pk.hex(),
                    "household_name": "Household B", "admitted_at": at, "admit_signature": sig})
    report("admit: family B admitted (pending) on A", s == 200 and v.get("status") == "pending", f"-> {s} {v}")

    inv = make_invite(h.now() + 24 * 3600)
    s, v = h.req(FA, "POST", A, "/neighborhood/invite", inv)
    report("invite: delivered box-to-box into B's inbox", s == 200 and v.get("delivered") is True, f"-> {s} {v}")

    at = h.now()
    sig = h.neighborhood_sig(b"TWNBHACCEPT\0", FB, FA.member_pk, FB.member_pk, at)
    s, v = h.req(FB, "POST", B, "/frontdoor/inbox/accept",
                 {"invite_id": inv["invite_id"], "accepted_at": at, "accept_signature": sig,
                  "family_roster": roster_body(FB, [FB.member_pk, MB.member_pk], at)})
    ok = s == 200 and v.get("status") == "accepted" and v.get("member", {}).get("status") == "active"
    report("accept: family B accepts from its inbox (active, boxes paired)", ok, f"-> {s} {v}")
    _, hb_health = h.jhttp("GET", B, "/health")

    # Confirm sync: clan + active B membership replicate to B's hood.
    ok, last = wait_clan_b()
    report("sync: clan + active family B replicated to B hood", ok, f"last={last}")

    s, v = h.create_event(A, "/d/hood", FA, "serverpurge-bulletin-1", "serverpurge-b1")
    report("sync: bulletin post on A hood", s in (200, 202), f"-> {s} {v}")
    ok, last = h.wait_event(B, "/d/hood", FA, "serverpurge-bulletin-1", timeout=240)
    report("sync: bulletin on A appears on B hood", ok, f"wait B: {last}")

    s, v = clan(B, MB)
    report("pre-remove: B serves hood clan", s == 200 and (v.get("clan_config") or {}).get("neighborhood_name") == CLAN, f"-> {s}")
    s, ids, _ = datasets(B)
    report("pre-remove: hood listed in B GET /datasets", s == 200 and "hood" in ids, f"-> {s} {ids}")
    s, v = clan(A, FA)
    report("pre-remove: A serves hood clan", s == 200 and (v.get("clan_config") or {}).get("neighborhood_name") == CLAN, f"-> {s}")

    # Founder removes family B on A.
    rat = h.now()
    rsig = FA.member.sign(sha(b"TWNBHREMOVE\0" + FA.member_pk + FB.member_pk + le64(rat))).signature.hex()
    s, v = h.jhttp("POST", A, "/d/hood/neighborhood/remove",
                   {"neighborhood_founder_pubkey": HOUSEHOLD_ID,
                    "household_founder_pubkey": FB.member_pk.hex(),
                    "removed_at": rat, "signature": rsig,
                    "peer_node_pubkey": hb_health.get("node_pubkey")})
    report("remove: neighborhood founder removes B on A", s == 200 and v.get("status") == "removed", f"-> {s} {v}")

    # Tombstone must replicate to B and retire B's local copy. Polling
    # B's clan/datasets is itself a router touch, which is exactly the
    # observation surface the brief specifies.
    deadline, last = time.time() + 240, None
    retired = False
    while time.time() < deadline:
        s, v = clan(B, MB)
        last = (s, v)
        if s == 404:
            retired = True; break
        time.sleep(5)
    report("purge: B /d/hood/neighborhood/clan returns 404 after replicated tombstone", retired, f"last={last}")

    s, v = clan(B, FB)
    report("purge: B clan 404 also for family B founder", s == 404, f"-> {s} {v}")
    s, v = h.req(MB, "GET", B, "/d/hood/neighborhood/members")
    report("purge: B /d/hood/neighborhood/members returns 404", s == 404, f"-> {s} {v}")

    s, ids, raw = datasets(B)
    report("purge: hood absent from B GET /datasets", s == 200 and "hood" not in ids, f"-> {s} {ids}")

    dirs = retired_dirs()
    db_ok = False
    for d in dirs:
        db = os.path.join(d, "storage", "tinyweb.db")
        if os.path.isfile(db) and os.path.getsize(db) > 0:
            db_ok = True
    report("purge: retired files exist under B state/datasets/hood.retired-<ts> with DB intact",
           len(dirs) >= 1 and db_ok, f"dirs={dirs} db_ok={db_ok}")
    orig = os.path.join(B_STATE, "state", "datasets", "hood")
    orig_db = os.path.join(orig, "storage", "tinyweb.db")
    report("purge: original B hood dataset dir moved aside (not still serving)",
           not os.path.isdir(orig) and not os.path.isfile(orig_db),
           f"orig_exists={os.path.isdir(orig)} orig_db_exists={os.path.isfile(orig_db)} retired={dirs}")

    s, v = clan(A, FA)
    ms = members_of(v)
    fa_active = any(m.get("household_founder_pubkey") == HOUSEHOLD_ID and m.get("status") == "active" for m in ms)
    report("unaffected: A still serves hood clan (founder active)",
           s == 200 and (v.get("clan_config") or {}).get("neighborhood_name") == CLAN and fa_active, f"-> {s} {v}")
    s, ids, _ = datasets(A)
    report("unaffected: hood still listed in A GET /datasets", s == 200 and "hood" in ids, f"-> {s} {ids}")

    failed = [n for n, ok in RESULTS if not ok]
    print(f"SERVERPURGE MAIN: {len(RESULTS)-len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0

def restart_mode():
    s, v = h.jhttp("GET", B, "/health")
    report("restart: B node healthy after restart", s == 200, f"-> {s}")
    s, ids, raw = datasets(B)
    report("restart: B GET /datasets answered", s == 200, f"-> {s} {ids}")
    print(f"  note: B /datasets ids after restart = {ids} (fresh empty structural hood is acceptable; retired data must not return)", flush=True)
    # The retired hood must not be revived: no Maple Clan config and
    # no family-B / founding membership may be served again.
    revived, details = False, []
    for label, ident in (("FA", FA), ("FB", FB), ("MB", MB)):
        s, v = clan(B, ident)
        details.append(f"{label}:{s}:{(v.get('clan_config') or {}).get('neighborhood_name') if isinstance(v, dict) else v}")
        if s == 200 and (v.get("clan_config") or {}).get("neighborhood_name") == CLAN:
            revived = True
        if s == 200 and any(m.get("status") in ("active", "removed", "withdrawn") for m in members_of(v)):
            revived = True
    report("restart: retired hood not revived on B (no clan config / members served)", not revived, f"{details}")
    dirs = retired_dirs()
    db_ok = any(os.path.isfile(os.path.join(d, "storage", "tinyweb.db")) and os.path.getsize(os.path.join(d, "storage", "tinyweb.db")) > 0 for d in dirs)
    report("restart: retired files still exist under hood.retired-<ts> with DB intact", len(dirs) >= 1 and db_ok, f"dirs={dirs} db_ok={db_ok}")
    s, v = clan(A, FA)
    report("restart: A still serves hood clan normally", s == 200 and (v.get("clan_config") or {}).get("neighborhood_name") == CLAN, f"-> {s}")
    failed = [n for n, ok in RESULTS if not ok]
    print(f"SERVERPURGE RESTART-CHECK: {len(RESULTS)-len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "main"
    raise SystemExit(main_mode() if mode == "main" else restart_mode())
