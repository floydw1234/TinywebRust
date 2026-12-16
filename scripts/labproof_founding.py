#!/usr/bin/env python3
"""Bench driver + two-box proof for the neighborhood founding flow.

This is the bench-side test UI hook for the founding flow (the
worktree has no webui/ tree; the bench drives these exact signed
routes). It drives two scratch boxes over HTTPS:

  Box A (founding box)  FOUND_A_BASE  default https://127.0.0.1:18021
  Box B (invited family) FOUND_B_BASE default https://127.0.0.1:18022

Both nodes are started (by the operator of this proof) with
TINYWEB_DATASETS=hood TINYWEB_NEIGHBORHOOD_DATASETS=hood and state
roots FOUND_A_STATE / FOUND_B_STATE (node keys are read from
<state>/state/keys/node_private.key for pair requests).

Flow proven: founder creates on A; family on B is invited by box
URL (direct delivery into B's Front Door inbox), sees the pending
join, declines -> nothing in the clan; re-invited, accepts ->
bulletin (hood event) on A appears on B; a third household never
invited gets 401; B withdraws -> tombstone observed at its owner
(A, where the withdraw is executed; B retires its hood copy by
design, so the tombstone row is read at A, then the harness waits
until B's members endpoint shows the retirement (404) before
attempting rejoin); rejoin-on-B is EXPECTED-FAIL pending William's
model decision (purge-on-withdraw vs visible withdrawn tombstone);
then the neighborhood founder removes B -> tombstone at owner (A)
and replication stops. At found/accept each founder supplies a
founder-signed family_roster (same record as
scripts/labproof_serverpurge.py), so the roster copies replicate —
the peer merge refuses unsigned box-derived placeholders by design.

Current model (CB-1): primary founder setup only (hood founder
setup retired Dec 16); found/admit/accept run before pairing.
Pair approval on B's still-empty hood store has no authorized
approver on this server, so the script stops there with an
explicit bootstrap message (exit 2) instead of seeding any
workaround; the replication steps after pairing run only when
pairing approves on both boxes. See
briefs/BRIEF-labproof-founding-refresh.md.

Withdraw harness (Dec 16): the founding proof script is a harness,
not a product writer — it observes the tombstone at its owner (A's
roster/members view). See briefs/BRIEF-withdraw-harness.md.
Harness-fix (Dec 16): after the owner observation, wait until B has
applied the withdraw (B members retirement) before rejoin, and supply
founder-signed rosters at found/accept. See
briefs/BRIEF-harness-fix.md.
"""
import hashlib, json, os, struct, sys, time
from urllib.parse import urlparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h

A = os.environ.get("FOUND_A_BASE", "https://127.0.0.1:18021")
B = os.environ.get("FOUND_B_BASE", "https://127.0.0.1:18022")

def _host(base):
    return urlparse(base).hostname or "127.0.0.1"

A_HOST = _host(A)
B_HOST = _host(B)
A_STATE = os.environ.get("FOUND_A_STATE", "/tmp/founding-a")
B_STATE = os.environ.get("FOUND_B_STATE", "/tmp/founding-b")
A_NODE_KEY = f"{A_STATE}/state/keys/node_private.key"
B_NODE_KEY = f"{B_STATE}/state/keys/node_private.key"
A_PORT = int(A.rsplit(":", 1)[1])
B_PORT = int(B.rsplit(":", 1)[1])

RESULTS = []
EXPECTED_FAILS = []
def report(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)

def report_expected_fail(name, detail=""):
    # Named EXPECTED-FAIL: never a pass. Tallied separately and keeps
    # the overall exit nonzero while it stands (see final tally).
    EXPECTED_FAILS.append(name)
    print(f"EXPECTED-FAIL  {name}  {detail}", flush=True)

FA = h.Ident("founding-founder-a")
FB = h.Ident("founding-household-b")
GHOST = h.Ident("founding-ghost")
CLAN = "Maple Clan"
HOUSEHOLD_ID = FA.member_pk.hex()

def le64(n): return struct.pack("<Q", n)
def sha(b): return hashlib.sha256(b).digest()

def clan_sigs(name, household_name, at):
    found = FA.member.sign(sha(b"TWCLANFOUND\0" + FA.member_pk + sha(HOUSEHOLD_ID.encode()) + sha(name.encode()) + le64(at))).signature.hex()
    admit = FA.member.sign(sha(b"TWNBHADMIT\0" + FA.member_pk + FA.member_pk + le64(at) + sha(household_name.encode()))).signature.hex()
    accept = FA.member.sign(sha(b"TWNBHACCEPT\0" + FA.member_pk + FA.member_pk + le64(at) + sha(household_name.encode()))).signature.hex()
    return found, admit, accept

def roster_body(founder_ident, members, at):
    # Founder-signed family roster: same record, same digest, same
    # signing owner (the founder member key) as
    # scripts/labproof_serverpurge.py roster_body. The box verifies it
    # (parse_family_roster_body) and records it signed; peer sync then
    # stores the copy through the unchanged replicated merge.
    sorted_pks = sorted(members)
    digest = sha(b"TWNBHROSTER\0" + founder_ident.member_pk + le64(len(sorted_pks)) + b"".join(sorted_pks) + le64(at))
    sig = founder_ident.member.sign(digest).signature.hex()
    return {"member_pubkeys": [p.hex() for p in sorted_pks], "updated_at": at, "signature": sig}

def make_invite(label, expires):
    id_bytes = hashlib.sha256(("founding-invite-" + label).encode()).digest()[:16]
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
        "sealed_payload": "c2VhbGVkLWZvdW5kaW5nLWludml0ZQ",
        "signature": sig,
    }, word_key

def admit_b(at):
    sig = h.neighborhood_sig(b"TWNBHADMIT\0", FA, FA.member_pk, FB.member_pk, "Household B", at)
    return h.jhttp("POST", A, "/d/hood/neighborhood/admit",
                   {"neighborhood_founder_pubkey": HOUSEHOLD_ID,
                    "household_founder_pubkey": FB.member_pk.hex(),
                    "household_name": "Household B", "admitted_at": at,
                    "admit_signature": sig})

def members(base, ident=FA):
    # HTTP status is explicit: a non-200 (or a 200 without a members
    # list) is never presented as an empty roster. Returns
    # (http_status, rows_or_None, raw_body); rows is None unless a
    # 200 roster was actually observed. http_status 0 means a 200
    # response carried no valid roster (malformed), so callers'
    # `http == 200` checks still fail closed.
    s, v = h.req(ident, "GET", base, "/d/hood/neighborhood/members")
    if not isinstance(v, dict) or not isinstance(v.get("members"), list):
        return (s if s != 200 else 0), None, v
    if s != 200:
        return s, None, v
    return s, v["members"], v

def member_status(base, founder_pk, ident=FA):
    # Returns (http_status, member_status_or_None). Callers must check
    # the HTTP status: (404, None) means "no roster observed", which
    # differs from (200, None) "row absent from an observed roster".
    s, ms, _v = members(base, ident)
    if ms is None:
        return s, None
    for m in ms:
        if m.get("household_founder_pubkey") == founder_pk:
            return s, m.get("status")
    return s, None

def wait_status(base, founder_pk, want, timeout=240):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = member_status(base, founder_pk)
        if last[0] == 200 and last[1] == want: return True, last
        time.sleep(5)
    return False, last

def wait_retired(base, founder_pk, timeout=240):
    # B-applied evidence for a tombstone: the retired copy's explicit
    # HTTP 404, or a visible withdrawn/removed row at HTTP 200. The
    # stale pre-tombstone (200, 'active') row, a (200, None) absent
    # row, and every other HTTP status are not applied evidence, so
    # no error response is ever read as retirement.
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = member_status(base, founder_pk)
        if last[0] == 404 or (last[0] == 200 and last[1] in ("withdrawn", "removed")):
            return True, last
        time.sleep(5)
    return False, last

def pair_hood():
    _, ha = h.jhttp("GET", A, "/health"); _, hb = h.jhttp("GET", B, "/health")
    from nacl.signing import SigningKey
    a_pk = bytes(SigningKey(open(A_NODE_KEY, 'rb').read()[:32]).verify_key).hex()
    b_pk = bytes(SigningKey(open(B_NODE_KEY, 'rb').read()[:32]).verify_key).hex()
    s, v = h.node_req(A_NODE_KEY, "POST", B, "/d/hood/sync/pair/request",
                      {"node_pubkey": a_pk, "address": A_HOST, "api_port": A_PORT,
                       "gossip_port": 19021, "tls_cert_sha256": ha.get("tls_cert_sha256")})
    report("pair: A->B hood pair request", s == 200, f"{s} {v}")
    b_results = []
    rid = v.get("request_id")
    if rid:
        for who, ident in (("FA", FA), ("FB", FB)):
            s2, v2 = h.req(ident, "POST", B, "/d/hood/sync/pair/approve", {"request_id": rid})
            b_results.append((who, s2))
            report(f"pair: B approves A (hood, by {who})", s2 == 200, f"{s2} {v2}")
    s, v = h.node_req(B_NODE_KEY, "POST", A, "/d/hood/sync/pair/request",
                      {"node_pubkey": b_pk, "address": B_HOST, "api_port": B_PORT,
                       "gossip_port": 19022, "tls_cert_sha256": hb.get("tls_cert_sha256")})
    report("pair: B->A hood pair request", s == 200, f"{s} {v}")
    a_ok = False
    rid = v.get("request_id")
    if rid:
        s2, v2 = h.req(FA, "POST", A, "/d/hood/sync/pair/approve", {"request_id": rid})
        a_ok = s2 == 200
        report("pair: A approves B (hood, by FA)", a_ok, f"{s2} {v2}")
    b_ok = any(s2 == 200 for _, s2 in b_results)
    return hb, a_ok, b_ok, b_results

def main():
    # Setup (current model, CB-1): primary founder setup only, on A and
    # B. Hood datasets hold families, not seeded founder rows; hood
    # authority comes from founding below, never from founder setup.
    s, v = h.setup_founder(A, "", FA, "Founder A")
    report("setup: home founded on A", s in (200, 409), f"-> {s}")
    s, v = h.setup_founder(B, "", FB, "Founder B")
    report("setup: home founded on B", s in (200, 409), f"-> {s}")

    # Create: FA founds the clan on A's hood (before any pairing).
    at = h.now()
    found, admit, accept = clan_sigs(CLAN, "Founding Household", at)
    s, v = h.req(FA, "POST", A, "/d/hood/neighborhood/found",
                 {"neighborhood_name": CLAN, "household_id": HOUSEHOLD_ID,
                  "founding_household_name": "Founding Household", "founded_at": at,
                  "signature": found, "admit_signature": admit, "accept_signature": accept,
                  "family_roster": roster_body(FA, [FA.member_pk], at)})
    ok = s == 200 and v.get("clan_config", {}).get("neighborhood_name") == CLAN \
        and v.get("member", {}).get("status") == "active"
    report("create: clan founded on A (config + founding household active)", ok, f"-> {s} {v}")

    # Invite #1 by box URL -> direct delivery into B's inbox.
    expires = h.now() + 24 * 3600
    inv1, _wk = make_invite("one", expires)
    s, v = admit_b(h.now())
    report("invite: hood admission pending for B", s == 200 and v.get("status") == "pending", f"-> {s} {v}")
    s, v = h.req(FA, "POST", A, "/neighborhood/invite", inv1)
    ok = s == 200 and v.get("transport") == "direct" and v.get("delivered") is True
    report("invite: issued by box URL, delivered box-to-box", ok, f"-> {s} {v}")
    s, v = h.req(FB, "GET", B, "/frontdoor/inbox")
    inc = v.get("incoming", []) if isinstance(v, dict) else []
    ok = s == 200 and len(inc) == 1 and inc[0].get("neighborhood_name") == CLAN \
        and inc[0].get("member_families", [{}])[0].get("household_name") == "Founding Household" \
        and inc[0].get("transport") == "direct"
    report("buy-in: B founder sees pending join in Front Door inbox", ok, f"-> {s} {v}")
    s, v = h.req(GHOST, "GET", B, "/frontdoor/inbox")
    report("buy-in: never-invited key gets nothing from inbox", s == 401, f"-> {s}")

    # Decline -> invite burned, nothing in the clan.
    dat = h.now()
    dsig = FB.member.sign(sha(b"TWNBHDECLIN\0" + FA.member_pk + FB.member_pk
                              + sha(inv1["invite_id"].encode()) + le64(dat))).signature.hex()
    s, v = h.req(FB, "POST", B, "/frontdoor/inbox/decline",
                 {"invite_id": inv1["invite_id"], "declined_at": dat, "signature": dsig})
    ok = s == 200 and v.get("status") == "declined" \
        and v.get("cleanup", {}).get("hood_pending_deleted") is True \
        and v.get("cleanup", {}).get("founder_inbox_marked") is True
    report("decline: B declines from inbox (cleanup forwarded)", ok, f"-> {s} {v}")
    hs, st = member_status(A, FB.member_pk.hex())
    report("decline: nothing about B persists in the clan on A", hs == 200 and st is None, f"members HTTP {hs} status for B={st}")
    s, v = h.req(FA, "GET", A, "/frontdoor/inbox")
    out = v.get("outgoing", []) if isinstance(v, dict) else []
    report("decline: founder sent-state shows declined",
           any(o.get("invite_id") == inv1["invite_id"] and o.get("status") == "declined" for o in out), f"-> {out}")

    # Re-invite -> accept -> bulletin replicates.
    inv2, _wk2 = make_invite("two", h.now() + 24 * 3600)
    s, v = admit_b(h.now())
    report("re-invite: hood admission pending again", s == 200 and v.get("status") == "pending", f"-> {s}")
    s, v = h.req(FA, "POST", A, "/neighborhood/invite", inv2)
    report("re-invite: delivered box-to-box", s == 200 and v.get("delivered") is True, f"-> {s}")
    aat = h.now()
    asig = FB.member.sign(sha(b"TWNBHACCEPT\0" + FA.member_pk + FB.member_pk + le64(aat) + sha(b"Household B"))).signature.hex()
    s, v = h.req(FB, "POST", B, "/frontdoor/inbox/accept",
                 {"invite_id": inv2["invite_id"], "accepted_at": aat, "accept_signature": asig,
                  "family_roster": roster_body(FB, [FB.member_pk], aat)})
    ok = s == 200 and v.get("status") == "accepted" and v.get("member", {}).get("status") == "active"
    report("accept: B buys in from inbox, active on founding hood", ok, f"-> {s} {v}")
    hs, st = member_status(A, FB.member_pk.hex())
    report("accept: B active on founding hood (A)", hs == 200 and st == "active", f"members HTTP {hs} status for B on A={st}")

    # Pair hood datasets only after found/admit/accept (current model).
    # On B's still-empty hood store there is no authorized pair-approver
    # on this server (see brief): stop explicitly there, with no seeded
    # workaround and no silent pass. Replication steps below run only
    # when pairing approves on both boxes.
    hb_health, a_ok, b_ok, b_results = pair_hood()
    b_both_401 = len(b_results) == 2 and all(s2 == 401 for _, s2 in b_results)
    if not b_ok and b_both_401:
        print("STOP bootstrap: POST /d/hood/sync/pair/approve on B (empty hood store) has no authorized pair-approver: FA and FB both 401 User not registered. Pairing bootstrap missing on this server; replication-dependent founding steps not run.", flush=True)
        print("FOUNDING LIVE: STOPPED at pair-approve bootstrap (exit 2; not a pass)", flush=True)
        return 2
    if not (a_ok and b_ok):
        failed = [n for n, ok in RESULTS if not ok]
        print(f"FOUNDING LIVE: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
        return 1
    time.sleep(8)

    # Clan-config replicates to B's hood.
    clan_ok, last = False, None
    deadline = time.time() + 240
    while time.time() < deadline:
        s, v = h.req(FA, "GET", B, "/d/hood/neighborhood/clan")
        last = (s, v)
        if s == 200 and (v.get("clan_config") or {}).get("neighborhood_name") == CLAN:
            clan_ok = True; break
        time.sleep(5)
    report("create: clan-config replicated to B hood", clan_ok, f"last={last}")

    ok, last = wait_status(B, FB.member_pk.hex(), "active")
    report("accept: active membership replicated to B hood", ok, f"last={last}")
    s, v = h.create_event(A, "/d/hood", FA, "founding-bulletin-1", "founding-b1")
    report("bulletin: post on A hood", s in (200, 202), f"-> {s}")
    ok, last = h.wait_event(B, "/d/hood", FA, "founding-bulletin-1", timeout=240)
    report("bulletin: post on A appears on B", ok, f"wait B: {last}")
    s, v = h.req(GHOST, "GET", A, "/d/hood/users")
    report("isolation: third household never invited gets 401 in hood", s == 401, f"-> {s}")

    # Withdraw (own founder; executed on A, so A's roster is the tombstone
    # owner view), then rejoin via a third invite. B retires its hood copy
    # when the tombstone applies (purge-on-withdraw), so the tombstone row
    # is read at A; the harness then waits until B's members endpoint
    # shows the retirement (404) before attempting rejoin, so the rejoin
    # poll can never credit B's stale pre-withdraw active row.
    wat = h.now()
    wsig = FB.member.sign(sha(b"TWNBHWITHDR\0" + FA.member_pk + FB.member_pk + le64(wat))).signature.hex()
    s, v = h.jhttp("POST", A, "/d/hood/neighborhood/withdraw",
                   {"neighborhood_founder_pubkey": HOUSEHOLD_ID,
                    "household_founder_pubkey": FB.member_pk.hex(),
                    "removed_at": wat, "signature": wsig})
    report("withdraw: B's founder withdraws B", s == 200 and v.get("status") == "withdrawn", f"-> {s} {v}")
    ok, last = wait_status(A, FB.member_pk.hex(), "withdrawn")
    report("withdraw: tombstone at owner (A roster/members view)", ok, f"last=(http, member_status)={last}")
    ok_r, last_r = wait_retired(B, FB.member_pk.hex())
    report("withdraw: B applied tombstone (B members shows retirement)", ok_r, f"last=(http, member_status)={last_r}")
    if not ok_r:
        # Fail closed: without B-applied evidence the rejoin poll could
        # credit B's stale pre-withdraw active row. Stop the tail here.
        failed = [n for n, ok in RESULTS if not ok]
        print(f"FOUNDING LIVE: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
        if EXPECTED_FAILS:
            print(f"FOUNDING LIVE: {len(EXPECTED_FAILS)} EXPECTED-FAIL pending model decision (purge-on-withdraw vs visible withdrawn tombstone): {EXPECTED_FAILS}")
        return 1
    inv3, _wk3 = make_invite("three", h.now() + 24 * 3600)
    s, v = admit_b(h.now())
    report("rejoin: hood admission pending (third invite)", s == 200 and v.get("status") == "pending", f"-> {s}")
    s, v = h.req(FA, "POST", A, "/neighborhood/invite", inv3)
    report("rejoin: third invite delivered", s == 200 and v.get("delivered") is True, f"-> {s}")
    aat = h.now()
    asig = FB.member.sign(sha(b"TWNBHACCEPT\0" + FA.member_pk + FB.member_pk + le64(aat) + sha(b"Household B"))).signature.hex()
    s, v = h.req(FB, "POST", B, "/frontdoor/inbox/accept",
                 {"invite_id": inv3["invite_id"], "accepted_at": aat, "accept_signature": asig,
                  "family_roster": roster_body(FB, [FB.member_pk], aat)})
    report("rejoin: B accepts again", s == 200 and v.get("status") == "accepted", f"-> {s} {v}")
    ok, last = wait_status(B, FB.member_pk.hex(), "active")
    if ok:
        report("rejoin: active again on B hood", True, f"last=(http, member_status)={last}")
    else:
        # Under current purge-on-withdraw semantics B's hood is retired
        # (members endpoint 404), so this poll is expected to time out.
        # Named EXPECTED-FAIL pending William's model decision
        # (purge-on-withdraw vs visible withdrawn tombstone); never a
        # pass, and no other check is weakened because of it.
        report_expected_fail("rejoin: active again on B hood (pending model decision: purge-on-withdraw vs visible withdrawn tombstone)", f"last=(http, member_status)={last}")

    # Removal by the neighborhood founder stops replication.
    rat = h.now()
    rsig = FA.member.sign(sha(b"TWNBHREMOVE\0" + FA.member_pk + FB.member_pk + le64(rat))).signature.hex()
    s, v = h.jhttp("POST", A, "/d/hood/neighborhood/remove",
                   {"neighborhood_founder_pubkey": HOUSEHOLD_ID,
                    "household_founder_pubkey": FB.member_pk.hex(),
                    "removed_at": rat, "signature": rsig,
                    "peer_node_pubkey": hb_health.get("node_pubkey")})
    report("remove: neighborhood founder removes B", s == 200 and v.get("status") == "removed", f"-> {s} {v}")
    # Same owner rule as withdraw: retirement fires on `removed` too,
    # before B's next GET is served, so B's members endpoint can never
    # return the removed row. Observe the tombstone at its owner (A);
    # the replication-stopped bulletin check below still covers B.
    ok, last = wait_status(A, FB.member_pk.hex(), "removed")
    report("remove: tombstone at owner (A roster/members view)", ok, f"last=(http, member_status)={last}")
    hs, ms, _v = members(A)
    active = [m for m in ms if m.get("status") == "active"] if hs == 200 else []
    report("remove: A member list has only the founding household active",
           hs == 200 and len(active) == 1 and active[0].get("household_founder_pubkey") == HOUSEHOLD_ID, f"members HTTP {hs} -> {ms}")
    s, v = h.create_event(A, "/d/hood", FA, "founding-after-remove", "founding-ar")
    report("remove: new bulletin post on A", s in (200, 202), f"-> {s}")
    time.sleep(90)
    s, titles, v = h.list_event_titles(B, "/d/hood", FA)
    report("remove: replication to B stopped (new post absent on B)",
           "founding-after-remove" not in titles, f"B titles={titles}")

    failed = [n for n, ok in RESULTS if not ok]
    print(f"FOUNDING LIVE: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    if EXPECTED_FAILS:
        print(f"FOUNDING LIVE: {len(EXPECTED_FAILS)} EXPECTED-FAIL pending model decision (purge-on-withdraw vs visible withdrawn tombstone): {EXPECTED_FAILS}")
    return 1 if (failed or EXPECTED_FAILS) else 0

if __name__ == "__main__":
    raise SystemExit(main())
