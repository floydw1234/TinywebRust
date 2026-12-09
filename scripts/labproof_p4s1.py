#!/usr/bin/env python3
"""Live lab proof for P4 slice 1 (BRIEF-p4-slice1-server-bench).

Drives the lab two-family fixture over HTTPS from the host:
  Box A = twlab  10.99.1.2:8001 (~/tinyweb-node-lab, TINYWEB_DATASETS=parents)
  Box B = twlab2 10.99.2.2:8002 (~/tinyweb-node-lab2)
Bench family A = hosted base https://10.99.1.2:8001/d/p4a (fresh lab dataset)
Bench family B = hosted base https://10.99.1.2:8001/d/p4b (fresh lab dataset)
The pre-existing primary/parents households keep unknown founder keys from
 earlier fixture runs, so the proof founds fresh p4a/p4b datasets on box A.
Identities are deterministic (seed = sha256(label)) so re-runs are stable.
Each check prints PASS/FAIL; exit non-zero on any FAIL. Lab only.
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h

A = h.A_BASE
RESULTS = []
def report(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)

FA = h.Ident("p4s1-family-a-founder")
FB = h.Ident("p4s1-hosted-founder")
MA = h.Ident("p4s1-member-a")
MB = h.Ident("p4s1-member-b")
HELP = h.Ident("p4s1-helper-a")

def cfg(base, prefix, ident):
    return h.req(ident, "GET", base, f"{prefix}/household/config")

def set_name(base, prefix, ident, name):
    return h.req(ident, "POST", base, f"{prefix}/household/config", {"household_name": name})

def main():
    # Fixture founders (idempotent: 409 = already founded is fine).
    s, v = h.setup_founder(A, "/d/p4a", FA, "P4S1 Founder A")
    report("setup: family A founded at /d/p4a", s in (200, 409), f"POST /setup/founder -> {s} {v}")
    s, v = h.setup_founder(A, "/d/p4b", FB, "P4S1 Hosted Founder")
    report("setup: hosted family founded at /d/p4b", s in (200, 409), f"POST /d/p4b/setup/founder -> {s} {v}")

    # Criterion 1: admin sets name, served back; non-admin refused.
    s, v = set_name(A, "/d/p4a", FA, "Lab House A")
    report("P4S1-1 admin sets household name (family A)", s == 200 and v.get("household_name") == "Lab House A", f"POST /household/config -> {s} {v}")
    s, v = cfg(A, "/d/p4a", MA) if False else (0, {})
    s, v = h.enroll(A, "/d/p4a", MA, "Member A", FA)
    report("setup: member A enrolled (resident, family A)", s == 200 or "already" in str(v).lower(), f"enroll -> {s} {v}")
    s, v = cfg(A, "/d/p4a", MA)
    report("P4S1-1 name served back to any member", s == 200 and v.get("household_name") == "Lab House A", f"GET /household/config -> {s} {v}")
    s, v = set_name(A, "/d/p4a", MA, "Hijack House")
    report("P4S1-1 non-admin name set refused 403", s == 403, f"POST as member -> {s} {v}")
    s, v = cfg(A, "/d/p4a", FA)
    report("P4S1-1 name unchanged after refusal", s == 200 and v.get("household_name") == "Lab House A", f"GET -> {s} {v}")
    log = open(os.path.expanduser("~/tinyweb-node-lab/node.log"), errors="replace").read()[-40000:]
    report("P4S1-1 non-admin attempt logged on the box", "is not a household admin" in log, "node.log tail checked for household config-set rejection")

    # Criterion 2: enroll into hosted family from /d/<name> base; House loads.
    s, v = set_name(A, "/d/p4b", FB, "Parents House")
    report("P4S1-2 admin sets name on hosted dataset", s == 200 and v.get("household_name") == "Parents House", f"POST /d/p4b/household/config -> {s} {v}")
    s, v = h.enroll(A, "/d/p4b", MB, "Member B", FB)
    report("P4S1-2 bench-equivalent enroll into hosted /d/p4b base", (s == 200 and v.get("membership_kind") == "resident") or "already" in str(v).lower(), f"enroll -> {s} {v}")
    s, v = h.req(MB, "GET", A, "/d/p4b/household/devices")
    report("P4S1-2 House loads on hosted base (devices)", s == 200, f"GET /d/p4b/household/devices -> {s} {str(v)[:200]}")
    s, v = h.req(MB, "GET", A, "/d/p4b/household/config")
    report("P4S1-2 hosted config serves its own name", s == 200 and v.get("household_name") == "Parents House", f"GET -> {s} {v}")
    s, v = h.create_event(A, "/d/p4b", MB, "hosted-chat-check", "p4s1-hosted")
    report("P4S1-2 record sends on hosted base (event submit)", s in (200, 202), f"POST /d/p4b/events -> {s} {v}")
    s, titles, v = h.list_event_titles(A, "/d/p4b", MB)
    report("P4S1-2 hosted record reads back on hosted base", "hosted-chat-check" in titles, f"GET /d/p4b/events -> {s} {titles}")

    # Criterion 3: two families, per-family signing isolation.
    s, v = h.create_event(A, "/d/p4a", MA, "family-a-only-check", "p4s1-aonly")
    report("P4S1-3 record sends in family A", s in (200, 202), f"POST /d/p4a/events -> {s} {v}")
    _, ta, _ = h.list_event_titles(A, "/d/p4a", MA)
    _, tb, _ = h.list_event_titles(A, "/d/p4b", MB)
    report("P4S1-3 family A record never appears in family B", "family-a-only-check" in ta and "family-a-only-check" not in tb and "hosted-chat-check" not in ta,
           f"A={ta} B={tb}")
    s1, v1 = h.req(MA, "GET", A, "/d/p4b/users")
    s2, v2 = h.req(MB, "GET", A, "/d/p4a/users")
    report("P4S1-3 per-family signing stays correct (cross reads 401)", s1 == 401 and s2 == 401, f"MA->p4b {s1}; MB->primary {s2}")

    # Criterion 4: helper in family A: helper display data, no resident listing.
    s, v = h.enroll(A, "/d/p4a", HELP, "Helper A", FA, kind="helper")
    report("P4S1-4 helper enrolled in family A (v3)", (s == 200 and v.get("membership_kind") == "helper") or "already" in str(v).lower(), f"enroll helper -> {s} {v}")
    s, roles = h.req(FA, "GET", A, "/d/p4a/family/roles")
    members = roles.get("members", []) if isinstance(roles, dict) else []
    residents = roles.get("residents", []) if isinstance(roles, dict) else []
    hrow = next((m for m in members if m.get("member_pubkey") == HELP.member_pk.hex()), {})
    report("P4S1-4 roles serve helper membership_kind (bench helper display source)",
           hrow.get("membership_kind") == "helper" and HELP.member_pk.hex() not in [m.get("member_pubkey") for m in residents],
           f"helper row={hrow} residents={[m.get('member_pubkey') for m in residents]}")
    s, users = h.req(FA, "GET", A, "/d/p4a/users")
    pks = [u.get("pubkey") for u in users.get("users", [])] if isinstance(users, dict) else []
    report("P4S1-4 helper has no room/resident entry (/users)", HELP.member_pk.hex() not in pks, f"/users pks={pks}")
    # Helper is admin-class for the name gate (founder/super/helper).
    s, v = set_name(A, "/d/p4a", HELP, "Lab House A")
    report("P4S1-4 helper (admin-class) may set household name", s == 200, f"POST as helper -> {s} {v}")

    failed = [r for r in RESULTS if not r[1]]
    print(f"P4S1 LIVE: {len(RESULTS)-len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
