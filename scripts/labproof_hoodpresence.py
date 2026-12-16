#!/usr/bin/env python3
"""Live two-box check: replicated-founder hood presence-challenge mint.

Bench-side driver for BRIEF-hood-presence-replicated (briefs/
BRIEF-hood-presence-replicated.md, incl. Dec 16 addendum). Started
by scripts/run_hoodpresence_scratch.sh, which exports the founding
harness env (FOUND_A_BASE / FOUND_B_BASE / FOUND_A_STATE /
FOUND_B_STATE, read by scripts/labproof_founding.py at import;
defaults https://127.0.0.1:18021 / :18022) pointing at the
hoodpresence scratch fixtures.

Founding harness pattern from scripts/labproof_founding.py (reused
by import: FA/FB identities, founding sigs, founder-signed rosters,
invite/admit/accept, pair_hood). Decisive steps added: after A<->B
hood pairing + replication, a fresh enroll/begin pending enrollment
on the receiving hood, then enroll/presence-challenge minted by a
founder whose hood membership arrived only by replication.

Exit 0: every harness check passed. Exit 1: a check failed (or
replication did not land). Exit 2: pairing incomplete (harness
stopped before replication). Mint verdicts are in the MINT-RESULT
lines and the closing HOODPRESENCE LIVE tally.
"""
import hashlib, os, re, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h
import labproof_founding as F

A, B = F.A, F.B
FA, FB, GHOST = F.FA, F.FB, F.GHOST
MA = h.Ident("hoodpresence-ordinary-member")  # ordinary roster member of FB's family (non-founder)

def le64(n): return struct.pack("<Q", n)
def sha(b): return hashlib.sha256(b).digest()

def wait_device(base, ident, label, timeout=240):
    # HTTP witness that this founder's device row landed on `base`'s hood
    # store: GET /d/hood/devices?member=<self> lists own rows. Polls until
    # the ident's own device appears active. (Member-row waits alone are
    # NOT a witness on A: FB's A-side row arrives pre-pairing via
    # frontdoor accept forwarding, before any snapshot device lands.)
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        s, v = h.req(ident, "GET", base, "/d/hood/devices", query=f"member={ident.member_pk.hex()}")
        last = (s, v)
        devs = v.get("devices", []) if isinstance(v, dict) else []
        if s == 200 and any(d.get("device_pubkey") == ident.device_pk.hex() and d.get("status") == "active" for d in devs):
            return True, last
        time.sleep(5)
    return False, last

def mint(label, minter, base, minter_label, want_mint=True):
    joiner = h.Ident(f"hoodpresence-joiner-{label}")
    s, v = h.jhttp("POST", base, "/d/hood/enroll/begin",
                   {"member_pubkey": joiner.member_pk.hex(), "device_pubkey": joiner.device_pk.hex(),
                    "display_name": f"Joiner {label}", "device_cert": joiner.cert(h.now()).hex()})
    code = v.get("code") if isinstance(v, dict) else None
    F.report(f"mint[{label}]: enroll/begin on {minter_label} box", s == 200 and bool(code), f"-> {s} {v if s != 200 else 'code issued'}")
    if not code:
        print(f"MINT-RESULT {label}: NO-CODE begin={s}", flush=True)
        return s, v
    s2, v2 = h.req(minter, "POST", base, "/d/hood/enroll/presence-challenge", {"code": code})
    nonce = v2.get("nonce", "") if isinstance(v2, dict) else ""
    minted = s2 == 200 and bool(re.fullmatch(r"[0-9a-f]{64}", nonce or "")) and isinstance(v2.get("expires_at"), int)
    print(f"MINT-RESULT {label}: minter={minter_label} box={base} HTTP {s2} nonce={'yes' if minted else '-'} body={v2}", flush=True)
    F.report(f"mint[{label}]: presence-challenge by {minter_label}", minted if want_mint else (not minted), f"-> {s2} {v2}")
    return s2, v2

def main():
    # Primary founder setup + founding (labproof_founding pattern).
    s, v = h.setup_founder(A, "", FA, "Founder A")
    F.report("setup: home founded on A", s in (200, 409), f"-> {s}")
    s, v = h.setup_founder(B, "", FB, "Founder B")
    F.report("setup: home founded on B", s in (200, 409), f"-> {s}")

    at = h.now()
    found, admit, accept = F.clan_sigs(F.CLAN, "Founding Household", at)
    s, v = h.req(FA, "POST", A, "/d/hood/neighborhood/found",
                 {"neighborhood_name": F.CLAN, "household_id": F.HOUSEHOLD_ID,
                  "founding_household_name": "Founding Household", "founded_at": at,
                  "signature": found, "admit_signature": admit, "accept_signature": accept,
                  "family_roster": F.roster_body(FA, [FA.member_pk], at)})
    ok = s == 200 and v.get("member", {}).get("status") == "active"
    F.report("create: clan founded on A", ok, f"-> {s} {v}")

    inv, _wk = F.make_invite("hp-one", h.now() + 24 * 3600)
    s, v = F.admit_b(h.now())
    F.report("invite: hood admission pending for B", s == 200 and v.get("status") == "pending", f"-> {s} {v}")
    s, v = h.req(FA, "POST", A, "/neighborhood/invite", inv)
    F.report("invite: delivered box-to-box", s == 200 and v.get("delivered") is True, f"-> {s} {v}")
    s, v = h.req(FB, "GET", B, "/frontdoor/inbox")
    inc = v.get("incoming", []) if isinstance(v, dict) else []
    F.report("buy-in: B founder sees pending join", s == 200 and len(inc) == 1, f"-> {s} {v}")

    aat = h.now()
    asig = FB.member.sign(sha(b"TWNBHACCEPT\0" + FA.member_pk + FB.member_pk + le64(aat) + sha(b"Household B"))).signature.hex()
    # FB family roster incl. ordinary member MA (non-founder control).
    s, v = h.req(FB, "POST", B, "/frontdoor/inbox/accept",
                 {"invite_id": inv["invite_id"], "accepted_at": aat, "accept_signature": asig,
                  "family_roster": F.roster_body(FB, [FB.member_pk, MA.member_pk], aat)})
    ok = s == 200 and v.get("status") == "accepted" and v.get("member", {}).get("status") == "active"
    F.report("accept: B buys in, active on founding hood", ok, f"-> {s} {v}")

    # Replication witness BEFORE pairing: FA must be absent from B's hood.
    hs, st = F.member_status(B, FA.member_pk.hex(), ident=FB)
    print(f"WITNESS pre-pair B members(as FB): HTTP {hs} FA status={st}", flush=True)
    s, v = h.req(FB, "GET", B, "/d/hood/neighborhood/clan")
    print(f"WITNESS pre-pair B clan(as FB): HTTP {s} body={v}", flush=True)

    _hb, a_ok, b_ok, b_results = F.pair_hood()
    if not (a_ok and b_ok):
        print(f"STOP: pairing incomplete a_ok={a_ok} b_ok={b_ok} b_results={b_results}", flush=True)
        return 2
    time.sleep(8)

    # Replication landing both ways (FA on B is replication-only).
    clan_ok, last = False, None
    deadline = time.time() + 240
    while time.time() < deadline:
        last = h.req(FA, "GET", B, "/d/hood/neighborhood/clan")
        if last[0] == 200 and (last[1].get("clan_config") or {}).get("neighborhood_name") == F.CLAN:
            clan_ok = True; break
        time.sleep(5)
    F.report("replication: clan-config on B, FA member-authorized", clan_ok, f"last={last}")
    # wait_status reads members() as FA (default ident); FA works on B once replicated.
    ok2, last2 = F.wait_status(B, FA.member_pk.hex(), "active")
    F.report("replication: FA active member row on B (replication only)", ok2, f"last={last2}")
    ok3, last3 = F.wait_status(B, FB.member_pk.hex(), "active")
    F.report("replication: FB active on B", ok3, f"last={last3}")
    ok4, last4 = F.wait_status(A, FB.member_pk.hex(), "active")
    F.report("replication: FB active on A (replication only)", ok4, f"last={last4}")
    s, v = h.req(MA, "GET", B, "/d/hood/neighborhood/clan")
    F.report("control: ordinary member MA authorized on B (clan 200)", s == 200, f"-> {s} {v}")
    if not (clan_ok and ok2 and ok3 and ok4):
        print("STOP: replication did not land both ways; mints would not test replicated founders", flush=True)
        return 1
    # Device-row witnesses (the mint's trusted-device half reads these rows).
    dev_ok_b, dev_last_b = wait_device(B, FA, "fa-on-b")
    F.report("replication: FA device row active on B hood (devices witness)", dev_ok_b, f"last={dev_last_b}")
    dev_ok_a, dev_last_a = wait_device(A, FB, "fb-on-a")
    F.report("replication: FB device row active on A hood (devices witness)", dev_ok_a, f"last={dev_last_a}")
    if not (dev_ok_b and dev_ok_a):
        print("STOP: snapshot device leg did not land both ways within witness window", flush=True)
        return 1

    # Decisive + control mints.
    mint("fa-on-b", FA, B, "FA(replicated,on-B)")
    mint("fb-on-a", FB, A, "FB(replicated,on-A)")
    mint("fa-on-a", FA, A, "FA(origin,on-A)")
    mint("fb-on-b", FB, B, "FB(local,on-B)")
    s_ghost = None
    joiner = h.Ident("hoodpresence-joiner-ghost-on-b")
    s, v = h.jhttp("POST", B, "/d/hood/enroll/begin",
                   {"member_pubkey": joiner.member_pk.hex(), "device_pubkey": joiner.device_pk.hex(),
                    "display_name": "Joiner ghost", "device_cert": joiner.cert(h.now()).hex()})
    code = v.get("code") if isinstance(v, dict) else None
    s_ghost, v_ghost = h.req(GHOST, "POST", B, "/d/hood/enroll/presence-challenge", {"code": code}) if code else (0, {})
    print(f"MINT-RESULT ghost-on-b: minter=GHOST box={B} HTTP {s_ghost} body={v_ghost}", flush=True)
    F.report("negative: stranger refused on B", s_ghost != 200 and "nonce" not in v_ghost, f"-> {s_ghost} {v_ghost}")
    mint("ma-on-b", MA, B, "MA(ordinary-member,on-B)", want_mint=False)

    failed = [n for n, okk in F.RESULTS if not okk]
    print(f"HOODPRESENCE LIVE: {len(F.RESULTS) - len(failed)}/{len(F.RESULTS)} harness checks passed (mint verdicts in MINT-RESULT lines)", flush=True)
    return 1 if failed else 0

if __name__ == "__main__":
    raise SystemExit(main())
