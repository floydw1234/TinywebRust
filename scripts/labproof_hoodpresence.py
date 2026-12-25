#!/usr/bin/env python3
"""Live two-box check: who may enroll a device in a neighborhood.

Replaces the replicated-founder presence-mint check
(BRIEF-hood-presence-replicated). People join a family, never a
neighborhood: a neighborhood asks each family's box who lives there.
So enrollment is not a neighborhood route at all, on the box that
founded it or one that joined it, for anyone, founders included.

Setup is labproof_founding's (signed as the phones sign today): both
families with their own ids, the neighborhood created on A, B invited
box to box and joined. It then checks the neighborhood record, both
families and their founders' devices reached both boxes, an ordinary
member of B's family is let in on B, and enroll/begin and
enroll/presence-challenge are refused in the neighborhood (404) on
both boxes.

Env: FOUND_A_BASE / FOUND_B_BASE / FOUND_B_PREFIX as labproof_founding.
"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h
import labproof_founding as F

A, B = F.A, F.B
FA, FB, GHOST = F.FA, F.FB, F.GHOST
MA = h.Ident("hoodpresence-ordinary-member")  # ordinary roster member of FB's family (non-founder)


def wait_device(base, ident, label, timeout=240):
    # HTTP witness that this founder's device row landed on `base`'s hood
    # store: GET /d/hood/devices?member=<self> lists own rows. Polls until
    # the ident's own device appears active. (Member-row waits alone are
    # NOT a witness on A: FB's A-side row arrives pre-pairing via
    # frontdoor accept forwarding, before any snapshot device lands.)
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        s, v = h.req(ident, "GET", base, f"{F.HOOD[base]}/devices", query=f"member={ident.member_pk.hex()}")
        last = (s, v)
        devs = v.get("devices", []) if isinstance(v, dict) else []
        if s == 200 and any(d.get("device_pubkey") == ident.device_pk.hex() and d.get("status") == "active" for d in devs):
            return True, last
        time.sleep(5)
    return False, last

def no_enrollment(label, who, base, box_label):
    """Neither half of enrollment is served in the neighborhood."""
    joiner = h.Ident(f"hoodpresence-joiner-{label}")
    s, v = h.jhttp("POST", base, f"{F.HOOD[base]}/enroll/begin",
                   {"member_pubkey": joiner.member_pk.hex(), "device_pubkey": joiner.device_pk.hex(),
                    "display_name": f"Joiner {label}", "device_cert": joiner.cert(h.now()).hex()})
    s2, v2 = h.req(who, "POST", base, f"{F.HOOD[base]}/enroll/presence-challenge", {"code": "0" * 16})
    F.report(f"no enrollment in the neighborhood on {box_label} ({label})", s == 404 and s2 == 404,
             f"begin -> {s} {v}; presence-challenge -> {s2} {v2}")

def main():
    # Both families, their ids, the neighborhood on A, and B joined
    # (labproof_founding, signed as the phones sign today). Accepting
    # pairs the boxes; nothing here pairs them by hand.
    F.setup_families()
    if not F.found():
        return 1
    if not F.join("join"):
        print("STOP: B did not join; mints would not test replicated founders", flush=True)
        return 2
    # MA is an ordinary member of B's family (enrolled at B by its founder).
    s, v = h.enroll(B, F.B_PREFIX, MA, "Ordinary Member", FB)
    F.report("setup: ordinary member MA enrolled in B's family",
             s == 200 or "already enrolled" in str(v.get("error", "")), f"-> {s} {v}")
    HOOD_A, HOOD_B = F.HOOD[A], F.HOOD[B]

    # Replication landing both ways (FA on B is replication-only).
    clan_ok, last = False, None
    deadline = time.time() + 240
    while time.time() < deadline:
        last = h.req(FA, "GET", B, f"{HOOD_B}/neighborhood/clan")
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
    s, v = h.req(MA, "GET", B, f"{HOOD_B}/neighborhood/clan")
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

    no_enrollment("fa-on-b", FA, B, "B (joined)")
    no_enrollment("fb-on-a", FB, A, "A (founding)")
    no_enrollment("fa-on-a", FA, A, "A (founding)")
    no_enrollment("fb-on-b", FB, B, "B (joined)")
    no_enrollment("ma-on-b", MA, B, "B (joined)")
    no_enrollment("ghost-on-b", GHOST, B, "B (joined)")

    failed = [n for n, okk in F.RESULTS if not okk]
    print(f"HOODPRESENCE LIVE: {len(F.RESULTS) - len(failed)}/{len(F.RESULTS)} checks passed", flush=True)
    return 1 if failed else 0

if __name__ == "__main__":
    raise SystemExit(main())
