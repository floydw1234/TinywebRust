#!/usr/bin/env python3
"""Two-box proof of the neighborhood flow, signed as the phones sign today.

It drives two boxes over HTTPS:

  Box A (founding box)   FOUND_A_BASE  default https://127.0.0.1:18021
  Box B (invited family) FOUND_B_BASE  default https://127.0.0.1:18022

B's family lives on B's primary, or below a path on B named by
FOUND_B_PREFIX (for example /d/parents, with that dataset in
TINYWEB_DATASETS on B). The invite goes to B's box address with that
path on it, which is what this proves: any box URL works.

Flow proven: each family's founder gives the family its own id
(TWFAMILYID); A's founder creates the neighborhood (its random id is
signed, never its name); the invite goes box to box into B's Front
Door (TWNBHINVITE), and the reply names B's family by founder key and
family id, which the founder admits; B declines -> nothing in the
neighborhood; invited again, B accepts (naming its box), which pairs
the boxes; the neighborhood's record and a bulletin reach B; a family
never invited gets 401; B withdraws itself and keeps its copy flagged
withdrawn; invited again it rejoins; the founder removes B and
replication to B stops.

An invite to a box that does not take it is not sent (502), and
leaves nothing behind.
"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h
import labproof_hood as hp

A = os.environ.get("FOUND_A_BASE", "https://127.0.0.1:18021")
B = os.environ.get("FOUND_B_BASE", "https://127.0.0.1:18022")
B_PREFIX = os.environ.get("FOUND_B_PREFIX", "").rstrip("/")
B_TARGET = B + B_PREFIX

RESULTS = []
def report(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}"[:1200], flush=True)

FA = h.Ident("founding-founder-a")
FB = h.Ident("founding-household-b")
GHOST = h.Ident("founding-ghost")
CLAN = "Maple Clan"
# Each box's own name for the neighborhood, learned when it joins.
HOOD = {A: "/d/hood", B: "/d/hood"}
HOOD_ID = b""

def send_invite(target=None):
    s, v, body = hp.invite(A, FA, CLAN, HOOD_ID, HOOD[A].rsplit("/", 1)[-1], target or B_TARGET,
                           [(FA.member_pk, "Founding Household")])
    return s, v, body["invite_id"]

def members(base, ident=FA):
    # A non-200, or a 200 without a list, is never an empty roster.
    s, v = h.req(ident, "GET", base, f"{HOOD[base]}/neighborhood/members")
    if s != 200 or not isinstance(v, dict) or not isinstance(v.get("members"), list):
        return (s if s != 200 else 0), None, v
    return s, v["members"], v

def member_status(base, founder_pk, ident=FA):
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

def invite_and_admit(label):
    s, v, invite_id = send_invite()
    ok = s == 200 and v.get("delivered") is True \
        and v.get("invited_household_founder_pubkey") == FB.member_pk.hex() \
        and v.get("invited_family_id") == FB_FAMILY.hex()
    report(f"{label}: delivered box to box to {B_TARGET}, reply names B's family by id", ok, f"-> {s} {v}")
    s, v = hp.admit_from_reply(A, HOOD[A], FA, HOOD_ID, v)
    report(f"{label}: founder admits the family the reply names", s == 200 and v.get("status") == "pending", f"-> {s} {v}")
    return invite_id

def accept(label, invite_id):
    s, rows = hp.incoming(B, B_PREFIX, FB, invite_id)
    report(f"{label}: B's founder sees the invite in its Front Door", s == 200 and len(rows) == 1
           and rows[0].get("status") == "delivered", f"-> {s} {rows}")
    if not rows:
        return False
    s, v = hp.accept(B, B_PREFIX, FB, rows[0])
    ok = s == 200 and v.get("status") == "accepted" and bool(v.get("neighborhood_dataset"))
    report(f"{label}: B accepts from its inbox", ok, f"-> {s} {v}")
    if ok:
        HOOD[B] = "/d/" + v["neighborhood_dataset"]
    return ok

def setup_families():
    """Both families founded, B's named, and each with its own id."""
    global FB_FAMILY
    s, v = h.setup_founder(A, "", FA, "Founder A")
    report("setup: family founded on A", s in (200, 409), f"-> {s}")
    s, v = h.setup_founder(B, B_PREFIX, FB, "Founder B")
    report(f"setup: family founded on B{B_PREFIX}", s in (200, 409), f"-> {s}")
    s, v = h.req(FB, "POST", B, f"{B_PREFIX}/household/config", {"household_name": "Household B"})
    report("setup: B's family is named", s == 200, f"-> {s} {v}")
    fa_family = hp.family_id(A, "", FA)
    FB_FAMILY = hp.family_id(B, B_PREFIX, FB)
    report("family id: both families have one, and it stays",
           hp.family_id(A, "", FA) == fa_family and hp.family_id(B, B_PREFIX, FB) == FB_FAMILY
           and fa_family != FB_FAMILY, f"A={fa_family.hex()[:16]} B={FB_FAMILY.hex()[:16]}")
    return fa_family

def found():
    """A's founder creates the neighborhood."""
    global HOOD_ID
    s, v, HOOD_ID = hp.create_neighborhood(A, FA, CLAN)
    ok = s == 200 and (v.get("clan_config") or {}).get("neighborhood_name") == CLAN \
        and (v.get("member") or {}).get("status") == "active"
    report("create: neighborhood founded on A, founding family active", ok, f"-> {s} {v}")
    if ok:
        HOOD[A] = "/d/" + v["neighborhood_dataset"]
    return ok

def join(label):
    """Invite B, admit it, and accept from B's inbox."""
    return accept(label, invite_and_admit(label))

def main():
    fa_family = setup_families()
    other, at = os.urandom(32), h.now()
    s, v = h.req(FA, "POST", A, "/family/id", {"family_id": other.hex(), "created_at": at,
                 "signature": hp.sign(FA, hp.family_id_digest(FA.member_pk, other, at))})
    report("family id: a second one, signed by the founder, does not replace it",
           hp.family_id(A, "", FA) == fa_family, f"-> {s} {v}")

    found()
    s, v, _ = hp.create_neighborhood(A, FA, CLAN, HOOD_ID)
    report("create: founding it again answers with the same one",
           s == 200 and "/d/" + str(v.get("neighborhood_dataset")) == HOOD[A], f"-> {s} {v}")

    # An invite the target box does not take is not sent.
    s, v, dead_id = send_invite("https://127.0.0.1:9")
    s2, out = h.req(FA, "GET", A, "/frontdoor/inbox")
    report("invite: a box that cannot be reached gets no invite, and none is kept",
           s == 502 and not any(o.get("invite_id") == dead_id for o in out.get("outgoing", [])), f"-> {s} {v}")

    inv1 = invite_and_admit("invite")
    s, v = h.req(GHOST, "GET", B, f"{B_PREFIX}/frontdoor/inbox")
    report("inbox: a key that is not B's founder gets nothing", s == 401, f"-> {s}")

    s, rows = hp.incoming(B, B_PREFIX, FB, inv1)
    s, v = hp.decline(B, B_PREFIX, FB, rows[0]) if rows else (0, {})
    report("decline: B declines from its inbox", s == 200 and v.get("status") == "declined", f"-> {s} {v}")
    hs, st = member_status(A, FB.member_pk.hex())
    report("decline: nothing about B stays in the neighborhood on A", hs == 200 and st is None, f"members HTTP {hs} B={st}")
    s, v = h.req(FA, "GET", A, "/frontdoor/inbox")
    out = v.get("outgoing", []) if isinstance(v, dict) else []
    report("decline: the founder's sent list says declined",
           any(o.get("invite_id") == inv1 and o.get("status") == "declined" for o in out), f"-> {out}")

    join("re-invite")
    hs, st = member_status(A, FB.member_pk.hex())
    report("accept: B active on A", hs == 200 and st == "active", f"members HTTP {hs} B={st}")
    _, b_health = h.jhttp("GET", B, "/health")

    clan_ok, last = False, None
    deadline = time.time() + 240
    while time.time() < deadline:
        s, v = h.req(FB, "GET", B, f"{HOOD[B]}/neighborhood/clan")
        last = (s, v)
        if s == 200 and (v.get("clan_config") or {}).get("neighborhood_id") == HOOD_ID.hex():
            clan_ok = True; break
        time.sleep(5)
    report("sync: the neighborhood's record reached B", clan_ok, f"last={last}")
    ok, last = wait_status(B, FB.member_pk.hex(), "active")
    report("sync: B's membership reached B", ok, f"last={last}")
    s, v = h.create_event(A, HOOD[A], FA, "founding-bulletin-1", "founding-b1")
    report("bulletin: post on A", s in (200, 202), f"-> {s}")
    ok, last = h.wait_event(B, HOOD[B], FA, "founding-bulletin-1", timeout=240)
    report("bulletin: the post reaches B", ok, f"wait B: {last}")
    s, v = h.req(GHOST, "GET", A, f"{HOOD[A]}/users")
    report("isolation: a family never invited gets 401", s == 401, f"-> {s}")

    s, v = hp.withdraw(A, HOOD[A], FB, FA.member_pk, HOOD_ID)
    report("withdraw: B's founder withdraws B", s == 200 and v.get("status") == "withdrawn", f"-> {s} {v}")
    ok, last = wait_status(A, FB.member_pk.hex(), "withdrawn")
    report("withdraw: A shows B withdrawn", ok, f"last={last}")
    ok, last = wait_status(B, FB.member_pk.hex(), "withdrawn")
    report("withdraw: B keeps its copy, flagged withdrawn", ok, f"last={last}")
    s, v = h.req(FB, "GET", B, f"{HOOD[B]}/users")
    report("withdraw: B's founder is refused in the neighborhood", s == 401, f"-> {s}")

    join("rejoin")
    ok, last = wait_status(B, FB.member_pk.hex(), "active")
    report("rejoin: active again on B", ok, f"last={last}")
    s, v = h.req(FB, "GET", B, f"{HOOD[B]}/users")
    report("rejoin: B's founder is let back in", s == 200, f"-> {s}")

    s, v = hp.remove(A, HOOD[A], FA, HOOD_ID, FB.member_pk, b_health.get("node_pubkey"))
    report("remove: the founder removes B", s == 200 and v.get("status") == "removed", f"-> {s} {v}")
    ok, last = wait_status(A, FB.member_pk.hex(), "removed")
    report("remove: A shows B removed", ok, f"last={last}")
    s, v = h.create_event(A, HOOD[A], FA, "founding-after-remove", "founding-ar")
    report("remove: new post on A", s in (200, 202), f"-> {s}")
    time.sleep(int(os.environ.get("FOUND_QUIET_SECONDS", "90")))
    s, titles, v = h.list_event_titles(B, HOOD[B], FA)
    report("remove: the new post never reaches B", "founding-after-remove" not in titles, f"B titles={titles}")

    failed = [n for n, ok in RESULTS if not ok]
    print(f"FOUNDING LIVE: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0

FB_FAMILY = b""

if __name__ == "__main__":
    raise SystemExit(main())
