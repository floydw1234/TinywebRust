#!/usr/bin/env python3
"""Two-box LIVE proof for the server-side neighborhood removal purge.

Drives two boxes over the real TLS listener:

  Box A (founding box)  PURGE_A_BASE  default https://127.0.0.1:18021
  Box B (family B box)  PURGE_B_BASE  default https://127.0.0.1:18022
  B's state root        PURGE_B_STATE (to look at retired files)
  FOUND_B_PREFIX        where B's family lives on B (labproof_founding)

Modes:
  main           labproof_founding's setup (signed as the phones sign
                 today): both families with their ids, the neighborhood
                 created on A, B invited box to box and joined, which
                 pairs the boxes. Confirm sync to B, the founder
                 removes B on A, then on B: the neighborhood's routes
                 404, it is gone from GET /datasets, its files are
                 under state/datasets/<name>.retired-<ts>; A keeps
                 serving it.
  restart-check  after B's node has been restarted: the retired
                 neighborhood is not revived and its files remain.
"""
import glob, json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# The founding proof's setup, pointed at these boxes.
os.environ.setdefault("FOUND_A_BASE", os.environ.get("PURGE_A_BASE", "https://127.0.0.1:18021"))
os.environ.setdefault("FOUND_B_BASE", os.environ.get("PURGE_B_BASE", "https://127.0.0.1:18022"))
import labproof_p2p3 as h
import labproof_hood as hp
import labproof_founding as F

A, B = F.A, F.B
B_STATE = os.environ.get("PURGE_B_STATE", "/tmp/serverpurge-b")
# Which neighborhood each box serves, kept between the two modes.
MEMO = os.path.join(B_STATE, "serverpurge-hood.json")

RESULTS = F.RESULTS
report = F.report

FA, FB = F.FA, F.FB
MB = h.Ident("serverpurge-household-b-member")
CLAN = F.CLAN

def hood(base):
    return F.HOOD[base]

def clan(base, ident):
    return h.req(ident, "GET", base, f"{hood(base)}/neighborhood/clan")

def datasets(base):
    s, v = h.jhttp("GET", base, "/datasets")
    ids = [d.get("id") for d in v if isinstance(d, dict)] if isinstance(v, list) else []
    return s, ids, v

def members_of(v):
    return v.get("members", []) if isinstance(v, dict) else []

def ours(v):
    return (v.get("clan_config") or {}).get("neighborhood_id") == F.HOOD_ID.hex() if isinstance(v, dict) else False

def wait_clan_b(timeout=240):
    deadline, last = time.time() + timeout, None
    while time.time() < deadline:
        s, v = clan(B, MB)
        last = (s, v)
        if s == 200 and ours(v):
            ms = members_of(v)
            if any(m.get("household_founder_pubkey") == FB.member_pk.hex() and m.get("status") == "active" for m in ms):
                return True, last
        time.sleep(5)
    return False, last

def retired_dirs():
    name = hood(B).rsplit("/", 1)[-1]
    return sorted(glob.glob(os.path.join(B_STATE, "state", "datasets", f"{name}.retired-*")))

def main_mode():
    # Both families with their ids, the neighborhood created on A, and B
    # invited box to box and joined, which pairs the boxes.
    F.setup_families()
    if not F.found() or not F.join("join"):
        print("STOP: B did not join", flush=True)
        return 2
    s, v = h.enroll(B, F.B_PREFIX, MB, "Household B Member", FB)
    report("setup: a member of B's family", s == 200 or "already enrolled" in str(v.get("error", "")), f"-> {s} {v}")
    json.dump({"hood_id": F.HOOD_ID.hex(), "a": hood(A), "b": hood(B)}, open(MEMO, "w"))
    _, hb_health = h.jhttp("GET", B, "/health")

    # Confirm sync: clan + active B membership replicate to B's hood.
    ok, last = wait_clan_b()
    report("sync: clan + active family B replicated to B hood", ok, f"last={last}")

    s, v = h.create_event(A, hood(A), FA, "serverpurge-bulletin-1", "serverpurge-b1")
    report("sync: bulletin post on A hood", s in (200, 202), f"-> {s} {v}")
    ok, last = h.wait_event(B, hood(B), FA, "serverpurge-bulletin-1", timeout=240)
    report("sync: bulletin on A appears on B hood", ok, f"wait B: {last}")

    s, v = clan(B, MB)
    report("pre-remove: B serves the neighborhood", s == 200 and ours(v), f"-> {s}")
    s, ids, _ = datasets(B)
    report("pre-remove: listed in B GET /datasets", s == 200 and hood(B)[3:] in ids, f"-> {s} {ids}")
    s, v = clan(A, FA)
    report("pre-remove: A serves the neighborhood", s == 200 and ours(v), f"-> {s}")

    # Founder removes family B on A.
    s, v = hp.remove(A, hood(A), FA, F.HOOD_ID, FB.member_pk, hb_health.get("node_pubkey"))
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
    s, v = h.req(MB, "GET", B, f"{hood(B)}/neighborhood/members")
    report("purge: B neighborhood/members returns 404", s == 404, f"-> {s} {v}")

    s, ids, raw = datasets(B)
    report("purge: absent from B GET /datasets", s == 200 and hood(B)[3:] not in ids, f"-> {s} {ids}")

    dirs = retired_dirs()
    db_ok = False
    for d in dirs:
        db = os.path.join(d, "storage", "tinyweb.db")
        if os.path.isfile(db) and os.path.getsize(db) > 0:
            db_ok = True
    report("purge: retired files exist under B state/datasets/hood.retired-<ts> with DB intact",
           len(dirs) >= 1 and db_ok, f"dirs={dirs} db_ok={db_ok}")
    orig = os.path.join(B_STATE, "state", "datasets", hood(B)[3:])
    orig_db = os.path.join(orig, "storage", "tinyweb.db")
    report("purge: original B hood dataset dir moved aside (not still serving)",
           not os.path.isdir(orig) and not os.path.isfile(orig_db),
           f"orig_exists={os.path.isdir(orig)} orig_db_exists={os.path.isfile(orig_db)} retired={dirs}")

    s, v = clan(A, FA)
    ms = members_of(v)
    fa_hex = FA.member_pk.hex()
    fa_active = any(m.get("household_founder_pubkey") == fa_hex and m.get("status") == "active" for m in ms)
    report("unaffected: A still serves the neighborhood (founder active)", s == 200 and ours(v) and fa_active, f"-> {s} {v}")
    s, ids, _ = datasets(A)
    report("unaffected: still listed in A GET /datasets", s == 200 and hood(A)[3:] in ids, f"-> {s} {ids}")

    failed = [n for n, ok in RESULTS if not ok]
    print(f"SERVERPURGE MAIN: {len(RESULTS)-len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0

def restart_mode():
    memo = json.load(open(MEMO))
    F.HOOD_ID = bytes.fromhex(memo["hood_id"])
    F.HOOD[A], F.HOOD[B] = memo["a"], memo["b"]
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
        if s == 200 and ours(v):
            revived = True
        if s == 200 and any(m.get("status") in ("active", "removed", "withdrawn") for m in members_of(v)):
            revived = True
    report("restart: retired hood not revived on B (no clan config / members served)", not revived, f"{details}")
    dirs = retired_dirs()
    db_ok = any(os.path.isfile(os.path.join(d, "storage", "tinyweb.db")) and os.path.getsize(os.path.join(d, "storage", "tinyweb.db")) > 0 for d in dirs)
    report("restart: retired files still exist under hood.retired-<ts> with DB intact", len(dirs) >= 1 and db_ok, f"dirs={dirs} db_ok={db_ok}")
    s, v = clan(A, FA)
    report("restart: A still serves the neighborhood normally", s == 200 and ours(v), f"-> {s}")
    failed = [n for n, ok in RESULTS if not ok]
    print(f"SERVERPURGE RESTART-CHECK: {len(RESULTS)-len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0

if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "main"
    raise SystemExit(main_mode() if mode == "main" else restart_mode())
