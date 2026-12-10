#!/usr/bin/env python3
"""Live proof for P5 slice 1 against a locally started node (this worktree's binary).

Expects a node at P5_BASE (default https://127.0.0.1:18001) started with
TINYWEB_DATASETS=hood TINYWEB_NEIGHBORHOOD_DATASETS=hood.
Covers the live-HTTP parts of the brief; encrypted group chat, photo,
game and carry-over are proven by the Rust two-family fixture tests
(p5_neighborhood_*), which use the same handlers over handle_request.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h

BASE = os.environ.get("P5_BASE", "https://127.0.0.1:18001")
RESULTS = []
def report(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)

FA = h.Ident("p5s1-hood-founder")
CA = h.Ident("p5s1-cousin-a")
CB = h.Ident("p5s1-cousin-b")
HOME = h.Ident("p5s1-home-founder")

def main():
    s, v = h.setup_founder(BASE, "", HOME, "P5 Home Founder")
    report("setup: home founded at root", s in (200, 409), f"-> {s} {v}")
    s, v = h.setup_founder(BASE, "/d/hood", FA, "P5 Hood Founder")
    report("setup: neighborhood founded at /d/hood", s in (200, 409), f"-> {s} {v}")
    for ident, name in [(CA, "Cousin A"), (CB, "Cousin B")]:
        s, v = h.enroll(BASE, "/d/hood", ident, name, FA)
        report(f"setup: {name} enrolled in hood", s == 200 or "already" in str(v).lower(), f"-> {s} {v}")
    s, v = h.jhttp("GET", BASE, "/datasets")
    kinds = {d.get("id"): d.get("kind") for d in v} if isinstance(v, list) else {}
    report("P5 datasets kind: hood=neighborhood, primary=home", kinds.get("hood") == "neighborhood" and kinds.get("primary") == "home", f"{kinds}")
    s, v = h.req(CA, "GET", BASE, "/d/hood/household/config")
    report("P5 hood config dataset_kind=neighborhood", s == 200 and v.get("dataset_kind") == "neighborhood", f"-> {s} {v}")
    s, v = h.req(HOME, "GET", BASE, "/household/config")
    report("P5 home config dataset_kind=home", s == 200 and v.get("dataset_kind") == "home", f"-> {s} {v}")
    # Cross-household event in the hood, read by the other cousin.
    s, v = h.create_event(BASE, "/d/hood", CA, "hood-live-event", "p5s1-hood")
    report("P5 hood event submits (cousin A)", s in (200, 202), f"-> {s} {v}")
    s, titles, v = h.list_event_titles(BASE, "/d/hood", CB)
    report("P5 hood event visible to cousin B", "hood-live-event" in titles, f"-> {s} {titles}")
    # Home record never appears in the hood.
    s, v = h.create_event(BASE, "", HOME, "home-only-event", "p5s1-home")
    report("P5 home event submits (home founder)", s in (200, 202), f"-> {s} {v}")
    s, titles, v = h.list_event_titles(BASE, "/d/hood", CB)
    report("P5 home record absent from hood", "home-only-event" not in titles, f"-> {titles}")
    # House-only routes absent in the hood, present at home.
    for path in ["/chores", "/locations", "/household/devices", "/family/monitoring"]:
        s, v = h.req(CA, "GET", BASE, f"/d/hood{path}")
        report(f"P5 hood refuses {path}", s == 404, f"-> {s}")
    s, v = h.req(HOME, "GET", BASE, "/chores")
    report("P5 home still serves /chores (not 404)", s != 404, f"-> {s}")
    # Non-member key gets nothing in the hood.
    ghost = h.Ident("p5s1-ghost")
    s, v = h.req(ghost, "GET", BASE, "/d/hood/users")
    report("P5 non-member read refused in hood", s == 401, f"-> {s} {v}")
    failed = [n for n, ok in RESULTS if not ok]
    print(f"P5S1 LIVE: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed")
    return 1 if failed else 0

if __name__ == "__main__":
    raise SystemExit(main())
