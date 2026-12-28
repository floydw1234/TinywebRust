#!/usr/bin/env python3
"""A real browser uses the family's house, signed in with a phone.

Will, Dec 25 2026: the page you sign in to with your phone "can do
everything that the app can do except let people in with a qr code",
starting "with the non-encrypted stuff first".

Starts one scratch box of its own (127.0.0.1:19371, serving the built
webui/dist as its page with no developer key) and stops only that box.
Founds a family (a parent and a kid, as phones do), then drives Chromium
(scripts/labproof_web_household.mjs): the page shows its sign-in code,
this script answers it as the parent's phone with a household pass, and
the page adds an event, answers it, posts an announcement, makes a chore,
sets out a game and adds a movie, all signed with the browser's own key.
The parent's phone then sees every one of them as the parent's. The
browser signs out, and the box refuses its key from then on. Let in
again for Living Room uploads only, as the first apps did, the page
keeps to the upload form and says how to get the whole house.

  python3 scripts/labproof_web_household.py <tinyweb binary> <webui dist> <empty dir>
"""
import hashlib, json, os, struct, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h

BIN, DIST, ROOT = (os.path.abspath(a) for a in sys.argv[1:4])
BASE = "https://127.0.0.1:19371"
PARENT = h.Ident("web-household-parent")
KID = h.Ident("web-household-kid")
RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {'' if ok else detail}", flush=True)


def start():
    home = f"{ROOT}/box"
    os.makedirs(home, exist_ok=True)
    # A developer key is set, as on the real boxes: the family's page and
    # everything it names have to open without it.
    env = dict(os.environ, TINYWEB_DEV_KEY=os.urandom(16).hex())
    env.update(TINYWEB_CLASSIFIER="off", TINYWEB_SETUP_CODE="off", TINYWEB_API_PORT="19371", TINYWEB_GOSSIP_PORT="19372",
               TINYWEB_BENCH_DIR=DIST)
    return subprocess.Popen([BIN], cwd=home, env=env, stdout=open(f"{home}/node.log", "a"), stderr=subprocess.STDOUT)


def until(what, seconds, step=0.2):
    began = time.time()
    while time.time() - began < seconds:
        try:
            if what():
                return True
        except Exception:
            pass
        time.sleep(step)
    return False


def approve(begin, scope="household", who=PARENT):
    """What the parent's phone sends once the person says yes."""
    issued = h.now()
    expires = issued + 30 * 24 * 60 * 60
    browser = bytes.fromhex(begin["browser_pubkey"])
    label = begin["label"]
    digest = hashlib.sha256(b"TWWEBPASS\0" + who.member_pk + browser + struct.pack("<Q", issued)
                            + struct.pack("<Q", expires) + hashlib.sha256(scope.encode()).digest()
                            + hashlib.sha256(label.encode()).digest()).digest()
    body = {"request_id": begin["request_id"], "browser_pubkey": begin["browser_pubkey"], "scope": scope,
            "label": label, "issued_at": issued, "expires_at": expires,
            "signature": who.member.sign(digest).signature.hex()}
    return h.req(who, "POST", BASE, "/web/signin/approve", body)


def make_movie(path, pattern="testsrc"):
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "lavfi", "-i", f"{pattern}=duration=2:size=160x120:rate=10",
                    "-f", "lavfi", "-i", "sine=duration=2", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac",
                    "-shortest", "-movflags", "+faststart", path], check=True)


def main():
    box = start()
    try:
        check("box up", until(lambda: h.jhttp("GET", BASE, "/health")[0] == 200, 30))
        s, _ = h.setup_founder(BASE, "", PARENT, "Parent")
        check("family founded by the parent's phone", s == 200, f"-> {s}")
        s, v = h.enroll(BASE, "", KID, "Kid", PARENT, role="user")
        check("the kid's phone joins", s == 200, f"-> {s} {v}")
        check("the home page opens without a developer key",
              all(h.http("GET", BASE, p)[0] == 200 for p in ("/", "/index.html")))
        old = h.http("GET", BASE, "/upload.html")
        check("the old upload address leads home", old[0] == 200 and old[1] == h.http("GET", BASE, "/")[1], f"-> {old[0]}")
        check("the developer pages stay locked", all(h.http("GET", BASE, p)[0] == 401 for p in ("/dev.html", "/setup")))

        movie = f"{ROOT}/movie.mp4"
        make_movie(movie)
        # Two more, each its own file, for the browser to delete.
        movie_now, movie_later = f"{ROOT}/movie-now.mp4", f"{ROOT}/movie-later.mp4"
        make_movie(movie_now, "testsrc2")
        make_movie(movie_later, "smptebars")
        photo = f"{ROOT}/photo.jpg"
        subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "lavfi", "-i", "testsrc=size=320x240", "-frames:v", "1", photo], check=True)
        driver = subprocess.Popen(
            ["node", os.path.join(os.path.dirname(os.path.abspath(__file__)), "labproof_web_household.mjs")],
            env=dict(os.environ, PAGE=f"{BASE}/", MOVIE=movie, MOVIE_NOW=movie_now, MOVIE_LATER=movie_later, PHOTO=photo, KID_NAME="Kid", PARENT_NAME="Parent"),
            stdout=subprocess.PIPE, text=True)
        begins = []
        for line in driver.stdout:
            line = line.rstrip("\n")
            if line.startswith("BEGIN "):
                begin = json.loads(line[6:])
                begins.append(begin)
                if len(begins) == 1:
                    s, v = approve(begin)
                    check("the parent's phone lets the browser in for the house", s == 200, f"-> {s} {v}")
                elif len(begins) == 2:
                    # A phone that grants uploads only, as the first apps did.
                    s, v = approve(begin, "living-room-uploads")
                    check("a phone may still let it in for uploads only", s == 200, f"-> {s} {v}")
                elif len(begins) == 3:
                    s, v = approve(begin, "household", KID)
                    check("the kid's phone lets the browser in for the house", s == 200, f"-> {s} {v}")
                elif len(begins) == 4:
                    s, v = approve(begin)
                    check("the parent's phone lets it in again", s == 200, f"-> {s} {v}")
            elif line.startswith("PAGE "):
                name, _, detail = line[5:].partition("\t")
                ok, _, words = detail.partition(" ")
                check(f"page: {name}", ok == "ok", words)
            else:
                print("   ", line, flush=True)
        driver.wait()
        check("the browser ran to the end", driver.returncode == 0, f"exit {driver.returncode}")

        # What the parent's phone sees: every record is the parent's.
        s, ev = h.req(PARENT, "GET", BASE, "/events")
        events = ev.get("events", [])
        hike = next((e for e in events if e.get("title") == "Web hike"), None)
        check("the phone sees the browser's event, made by the parent",
              hike is not None and hike.get("created_by") == PARENT.member_pk.hex(), f"{s} {events}")
        if hike:
            s, rs = h.req(PARENT, "GET", BASE, "/events/rsvps", query=f"event={hike['event_id']}")
            check("and the parent's answer to it", any(r.get("member_pubkey") == PARENT.member_pk.hex() and r.get("status") == "yes"
                                                    for r in rs.get("rsvps", [])), f"{s} {rs}")
        s, ch = h.req(PARENT, "GET", BASE, "/chores")
        chore = next((c for c in ch.get("chores", []) if c.get("title") == "Web chore"), None)
        check("the phone sees the browser's chore for the kid, made by the parent",
              chore is not None and chore.get("creator_pubkey") == PARENT.member_pk.hex()
              and chore.get("kid_pubkey") == KID.member_pk.hex(), f"{s} {ch}")
        check("the kid marked it done from the browser and the parent confirmed it", chore is not None and chore.get("state") == "done", f"{chore}")
        s, an = h.req(KID, "GET", BASE, "/announcements")
        check("the kid's phone sees the parent's announcement", "Web dinner" in json.dumps(an), f"{s} {an}")
        s, gm = h.req(KID, "GET", BASE, "/games")
        check("the kid's phone sees the game the parent set out from the browser",
              PARENT.member_pk.hex() in json.dumps(gm) and KID.member_pk.hex() in json.dumps(gm), f"{s} {str(gm)[:300]}")
        s, wi = h.req(KID, "GET", BASE, "/watch/items")
        check("the kid's phone sees the movie added from the browser", "Web movie" in json.dumps(wi), f"{s} {str(wi)[:300]}")
        titles = [i.get("title") for i in wi.get("items", [])]
        check("the movies the browser deleted are gone for the phones, the other stays",
              s == 200 and "Delete me now" not in titles and "Delete me later" not in titles and "Web movie" in titles, f"{s} {titles}")

        s, pp = h.req(KID, "GET", BASE, "/photo-posts")
        post = next((p for p in pp.get("posts", []) if p.get("caption") == "Web photo"), None)
        check("the kid's phone sees the browser's photo, posted by the parent",
              post is not None and post.get("poster_member_pubkey") == PARENT.member_pk.hex(), f"{s} {str(pp)[:300]}")
        if post:
            s, pc = h.req(KID, "GET", BASE, "/photo-comments", query=f"photo={post['blob_id']}")
            check("and the parent's comment on it", any(c.get("text") == "Web comment" and c.get("member_pubkey") == PARENT.member_pk.hex()
                                                      for c in pc.get("comments", [])), f"{s} {pc}")
            got = h.http("GET", BASE, f"/blobs/{post['blob_id']}", headers=signed_get_headers(KID, f"/blobs/{post['blob_id']}"))
            check("and the photo itself, byte for byte", got[0] == 200 and got[1] == open(photo, "rb").read(), f"-> {got[0]}")

        # Signed out: the pass is gone and the next code names a new key.
        s, ps = h.req(PARENT, "GET", BASE, "/web/passes")
        check("after signing out each time the parent's phone lists no computer", s == 200 and ps.get("passes") == [], f"{s} {ps}")
        s, ps = h.req(KID, "GET", BASE, "/web/passes")
        check("nor does the kid's", s == 200 and ps.get("passes") == [], f"{s} {ps}")
        check("the next sign-in code names a new browser key",
              len(begins) >= 2 and begins[0]["browser_pubkey"] != begins[1]["browser_pubkey"], str(begins))

        refused = [l for l in open(f"{ROOT}/box/node.log", errors="replace") if "api web pass: refused" in l]
        print(f"    the box refused the browser {len(refused)} time(s):", flush=True)
        for l in sorted(set(x.strip() for x in refused))[:40]:
            print("     ", l[:200], flush=True)
    finally:
        box.terminate()
        try:
            box.wait(15)
        except subprocess.TimeoutExpired:
            box.kill()
    print(f"WEB HOUSEHOLD LIVE: {sum(RESULTS)}/{len(RESULTS)} passed")
    sys.exit(0 if all(RESULTS) else 1)


def signed_get_headers(ident, path):
    ts = str(h.now())
    nonce = os.urandom(16)
    d = hashlib.sha256(b"TWREQUEST\0GET" + path.encode() + ts.encode() + ident.member_pk + nonce
                       + hashlib.sha256(b"").digest()).digest()
    return {"X-User-Pubkey": ident.member_pk.hex(), "X-Signature": ident.member.sign(d).signature.hex(),
            "X-Timestamp": ts, "X-Nonce": nonce.hex()}


if __name__ == "__main__":
    main()
