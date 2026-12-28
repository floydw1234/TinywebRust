#!/usr/bin/env python3
"""A real browser adds a movie too big for one request, through /api.

Will, Dec 25 2026: a 5.2 MB movie on the upload page came back "Payload
too large", and Cloudflare caps a request at 100 MB, so big files go up
in pieces ("Can we do chunking?").

Starts one scratch box of its own (127.0.0.1:19381, serving the built
webui/dist as its page with no developer key) and stops only that box.
The parent's phone founds the family. Chromium
(scripts/labproof_upload_pieces.mjs) opens the upload page; its first
"did the phone say yes" check is made to fail, and the page must keep
asking. This script answers the code as the parent's phone. The page then
adds a ~110 MB movie through /api/blobs/, in pieces; one piece's
connection is cut, and the upload must carry on where it stopped. The
parent's phone then downloads the movie and it must match the file byte
for byte.

  python3 scripts/labproof_upload_pieces.py <tinyweb binary> <webui dist> <empty dir>
"""
import hashlib, json, os, struct, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h

BIN, DIST, ROOT = (os.path.abspath(a) for a in sys.argv[1:4])
BASE = "https://127.0.0.1:19381"
PARENT = h.Ident("upload-pieces-parent")
RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {'' if ok else detail}", flush=True)


def start():
    home = f"{ROOT}/box"
    os.makedirs(home, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if k != "TINYWEB_DEV_KEY"}
    env.update(TINYWEB_CLASSIFIER="off", TINYWEB_SETUP_CODE="off", TINYWEB_API_PORT="19381", TINYWEB_GOSSIP_PORT="19382",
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


def approve(begin, scope="living-room-uploads"):
    """What the parent's phone sends once the person says yes."""
    issued = h.now()
    expires = issued + 30 * 24 * 60 * 60
    browser = bytes.fromhex(begin["browser_pubkey"])
    label = begin["label"]
    digest = hashlib.sha256(b"TWWEBPASS\0" + PARENT.member_pk + browser + struct.pack("<Q", issued)
                            + struct.pack("<Q", expires) + hashlib.sha256(scope.encode()).digest()
                            + hashlib.sha256(label.encode()).digest()).digest()
    body = {"request_id": begin["request_id"], "browser_pubkey": begin["browser_pubkey"], "scope": scope,
            "label": label, "issued_at": issued, "expires_at": expires,
            "signature": PARENT.member.sign(digest).signature.hex()}
    return h.req(PARENT, "POST", BASE, "/web/signin/approve", body)


def make_movie(path):
    # Noise compresses badly: ~110 MB of real, playable H.264 in a few seconds.
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "lavfi", "-i", "nullsrc=s=640x360:rate=24,geq=random(1)*255:128:128",
                    "-f", "lavfi", "-i", "sine=duration=14", "-t", "14", "-c:v", "libx264", "-preset", "ultrafast", "-qp", "0",
                    "-pix_fmt", "yuv420p", "-c:a", "aac", "-shortest", "-movflags", "+faststart", path], check=True)


def main():
    box = start()
    try:
        check("box up", until(lambda: h.jhttp("GET", BASE, "/health")[0] == 200, 30))
        s, _ = h.setup_founder(BASE, "", PARENT, "Parent")
        check("family founded by the parent's phone", s == 200, f"-> {s}")

        movie = f"{ROOT}/big.mp4"
        make_movie(movie)
        size = os.path.getsize(movie)
        digest = hashlib.sha256(open(movie, "rb").read()).hexdigest()
        check("the movie needs more than two 48 MiB pieces (and more than one 100 MB request)",
              size > 100_000_000 and size > 2 * 48 * 1024 * 1024, f"{size} bytes")

        driver = subprocess.Popen(
            ["node", os.path.join(os.path.dirname(os.path.abspath(__file__)), "labproof_upload_pieces.mjs")],
            env=dict(os.environ, PAGE=f"{BASE}/", MOVIE=movie),
            stdout=subprocess.PIPE, text=True)
        pieces = []
        for line in driver.stdout:
            line = line.rstrip("\n")
            if line.startswith("BEGIN "):
                s, v = approve(json.loads(line[6:]))
                check("the parent's phone lets the browser in", s == 200, f"-> {s} {v}")
            elif line.startswith("PIECE "):
                pieces.append(line[6:])
                print("   ", line, flush=True)
            elif line.startswith("PAGE "):
                name, _, detail = line[5:].partition("\t")
                ok, _, words = detail.partition(" ")
                check(f"page: {name}", ok == "ok", words)
            else:
                print("   ", line, flush=True)
        driver.wait()
        check("the browser ran to the end", driver.returncode == 0, f"exit {driver.returncode}")

        big = [p for p in pieces if p.startswith("PUT /api/blobs/" + digest)]
        check("the movie went up through /api in pieces, none over 100 MB",
              len(big) >= 3 and all(int(p.split(" ")[2]) <= 100_000_000 for p in big), "\n".join(pieces))
        check("a cut piece was sent again and the upload carried on", any("cut" in p for p in pieces), "\n".join(pieces))

        s, body = h.http("GET", BASE, f"/blobs/{digest}", headers=signed_get_headers(f"/blobs/{digest}"))
        check("the parent's phone downloads the movie, byte for byte",
              s == 200 and hashlib.sha256(body).hexdigest() == digest, f"-> {s} {len(body)} bytes")
        s, wi = h.req(PARENT, "GET", BASE, "/watch/items")
        check("and sees it in the Living Room", "Big movie" in json.dumps(wi), f"{s} {str(wi)[:300]}")
        left = os.listdir(f"{ROOT}/box/state/blobs/.partial") if os.path.isdir(f"{ROOT}/box/state/blobs/.partial") else []
        check("no unfinished upload is left behind", left == [], str(left))
        refused = [l.strip() for l in open(f"{ROOT}/box/node.log", errors="replace") if "rejected" in l or "refused" in l]
        for l in sorted(set(refused))[:20]:
            print("    box:", l, flush=True)
    finally:
        box.terminate()
        box.wait(10)
    print(f"{sum(RESULTS)}/{len(RESULTS)} passed", flush=True)
    sys.exit(0 if all(RESULTS) else 1)


def signed_get_headers(path):
    ts = str(h.now())
    nonce = os.urandom(16)
    d = hashlib.sha256(b"TWREQUEST\0GET" + path.encode() + ts.encode() + PARENT.member_pk + nonce
                       + hashlib.sha256(b"").digest()).digest()
    return {"X-User-Pubkey": PARENT.member_pk.hex(), "X-Signature": PARENT.member.sign(d).signature.hex(),
            "X-Timestamp": ts, "X-Nonce": nonce.hex()}


if __name__ == "__main__":
    main()
