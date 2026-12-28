#!/usr/bin/env python3
"""A real browser adds a movie of more than 2 GB, and it plays past 2 GiB.

Will, Dec 25 2026: a 2.2 GB movie ("Excalibur") would not go up from the
web app on his Mac: "Add failed: The requested file could not be read ...
NotReadableError". The page read the whole file at once to hash it, and a
browser cannot read 2 GB or more in one go. He said "yes 10GB is good".

Starts one scratch box of its own (127.0.0.1:19391, serving the built
webui/dist with no developer key) and stops only that box. Makes a real,
playable H.264 MP4 of about 2.3 GB. Chromium (labproof_big_movie.mjs)
signs in on the upload page (this script answers as the parent's phone),
adds the movie, and then plays it from the box and seeks to near the end,
which is more than 2 GiB into the file. This script then downloads the
movie as the parent's phone and checks it byte for byte, asks for a range
past 2 GiB itself, and checks the box never held the movie in memory (its
peak memory stays far under the movie's size).

  python3 scripts/labproof_big_movie.py <tinyweb binary> <webui dist> <empty dir>
"""
import hashlib, json, os, subprocess, sys, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h
import labproof_upload_pieces as up

BIN, DIST, ROOT = (os.path.abspath(a) for a in sys.argv[1:4])
PORT = 19391
BASE = f"https://127.0.0.1:{PORT}"
up.BASE = BASE
PARENT = up.PARENT
RESULTS = []
TWO_GIB = 2 * 1024 ** 3


def check(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {'' if ok else detail}", flush=True)


def start():
    home = f"{ROOT}/box"
    os.makedirs(home, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if k != "TINYWEB_DEV_KEY"}
    env.update(TINYWEB_CLASSIFIER="off", TINYWEB_SETUP_CODE="off", TINYWEB_API_PORT=str(PORT), TINYWEB_GOSSIP_PORT=str(PORT + 1),
               TINYWEB_BENCH_DIR=DIST)
    return subprocess.Popen([BIN], cwd=home, env=env, stdout=open(f"{home}/node.log", "a"), stderr=subprocess.STDOUT)


def make_movie(path):
    """~2.3 GB of real H.264: a 20 s clip of noise (which compresses badly),
    looped into one file without re-encoding, so every second is playable
    and the end of the movie sits more than 2 GiB into the file."""
    clip = f"{ROOT}/clip.mp4"
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "lavfi", "-i",
                    "nullsrc=s=640x360:rate=24,geq=random(1)*255:128:128", "-f", "lavfi", "-i", "sine=duration=20",
                    "-t", "20", "-c:v", "libx264", "-preset", "ultrafast", "-qp", "0", "-g", "48",
                    "-pix_fmt", "yuv420p", "-c:a", "aac", "-shortest", clip], check=True)
    per = os.path.getsize(clip)
    loops = (2_300_000_000 // per) + 1
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-stream_loop", str(loops - 1), "-i", clip,
                    "-c", "copy", "-movflags", "+faststart", path], check=True)
    os.remove(clip)


def file_sha256(path):
    d = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(16 << 20):
            d.update(chunk)
    return d.hexdigest()


def download_sha256(path, headers):
    r = urllib.request.Request(BASE + path, headers=headers)
    d, n = hashlib.sha256(), 0
    with urllib.request.urlopen(r, context=h.CTX, timeout=120) as resp:
        status = resp.status
        while chunk := resp.read(16 << 20):
            d.update(chunk)
            n += len(chunk)
    return status, n, d.hexdigest()


def peak_kib(pid):
    for line in open(f"/proc/{pid}/status"):
        if line.startswith("VmHWM:"):
            return int(line.split()[1])
    return -1


def main():
    box = start()
    try:
        check("box up", up.until(lambda: h.jhttp("GET", BASE, "/health")[0] == 200, 30))
        s, _ = h.setup_founder(BASE, "", PARENT, "Parent")
        check("family founded by the parent's phone", s == 200, f"-> {s}")

        movie = f"{ROOT}/Excalibur.mp4"
        began = time.time()
        make_movie(movie)
        size = os.path.getsize(movie)
        digest = file_sha256(movie)
        dur = float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", movie],
                                   capture_output=True, text=True).stdout.strip())
        check("the movie is real, playable and more than 2.2 GB (and more than 2 GiB)",
              size > 2_200_000_000 and size > TWO_GIB and dur > 60, f"{size} bytes, {dur} s")
        print(f"    movie: {size} bytes, {dur:.0f} s, made in {time.time() - began:.0f} s", flush=True)

        driver = subprocess.Popen(
            ["node", os.path.join(os.path.dirname(os.path.abspath(__file__)), "labproof_big_movie.mjs")],
            env=dict(os.environ, PAGE=f"{BASE}/", MOVIE=movie, SIZE=str(size), DURATION=str(dur)),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        puts, ranges = [], []
        for line in driver.stdout:
            line = line.rstrip("\n")
            if line.startswith("BEGIN "):
                s, v = up.approve(json.loads(line[6:]))
                check("the parent's phone lets the browser in", s == 200, f"-> {s} {v}")
            elif line.startswith("PUT "):
                puts.append(line)
            elif line.startswith("RANGE "):
                ranges.append(line[6:])
            elif line == "TOKEN?":
                s, v = h.req(PARENT, "POST", BASE, "/watch/stream-token", {"blob_id": digest})
                driver.stdin.write(json.dumps({"status": s, "token": v.get("stream_token", ""), "blob": digest}) + "\n")
                driver.stdin.flush()
            elif line.startswith("PAGE "):
                name, _, detail = line[5:].partition("\t")
                ok, _, words = detail.partition(" ")
                check(f"page: {name}", ok == "ok", words)
            else:
                print("   ", line, flush=True)
        driver.wait()
        check("the browser ran to the end", driver.returncode == 0, f"exit {driver.returncode}")

        mine = [p for p in puts if digest in p]
        offsets = [int(p.split("offset=")[1].split()[0]) for p in mine if "offset=" in p]
        check("the movie went up in pieces under 100 MB, the last ones past 2 GiB",
              len(mine) >= 40 and max(offsets or [0]) > TWO_GIB, f"{len(mine)} pieces, last at {max(offsets or [0])}")
        starts = []
        for r in ranges:
            try:
                starts.append(int(r.split("=")[1].split("-")[0]))
            except Exception:
                pass
        check("the player fetched from more than 2 GiB into the movie when it seeked",
              any(x > TWO_GIB for x in starts), " | ".join(ranges[:20]))

        # As the parent's phone: the whole movie, byte for byte, and a range past 2 GiB.
        status, n, got = download_sha256(f"/blobs/{digest}", up.signed_get_headers(f"/blobs/{digest}"))
        check("the parent's phone downloads all of it, byte for byte", status == 200 and n == size and got == digest,
              f"-> {status} {n} bytes {got}")
        s, v = h.req(PARENT, "POST", BASE, "/watch/stream-token", {"blob_id": digest})
        at = TWO_GIB + 4321
        r = urllib.request.Request(f"{BASE}/blobs/{digest}?stream_token={v.get('stream_token', '')}",
                                   headers={"Range": f"bytes={at}-{at + 65535}"})
        with urllib.request.urlopen(r, context=h.CTX, timeout=30) as resp:
            part, crange, rs = resp.read(), resp.headers.get("Content-Range"), resp.status
        with open(movie, "rb") as f:
            f.seek(at)
            want = f.read(65536)
        check("a range past 2 GiB comes back exact", rs == 206 and part == want and crange == f"bytes {at}-{at + 65535}/{size}",
              f"-> {rs} {crange} {len(part)}")

        s, wi = h.req(PARENT, "GET", BASE, "/watch/items")
        check("it is in the Living Room", "Excalibur" in json.dumps(wi), str(wi)[:300])
        left = os.listdir(f"{ROOT}/box/state/blobs/.partial") if os.path.isdir(f"{ROOT}/box/state/blobs/.partial") else []
        check("no unfinished upload is left behind", left == [], str(left))
        held = os.path.getsize(f"{ROOT}/box/state/blobs/{digest}")
        check("the box holds the movie at its full size", held == size, f"{held}")
        peak = peak_kib(box.pid)
        check("the box never held the movie in memory (peak well under its size)",
              0 < peak * 1024 < size // 4, f"peak {peak} KiB")
        print(f"    box peak memory: {peak // 1024} MiB for a {size // (1 << 20)} MiB movie", flush=True)
    finally:
        box.terminate()
        box.wait(10)
    print(f"{sum(RESULTS)}/{len(RESULTS)} passed", flush=True)
    sys.exit(0 if all(RESULTS) else 1)


if __name__ == "__main__":
    main()
