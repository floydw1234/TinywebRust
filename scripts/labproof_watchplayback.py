#!/usr/bin/env python3
"""Live lab proof for watch playback (BRIEF-watch-playback).

Drives the exact phone client chain against a LAB node only:
  1. founder setup + member enroll in dataset "parents" (/d/parents)
  2. add a test mp4: library blob announcement (165) -> PUT /blobs/<id>
     -> watch item envelope (166) via /content/submit
  3. GET /watch/items (signed, as a lab member)
  4. POST /watch/stream-token (signed) -> {stream_token, expires_at}
  5. AVPlayer-style stream fetch, unsigned, token in query only:
     initial probe Range bytes=0-1, then sequential Range GETs
     (256 KiB chunks) reassembled and hash-checked against the mp4,
     plus suffix / open-ended / unsatisfiable / bad-token probes,
     a HEAD probe, and a no-dataset-prefix fetch (token minted
     under /d/parents used at the root) to pin the failing hop.

Expects a node at WP_BASE (default https://127.0.0.1:18011) started
from this worktree's binary with TINYWEB_DATASETS=parents, e.g.
inside its own netns:  sudo ip netns exec twwatch python3 ...
The mp4 path comes from WP_MP4 (default /tmp/watch-test.mp4).
"""
import hashlib, json, os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labproof_p2p3 as h

BASE = os.environ.get("WP_BASE", "https://127.0.0.1:18011")
PREFIX = "/d/parents"
MP4 = os.environ.get("WP_MP4", "/tmp/watch-test.mp4")
RESULTS = []

def report(name, ok, detail=""):
    RESULTS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)

FOUNDER = h.Ident("watchplayback-founder")
MEMBER = h.Ident("watchplayback-member")

def lp(b):
    return struct.pack("<I", len(b)) + b

def envelope(actor, content_type, record, ts):
    header = h.proto([(1, "v", 1), (2, "v", content_type), (3, "v", 1),
                      (4, "v", ts), (5, "b", actor.device_pk)])
    payload_hash = hashlib.sha256(record).digest()
    edigest = hashlib.sha256(
        b"TWENVELOPE\0" + struct.pack("<I", 1) + struct.pack("<I", content_type)
        + struct.pack("<I", 1) + struct.pack("<Q", ts) + actor.device_pk
        + struct.pack("<I", 0) + struct.pack("<I", 0) + payload_hash).digest()
    env_sig = actor.device.sign(edigest).signature
    return h.proto([(1, "b", header), (2, "b", b"\x00" * 24),
                    (3, "b", actor.device_pk), (4, "b", record), (6, "b", env_sig)])

def blob_announcement(actor, data, ts):
    blob_id = hashlib.sha256(data).digest()
    digest = hashlib.sha256(
        b"TWBLOB\0" + blob_id + struct.pack("<Q", len(data))
        + lp(b"library") + lp(b"watch-test.mp4")
        + actor.member_pk + actor.device_pk
        + struct.pack("<Q", ts) + struct.pack("<Q", ts) + b"\x00"
        + lp(b"") + lp(b"") + struct.pack("<I", 0)
        + actor.member_pk + actor.device_pk + b"\x01").digest()
    sig = actor.device.sign(digest).signature
    record = h.proto([
        (1, "b", blob_id), (2, "v", len(data)), (3, "b", "library"),
        (4, "b", "watch-test.mp4"), (5, "b", actor.member_pk),
        (6, "b", actor.device_pk), (7, "v", ts), (8, "v", ts),
        (13, "b", sig), (14, "b", actor.member_pk), (15, "b", actor.device_pk),
        (16, "v", 1)])
    return blob_id, envelope(actor, 165, record, ts)

def watch_item(actor, blob_id, ts):
    item_id = hashlib.sha256(b"labproof watch item").digest()[:16]
    digest = hashlib.sha256(
        b"TWWATCH\0" + item_id + lp(b"Lab Test Movie") + lp(b"movie") + lp(b"")
        + struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<Q", 4)
        + blob_id + b"" + lp(b"mp4")
        + actor.member_pk + actor.device_pk
        + struct.pack("<Q", ts) + struct.pack("<Q", ts) + b"\x00"
        + actor.member_pk + actor.device_pk).digest()
    sig = actor.device.sign(digest).signature
    record = h.proto([
        (1, "b", item_id), (2, "b", "Lab Test Movie"), (3, "b", "movie"),
        (7, "v", 4), (8, "b", blob_id), (10, "b", "mp4"),
        (11, "b", actor.member_pk), (12, "b", actor.device_pk),
        (13, "v", ts), (14, "v", ts), (16, "b", sig),
        (17, "b", actor.member_pk), (18, "b", actor.device_pk)])
    return item_id, envelope(actor, 166, record, ts)

def raw_http(method, path, headers=None, raw=None):
    return h.http(method, BASE, path, headers=headers, raw=raw)

def raw_http_h(method, path, headers=None):
    """Like raw_http but also returns response headers (lowercased)."""
    import urllib.request, urllib.error
    req = urllib.request.Request(BASE + path, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, context=h.CTX, timeout=20) as r:
            return r.status, r.read(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read(), {k.lower(): v for k, v in e.headers.items()}
    except Exception as e:
        return 0, str(e).encode(), {}

def keepalive_ranges(stream, data):
    """Two Range GETs on one TLS connection; second must parse clean."""
    import socket, ssl
    hostport = BASE.split("://", 1)[1]
    host, _, port = hostport.partition(":")
    ctx = ssl._create_unverified_context()
    try:
        with ctx.wrap_socket(socket.create_connection((host, int(port)), timeout=20),
                             server_hostname=host) as sock:
            out = b""
            for off, end in [(0, 99), (100, 199)]:
                sock.sendall(f"GET {stream} HTTP/1.1\r\nHost: {host}\r\n"
                             f"Range: bytes={off}-{end}\r\n\r\n".encode())
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = sock.recv(65536)
                    if not chunk:
                        return False, "connection closed mid-head"
                    buf += chunk
                head, buf = buf.split(b"\r\n\r\n", 1)
                length = None
                status = head.split(b" ", 2)[1]
                for line in head.decode(errors="replace").split("\r\n")[1:]:
                    if line.lower().startswith("content-length:"):
                        length = int(line.split(":", 1)[1])
                if status != b"206" or length != end - off + 1:
                    return False, f"range {off}-{end}: status={status} len={length}"
                while len(buf) < length:
                    chunk = sock.recv(65536)
                    if not chunk:
                        return False, "connection closed mid-body"
                    buf += chunk
                if buf[:length] != data[off:end + 1]:
                    return False, f"range {off}-{end}: body mismatch"
                out += buf[:length]
            return out == data[0:200], "2x206 on one connection, bodies byte-exact"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"

def main():
    data = open(MP4, "rb").read()
    blob_id = hashlib.sha256(data).digest()
    blob_hex = blob_id.hex()
    print(f"mp4: {len(data)} bytes sha256={blob_hex}", flush=True)

    s, v = h.setup_founder(BASE, PREFIX, FOUNDER, "Watch Playback Founder")
    report("setup: founder at /d/parents", s in (200, 409), f"-> {s} {v}")
    s, v = h.enroll(BASE, PREFIX, MEMBER, "Watch Playback Member", FOUNDER)
    report("setup: member enrolled", s == 200 or "already" in str(v).lower(), f"-> {s} {v}")

    ts = h.now()
    _, ann_env = blob_announcement(FOUNDER, data, ts)
    s, v = h.req(FOUNDER, "POST", BASE, f"{PREFIX}/content/submit", raw=ann_env)
    report("add: library blob announcement (165)", s == 202, f"-> {s} {v}")
    s, v = h.req(FOUNDER, "PUT", BASE, f"{PREFIX}/blobs/{blob_hex}", raw=data)
    report("add: PUT /blobs/<id> mp4 bytes", s == 200, f"-> {s} {v}")
    _, item_env = watch_item(FOUNDER, blob_id, ts + 1)
    s, v = h.req(FOUNDER, "POST", BASE, f"{PREFIX}/content/submit", raw=item_env)
    report("add: watch item envelope (166)", s == 202, f"-> {s} {v}")

    s, v = h.req(MEMBER, "GET", BASE, f"{PREFIX}/watch/items")
    items = v.get("items", []) if isinstance(v, dict) else []
    found = [i for i in items if i.get("media_blob_id") == blob_hex]
    report("chain: GET /watch/items as member", s == 200 and len(found) == 1,
           f"-> {s} count={v.get('count') if isinstance(v, dict) else v}")
    if not found:
        return finish()
    item = found[0]
    print(f"item: {json.dumps(item)}", flush=True)

    s, v = h.req(MEMBER, "POST", BASE, f"{PREFIX}/watch/stream-token",
                 body_obj={"blob_id": item["media_blob_id"]})
    token = v.get("stream_token", "") if isinstance(v, dict) else ""
    report("chain: POST /watch/stream-token", s == 200 and len(token) == 64,
           f"-> {s} expires_at={v.get('expires_at') if isinstance(v, dict) else v}")

    stream = f"{PREFIX}/blobs/{blob_hex}?stream_token={token}"
    # Response headers AVPlayer depends on, on the initial probe.
    s, p, hdrs = raw_http_h("GET", stream, headers={"Range": "bytes=0-1"})
    report("avplayer: probe headers (206/Content-Range/Accept-Ranges/Content-Type)",
           s == 206 and hdrs.get("content-range") == f"bytes 0-1/{len(data)}"
           and hdrs.get("accept-ranges") == "bytes"
           and hdrs.get("content-type") == "video/mp4"
           and hdrs.get("content-length") == "2",
           f"-> {s} content-range={hdrs.get('content-range')} accept-ranges={hdrs.get('accept-ranges')} "
           f"content-type={hdrs.get('content-type')} content-length={hdrs.get('content-length')}")
    # AVPlayer initial probe: first two bytes.
    s, p = raw_http("GET", stream, headers={"Range": "bytes=0-1"})
    report("avplayer: probe Range bytes=0-1", s == 206 and p == data[0:2],
           f"-> {s} {len(p)} bytes")
    # Probe headers on a 0-0 request via raw socket-level http helper:
    s, p = raw_http("GET", stream, headers={"Range": "bytes=0-0"})
    report("avplayer: probe Range bytes=0-0", s == 206 and p == data[0:1],
           f"-> {s} {len(p)} bytes")
    # Sequential ranges, reassemble the whole file.
    got = bytearray()
    step = 16384
    off = 0
    ok_ranges = True
    while off < len(data):
        end = min(off + step - 1, len(data) - 1)
        s, p = raw_http("GET", stream, headers={"Range": f"bytes={off}-{end}"})
        if s != 206 or p != data[off:end + 1]:
            ok_ranges = False
            report("avplayer: sequential ranges", False,
                   f"at {off}-{end} -> {s} {len(p)} bytes")
            break
        got.extend(p)
        off = end + 1
    if ok_ranges:
        report("avplayer: sequential ranges reassemble byte-exact",
               bytes(got) == data and hashlib.sha256(bytes(got)).digest() == blob_id,
               f"{len(got)}/{len(data)} bytes sha256 ok")
    # Open-ended and suffix forms AVPlayer also uses.
    s, p = raw_http("GET", stream, headers={"Range": f"bytes={len(data)-10}-"})
    report("avplayer: open-ended range", s == 206 and p == data[-10:], f"-> {s} {len(p)} bytes")
    s, p = raw_http("GET", stream, headers={"Range": "bytes=-10"})
    report("avplayer: suffix range", s == 206 and p == data[-10:], f"-> {s} {len(p)} bytes")
    s, p = raw_http("GET", stream, headers={"Range": f"bytes={len(data)}-"})
    report("avplayer: unsatisfiable range -> 416", s == 416, f"-> {s}")
    # Full fetch with no Range at all.
    s, p = raw_http("GET", stream)
    report("avplayer: full GET no range", s == 200 and p == data, f"-> {s} {len(p)} bytes")
    # HEAD probe (some players probe this way): ranged HEAD must
    # answer 206 with GET's headers and no body.
    s, p, hdrs = raw_http_h("HEAD", stream, headers={"Range": "bytes=0-1"})
    report("probe: HEAD stream URL",
           s == 206 and len(p) == 0 and hdrs.get("content-length") == "2"
           and hdrs.get("content-range") == f"bytes 0-1/{len(data)}",
           f"-> {s} {len(p)} body bytes content-length={hdrs.get('content-length')}")
    # Two range GETs over ONE keep-alive connection (AVPlayer reuses).
    ok_ka, ka_detail = keepalive_ranges(stream, data)
    report("avplayer: sequential ranges on one keep-alive connection", ok_ka, ka_detail)
    # Bad token must be refused.
    bad = f"{PREFIX}/blobs/{blob_hex}?stream_token={'00' * 32}"
    s, p = raw_http("GET", bad, headers={"Range": "bytes=0-1"})
    report("negative: bad token -> 401", s == 401, f"-> {s}")
    # No token and no signed headers must be refused.
    s, p = raw_http("GET", f"{PREFIX}/blobs/{blob_hex}", headers={"Range": "bytes=0-1"})
    report("negative: no auth -> 401", s == 401, f"-> {s}")
    # Token minted in /d/parents used WITHOUT the dataset prefix:
    # this lands on the primary dataset, which never held the blob.
    s, p = raw_http("GET", f"/blobs/{blob_hex}?stream_token={token}",
                    headers={"Range": "bytes=0-1"})
    report("hop-check: same URL without /d/parents prefix", s == 401,
           f"-> {s} (token/blob unknown to primary dataset)")
    return finish()

def finish():
    failed = [n for n, ok in RESULTS if not ok]
    print(f"WATCHPLAYBACK LAB: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed", flush=True)
    if failed:
        print("FAILED: " + "; ".join(failed), flush=True)
    return 1 if failed else 0

if __name__ == "__main__":
    raise SystemExit(main())
