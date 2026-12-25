#!/usr/bin/env python3
"""Neighborhood signing and calls, as the phones make them today.

One place for the lab proofs to build the signed neighborhood records
the box checks (`identity.rs`), so a change to what gets signed is made
here once. Every family has its own random id, signed by its founder
(TWFAMILYID); approvals sign that id, never a name; founding signs the
neighborhood's random id, never its name; the accept also names the
box the family lives on; the founder signs each invite (TWNBHINVITE),
which goes from box to box.

Known answers (`identity.rs`, Android and iPhone tests):
  self_test() checks these digests against them.
"""
import hashlib, os, struct
import labproof_p2p3 as h


def sha(b): return hashlib.sha256(b).digest()
def le64(n): return struct.pack("<Q", n)
def d(name): return name.encode() + b"\0"
def sign(ident, digest): return ident.member.sign(digest).signature.hex()


# ---- Digests (identity.rs) ----

def family_id_digest(hf, family_id, at):
    return sha(d("TWFAMILYID") + hf + family_id + le64(at))

def found_digest(nf, nid, at):
    return sha(d("TWCLANFOUND") + nf + nid + le64(at))

def admit_digest(nf, nid, hf, family_id, at):
    return sha(d("TWNBHADMIT") + nf + nid + hf + family_id + le64(at))

def accept_digest(nf, nid, hf, family_id, box_node, at):
    return sha(d("TWNBHACCEPT") + nf + nid + hf + family_id + box_node + le64(at))

def remove_digest(nf, nid, hf, at):
    return sha(d("TWNBHREMOVE") + nf + nid + hf + le64(at))

def withdraw_digest(nf, nid, hf, at):
    return sha(d("TWNBHWITHDR") + nf + nid + hf + le64(at))

def invite_digest(nf, nid, invite_id, expires):
    return sha(d("TWNBHINVITE") + nf + nid + invite_id + le64(expires))

def decline_digest(nf, hf, invite_id_hex, at):
    return sha(d("TWNBHDECLIN") + nf + hf + sha(invite_id_hex.encode()) + le64(at))


def self_test():
    k = lambda b: bytes([b]) * 32
    at = 1_800_000_000
    nf, hf, node, nid, fam = k(0x11), k(0x22), k(0x33), k(0x44), k(0x55)
    want = {
        "family": (family_id_digest(hf, fam, at), "e00d8936e5788a97d7d549fcf27cb52c4ac50bec4abadc8fcad05f79e308c6fc"),
        "found": (found_digest(nf, nid, at), "ee7803254ae72280126dc33d67f311623f263b61376c639e7db2df997a562af5"),
        "admit": (admit_digest(nf, nid, hf, fam, at), "952add2b44d739762d753c2151fe0022f4d1e87ce9ee2a760fdd3ca1a236c4a2"),
        "accept": (accept_digest(nf, nid, hf, fam, node, at), "ba60a4cf508d5f24b0e5a9cd1a40bc9f2aa564137d7115b6a5926b101d10ea3a"),
        "remove": (remove_digest(nf, nid, hf, at), "68df8271c8a47753a43d5447e75fcff0340f69e7a4ad9bf8dd56d8364231cab4"),
        "withdraw": (withdraw_digest(nf, nid, hf, at), "e6bedaff6d5bb4897bc6f7069e0a14f9f5c2674d40469f5ab5fb0be2f99d1854"),
        "invite": (invite_digest(nf, nid, bytes([0x66]) * 16, at), "c9f23d4cb47a72fb105dcede2f9b693ff45fb343babbec84441bf51ea3110881"),
    }
    bad = [n for n, (got, hexd) in want.items() if got.hex() != hexd]
    if bad:
        raise SystemExit(f"labproof_hood: digests disagree with the box: {bad}")


# ---- Calls ----

def box_node(base):
    """The box's node key, as the phone reads it before founding or accepting."""
    s, v = h.jhttp("GET", base, "/health")
    pk = v.get("node_pubkey") if isinstance(v, dict) else None
    if s != 200 or not pk:
        raise SystemExit(f"{base}/health gave no node key: {s} {v}")
    return bytes.fromhex(pk)

def family_id(base, prefix, founder):
    """The family's id from its box; a family with none gets one from its founder, once."""
    s, v = h.req(founder, "GET", base, f"{prefix}/family/id")
    if s == 200 and v.get("family_id"):
        return bytes.fromhex(v["family_id"])
    at = h.now()
    fid = os.urandom(32)
    s, v = h.req(founder, "POST", base, f"{prefix}/family/id",
                 {"family_id": fid.hex(), "created_at": at,
                  "signature": sign(founder, family_id_digest(founder.member_pk, fid, at))})
    if s != 200 or not v.get("family_id"):
        raise SystemExit(f"{base}{prefix}/family/id refused: {s} {v}")
    return bytes.fromhex(v["family_id"])

def create_neighborhood(base, founder, name, nid=None):
    """POST /neighborhoods/create: found, admit and accept the founding family in one.
    Returns (status, reply, neighborhood_id)."""
    nid = nid or os.urandom(32)
    fam = family_id(base, "", founder)
    node = box_node(base)
    at = h.now()
    nf = founder.member_pk
    s, v = h.req(founder, "POST", base, "/neighborhoods/create",
                 {"neighborhood_name": name, "neighborhood_id": nid.hex(), "founded_at": at,
                  "signature": sign(founder, found_digest(nf, nid, at)),
                  "admit_signature": sign(founder, admit_digest(nf, nid, nf, fam, at)),
                  "accept_signature": sign(founder, accept_digest(nf, nid, nf, fam, node, at))})
    return s, v, nid

def invite(founding_base, founder, name, nid, dataset, target_url, members, invite_id=None):
    """POST /neighborhood/invite on the founder's own box. It is delivered
    to the box at target_url, any path included, or not sent at all."""
    invite_id = invite_id or os.urandom(16)
    expires = h.now() + 24 * 3600
    body = {
        "invite_id": invite_id.hex(),
        "neighborhood_name": name,
        "neighborhood_dataset": dataset,
        "neighborhood_founder_pubkey": founder.member_pk.hex(),
        "neighborhood_id": nid.hex(),
        "founding_box_url": founding_base,
        "target_box_url": target_url,
        "member_families": [{"household_founder_pubkey": pk.hex(), "household_name": n} for pk, n in members],
        "expires_at": expires,
        "signature": sign(founder, invite_digest(founder.member_pk, nid, invite_id, expires)),
    }
    s, v = h.req(founder, "POST", founding_base, "/neighborhood/invite", body)
    return s, v, body

def admit(hood_base, hood_prefix, founder, nid, household_pk, fam):
    """The neighborhood founder lets a family in, by its founder key and family id."""
    at = h.now()
    return h.req(founder, "POST", hood_base, f"{hood_prefix}/neighborhood/admit",
                 {"neighborhood_founder_pubkey": founder.member_pk.hex(),
                  "household_founder_pubkey": household_pk.hex(),
                  "family_id": fam.hex(), "admitted_at": at,
                  "admit_signature": sign(founder, admit_digest(founder.member_pk, nid, household_pk, fam, at))})

def admit_from_reply(hood_base, hood_prefix, founder, nid, reply):
    """Admit the family an invite reply names, as the phone does."""
    pk, fam = reply.get("invited_household_founder_pubkey"), reply.get("invited_family_id")
    if not pk or not fam:
        return 0, {"error": f"the invite reply names no family: {reply}"}
    return admit(hood_base, hood_prefix, founder, nid, bytes.fromhex(pk), bytes.fromhex(fam))

def accept(base, prefix, household, row):
    """POST /frontdoor/inbox/accept for an incoming inbox row, from the family's own box."""
    fam = family_id(base, prefix, household)
    node = box_node(base)
    at = h.now()
    nf, nid = bytes.fromhex(row["neighborhood_founder_pubkey"]), bytes.fromhex(row["neighborhood_id"])
    return h.req(household, "POST", base, f"{prefix}/frontdoor/inbox/accept",
                 {"invite_id": row["invite_id"], "accepted_at": at,
                  "accept_signature": sign(household, accept_digest(nf, nid, household.member_pk, fam, node, at))})

def decline(base, prefix, household, row):
    at = h.now()
    nf = bytes.fromhex(row["neighborhood_founder_pubkey"])
    return h.req(household, "POST", base, f"{prefix}/frontdoor/inbox/decline",
                 {"invite_id": row["invite_id"], "neighborhood_founder_pubkey": row["neighborhood_founder_pubkey"],
                  "household_founder_pubkey": household.member_pk.hex(), "declined_at": at,
                  "signature": sign(household, decline_digest(nf, household.member_pk, row["invite_id"], at))})

def remove(hood_base, hood_prefix, founder, nid, household_pk, peer_node_hex=None):
    at = h.now()
    return h.req(founder, "POST", hood_base, f"{hood_prefix}/neighborhood/remove",
                 {"neighborhood_founder_pubkey": founder.member_pk.hex(),
                  "household_founder_pubkey": household_pk.hex(), "removed_at": at,
                  "signature": sign(founder, remove_digest(founder.member_pk, nid, household_pk, at)),
                  "peer_node_pubkey": peer_node_hex})

def withdraw(hood_base, hood_prefix, household, nf, nid):
    at = h.now()
    return h.req(household, "POST", hood_base, f"{hood_prefix}/neighborhood/withdraw",
                 {"neighborhood_founder_pubkey": nf.hex(),
                  "household_founder_pubkey": household.member_pk.hex(), "removed_at": at,
                  "signature": sign(household, withdraw_digest(nf, nid, household.member_pk, at))})

def incoming(base, prefix, household, invite_id_hex=None):
    """The family's incoming invites, or the one named."""
    s, v = h.req(household, "GET", base, f"{prefix}/frontdoor/inbox")
    rows = v.get("incoming", []) if s == 200 and isinstance(v, dict) else []
    if invite_id_hex:
        rows = [r for r in rows if r.get("invite_id") == invite_id_hex]
    return s, rows


self_test()
