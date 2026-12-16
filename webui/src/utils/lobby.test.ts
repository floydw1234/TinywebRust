import { describe, expect, it } from 'vitest'
import sodium from 'libsodium-wrappers'
import { sha256 } from '@noble/hashes/sha2.js'
import { computeEnvelopeDigest } from './envelope'
import { toHex } from './hex'
import { deserializeRawEnvelope } from './protobuf'
import {
  buildLobbyPresenceEnvelopeWithKeys,
  buildLobbySignalEnvelopeWithKeys,
  filterFreshPresence,
  lobbyMemberPresent,
  lobbyPresenceDigest,
  lobbyPresencePayloadJson,
  lobbySignalDigest,
  lobbySignalPayloadJson,
  CONTENT_LOBBY_PRESENCE,
  CONTENT_LOBBY_SIGNAL,
  LOBBY_PRESENCE_TTL_SECONDS,
  LOBBY_SIGNAL_RETENTION_SECONDS,
  type LobbyPresenceRecordData,
  type LobbySignalRecordData,
} from './lobby'

function seq(start: number, len = 32): Uint8Array {
  const b = new Uint8Array(len)
  for (let i = 0; i < len; i++) b[i] = (start + i) & 0xff
  return b
}

function u32le(v: number): Uint8Array {
  const b = new Uint8Array(4)
  new DataView(b.buffer).setUint32(0, v, true)
  return b
}

function u64le(v: number): Uint8Array {
  const b = new Uint8Array(8)
  const view = new DataView(b.buffer)
  view.setUint32(0, v & 0xffffffff, true)
  view.setUint32(4, Math.floor(v / 0x100000000), true)
  return b
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let off = 0
  for (const p of parts) {
    out.set(p, off)
    off += p.length
  }
  return out
}

function parse(bytes: Uint8Array): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>
}

/** Independent TWLOBBYP recomputation (field order from lobby.rs). */
function expectedPresenceDigest(r: LobbyPresenceRecordData): Uint8Array {
  const enc = new TextEncoder()
  const lp = (s: string) => {
    const b = enc.encode(s)
    return [u32le(b.length), b]
  }
  return sha256(
    concat([
      enc.encode('TWLOBBYP\0'),
      ...lp(r.room),
      ...lp(r.action),
      u64le(r.ts),
      r.actorMemberPubkey,
      r.actorDevicePubkey,
    ]),
  )
}

/** Independent TWLOBBYS recomputation (field order from lobby.rs). */
function expectedSignalDigest(r: LobbySignalRecordData): Uint8Array {
  const enc = new TextEncoder()
  const lp = (s: string) => {
    const b = enc.encode(s)
    return [u32le(b.length), b]
  }
  return sha256(
    concat([
      enc.encode('TWLOBBYS\0'),
      ...lp(r.room),
      r.toDevicePubkey,
      r.toMemberPubkey,
      ...lp(r.kind),
      ...lp(r.data),
      u64le(r.ts),
      r.fromMemberPubkey,
      r.fromDevicePubkey,
    ]),
  )
}

describe('lobby records (rust/src/lobby.rs)', () => {
  const ts = 1_700_000_000

  function presenceRecord(): LobbyPresenceRecordData {
    return {
      room: 'game-room',
      action: 'join',
      ts,
      actorMemberPubkey: seq(32),
      actorDevicePubkey: seq(96),
      signature: seq(128, 64),
    }
  }

  function signalRecord(): LobbySignalRecordData {
    return {
      room: 'game-room',
      toDevicePubkey: seq(160),
      toMemberPubkey: seq(192),
      kind: 'offer',
      data: 'bench-signal 1700000000',
      ts,
      fromMemberPubkey: seq(32),
      fromDevicePubkey: seq(96),
      signature: seq(128, 64),
    }
  }

  it('pins content types 177 and 178', () => {
    expect(CONTENT_LOBBY_PRESENCE).toBe(177)
    expect(CONTENT_LOBBY_SIGNAL).toBe(178)
    expect(LOBBY_PRESENCE_TTL_SECONDS).toBe(60)
    expect(LOBBY_SIGNAL_RETENTION_SECONDS).toBe(600)
  })

  it('digests match the TWLOBBYP/TWLOBBYS field order exactly; signature excluded', () => {
    const p = presenceRecord()
    expect(toHex(lobbyPresenceDigest(p))).toBe(toHex(expectedPresenceDigest(p)))
    expect(toHex(lobbyPresenceDigest({ ...p, signature: seq(200, 64) }))).toBe(
      toHex(expectedPresenceDigest(p)),
    )
    const s = signalRecord()
    expect(toHex(lobbySignalDigest(s))).toBe(toHex(expectedSignalDigest(s)))
    expect(toHex(lobbySignalDigest({ ...s, signature: seq(200, 64) }))).toBe(
      toHex(expectedSignalDigest(s)),
    )
  })

  it('payload JSON carries exactly the Rust parser fields, hex lowercase', () => {
    const p = presenceRecord()
    const payload = parse(lobbyPresencePayloadJson(p))
    expect(Object.keys(payload).sort()).toEqual(
      ['action', 'actor_device_pubkey', 'actor_member_pubkey', 'room', 'signature', 'ts'].sort(),
    )
    expect(payload).toEqual({
      room: 'game-room',
      action: 'join',
      ts,
      actor_member_pubkey: toHex(p.actorMemberPubkey),
      actor_device_pubkey: toHex(p.actorDevicePubkey),
      signature: toHex(p.signature),
    })

    const s = signalRecord()
    const spayload = parse(lobbySignalPayloadJson(s))
    expect(Object.keys(spayload).sort()).toEqual(
      [
        'data',
        'from_device_pubkey',
        'from_member_pubkey',
        'kind',
        'room',
        'signature',
        'to',
        'to_member_pubkey',
        'ts',
      ].sort(),
    )
    expect(spayload.to).toBe(toHex(s.toDevicePubkey))
    expect(spayload.to_member_pubkey).toBe(toHex(s.toMemberPubkey))
  })

  it('rejects actions and kinds the Rust parser rejects', () => {
    expect(() => lobbyPresenceDigest({ ...presenceRecord(), action: 'dance' })).toThrow()
    expect(() => lobbySignalDigest({ ...signalRecord(), kind: 'bye' })).toThrow()
  })

  it('builds verifiable 177/178 envelopes with verifiable record signatures', async () => {
    await sodium.ready
    const deviceKp = sodium.crypto_sign_seed_keypair(seq(7))
    const memberKp = sodium.crypto_sign_seed_keypair(seq(77))
    const keys = {
      memberPubkey: memberKp.publicKey,
      devicePubkey: deviceKp.publicKey,
      deviceSecret: deviceKp.privateKey,
    }
    const bytes = await buildLobbyPresenceEnvelopeWithKeys('game-room', 'join', keys, ts)
    const env = deserializeRawEnvelope(bytes)
    expect(env.header.contentType).toBe(177)
    expect(env.header.timestamp).toBe(ts)
    expect(toHex(env.header.senderPubkey)).toBe(toHex(deviceKp.publicKey))
    expect(env.payloadNonce).toEqual(new Uint8Array(24))
    expect(
      sodium.crypto_sign_verify_detached(
        env.signature,
        computeEnvelopeDigest(env.header, env.payloadCiphertext),
        deviceKp.publicKey,
      ),
    ).toBe(true)
    const payload = parse(env.payloadCiphertext)
    const sigHex = payload.signature as string
    const sig = new Uint8Array(64)
    for (let i = 0; i < 64; i++) sig[i] = parseInt(sigHex.substr(i * 2, 2), 16)
    const rec: LobbyPresenceRecordData = {
      room: 'game-room',
      action: 'join',
      ts,
      actorMemberPubkey: memberKp.publicKey,
      actorDevicePubkey: deviceKp.publicKey,
      signature: new Uint8Array(64),
    }
    expect(sodium.crypto_sign_verify_detached(sig, expectedPresenceDigest(rec), deviceKp.publicKey)).toBe(true)

    const sigBytes = await buildLobbySignalEnvelopeWithKeys(
      {
        room: 'game-room',
        toDevicePubkey: seq(160),
        toMemberPubkey: seq(192),
        kind: 'ice',
        data: 'cand',
        ts,
      },
      keys,
    )
    const sigEnv = deserializeRawEnvelope(sigBytes)
    expect(sigEnv.header.contentType).toBe(178)
    const spayload = parse(sigEnv.payloadCiphertext)
    expect(spayload.kind).toBe('ice')
    expect(spayload.data).toBe('cand')
  })

  it('applies the 60 s staleness window (lobby_member_present)', () => {
    expect(lobbyMemberPresent('join', ts, ts + 59)).toBe(true)
    expect(lobbyMemberPresent('heartbeat', ts, ts + 59)).toBe(true)
    expect(lobbyMemberPresent('join', ts, ts + 60)).toBe(false)
    expect(lobbyMemberPresent('leave', ts, ts + 1)).toBe(false)
    const fresh = filterFreshPresence(
      [
        { member_pubkey: 'a', action: 'join', ts },
        { member_pubkey: 'b', action: 'leave', ts },
        { member_pubkey: 'c', action: 'heartbeat', ts: ts - 120 },
      ],
      ts + 10,
    )
    expect(fresh.map((m) => m.member_pubkey)).toEqual(['a'])
  })
})
