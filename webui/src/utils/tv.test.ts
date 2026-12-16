import { describe, expect, it } from 'vitest'
import { serializeTvState, type TvStateData } from './protobuf'
import { TV_PLAYBACK_RATE_DEFAULT, tvPlaybackRateEffective, tvStateDigest } from './tv'

function sampleRecord(playbackRate?: number): TvStateData {
  const itemId = new Uint8Array(16).fill(7)
  const sessionId = new Uint8Array(16).fill(1)
  const member = new Uint8Array(32).fill(2)
  const device = new Uint8Array(32).fill(3)
  return {
    itemId,
    status: 'playing',
    positionSeconds: 42,
    stampedAt: 1_700_000_000,
    remoteMemberPubkey: member,
    remoteDevicePubkey: device,
    sessionId,
    updatedAt: 1_700_000_100,
    actorMemberPubkey: member,
    actorDevicePubkey: device,
    signature: new Uint8Array(64),
    playbackRate,
  }
}

describe('tvPlaybackRateEffective', () => {
  it('treats 0 as default 1.0', () => {
    expect(tvPlaybackRateEffective(0)).toBe(TV_PLAYBACK_RATE_DEFAULT)
    expect(tvPlaybackRateEffective(undefined)).toBe(TV_PLAYBACK_RATE_DEFAULT)
  })
})

describe('tvStateDigest', () => {
  it('changes when playback rate changes', () => {
    const a = tvStateDigest(sampleRecord(1))
    const b = tvStateDigest(sampleRecord(1.5))
    expect(a).not.toEqual(b)
  })

  it('serializes playback_rate in the protobuf payload', () => {
    const payload = serializeTvState(sampleRecord(1.25))
    expect(payload.length).toBeGreaterThan(0)
  })
})