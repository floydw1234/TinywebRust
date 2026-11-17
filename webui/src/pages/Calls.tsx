import { useCallback, useEffect, useRef, useState } from 'react'
import sodium from 'libsodium-wrappers'
import {
  getCallSignals,
  getHouseholdDevices,
  submitContent,
  type CallSignalRow,
  type HouseholdMember,
} from '../api'
import { fromHex, shortHex } from '../utils/hex'
import {
  buildCallSignalEnvelope,
  callsIdentityReady,
  fingerprintFromSdp,
  type CallSignalKind,
} from '../utils/calls'

interface Props {
  identity: string | null
}

type CallPhase = 'idle' | 'calling' | 'ringing' | 'in-call' | 'ended'

interface Peer {
  memberHex: string
  deviceHex: string
  name: string
}

const RING_SECONDS = 30
const POLL_MS = 2000

function fail(context: string, e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e)
  console.error(`Calls: ${context}:`, e)
  return `${context}: ${msg}`
}

function mmss(totalSeconds: number): string {
  const m = Math.floor(totalSeconds / 60)
  const s = totalSeconds % 60
  return `${m}:${String(s).padStart(2, '0')}`
}

export default function Calls({ identity }: Props) {
  const [members, setMembers] = useState<HouseholdMember[]>([])
  const [membersErr, setMembersErr] = useState('')
  const [enrolled, setEnrolled] = useState<boolean | null>(null)

  const [phase, setPhase] = useState<CallPhase>('idle')
  const [statusLine, setStatusLine] = useState('')
  const [errorLine, setErrorLine] = useState('')
  const [noMedia, setNoMedia] = useState('')
  const [elapsed, setElapsed] = useState(0)
  const [remoteFingerprint, setRemoteFingerprint] = useState('')

  const pcRef = useRef<RTCPeerConnection | null>(null)
  const localStreamRef = useRef<MediaStream | null>(null)
  const callIdRef = useRef<Uint8Array | null>(null)
  const peerRef = useRef<Peer | null>(null)
  const phaseRef = useRef<CallPhase>('idle')
  const pendingInviteRef = useRef<CallSignalRow | null>(null)
  const queuedCandidatesRef = useRef<string[]>([])
  const ringTimerRef = useRef<number | null>(null)
  const callTimerRef = useRef<number | null>(null)
  const callStartedRef = useRef(0)
  const sinceRef = useRef(Math.floor(Date.now() / 1000))
  const seenRef = useRef<Set<string>>(new Set())
  const audioRef = useRef<HTMLAudioElement | null>(null)

  const setPhaseBoth = useCallback((p: CallPhase) => {
    phaseRef.current = p
    setPhase(p)
  }, [])

  const stopTimers = useCallback(() => {
    if (ringTimerRef.current !== null) {
      window.clearTimeout(ringTimerRef.current)
      ringTimerRef.current = null
    }
    if (callTimerRef.current !== null) {
      window.clearInterval(callTimerRef.current)
      callTimerRef.current = null
    }
  }, [])

  const teardown = useCallback(
    (next: CallPhase, line: string) => {
      stopTimers()
      if (pcRef.current) {
        try {
          pcRef.current.close()
        } catch {
          /* already closed */
        }
        pcRef.current = null
      }
      if (localStreamRef.current) {
        for (const track of localStreamRef.current.getTracks()) track.stop()
        localStreamRef.current = null
      }
      if (audioRef.current) audioRef.current.srcObject = null
      pendingInviteRef.current = null
      queuedCandidatesRef.current = []
      setPhaseBoth(next)
      setStatusLine(line)
      setElapsed(0)
      setRemoteFingerprint('')
    },
    [setPhaseBoth, stopTimers],
  )

  const sendSignal = useCallback(
    async (kind: CallSignalKind, peer: Peer, callId: Uint8Array, payload: string, fingerprint: string) => {
      const envelope = await buildCallSignalEnvelope({
        callId,
        kind,
        toMemberPubkey: fromHex(peer.memberHex),
        toDevicePubkey: fromHex(peer.deviceHex),
        mediaFingerprint: fingerprint,
        payload,
      })
      await submitContent(envelope)
    },
    [],
  )

  const startCallClock = useCallback(() => {
    callStartedRef.current = Date.now()
    setElapsed(0)
    if (callTimerRef.current !== null) window.clearInterval(callTimerRef.current)
    callTimerRef.current = window.setInterval(() => {
      setElapsed(Math.floor((Date.now() - callStartedRef.current) / 1000))
    }, 1000)
  }, [])

  /** Try the microphone; on any failure the call continues in a visible no-media mode. */
  const tryMic = useCallback(async (): Promise<MediaStream | null> => {
    if (!navigator.mediaDevices?.getUserMedia) {
      setNoMedia('This browser exposes no media devices (navigator.mediaDevices is missing) — continuing without a microphone. The signaling still works; no audio will flow.')
      return null
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true })
      setNoMedia('')
      return stream
    } catch (e) {
      setNoMedia(`Microphone unavailable (${e instanceof Error ? e.message : String(e)}) — continuing without a microphone. The signaling still works; no audio will flow.`)
      return null
    }
  }, [])

  const wirePeerConnection = useCallback(
    (pc: RTCPeerConnection, peer: Peer, callId: Uint8Array) => {
      pc.onicecandidate = (ev) => {
        if (!ev.candidate) return
        const json = JSON.stringify(ev.candidate.toJSON())
        void sendSignal('candidate', peer, callId, json, '').catch((e) =>
          setErrorLine(fail('Failed to send ICE candidate', e)),
        )
      }
      pc.ontrack = (ev) => {
        const stream = ev.streams[0] || new MediaStream([ev.track])
        if (audioRef.current) audioRef.current.srcObject = stream
      }
      pc.onconnectionstatechange = () => {
        if (pc.connectionState === 'failed' || pc.connectionState === 'disconnected') {
          setErrorLine(`Media connection ${pc.connectionState} — the direct WebRTC path did not hold. Signaling reached the peer; audio may not flow (for example across NATs without a relay).`)
        }
        if (pc.connectionState === 'closed' && phaseRef.current === 'in-call') {
          teardown('ended', 'Call ended (media connection closed).')
        }
      }
    },
    [sendSignal, teardown],
  )

  const applyCandidate = useCallback(async (json: string) => {
    const pc = pcRef.current
    if (!pc || !pc.remoteDescription) {
      queuedCandidatesRef.current.push(json)
      return
    }
    try {
      const candidate = JSON.parse(json) as RTCIceCandidateInit
      await pc.addIceCandidate(candidate)
    } catch (e) {
      setErrorLine(fail('Failed to apply ICE candidate', e))
    }
  }, [])

  const flushCandidates = useCallback(async () => {
    const queued = queuedCandidatesRef.current
    queuedCandidatesRef.current = []
    for (const json of queued) await applyCandidate(json)
  }, [applyCandidate])

  // ---- Outgoing ----

  const startCall = async (peer: Peer) => {
    setErrorLine('')
    setStatusLine('')
    if (phaseRef.current !== 'idle' && phaseRef.current !== 'ended') return
    try {
      await sodium.ready
      const callId = sodium.randombytes_buf(16)
      callIdRef.current = callId
      peerRef.current = peer
      const pc = new RTCPeerConnection()
      pcRef.current = pc
      wirePeerConnection(pc, peer, callId)

      const stream = await tryMic()
      if (stream) {
        localStreamRef.current = stream
        for (const track of stream.getTracks()) pc.addTrack(track, stream)
      }
      const offer = await pc.createOffer()
      await pc.setLocalDescription(offer)
      const sdp = pc.localDescription?.sdp || offer.sdp || ''
      await sendSignal('invite', peer, callId, sdp, fingerprintFromSdp(sdp))
      setPhaseBoth('calling')
      setStatusLine(`Calling ${peer.name}…`)
      ringTimerRef.current = window.setTimeout(() => {
        if (phaseRef.current !== 'calling') return
        const p = peerRef.current
        const id = callIdRef.current
        if (p && id) {
          void sendSignal('end', p, id, '', '').catch((e) => setErrorLine(fail('Failed to send call end', e)))
        }
        teardown('ended', `No answer from ${peer.name} after ${RING_SECONDS}s — call ended.`)
      }, RING_SECONDS * 1000)
    } catch (e) {
      teardown('idle', '')
      setErrorLine(fail('Failed to place call', e))
    }
  }

  // ---- Incoming ----

  const acceptCall = async () => {
    const invite = pendingInviteRef.current
    const peer = peerRef.current
    if (!invite || !peer) return
    setErrorLine('')
    try {
      const callId = fromHex(invite.call_id)
      callIdRef.current = callId
      const pc = new RTCPeerConnection()
      pcRef.current = pc
      wirePeerConnection(pc, peer, callId)
      setRemoteFingerprint(invite.media_fingerprint || '')

      const stream = await tryMic()
      if (stream) {
        localStreamRef.current = stream
        for (const track of stream.getTracks()) pc.addTrack(track, stream)
      }
      await pc.setRemoteDescription({ type: 'offer', sdp: invite.payload })
      await flushCandidates()
      const answer = await pc.createAnswer()
      await pc.setLocalDescription(answer)
      const sdp = pc.localDescription?.sdp || answer.sdp || ''
      await sendSignal('accept', peer, callId, sdp, fingerprintFromSdp(sdp))
      stopTimers()
      setPhaseBoth('in-call')
      setStatusLine(`In call with ${peer.name}`)
      startCallClock()
    } catch (e) {
      setErrorLine(fail('Failed to answer call', e))
    }
  }

  const declineCall = () => {
    const peer = peerRef.current
    const callId = callIdRef.current
    if (peer && callId) {
      void sendSignal('decline', peer, callId, '', '').catch((e) =>
        setErrorLine(fail('Failed to send decline', e)),
      )
    }
    teardown('idle', 'Call declined.')
  }

  const endCall = () => {
    const peer = peerRef.current
    const callId = callIdRef.current
    if (peer && callId) {
      void sendSignal('end', peer, callId, '', '').catch((e) =>
        setErrorLine(fail('Failed to send call end', e)),
      )
    }
    teardown('ended', 'Call ended.')
  }

  const handleSignal = useCallback(
    (sig: CallSignalRow) => {
      const sender: Peer = {
        memberHex: sig.from_member_pubkey,
        deviceHex: sig.from_device_pubkey,
        name: shortHex(sig.from_member_pubkey),
      }
      switch (sig.kind) {
        case 'invite': {
          if (phaseRef.current === 'in-call' || phaseRef.current === 'calling' || phaseRef.current === 'ringing') {
            // Busy: already in a call — decline new invites.
            void (async () => {
              try {
                const envelope = await buildCallSignalEnvelope({
                  callId: fromHex(sig.call_id),
                  kind: 'decline',
                  toMemberPubkey: fromHex(sig.from_member_pubkey),
                  toDevicePubkey: fromHex(sig.from_device_pubkey),
                  mediaFingerprint: '',
                  payload: '',
                })
                await submitContent(envelope)
              } catch (e) {
                setErrorLine(fail('Failed to decline busy invite', e))
              }
            })()
            return
          }
          pendingInviteRef.current = sig
          peerRef.current = sender
          callIdRef.current = fromHex(sig.call_id)
          setPhaseBoth('ringing')
          setStatusLine(`Incoming call from ${sender.name}`)
          ringTimerRef.current = window.setTimeout(() => {
            if (phaseRef.current !== 'ringing') return
            pendingInviteRef.current = null
            setPhaseBoth('idle')
            setStatusLine(`Missed call from ${sender.name} (no answer in ${RING_SECONDS}s).`)
          }, RING_SECONDS * 1000)
          break
        }
        case 'accept': {
          const pc = pcRef.current
          if (!pc || phaseRef.current !== 'calling') return
          stopTimers()
          setRemoteFingerprint(sig.media_fingerprint || '')
          void pc
            .setRemoteDescription({ type: 'answer', sdp: sig.payload })
            .then(() => flushCandidates())
            .then(() => {
              setPhaseBoth('in-call')
              setStatusLine(`In call with ${sender.name}`)
              startCallClock()
            })
            .catch((e) => setErrorLine(fail('Failed to apply call answer', e)))
          break
        }
        case 'decline': {
          if (phaseRef.current === 'calling' || phaseRef.current === 'ringing') {
            teardown('ended', `${sender.name} declined the call.`)
          }
          break
        }
        case 'end': {
          if (phaseRef.current !== 'idle') {
            teardown('ended', `${sender.name} ended the call.`)
          }
          break
        }
        case 'candidate': {
          if (phaseRef.current !== 'idle') void applyCandidate(sig.payload)
          else queuedCandidatesRef.current.push(sig.payload)
          break
        }
        default:
          setErrorLine(`Unknown call signal kind received: ${sig.kind}`)
      }
    },
    [applyCandidate, flushCandidates, setPhaseBoth, startCallClock, stopTimers, teardown],
  )

  // Poll for signals addressed to this device.
  useEffect(() => {
    if (!identity) return
    let cancelled = false
    const poll = async () => {
      try {
        const rows = await getCallSignals(Math.max(0, sinceRef.current - 1))
        if (cancelled) return
        for (const row of rows) {
          const key = `${row.call_id}|${row.kind}|${row.created_at}|${row.payload}`
          if (seenRef.current.has(key)) continue
          seenRef.current.add(key)
          if (row.created_at > sinceRef.current) sinceRef.current = row.created_at
          handleSignal(row)
        }
      } catch (e) {
        if (!cancelled) setErrorLine(fail('Failed to poll call signals', e))
      }
    }
    void poll()
    const timer = window.setInterval(() => void poll(), POLL_MS)
    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [identity, handleSignal])

  // Member directory.
  const loadMembers = useCallback(async () => {
    setMembersErr('')
    try {
      setMembers(await getHouseholdDevices())
    } catch (e) {
      setMembers([])
      setMembersErr(fail('Failed to load members', e))
    }
  }, [])

  useEffect(() => {
    if (identity) void loadMembers()
  }, [identity, loadMembers])

  useEffect(() => {
    void callsIdentityReady().then(setEnrolled)
  }, [])

  useEffect(() => stopTimers, [stopTimers])

  if (!identity) {
    return (
      <div className="card">
        <h2>Calls</h2>
        <p className="status-line">Enroll from the Enroll tab first — Calls needs an enrolled identity.</p>
      </div>
    )
  }

  const others = members.filter((m) => m.member !== identity)

  return (
    <div>
      {enrolled === false && (
        <div className="banner">No enrolled device keys in this browser — placing and answering calls will fail. Enroll from the Enroll tab.</div>
      )}
      {noMedia && <div className="banner">{noMedia}</div>}

      <div className="card">
        <h2>Calls</h2>
        <p className="status-line">
          Voice calls run direct between the two devices (WebRTC, encrypted). The box only relays the small signed setup notes — it never sees audio.
        </p>
        {phase === 'idle' && <p className="status-line">{statusLine || 'Idle — choose a member to call.'}</p>}
        {phase === 'calling' && <p className="status-line">{statusLine || 'Calling…'}</p>}
        {phase === 'ringing' && <p className="status-line">{statusLine || 'Ringing…'}</p>}
        {phase === 'in-call' && (
          <p className="status-line">
            {statusLine || 'In call'} — {mmss(elapsed)}
          </p>
        )}
        {phase === 'ended' && <p className="status-line">{statusLine || 'Call ended.'}</p>}
        {remoteFingerprint && (
          <p className="status-line">Peer media fingerprint (signed): {remoteFingerprint}</p>
        )}
        {phase === 'ringing' && (
          <div className="row">
            <button onClick={() => void acceptCall()}>Accept</button>
            <button className="secondary" onClick={declineCall}>Decline</button>
          </div>
        )}
        {(phase === 'calling' || phase === 'in-call') && (
          <div className="row">
            <button className="secondary" onClick={endCall}>End call</button>
          </div>
        )}
        {errorLine && <p className="status-line status-bad">{errorLine}</p>}
        <audio ref={audioRef} autoPlay />
      </div>

      <div className="card">
        <h2>Members</h2>
        {membersErr && <p className="status-line status-bad">{membersErr}</p>}
        {!membersErr && members.length === 0 && <p className="status-line">Loading members…</p>}
        {!membersErr && members.length > 0 && others.length === 0 && (
          <p className="status-line">No other members in the household yet.</p>
        )}
        {others.map((m) => {
          const active = m.devices.find((d) => d.status === 'active')
          return (
            <div key={m.member} className="row" style={{ justifyContent: 'space-between' }}>
              <span>
                {m.username || shortHex(m.member)} <span className="status-line">{shortHex(m.member)}</span>
              </span>
              {active ? (
                <button
                  disabled={phase !== 'idle' && phase !== 'ended'}
                  onClick={() =>
                    void startCall({
                      memberHex: m.member,
                      deviceHex: active.device_pubkey,
                      name: m.username || shortHex(m.member),
                    })
                  }
                >
                  Call
                </button>
              ) : (
                <span className="status-line">no active device</span>
              )}
            </div>
          )
        })}
        <div className="row" style={{ marginTop: 10 }}>
          <button className="secondary" onClick={() => void loadMembers()}>Refresh</button>
        </div>
      </div>
    </div>
  )
}
