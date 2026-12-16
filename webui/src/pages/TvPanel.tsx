import { useCallback, useEffect, useRef, useState } from 'react'
import sodium from 'libsodium-wrappers'
import {
  getHouseholdDevices,
  getWatchChat,
  getWatchCouch,
  getWatchTv,
  submitContent,
  type CouchChatLine,
  type CouchSeatRow,
  type HouseholdMember,
  type TvStateRow,
  type WatchItem,
} from '../api'
import { fromHex, shortHex, toHex } from '../utils/hex'
import { PLAYBACK_RATES } from '../utils/player'
import {
  buildCouchChatEnvelope,
  buildCouchSeatEnvelope,
  buildTvStateEnvelope,
  livePositionSeconds,
  noteStampSeen,
  ownTvIdentity,
  tvPlaybackRateEffective,
} from '../utils/tv'

interface Props {
  identity: string | null
  items: WatchItem[]
}

function fail(context: string, e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e)
  console.error(`TV: ${context}:`, e)
  return `${context}: ${msg}`
}

function clock(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds))
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  const ss = s % 60
  return h > 0
    ? `${h}:${String(m).padStart(2, '0')}:${String(ss).padStart(2, '0')}`
    : `${m}:${String(ss).padStart(2, '0')}`
}

export default function TvPanel({ identity, items }: Props) {
  const [tv, setTv] = useState<TvStateRow | null>(null)
  const [seats, setSeats] = useState<CouchSeatRow[]>([])
  const [lines, setLines] = useState<CouchChatLine[]>([])
  const [members, setMembers] = useState<HouseholdMember[]>([])
  const [ownDevice, setOwnDevice] = useState('')
  const [err, setErr] = useState('')
  const [status, setStatus] = useState('')
  const [busy, setBusy] = useState(false)
  const [pick, setPick] = useState('')
  const [chatText, setChatText] = useState('')
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000))
  const tvRef = useRef<TvStateRow | null>(null)
  tvRef.current = tv

  const nameOf = useCallback(
    (pubkey: string) => {
      if (!pubkey) return ''
      if (pubkey === identity) {
        const mine = members.find((m) => m.member === pubkey)
        return mine?.username || 'You'
      }
      return members.find((m) => m.member === pubkey)?.username || shortHex(pubkey)
    },
    [identity, members],
  )

  const refresh = useCallback(async () => {
    try {
      const state = await getWatchTv()
      noteStampSeen(state.updated_at)
      setTv(state)
      if (state.status !== 'off' && state.session_id) {
        const [couch, chat] = await Promise.all([
          getWatchCouch(),
          getWatchChat(state.session_id, 0),
        ])
        setSeats(couch)
        setLines(chat.slice(-20))
      } else {
        setSeats([])
        setLines([])
      }
      setErr('')
    } catch (e) {
      setErr(fail('Failed to load TV', e))
    }
  }, [])

  useEffect(() => {
    if (!identity) return
    void refresh()
    const timer = window.setInterval(() => void refresh(), 5000)
    return () => window.clearInterval(timer)
  }, [identity, refresh])

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000)
    return () => window.clearInterval(timer)
  }, [])

  useEffect(() => {
    if (!identity) return
    void (async () => {
      try {
        setMembers(await getHouseholdDevices())
      } catch (e) {
        console.error('TV: member list failed:', e)
      }
      try {
        const own = await ownTvIdentity()
        setOwnDevice(toHex(own.devicePubkey))
      } catch {
        setOwnDevice('')
      }
    })()
  }, [identity])

  useEffect(() => {
    if (!pick && items.length > 0) setPick(items[0].item_id)
  }, [items, pick])

  if (!identity) return null

  const off = !tv || tv.status === 'off'
  const item = tv ? items.find((i) => i.item_id === tv.item_id) : undefined
  const live = tv ? livePositionSeconds(tv, now) : 0
  const isHolder =
    !!tv && tv.remote_member_pubkey === identity && (!ownDevice || tv.remote_device_pubkey === ownDevice)
  const seatedMe = seats.some((s) => s.member_pubkey === identity)

  const act = async (label: string, fn: () => Promise<Uint8Array>) => {
    setBusy(true)
    setStatus('')
    setErr('')
    try {
      await submitContent(await fn())
      setStatus(`${label} — accepted.`)
      await refresh()
    } catch (e) {
      setErr(fail(label, e))
    } finally {
      setBusy(false)
    }
  }

  const turnOn = () => {
    const chosen = items.find((i) => i.item_id === pick)
    if (!chosen) return setErr('Choose a library item first.')
    void act('Turn TV on', async () => {
      await sodium.ready
      return buildTvStateEnvelope({
        itemId: fromHex(chosen.item_id),
        status: 'playing',
        positionSeconds: 0,
        sessionId: sodium.randombytes_buf(16),
      })
    })
  }

  const currentRate = tv ? tvPlaybackRateEffective(tv.playback_rate) : 1

  const publishTv = (cur: TvStateRow, overrides: { status?: 'playing' | 'paused' | 'off'; playbackRate?: number }) =>
    buildTvStateEnvelope({
      itemId: fromHex(cur.item_id),
      status: overrides.status ?? (cur.status as 'playing' | 'paused'),
      positionSeconds: livePositionSeconds(cur, Math.floor(Date.now() / 1000)),
      sessionId: fromHex(cur.session_id),
      remoteMemberPubkey: fromHex(cur.remote_member_pubkey),
      remoteDevicePubkey: fromHex(cur.remote_device_pubkey),
      playbackRate: overrides.playbackRate ?? tvPlaybackRateEffective(cur.playback_rate),
    })

  const togglePlay = () => {
    const cur = tvRef.current
    if (!cur || cur.status === 'off') return
    const next = cur.status === 'playing' ? 'paused' : 'playing'
    void act(next === 'paused' ? 'Pause TV' : 'Play TV', () => publishTv(cur, { status: next }))
  }

  const setPlaybackRate = (rate: number) => {
    const cur = tvRef.current
    if (!cur || cur.status === 'off') return
    if (tvPlaybackRateEffective(cur.playback_rate) === rate) return
    void act(`Set playback ${rate}×`, () => publishTv(cur, { playbackRate: rate }))
  }

  const turnOff = () => {
    const cur = tvRef.current
    if (!cur) return
    void act('Turn TV off', () =>
      buildTvStateEnvelope({
        itemId: new Uint8Array(0),
        status: 'off',
        positionSeconds: 0,
        sessionId: cur.session_id ? fromHex(cur.session_id) : new Uint8Array(0),
        remoteMemberPubkey: cur.remote_member_pubkey ? fromHex(cur.remote_member_pubkey) : undefined,
        remoteDevicePubkey: cur.remote_device_pubkey ? fromHex(cur.remote_device_pubkey) : undefined,
      }),
    )
  }

  const toggleSeat = () => {
    const cur = tvRef.current
    if (!cur?.session_id) return
    void act(seatedMe ? 'Leave seat' : 'Take seat', () =>
      buildCouchSeatEnvelope({ sessionId: fromHex(cur.session_id), seated: !seatedMe }),
    )
  }

  const postChat = (kind: 'text' | 'remote_request') => {
    const cur = tvRef.current
    if (!cur?.session_id) return
    const text = kind === 'remote_request' ? 'Can I have the remote?' : chatText.trim()
    if (kind === 'text' && !text) return setErr('Type a chat line first.')
    void (async () => {
      await act(kind === 'remote_request' ? 'Ask for remote' : 'Post chat', () =>
        buildCouchChatEnvelope({ sessionId: fromHex(cur.session_id), kind, text }),
      )
      if (kind === 'text') setChatText('')
    })()
  }

  return (
    <div className="card">
      <h2>TV</h2>
      {err && <p className="status-line status-bad">{err}</p>}
      {!tv && !err && <p className="status-line">Loading TV…</p>}
      {tv && off && (
        <>
          <p className="status-line">TV is off.</p>
          <div className="row">
            <select value={pick} onChange={(e) => setPick(e.target.value)}>
              {items.length === 0 && <option value="">No library items</option>}
              {items.map((i) => (
                <option key={i.item_id} value={i.item_id}>
                  {i.title}
                </option>
              ))}
            </select>
            <button disabled={busy || !pick} onClick={turnOn}>
              Turn TV on
            </button>
          </div>
        </>
      )}
      {tv && !off && (
        <>
          <p className="status-line">
            <strong>{item?.title || shortHex(tv.item_id)}</strong> · {tv.status} · {clock(live)}
            {tv.status === 'playing' ? ` (live, ${currentRate}×)` : ''}
          </p>
          <p className="status-line">
            Remote: {nameOf(tv.remote_member_pubkey)}
            {isHolder ? ' (you)' : ''}
          </p>
          <p className="status-line">
            Couch:{' '}
            {seats.length === 0
              ? 'nobody seated'
              : seats.map((s) => nameOf(s.member_pubkey)).join(', ')}
          </p>
          <div className="row">
            {isHolder && (
              <button disabled={busy} onClick={togglePlay}>
                {tv.status === 'playing' ? 'Pause' : 'Play'}
              </button>
            )}
            {isHolder && (
              <label className="row" style={{ gap: 4, alignItems: 'center' }}>
                Speed
                <select
                  value={currentRate}
                  disabled={busy}
                  onChange={(e) => setPlaybackRate(Number(e.target.value))}
                >
                  {PLAYBACK_RATES.map((rate) => (
                    <option key={rate} value={rate}>
                      {rate}×
                    </option>
                  ))}
                </select>
              </label>
            )}
            {isHolder && (
              <button className="secondary" disabled={busy} onClick={turnOff}>
                Turn off
              </button>
            )}
            <button className="secondary" disabled={busy} onClick={toggleSeat}>
              {seatedMe ? 'Leave seat' : 'Take a seat'}
            </button>
            <button className="secondary" disabled={busy} onClick={() => postChat('remote_request')}>
              Ask for the remote
            </button>
          </div>
          <div style={{ marginTop: 8 }}>
            {lines.length === 0 && <p className="status-line">No couch chat yet.</p>}
            {lines.map((l) => (
              <div key={l.message_id} className="msg">
                <span className="meta">
                  {nameOf(l.member_pubkey)} · {new Date(l.created_at * 1000).toLocaleTimeString()}
                  {l.kind === 'remote_request' ? ' · remote request' : ''}
                </span>
                <br />
                {l.text}
              </div>
            ))}
            <div className="row" style={{ marginTop: 8 }}>
              <input
                type="text"
                value={chatText}
                maxLength={500}
                placeholder="Couch chat…"
                style={{ flex: 1, minWidth: 180 }}
                onChange={(e) => setChatText(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') postChat('text')
                }}
              />
              <button disabled={busy || !chatText.trim()} onClick={() => postChat('text')}>
                Post
              </button>
            </div>
          </div>
        </>
      )}
      {status && <p className="status-line status-ok">{status}</p>}
    </div>
  )
}
