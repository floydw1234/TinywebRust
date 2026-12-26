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
import { Avatars, Btn, Talk, names, sameHex, type Person } from '../ui'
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
  /** Poster pictures by item id, as the library loaded them. */
  posters?: Record<string, string>
  /** False while the Living Room isn't showing: stop asking the box. */
  active?: boolean
  /** Show the box's raw answers. */
  dev?: boolean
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

export default function TvPanel({ identity, items, posters = {}, active = true, dev = false }: Props) {
  const [tv, setTv] = useState<TvStateRow | null>(null)
  const [seats, setSeats] = useState<CouchSeatRow[]>([])
  const [lines, setLines] = useState<CouchChatLine[]>([])
  const [members, setMembers] = useState<HouseholdMember[]>([])
  const [ownDevice, setOwnDevice] = useState('')
  const [err, setErr] = useState('')
  const [status, setStatus] = useState('')
  const [busy, setBusy] = useState(false)
  const [pick, setPick] = useState('')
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
      return members.find((m) => m.member === pubkey)?.username || (dev ? shortHex(pubkey) : 'Someone')
    },
    [identity, members, dev],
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
    if (!identity || !active) return
    void refresh()
    const timer = window.setInterval(() => void refresh(), 5000)
    return () => window.clearInterval(timer)
  }, [identity, active, refresh])

  useEffect(() => {
    if (!active) return
    const timer = window.setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000)
    return () => window.clearInterval(timer)
  }, [active])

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

  const act = async (label: string, fn: () => Promise<Uint8Array>): Promise<boolean> => {
    setBusy(true)
    setStatus('')
    setErr('')
    try {
      await submitContent(await fn())
      if (dev) setStatus(`${label} — accepted.`)
      await refresh()
      return true
    } catch (e) {
      setErr(fail(label, e))
      return false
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

  const postChat = async (kind: 'text' | 'remote_request', text = ''): Promise<boolean> => {
    const cur = tvRef.current
    if (!cur?.session_id) return false
    const line = kind === 'remote_request' ? 'Can I have the remote?' : text.trim()
    if (!line) return false
    return act(kind === 'remote_request' ? 'Ask for remote' : 'Post chat', () =>
      buildCouchChatEnvelope({ sessionId: fromHex(cur.session_id), kind, text: line }),
    )
  }

  const person = (pubkey: string): Person => ({ pubkey, name: nameOf(pubkey) || 'Someone' })
  const errLine = err && (
    <p className="errline" role="alert">
      {dev ? err : `${err.split(':')[0]} didn’t go through. Try again in a moment.`}
    </p>
  )

  if (!tv) {
    return (
      <section className="card tvoff">
        <div>
          <h2>Living Room TV</h2>
          <p>{err ? 'The TV couldn’t load just now.' : 'Checking the TV…'}</p>
        </div>
        {dev && errLine}
      </section>
    )
  }

  if (off) {
    return (
      <section className="card tvoff">
        <div>
          <h2>Living Room TV</h2>
          <p>The TV is off.</p>
        </div>
        {items.length > 0 && (
          <form
            className="inline"
            onSubmit={(ev) => {
              ev.preventDefault()
              turnOn()
            }}
          >
            <select aria-label="What to put on" value={pick} onChange={(e) => setPick(e.target.value)}>
              {items.map((i) => (
                <option key={i.item_id} value={i.item_id}>
                  {i.title}
                </option>
              ))}
            </select>
            <Btn kind="pri" type="submit" disabled={busy || !pick}>
              Turn TV on
            </Btn>
          </form>
        )}
        {errLine}
        {status && <p className="devline">{status}</p>}
      </section>
    )
  }

  const length = item?.runtime_seconds || 0
  const pos = length ? Math.min(live, length) : live
  const seated = seats.map((s) => person(s.member_pubkey))
  const label = (p: Person) => (sameHex(p.pubkey, identity) ? 'you' : p.name)
  const couchText = seated.length ? `${names(seated.map(label)).replace(/^you/, 'You')} on the couch` : 'Nobody on the couch'
  const remoteText = isHolder ? 'you have the remote' : `${nameOf(tv.remote_member_pubkey) || 'someone'} has the remote`

  return (
    <section className="card telly">
      <div>
        <div className="thumb">
          {item && posters[item.item_id] ? <img className="pic" src={posters[item.item_id]} alt="" /> : <span className="noposter">{item?.title || 'Something from the library'}</span>}
          {tv.status === 'paused' && <span className="paused">Paused</span>}
          {length > 0 && (
            <span className="bar">
              <i style={{ width: `${(pos / length) * 100}%` }} />
            </span>
          )}
        </div>
      </div>
      <div className="side">
        <div>
          <p className="on">
            Living Room TV · {tv.status === 'playing' ? 'Playing' : 'Paused'}
            {tv.status === 'playing' && currentRate !== 1 ? ` at ${currentRate}×` : ''}
          </p>
          <h2>{item?.title || (dev ? shortHex(tv.item_id) : 'Something from the library')}</h2>
          <p className="num">
            {clock(pos)}
            {length ? ` of ${clock(length)}` : ''}
          </p>
          <p className="going">
            <Avatars people={seated} />
            {couchText} · {remoteText}
          </p>
        </div>
        <div className="acts">
          {isHolder && (
            <Btn kind="pri" icon={tv.status === 'playing' ? 'pause' : 'play'} disabled={busy} onClick={togglePlay}>
              {tv.status === 'playing' ? 'Pause' : 'Play'}
            </Btn>
          )}
          <Btn kind={isHolder || seatedMe ? '' : 'pri'} disabled={busy} onClick={toggleSeat}>
            {seatedMe ? 'Leave seat' : 'Take a seat'}
          </Btn>
          {isHolder ? (
            <>
              <label className="speed">
                Speed
                <select value={currentRate} disabled={busy} onChange={(e) => setPlaybackRate(Number(e.target.value))}>
                  {PLAYBACK_RATES.map((rate) => (
                    <option key={rate} value={rate}>
                      {rate}×
                    </option>
                  ))}
                </select>
              </label>
              <Btn disabled={busy} onClick={turnOff}>
                Turn off
              </Btn>
            </>
          ) : (
            <Btn disabled={busy} onClick={() => void postChat('remote_request')}>
              Ask for the remote
            </Btn>
          )}
        </div>
        {errLine}
        {status && <p className="devline">{status}</p>}
      </div>
      <div className="couch">
        <h3>Couch chat</h3>
        <Talk
          id="couch"
          hint="Couch chat"
          none="No couch chat yet."
          lines={lines.map((l) => ({
            key: l.message_id,
            who: person(l.member_pubkey),
            mine: sameHex(l.member_pubkey, identity),
            at: l.created_at,
            text: l.text,
            note: l.kind === 'remote_request' ? 'asked for the remote' : undefined,
          }))}
          onSay={(t) => postChat('text', t)}
        />
      </div>
    </section>
  )
}
