/**
 * Block Builder, full screen: everyone in the family in the same world at
 * once, walking, placing and breaking blocks. The box owns
 * the world (rust/src/world.rs); this page asks it for a ticket, opens the
 * world's socket, draws what it sends and sends what you do. If the
 * connection drops it opens it again and takes the whole map afresh.
 */
import { useEffect, useRef, useState } from 'react'
import { getWorldTicket, worldSocketUrl } from '../api'
import { KINDS, decodeMap, parseMessage, type Pos, type Size } from './protocol'
import { WorldView } from './engine'
import { Sounds, storedMute } from './sounds'
import { appCanClose, ticketFromApp } from './inapp'

type Status = 'opening' | 'drawing' | 'playing' | 'reconnecting' | 'full' | 'refused'

const RETRY_MS = [1000, 2000, 4000, 8000, 15000]

function hex(c: number) {
  return `#${c.toString(16).padStart(6, '0')}`
}

/**
 * `inApp`: inside the iPhone app (inapp.ts). The ticket comes from the app,
 * and the only way out is the app's own (or its Close handler).
 */
export default function World({ onLeave, inApp = false }: { onLeave: () => void; inApp?: boolean }) {
  const canLeave = !inApp || appCanClose()
  const leaveLabel = inApp ? 'Close' : '← House'
  const canvas = useRef<HTMLCanvasElement | null>(null)
  const view = useRef<WorldView | null>(null)
  const [status, setStatus] = useState<Status>('opening')
  const [why, setWhy] = useState('')
  const [progress, setProgress] = useState(0)
  const [people, setPeople] = useState<{ id: number; name: string; you: boolean }[]>([])
  const [selected, setSelected] = useState(0)
  const [locked, setLocked] = useState(false)
  const [notice, setNotice] = useState('')
  const sounds = useRef<Sounds | null>(null)
  const [muted, setMuted] = useState(storedMute)
  // Touch controls or mouse and keyboard: by what was used last (a laptop
  // with a touch screen switches as people switch).
  const [touch, setTouch] = useState(() => typeof window !== 'undefined' && matchMedia('(pointer: coarse)').matches)
  const stickEl = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    const seen = (e: PointerEvent) => {
      if (e.pointerType === 'touch') setTouch(true)
      else if (e.pointerType === 'mouse') setTouch(false)
    }
    window.addEventListener('pointerdown', seen, true)
    return () => window.removeEventListener('pointerdown', seen, true)
  }, [])

  useEffect(() => {
    const v = view.current
    if (!v) return
    v.touchMode = touch
    v.autoJump = touch
  }, [touch])

  // The tab says where you are while you play, and the game fills the
  // whole screen: on iPhones the page then reaches under the notch and the
  // home bar, and the controls keep clear of them (house.css, safe-area).
  useEffect(() => {
    const before = document.title
    document.title = 'Block Builder · TinyWeb'
    const meta = document.querySelector<HTMLMetaElement>('meta[name="viewport"]')
    const viewport = meta?.content
    if (meta && viewport && !/viewport-fit/.test(viewport)) meta.content = `${viewport}, viewport-fit=cover`
    return () => {
      document.title = before
      if (meta && viewport !== undefined) meta.content = viewport
    }
  }, [])

  useEffect(() => {
    if (!notice) return
    const t = window.setTimeout(() => setNotice(''), 2500)
    return () => window.clearTimeout(t)
  }, [notice])

  useEffect(() => {
    const el = canvas.current
    if (!el) return
    let ws: WebSocket | null = null
    let leaving = false
    let tries = 0
    let retry = 0
    let you = -1
    let size: Size = { w: 0, d: 0, h: 0 }
    let spawn: [number, number, number] = [0, 0, 0]
    const names = new Map<number, string>()
    const snd = new Sounds()
    sounds.current = snd
    // Phones play sound only after a touch: start it on the first one.
    const wake = () => snd.unlock()
    window.addEventListener('pointerdown', wake, true)
    window.addEventListener('keydown', wake, true)
    const showPeople = () => setPeople([...names].map(([id, name]) => ({ id, name, you: id === you })))
    const send = (m: object) => {
      if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify(m))
    }
    const v = new WorldView(el, {
      sendPosition: (p: Pos) => send({ t: 'pos', p }),
      sendEdit: (x, y, z, b, p) => {
        if (ws?.readyState !== WebSocket.OPEN) setNotice('Not connected: that change was not kept.')
        send({ t: 'set', x, y, z, b, p })
      },
      onProgress: (d) => setProgress(d),
      onSelect: (i) => setSelected(i),
      onLock: (l) => setLocked(l),
      stickZone: () => {
        // The stick and a margin round it: a thumb need not land exactly.
        const r = stickEl.current?.getBoundingClientRect()
        return r ? new DOMRect(r.left - 16, r.top - 16, r.width + 32, r.height + 32) : null
      },
      onSound: (e) => {
        if (e.kind === 'place') snd.place(e.block)
        else if (e.kind === 'break') snd.breakBlock(e.block)
        else if (e.kind === 'step') snd.step(e.block)
        else snd.land(e.speed)
      },
    })
    view.current = v
    // The live test drives the view directly (scripts/labproof_world.mjs).
    if (new URLSearchParams(window.location.search).has('worldprobe')) {
      ;(window as unknown as { worldProbe?: WorldView }).worldProbe = v
      v.lowRes()
    }
    v.resize()
    v.start()
    const onResize = () => v.resize()
    window.addEventListener('resize', onResize)
    const ro = new ResizeObserver(onResize)
    ro.observe(el)

    const again = () => {
      if (leaving) return
      setStatus('reconnecting')
      const wait = RETRY_MS[Math.min(tries, RETRY_MS.length - 1)]
      tries++
      retry = window.setTimeout(() => void open(), wait)
    }

    const open = async () => {
      if (leaving) return
      let ticket: string
      try {
        ticket = (await (inApp ? ticketFromApp() : getWorldTicket())).ticket
      } catch (e) {
        const text = e instanceof Error ? e.message : String(e)
        // Signed out, or a sign-in that does not cover the world: say so and stop.
        if (/401|403|sign-in|Sign in|not cover|Not enrolled/i.test(text)) {
          setWhy(text.replace(/^Could not open Block Builder: /, ''))
          setStatus('refused')
          return
        }
        again()
        return
      }
      if (leaving) return
      const socket = new WebSocket(worldSocketUrl(ticket))
      socket.binaryType = 'arraybuffer'
      ws = socket
      socket.onmessage = (ev) => {
        if (typeof ev.data !== 'string') {
          try {
            const blocks = decodeMap(new Uint8Array(ev.data as ArrayBuffer), size)
            setProgress(0)
            setStatus('drawing')
            v.setMap(blocks, size, spawn)
            v.resendPosition()
            tries = 0
          } catch (e) {
            console.error('world: the map did not arrive whole', e)
            socket.close()
          }
          return
        }
        const m = parseMessage(ev.data)
        if (!m) return
        switch (m.t) {
          case 'hello':
            you = m.you
            size = { w: m.size[0], d: m.size[1], h: m.size[2] }
            spawn = m.spawn
            v.clearPlayers()
            names.clear()
            names.set(you, m.name)
            for (const p of m.players) {
              names.set(p.id, p.name)
              v.addPlayer(p.id, p.name, p.p)
            }
            showPeople()
            break
          case 'join':
            if (m.id === you) break
            names.set(m.id, m.name)
            v.addPlayer(m.id, m.name, null)
            showPeople()
            break
          case 'leave':
            names.delete(m.id)
            v.removePlayer(m.id)
            showPeople()
            break
          case 'pos':
            if (m.id !== you) v.movePlayer(m.id, m.p)
            break
          case 'set': {
            // Someone else's change close by: heard, quieter with distance.
            const me = v.probe().me
            if (me && m.by !== undefined && m.by !== you && !m.no) {
              const far = Math.hypot(m.x + 0.5 - me.x, m.y + 0.5 - me.y, m.z + 0.5 - me.z)
              if (far < 24) {
                const was = v.blockAt(m.x, m.y, m.z)
                if (m.b) snd.place(m.b, 0.7 * (1 - far / 24))
                else snd.breakBlock(was, 0.7 * (1 - far / 24))
              }
            }
            v.setBlock(m.x, m.y, m.z, m.b)
            if (m.no) setNotice(m.no)
            break
          }
          case 'full':
            setWhy(m.why)
            setStatus('full')
            break
        }
      }
      socket.onclose = () => {
        if (ws === socket) ws = null
        if (!leaving) again()
      }
    }
    void open()

    return () => {
      leaving = true
      window.clearTimeout(retry)
      window.removeEventListener('resize', onResize)
      window.removeEventListener('pointerdown', wake, true)
      window.removeEventListener('keydown', wake, true)
      snd.dispose()
      sounds.current = null
      ro.disconnect()
      ws?.close()
      v.dispose()
      view.current = null
    }
  }, [inApp])

  // Drawn all the way: playing.
  const shown: Status = status === 'drawing' && progress >= 1 ? 'playing' : status

  const hold = (on: boolean) => (e: React.PointerEvent) => {
    e.preventDefault()
    view.current?.setJump(on)
  }

  return (
    <div className={`world${touch ? ' world--touch' : ''}${inApp ? ' world--app' : ''}`} role="application" aria-label="Block Builder">
      <canvas ref={canvas} className="world-canvas" />
      {!touch && <div className="world-cross" aria-hidden="true" />}
      <div className="world-bar">
        {canLeave && (
          <button type="button" className="world-btn" onClick={onLeave}>
            {leaveLabel}
          </button>
        )}
        <button
          type="button"
          className="world-btn world-icon"
          aria-label={muted ? 'Sound off' : 'Sound on'}
          title={muted ? 'Sound off' : 'Sound on'}
          aria-pressed={muted}
          onClick={() => {
            const m = !muted
            sounds.current?.setMuted(m)
            setMuted(m)
          }}
        >
          <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">
            <path d="M4 9h4l5-4v14l-5-4H4z" fill="currentColor" />
            {muted ? (
              <path d="M16 9l5 6M21 9l-5 6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
            ) : (
              <path d="M16 8.5a5 5 0 0 1 0 7M18.5 6a8.5 8.5 0 0 1 0 12" stroke="currentColor" strokeWidth="2" fill="none" strokeLinecap="round" />
            )}
          </svg>
        </button>
        <ul className="world-people" aria-label="Who is here">
          {people.map((p) => (
            <li key={p.id}>{p.you ? `${p.name} (you)` : p.name}</li>
          ))}
        </ul>
      </div>
      {shown !== 'playing' && (
        <div className="world-status" role="status">
          {shown === 'opening' && 'Opening Block Builder…'}
          {shown === 'drawing' && `Drawing the blocks… ${Math.round(progress * 100)}%`}
          {shown === 'reconnecting' && 'Connection lost. Joining again…'}
          {shown === 'full' && why}
          {shown === 'refused' && (
            <>
              {why || 'This sign-in does not open Block Builder.'}
              {canLeave && (
                <>
                  <br />
                  <button type="button" className="world-btn" onClick={onLeave}>
                    {inApp ? 'Close' : 'Back to the house'}
                  </button>
                </>
              )}
            </>
          )}
        </div>
      )}
      {notice && (
        <div className="world-notice" role="alert">
          {notice}
        </div>
      )}
      {!touch && shown === 'playing' && !locked && (
        <div className="world-help">
          Click to play · W A S D to walk · Space to jump · Left click breaks · Right click places · 1–8 or the wheel picks a block · Esc lets go of the mouse
        </div>
      )}
      <div className="world-hotbar" role="radiogroup" aria-label="Block to place">
        {KINDS.map((k, i) => (
          <button
            key={k.id}
            type="button"
            role="radio"
            aria-checked={selected === i}
            aria-label={k.name}
            title={`${i + 1} · ${k.name}`}
            className={selected === i ? 'on' : ''}
            onClick={() => view.current?.select(i)}
          >
            <span style={{ background: hex(k.top), opacity: k.name === 'Glass' ? 0.6 : 1 }} />
          </button>
        ))}
      </div>
      {touch && shown === 'playing' && (
        <div className="world-hint" aria-hidden="true">
          Tap to place · Hold to break · Drag to look
        </div>
      )}
      {touch && (
        <>
          <div ref={stickEl} className="world-stick" aria-hidden="true">
            Move
          </div>
          <button
            type="button"
            className="world-btn world-jump"
            onPointerDown={hold(true)}
            onPointerUp={hold(false)}
            onPointerCancel={hold(false)}
            onPointerLeave={hold(false)}
          >
            Jump
          </button>
        </>
      )}
    </div>
  )
}
