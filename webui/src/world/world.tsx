/**
 * The family's block world, full screen: everyone in the family in the
 * same world at once, walking, placing and breaking blocks. The box owns
 * the world (rust/src/world.rs); this page asks it for a ticket, opens the
 * world's socket, draws what it sends and sends what you do. If the
 * connection drops it opens it again and takes the whole map afresh.
 */
import { useEffect, useRef, useState } from 'react'
import { getWorldTicket, worldSocketUrl } from '../api'
import { KINDS, decodeMap, parseMessage, type Pos, type Size } from './protocol'
import { WorldView } from './engine'

type Status = 'opening' | 'drawing' | 'playing' | 'reconnecting' | 'full' | 'refused'

const RETRY_MS = [1000, 2000, 4000, 8000, 15000]

function hex(c: number) {
  return `#${c.toString(16).padStart(6, '0')}`
}

export default function World({ onLeave }: { onLeave: () => void }) {
  const canvas = useRef<HTMLCanvasElement | null>(null)
  const view = useRef<WorldView | null>(null)
  const [status, setStatus] = useState<Status>('opening')
  const [why, setWhy] = useState('')
  const [progress, setProgress] = useState(0)
  const [people, setPeople] = useState<{ id: number; name: string; you: boolean }[]>([])
  const [selected, setSelected] = useState(0)
  const [locked, setLocked] = useState(false)
  const [notice, setNotice] = useState('')
  const touch = typeof window !== 'undefined' && matchMedia('(pointer: coarse)').matches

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
    const showPeople = () => setPeople([...names].map(([id, name]) => ({ id, name, you: id === you })))
    const send = (m: object) => {
      if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify(m))
    }
    const v = new WorldView(el, {
      sendPosition: (p: Pos) => send({ t: 'pos', p }),
      sendEdit: (x, y, z, b) => {
        if (ws?.readyState !== WebSocket.OPEN) setNotice('Not connected: that change was not kept.')
        send({ t: 'set', x, y, z, b })
      },
      onProgress: (d) => setProgress(d),
      onSelect: (i) => setSelected(i),
      onLock: (l) => setLocked(l),
    })
    view.current = v
    // The live test drives the view directly (scripts/labproof_world.mjs).
    if (new URLSearchParams(window.location.search).has('worldprobe')) {
      ;(window as unknown as { worldProbe?: WorldView }).worldProbe = v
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
        ticket = (await getWorldTicket()).ticket
      } catch (e) {
        const text = e instanceof Error ? e.message : String(e)
        // Signed out, or a sign-in that does not cover the world: say so and stop.
        if (/401|403|sign-in|Sign in|not cover|Not enrolled/i.test(text)) {
          setWhy(text.replace(/^Could not open the world: /, ''))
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
          case 'set':
            v.setBlock(m.x, m.y, m.z, m.b)
            if (m.no) setNotice(m.no)
            break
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
      ro.disconnect()
      ws?.close()
      v.dispose()
      view.current = null
    }
  }, [])

  // Drawn all the way: playing.
  const shown: Status = status === 'drawing' && progress >= 1 ? 'playing' : status

  const hold = (on: boolean) => (e: React.PointerEvent) => {
    e.preventDefault()
    view.current?.setJump(on)
  }

  return (
    <div className="world" role="application" aria-label="The family world">
      <canvas ref={canvas} className="world-canvas" />
      <div className="world-cross" aria-hidden="true" />
      <div className="world-bar">
        <button type="button" className="world-btn" onClick={onLeave}>
          ← House
        </button>
        <ul className="world-people" aria-label="Who is here">
          {people.map((p) => (
            <li key={p.id}>{p.you ? `${p.name} (you)` : p.name}</li>
          ))}
        </ul>
      </div>
      {shown !== 'playing' && (
        <div className="world-status" role="status">
          {shown === 'opening' && 'Opening the world…'}
          {shown === 'drawing' && `Drawing the world… ${Math.round(progress * 100)}%`}
          {shown === 'reconnecting' && 'Connection lost. Joining again…'}
          {shown === 'full' && why}
          {shown === 'refused' && (
            <>
              {why || 'This sign-in does not open the world.'}
              <br />
              <button type="button" className="world-btn" onClick={onLeave}>
                Back to the house
              </button>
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
            <span style={{ background: `linear-gradient(${hex(k.top)} 0 40%, ${hex(k.side)} 40%)`, opacity: k.name === 'Glass' ? 0.6 : 1 }} />
          </button>
        ))}
      </div>
      {touch && (
        <>
          <div className="world-stick" aria-hidden="true">
            Move
          </div>
          <div className="world-touch">
            <button type="button" className="world-btn" onPointerDown={() => view.current?.breakBlock()}>
              Break
            </button>
            <button type="button" className="world-btn" onPointerDown={() => view.current?.placeBlock()}>
              Place
            </button>
            <button type="button" className="world-btn" onPointerDown={hold(true)} onPointerUp={hold(false)} onPointerCancel={hold(false)} onPointerLeave={hold(false)}>
              Jump
            </button>
          </div>
        </>
      )}
    </div>
  )
}
