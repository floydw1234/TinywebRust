import { Suspense, lazy, useEffect, useRef, useState, type ReactNode } from 'react'
import Kitchen from '../pages/Kitchen'
import GameRoom from '../pages/GameRoom'
import Watch from '../pages/Watch'
import Photos from '../pages/Photos'
import { getBaseUrl, getHouseholdConfig } from '../api'
import { whoAmI, type BrowserKey, type Me } from '../utils/webSignin'
import { Avatar, Btn, Icon, type IconName } from '../ui'

// The block world and its drawing code load only when someone opens it
// (the box serves that file as /assets/world-<hash>.js).
const World = lazy(() => import('../world/world'))

/**
 * The family's house on a computer, signed in with a phone: the Kitchen,
 * Game Room, the World, Living Room and Photos, signing every request and record with
 * this browser's own key (utils/webSession.ts, set by the sign-in page
 * before this one appears). The box holds it to the household pass:
 * nothing encrypted (messages, group chats, calls) and nothing that lets
 * anyone in. Those stay on the phones, and so does the neighborhood.
 * Photos and their comments travel in the clear, so they are here.
 */

type Room = 'kitchen' | 'games' | 'world' | 'living' | 'photos'

const ROOMS: [Room, string, IconName][] = [
  ['kitchen', 'Kitchen', 'kitchen'],
  ['games', 'Game Room', 'games'],
  ['world', 'Block Builder', 'world'],
  ['living', 'Living Room', 'living'],
  ['photos', 'Photos', 'photos'],
]

/** How often the page asks whether the phone's pass still holds. */
const CHECK_MS = 60_000

export function untilText(epoch: number): string {
  return new Date(epoch * 1000).toLocaleDateString(undefined, { month: 'long', day: 'numeric' })
}

function roomFromHash(): Room {
  const h = window.location.hash.slice(1)
  return ROOMS.some(([id]) => id === h) ? (h as Room) : 'kitchen'
}

/** A button that opens a small panel; outside clicks and Escape close it. */
function Menu(props: { label: string; face: ReactNode; cls?: string; children: ReactNode }) {
  const [open, setOpen] = useState(false)
  const box = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    if (!open) return
    const away = (ev: PointerEvent) => {
      if (box.current && !box.current.contains(ev.target as Node)) setOpen(false)
    }
    const key = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') {
        setOpen(false)
        box.current?.querySelector('button')?.focus()
      }
    }
    window.addEventListener('pointerdown', away)
    window.addEventListener('keydown', key)
    return () => {
      window.removeEventListener('pointerdown', away)
      window.removeEventListener('keydown', key)
    }
  }, [open])
  return (
    <div className={`menu ${props.cls || ''}`} ref={box}>
      <button type="button" className="menubtn" aria-expanded={open} aria-label={props.label} onClick={() => setOpen(!open)}>
        {props.face}
      </button>
      {open && <div className="pop">{props.children}</div>}
    </div>
  )
}

/** The bar across the top: the family's name, the rooms, and who is signed in. */
export function TopBar(props: { family: string; here?: Room; me: Me; onSignOut: () => void; note: string; rooms: boolean }) {
  const { family, here, me, onSignOut, note, rooms } = props
  const name = me.username || 'You'
  return (
    <header className="top">
      <span className="fam">{family || 'TinyWeb'}</span>
      {rooms && (
        <nav className="tabs" aria-label="Rooms">
          {ROOMS.map(([id, label, icon]) => (
            <a key={id} href={`#${id}`} aria-current={here === id ? 'page' : undefined}>
              <Icon n={icon} s={22} />
              <span>{label}</span>
            </a>
          ))}
        </nav>
      )}
      <Menu
        label={`Signed in as ${name}`}
        cls="me"
        face={
          <>
            <Avatar who={{ pubkey: me.memberPubkey, name }} />
            <span>{name}</span>
          </>
        }
      >
        <p>
          Signed in as <b>{name}</b> until {untilText(me.expiresAt)}.
        </p>
        <p>{note}</p>
        <Btn onClick={onSignOut}>Sign out</Btn>
      </Menu>
    </header>
  )
}

export default function HouseApp(props: { keyPair: BrowserKey; me: Me; onSignOut: () => void; onEnded: () => void }) {
  const { keyPair, me, onSignOut, onEnded } = props
  const [room, setRoom] = useState<Room>(roomFromHash)
  const [family, setFamily] = useState('')
  // The Living Room stays mounted once opened, hidden while another room
  // is showing, so a video going up keeps going up.
  const [livingOpened, setLivingOpened] = useState(room === 'living')
  const view = useRef<HTMLElement | null>(null)
  const first = useRef(true)

  useEffect(() => {
    const go = () => setRoom(roomFromHash())
    window.addEventListener('hashchange', go)
    return () => window.removeEventListener('hashchange', go)
  }, [])

  useEffect(() => {
    if (room === 'living') setLivingOpened(true)
    const v = view.current
    if (!v) return
    v.scrollTop = 0
    if (!first.current) v.focus({ preventScroll: true })
    first.current = false
  }, [room])

  useEffect(() => {
    getHouseholdConfig()
      .then((c) => setFamily(c.household_name))
      .catch(() => {
        // the bar says TinyWeb until the box answers
      })
  }, [])

  // When the phone signs this computer out, or the pass runs out, show
  // the sign-in code again instead of a page of refusals.
  useEffect(() => {
    const base = getBaseUrl()
    const check = () => {
      void whoAmI(base, keyPair)
        .then((still) => {
          if (!still) onEnded()
        })
        .catch(() => {
          // the box is unreachable for now; the rooms say so
        })
    }
    const id = window.setInterval(check, CHECK_MS)
    window.addEventListener('focus', check)
    return () => {
      window.clearInterval(id)
      window.removeEventListener('focus', check)
    }
  }, [keyPair, onEnded])

  useEffect(() => {
    document.title = family ? `${family} · TinyWeb` : 'TinyWeb'
  }, [family])

  const identity = me.memberPubkey
  return (
    <div className="shell">
      <TopBar
        family={family}
        here={room}
        me={me}
        onSignOut={onSignOut}
        rooms
        note="Messages, group chats and calls stay on your phone. So does letting anyone into the family."
      />
      <main className="view" ref={view} tabIndex={-1}>
        <div className="wrap">
          {room === 'kitchen' && (
            <div className="room">
              <Kitchen identity={identity} />
            </div>
          )}
          {room === 'games' && (
            <div className="room">
              <GameRoom identity={identity} voice={false} />
            </div>
          )}
          {room === 'world' && (
            <Suspense fallback={<p className="world-loading">Opening Block Builder…</p>}>
              <World onLeave={() => { window.location.hash = '#games' }} />
            </Suspense>
          )}
          {livingOpened && (
            <div className="room" hidden={room !== 'living'}>
              <Watch identity={identity} active={room === 'living'} />
            </div>
          )}
          {room === 'photos' && (
            <div className="room">
              <Photos identity={identity} />
            </div>
          )}
        </div>
      </main>
    </div>
  )
}
