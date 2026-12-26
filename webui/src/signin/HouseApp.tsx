import { useEffect, useState } from 'react'
import '../App.css'
import Events from '../pages/Events'
import House from '../pages/House'
import GameRoom from '../pages/GameRoom'
import Watch from '../pages/Watch'
import Photos from '../pages/Photos'
import { getBaseUrl } from '../api'
import { whoAmI, type BrowserKey, type Me } from '../utils/webSignin'

/**
 * The family's house on a computer, signed in with a phone: the test
 * UI's Kitchen, Game Room, Living Room and Photos pages, signing every
 * request and record with this browser's own key (utils/webSession.ts, set
 * by the sign-in page before this one appears). The box holds it to the
 * household pass: nothing encrypted (messages, group chats, calls) and
 * nothing that lets anyone in. Those stay on the phones, and so does the
 * neighborhood. Photos and their comments travel in the clear, so they are
 * here.
 */

type Room = 'kitchen' | 'gameroom' | 'livingroom' | 'photos'

const ROOMS: { id: Room; name: string }[] = [
  { id: 'kitchen', name: 'Kitchen' },
  { id: 'gameroom', name: 'Game Room' },
  { id: 'livingroom', name: 'Living Room' },
  { id: 'photos', name: 'Photos' },
]

/** How often the page asks whether the phone's pass still holds. */
const CHECK_MS = 60_000

function untilText(epoch: number): string {
  return new Date(epoch * 1000).toLocaleDateString(undefined, { month: 'long', day: 'numeric' })
}

export default function HouseApp(props: { keyPair: BrowserKey; me: Me; onSignOut: () => void; onEnded: () => void }) {
  const { keyPair, me, onSignOut, onEnded } = props
  const [room, setRoom] = useState<Room>('kitchen')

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
          // the box is unreachable for now; the pages say so
        })
    }
    const id = window.setInterval(check, CHECK_MS)
    window.addEventListener('focus', check)
    return () => {
      window.clearInterval(id)
      window.removeEventListener('focus', check)
    }
  }, [keyPair, onEnded])

  const identity = me.memberPubkey
  return (
    <div>
      <header className="app-header">
        <h1>TinyWeb</h1>
        <nav className="tabs">
          {ROOMS.map((r) => (
            <button key={r.id} className={room === r.id ? 'active' : ''} onClick={() => setRoom(r.id)}>
              {r.name}
            </button>
          ))}
        </nav>
        <span className="identity-chip">
          {me.username || 'You'} · signed in until {untilText(me.expiresAt)}{' '}
          <button className="secondary" onClick={onSignOut}>
            Sign out
          </button>
        </span>
      </header>
      <main>
        <p className="status-line">
          Messages, group chats and calls stay on your phone. So does letting anyone into the family.
        </p>
        {room === 'kitchen' && (
          <>
            <Events identity={identity} />
            <House identity={identity} />
          </>
        )}
        {room === 'gameroom' && <GameRoom identity={identity} voice={false} />}
        {room === 'livingroom' && <Watch identity={identity} />}
        {room === 'photos' && <Photos identity={identity} />}
      </main>
    </div>
  )
}
