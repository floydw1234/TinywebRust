import { useCallback, useEffect, useState, type ReactNode } from 'react'
import keyStore from './utils/keystore'
import { checkEnrollment, getEnrollmentMeta } from './utils/enrollment'
import { getRawCalls, subscribeRawCalls, type RawCall } from './api'
import { shortHex } from './utils/hex'
import Dashboard from './pages/Dashboard'
import Messages from './pages/Messages'
import Events from './pages/Events'
import Watch from './pages/Watch'
import Calls from './pages/Calls'
import Enroll from './pages/Enroll'
import Setup from './pages/Setup'
import Backup from './pages/Backup'
import Monitoring from './pages/Monitoring'
import FamilySwitcher from './FamilySwitcher'
import { getActiveFamilyId, getFamilyMeta } from './utils/families'
import House from './pages/House'
import Photos from './pages/Photos'
import GameRoom from './pages/GameRoom'
import Bulletin from './pages/Bulletin'
import { getHouseholdConfig } from './api'
import { isNeighborhoodKind } from './utils/bulletin'
import { AppFrame, RoomHead } from './ui'

/**
 * A room the family's web app shares with this page, drawn in its own
 * look (house.css) with the developer details showing. Rooms that have
 * no heading of their own get one here, with the refresh button.
 */
function SharedRoom({ title, children }: { title?: string; children: (tick: number) => ReactNode }) {
  const [tick, setTick] = useState(0)
  return (
    <AppFrame embedded>
      <div className="shell">
        <div className="wrap">
          {title && <RoomHead title={title} onRefresh={() => setTick((t) => t + 1)} />}
          {children(tick)}
        </div>
      </div>
    </AppFrame>
  )
}

type Tab =
  | 'dashboard'
  | 'messages'
  | 'events'
  | 'watch'
  | 'calls'
  | 'enroll'
  | 'setup'
  | 'backup'
  | 'monitoring'
  | 'house'
  | 'photos'
  | 'gameroom'
  | 'bulletin'

export default function App() {
  const [tab, setTab] = useState<Tab>('dashboard')
  const [identity, setIdentity] = useState<string | null>(null)
  const [, setFamilyMetaTick] = useState(0)
  // Helper display (P4): a P3 helper in the active family helps
  // run the house and has no room (House tab) entry there.
  const isHelper =
    getFamilyMeta(localStorage, getActiveFamilyId()).membershipKind === 'helper'
  // P5: in a neighborhood family the house-only tabs are absent.
  const [datasetKind, setDatasetKind] = useState<string>('')
  const isNeighborhood = isNeighborhoodKind(datasetKind)
  useEffect(() => {
    if (!identity) { setDatasetKind(''); return }
    let cancelled = false
    getHouseholdConfig().then((c) => { if (!cancelled) setDatasetKind(c.dataset_kind ?? 'home') }).catch(() => { if (!cancelled) setDatasetKind('') })
    return () => { cancelled = true }
  }, [identity, tab])
  const [rawCalls, setRawCalls] = useState<RawCall[]>(getRawCalls())

  const refreshIdentity = useCallback(() => {
    setIdentity(keyStore.isKeypairLoaded() ? keyStore.getPublicKeyHex() : null)
  }, [])

  /**
   * Re-read the stored identity/enrollment state. Approval only
   * takes effect inside the Enroll tab's poll — checkEnrollment is
   * what activates the member key and flips the stored meta to
   * 'enrolled' — so if a parent approves while another tab is in
   * front (or in another browser tab), the header badge and the
   * Dashboard keep showing "no identity / waiting for approval"
   * until the Enroll tab is revisited. Re-checking when the window
   * regains focus, becomes visible, sees a storage write from
   * another tab, or returns to the Dashboard closes that gap: a
   * pending pairing is polled once, a keypair another tab
   * activated is picked up from local storage, and the badge is
   * refreshed from the keystore.
   */
  const rereadStoredState = useCallback(async () => {
    try {
      if (getEnrollmentMeta()?.phase === 'pending') {
        await checkEnrollment()
      }
    } catch (e) {
      console.error('Enrollment re-check failed:', e)
    }
    try {
      const raw = localStorage.getItem('tinyweb_keypair')
      if (raw) {
        const storedPubkey = (JSON.parse(raw) as { publicKey?: string }).publicKey
        const loadedPubkey = keyStore.isKeypairLoaded() ? keyStore.getPublicKeyHex() : null
        if (storedPubkey && storedPubkey !== loadedPubkey) {
          keyStore.cleanup()
          await keyStore.loadKeypair('')
        }
      }
    } catch (e) {
      console.error('Identity re-read from storage failed:', e)
    }
    refreshIdentity()
  }, [refreshIdentity])

  useEffect(() => {
    const onFocusOrStorage = () => void rereadStoredState()
    const onVisible = () => {
      if (document.visibilityState === 'visible') void rereadStoredState()
    }
    window.addEventListener('focus', onFocusOrStorage)
    window.addEventListener('storage', onFocusOrStorage)
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      window.removeEventListener('focus', onFocusOrStorage)
      window.removeEventListener('storage', onFocusOrStorage)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [rereadStoredState])

  // Returning to the Dashboard is where a stale identity hurts
  // most, and a tab click fires none of the window events above —
  // re-read on arrival there too.
  useEffect(() => {
    if (tab === 'dashboard') void rereadStoredState()
  }, [tab, rereadStoredState])

  useEffect(() => {
    let cancelled = false
    keyStore
      .init()
      .then(() => {
        if (!cancelled) refreshIdentity()
      })
      .catch((e) => console.error('KeyStore init failed:', e))
    const unsub = subscribeRawCalls((calls) => setRawCalls([...calls]))
    return () => {
      cancelled = true
      unsub()
    }
  }, [refreshIdentity])

  const last = rawCalls[0]

  return (
    <div>
      <header className="app-header">
        <h1>TinyWebC Test UI</h1>
        <nav className="tabs">
          <button className={tab === 'dashboard' ? 'active' : ''} onClick={() => setTab('dashboard')}>
            Dashboard
          </button>
          <button className={tab === 'messages' ? 'active' : ''} onClick={() => setTab('messages')}>
            Messages
          </button>
          <button className={tab === 'events' ? 'active' : ''} onClick={() => setTab('events')}>
            Events
          </button>
          <button className={tab === 'watch' ? 'active' : ''} onClick={() => setTab('watch')}>
            Watch
          </button>
          <button className={tab === 'calls' ? 'active' : ''} onClick={() => setTab('calls')}>
            Calls
          </button>
          <button className={tab === 'enroll' ? 'active' : ''} onClick={() => setTab('enroll')}>
            Enroll
          </button>
          <button className={tab === 'setup' ? 'active' : ''} onClick={() => setTab('setup')}>
            Setup
          </button>
          <button className={tab === 'backup' ? 'active' : ''} onClick={() => setTab('backup')}>
            Backup
          </button>
          {!isNeighborhood && (
          <button className={tab === 'monitoring' ? 'active' : ''} onClick={() => setTab('monitoring')}>
            Monitoring
          </button>
          )}
          {isNeighborhood && (
          <button className={tab === 'bulletin' ? 'active' : ''} onClick={() => setTab('bulletin')}>
            Bulletin
          </button>
          )}
          {!isHelper && !isNeighborhood && (
            <button className={tab === 'house' ? 'active' : ''} onClick={() => setTab('house')}>
              House
            </button>
          )}
          <button className={tab === 'photos' ? 'active' : ''} onClick={() => setTab('photos')}>
            Photos
          </button>
          <button className={tab === 'gameroom' ? 'active' : ''} onClick={() => setTab('gameroom')}>
            Game Room
          </button>
        </nav>
        <FamilySwitcher
          identity={identity}
          onFamilyMeta={() => setFamilyMetaTick((t) => t + 1)}
        />
        <span className="identity-chip">
          {identity ? `identity: ${shortHex(identity)}` : 'no identity'}
        </span>
      </header>

      <main>
        {isHelper && (
          <p className="helper-banner">
            You help run this house — helper view. You have no room entry in this family.
          </p>
        )}
        {tab === 'dashboard' && (
          <Dashboard identity={identity} onIdentityChanged={refreshIdentity} rawCalls={rawCalls} />
        )}
        {tab === 'messages' && <Messages identity={identity} />}
        {tab === 'events' && <SharedRoom title="Events">{(tick) => <Events identity={identity} dev tick={tick} />}</SharedRoom>}
        {tab === 'watch' && <SharedRoom>{() => <Watch identity={identity} dev />}</SharedRoom>}
        {tab === 'calls' && <Calls identity={identity} />}
        {tab === 'enroll' && <Enroll onIdentityChanged={refreshIdentity} />}
        {tab === 'setup' && <Setup />}
        {tab === 'backup' && <Backup identity={identity} />}
        {tab === 'monitoring' && <Monitoring identity={identity} />}
        {tab === 'house' && !isHelper && !isNeighborhood && <SharedRoom title="House">{(tick) => <House identity={identity} dev tick={tick} />}</SharedRoom>}
        {tab === 'bulletin' && <Bulletin identity={identity} />}
        {tab === 'photos' && <SharedRoom>{() => <Photos identity={identity} dev />}</SharedRoom>}
        {tab === 'gameroom' && <SharedRoom>{() => <GameRoom identity={identity} dev />}</SharedRoom>}
      </main>

      <footer className="last-call">
        {last
          ? `last call: ${last.method} ${last.path} → ${last.status ?? 'error'}`
          : 'no API calls yet'}
      </footer>
    </div>
  )
}
