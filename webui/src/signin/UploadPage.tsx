import { useCallback, useEffect, useRef, useState } from 'react'
import QRCode from 'qrcode'
import { getBaseUrl } from '../api'
import { toHex } from '../utils/hex'
import HouseApp from './HouseApp'
import { setWebSession } from '../utils/webSession'
import {
  HOUSEHOLD_SCOPE,
  beginSignin,
  boxOrigin,
  browserLabel,
  forgetBrowserKey,
  loadOrCreateBrowserKey,
  signinStatus,
  webFetch,
  webPassHeaders,
  webRecordSigner,
  whoAmI,
  type BrowserKey,
  type Me,
} from '../utils/webSignin'
import {
  buildLibraryBlobEnvelope,
  buildWatchItemEnvelope,
  capturePosterFrame,
  probeRuntimeSeconds,
  sha256Bytes,
  sha256File,
  type PosterFrame,
} from '../utils/watch'
import { uploadInPieces, xhrPieceSender } from '../utils/pieceUpload'

/**
 * The family's house on a computer, signed in with your phone. Every visit
 * asks the box who this browser is; when the phone's pass has ended (or
 * was never given) the page shows a QR code for the phone to scan, asking
 * for the whole house (HouseApp). A computer the phone let in for Living
 * Room uploads only, before there was more, keeps that until it signs in
 * again. Reading messages is not here at all.
 */

type Phase =
  | { kind: 'loading' }
  | { kind: 'cannot'; message: string }
  | { kind: 'scan'; qr: string; expiresAt: number }
  | { kind: 'in'; me: Me; key: BrowserKey }

const POLL_MS = 2000

function untilText(epoch: number): string {
  return new Date(epoch * 1000).toLocaleDateString(undefined, { month: 'long', day: 'numeric' })
}

/** PUT the file in pieces with progress, signed with this browser's key. */
async function uploadBytes(base: string, key: BrowserKey, blobIdHex: string, bytes: Uint8Array, onProgress: (pct: number) => void): Promise<void> {
  const path = `/blobs/${blobIdHex}`
  const send = xhrPieceSender(`${base}${path}`, (query, piece) => webPassHeaders(key, 'PUT', path, query, piece))
  await uploadInPieces(bytes, send, onProgress)
}

/**
 * This tab acts as `me` from now on: with a household pass every page's
 * request and record is signed with this browser's key; any other pass
 * signs only what the upload form sends itself.
 */
function enter(me: Me, key: BrowserKey): Phase {
  setWebSession(
    me.scope === HOUSEHOLD_SCOPE
      ? { key, memberPubkeyHex: me.memberPubkey, username: me.username, scope: me.scope, expiresAt: me.expiresAt }
      : null,
  )
  return { kind: 'in', me, key }
}

export default function UploadPage() {
  const base = getBaseUrl()
  const [phase, setPhase] = useState<Phase>({ kind: 'loading' })
  const keyRef = useRef<BrowserKey | null>(null)
  const [scanError, setScanError] = useState('')

  const startScan = useCallback(async () => {
    const key = keyRef.current
    if (!key) return
    setWebSession(null)
    setScanError('')
    try {
      const started = await beginSignin(
        base,
        boxOrigin(base, window.location.origin),
        key,
        browserLabel(navigator.userAgent),
        fetch,
        HOUSEHOLD_SCOPE,
      )
      const qr = await QRCode.toDataURL(started.qrText, { width: 480, margin: 2 })
      setPhase({ kind: 'scan', qr, expiresAt: started.expiresAt })
      // Ask until the phone answers or the request runs out. A check that
      // fails (the box or the connection hiccuped) is said and asked again:
      // one failure used to stop the page asking for good.
      const poll = async (): Promise<void> => {
        try {
          const status = await signinStatus(base, started.requestId)
          setScanError('')
          if (status.status === 'approved') {
            const me = await whoAmI(base, key)
            if (me) return setPhase(enter(me, key))
          }
          if (status.status === 'gone') return void startScan()
        } catch (e) {
          setScanError(`Still waiting for your phone. The last check did not get through (${(e as Error).message}); trying again.`)
        }
        setTimeout(() => void poll(), POLL_MS)
      }
      setTimeout(() => void poll(), POLL_MS)
    } catch (e) {
      setScanError((e as Error).message)
    }
  }, [base])

  useEffect(() => {
    let cancelled = false
    ;(async () => {
      try {
        const key = await loadOrCreateBrowserKey()
        keyRef.current = key
        const me = await whoAmI(base, key)
        if (cancelled) return
        if (me) setPhase(enter(me, key))
        else await startScan()
      } catch (e) {
        if (!cancelled) setPhase({ kind: 'cannot', message: (e as Error).message })
      }
    })()
    return () => {
      cancelled = true
    }
  }, [base, startScan])

  // Signing out ends the pass and drops this browser's key: the box ties
  // a key to the member who let it in, so the next person here starts
  // with a new one.
  const signOut = async () => {
    const key = keyRef.current
    if (!key) return
    setWebSession(null)
    try {
      await webFetch(base, key, 'POST', '/web/signout')
    } catch {
      // ended already, or the box is unreachable: the key goes either way
    }
    try {
      await forgetBrowserKey()
      keyRef.current = await loadOrCreateBrowserKey()
      await startScan()
    } catch (e) {
      setPhase({ kind: 'cannot', message: (e as Error).message })
    }
  }

  if (phase.kind === 'in' && phase.me.scope === HOUSEHOLD_SCOPE) {
    return <HouseApp keyPair={phase.key} me={phase.me} onSignOut={() => void signOut()} onEnded={() => void startScan()} />
  }

  return (
    <main style={{ maxWidth: 640, margin: '40px auto', padding: '0 20px', fontFamily: 'system-ui, sans-serif' }}>
      <h1>TinyWeb</h1>
      {phase.kind === 'loading' && <p>One moment…</p>}
      {phase.kind === 'cannot' && <p role="alert">{phase.message}</p>}
      {phase.kind === 'scan' && (
        <section>
          <p>
            Open TinyWeb on your phone, go to Settings, tap “Scan the computer's code”, and point it at this code. Your phone
            will show what this computer can do and ask you to confirm.
          </p>
          <img src={phase.qr} alt="Sign-in code for your phone" style={{ width: 320, height: 320, imageRendering: 'pixelated' }} />
          <p style={{ color: '#666' }}>This code works for five minutes, then a new one appears.</p>
          {scanError && <p role="alert">{scanError}</p>}
        </section>
      )}
      {phase.kind === 'in' && (
        <SignedIn base={base} keyPair={phase.key} me={phase.me} onSignOut={signOut} onEnded={startScan} />
      )}
    </main>
  )
}

interface LibraryRow {
  item_id: string
  title: string
  kind: string
  show_title: string
  season: number
  episode: number
}

function SignedIn(props: { base: string; keyPair: BrowserKey; me: Me; onSignOut: () => void; onEnded: () => void }) {
  const { base, keyPair, me, onSignOut, onEnded } = props
  const [items, setItems] = useState<LibraryRow[]>([])
  const [file, setFile] = useState<File | null>(null)
  const [title, setTitle] = useState('')
  const [kind, setKind] = useState<'movie' | 'episode'>('movie')
  const [showTitle, setShowTitle] = useState('')
  const [season, setSeason] = useState(1)
  const [episode, setEpisode] = useState(1)
  const [status, setStatus] = useState('')
  const [pct, setPct] = useState<number | null>(null)
  const [busy, setBusy] = useState(false)

  const ended = useCallback(
    (e: unknown) => {
      if ((e as { status?: number }).status === 401) onEnded()
      else setStatus((e as Error).message)
    },
    [onEnded],
  )

  const load = useCallback(async () => {
    try {
      const { body } = await webFetch(base, keyPair, 'GET', '/watch/items')
      setItems((body.items as LibraryRow[]) ?? [])
    } catch (e) {
      ended(e)
    }
  }, [base, keyPair, ended])

  useEffect(() => {
    void load()
  }, [load])

  const submit = async (envelope: Uint8Array) => {
    await webFetch(base, keyPair, 'POST', '/content/submit', envelope, { 'Content-Type': 'application/octet-stream' })
  }

  const add = async () => {
    setStatus('')
    if (!file) return setStatus('Choose an MP4 file first.')
    if (!title.trim()) return setStatus('Enter a title.')
    if (kind === 'episode' && !showTitle.trim()) return setStatus('Enter the show’s name.')
    if (!(file.type === 'video/mp4' || /\.mp4$/i.test(file.name))) {
      return setStatus('That file is not an MP4. Convert it to MP4 (H.264 and AAC) first, then add it.')
    }
    const signer = webRecordSigner(keyPair, me.memberPubkey)
    setBusy(true)
    let posterNote = ''
    try {
      setStatus('Reading the file…')
      const { hash, bytes } = await sha256File(file)
      const runtime = await probeRuntimeSeconds(file)
      let poster: PosterFrame | null = null
      try {
        poster = await capturePosterFrame(file)
      } catch {
        posterNote = ' It has no picture yet.'
      }
      setStatus('Uploading…')
      await submit(await buildLibraryBlobEnvelope({ blobId: hash, size: bytes.length, filename: file.name }, signer))
      await uploadBytes(base, keyPair, toHex(hash), bytes, setPct)
      let posterBlobId: Uint8Array | undefined
      if (poster) {
        const posterHash = sha256Bytes(poster.bytes)
        try {
          await submit(
            await buildLibraryBlobEnvelope(
              { blobId: posterHash, size: poster.bytes.length, filename: `${file.name.replace(/\.mp4$/i, '')}-poster.jpg` },
              signer,
            ),
          )
          await uploadBytes(base, keyPair, toHex(posterHash), poster.bytes, () => {})
          posterBlobId = posterHash
        } catch {
          posterNote = ' It has no picture yet.'
        }
      }
      await submit(
        await buildWatchItemEnvelope(
          {
            itemId: crypto.getRandomValues(new Uint8Array(16)),
            title: title.trim(),
            kind,
            showTitle: showTitle.trim(),
            season,
            episode,
            runtimeSeconds: runtime,
            mediaBlobId: hash,
            posterBlobId,
          },
          signer,
        ),
      )
      setStatus(`Added “${title.trim()}” to the Living Room.${posterNote}`)
      setFile(null)
      setTitle('')
      setShowTitle('')
      await load()
    } catch (e) {
      ended(e)
    } finally {
      setPct(null)
      setBusy(false)
    }
  }

  return (
    <section>
      <p>
        Signed in as <strong>{me.username || 'you'}</strong> until {untilText(me.expiresAt)}.{' '}
        <button onClick={onSignOut}>Sign out</button>
      </p>
      <div role="note" style={{ border: '2px solid #c58b00', background: '#fff6dd', borderRadius: 8, padding: '12px 16px', margin: '16px 0' }}>
        <strong>This computer can only add movies and shows.</strong>
        <p style={{ margin: '8px 0' }}>
          Your phone let it in for Living Room uploads only. To use the Kitchen, the Game Room, the Living Room and the
          photo wall here, sign in again and scan the new code. If your phone still offers uploads only, update the
          TinyWeb app on that phone first.
        </p>
        <button onClick={onSignOut}>Sign in for the whole house</button>
      </div>
      <h2>Add a movie or show</h2>
      <div style={{ display: 'grid', gap: 8 }}>
        <input type="file" accept="video/mp4,.mp4" onChange={(e) => setFile(e.target.files?.[0] ?? null)} disabled={busy} />
        <input placeholder="Title" value={title} onChange={(e) => setTitle(e.target.value)} disabled={busy} />
        <label>
          <input type="radio" checked={kind === 'movie'} onChange={() => setKind('movie')} disabled={busy} /> Movie
        </label>
        <label>
          <input type="radio" checked={kind === 'episode'} onChange={() => setKind('episode')} disabled={busy} /> Episode of a show
        </label>
        {kind === 'episode' && (
          <>
            <input placeholder="Show" value={showTitle} onChange={(e) => setShowTitle(e.target.value)} disabled={busy} />
            <label>
              Season <input type="number" min={1} value={season} onChange={(e) => setSeason(Number(e.target.value))} disabled={busy} />
            </label>
            <label>
              Episode <input type="number" min={1} value={episode} onChange={(e) => setEpisode(Number(e.target.value))} disabled={busy} />
            </label>
          </>
        )}
        <button onClick={add} disabled={busy}>
          {busy ? 'Adding…' : 'Add to the Living Room'}
        </button>
        {pct !== null && <progress max={100} value={pct} />}
        {status && <p role="status">{status}</p>}
      </div>
      <h2>In the Living Room</h2>
      {items.length === 0 ? (
        <p>Nothing yet.</p>
      ) : (
        <ul>
          {items.map((i) => (
            <li key={i.item_id}>
              {i.kind === 'episode' ? `${i.show_title} · S${i.season} E${i.episode} · ${i.title}` : i.title}
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
