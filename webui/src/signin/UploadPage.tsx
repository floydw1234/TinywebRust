import { useCallback, useEffect, useRef, useState } from 'react'
import QRCode from 'qrcode'
import { getBaseUrl } from '../api'
import { toHex } from '../utils/hex'
import {
  beginSignin,
  boxOrigin,
  browserLabel,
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

/**
 * Living Room uploads, signed in with your phone. Every visit asks the
 * box who this browser is; when the phone's pass has ended (or was never
 * given) the page shows a QR code for the phone to scan. Uploading is a
 * computer thing; reading messages is not here at all.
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

/** PUT the file with progress, signed with this browser's key. */
async function uploadBytes(base: string, key: BrowserKey, blobIdHex: string, bytes: Uint8Array, onProgress: (pct: number) => void): Promise<void> {
  const path = `/blobs/${blobIdHex}`
  const headers = await webPassHeaders(key, 'PUT', path, '', bytes)
  await new Promise<void>((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('PUT', `${base}${path}`)
    for (const [k, v] of Object.entries(headers)) xhr.setRequestHeader(k, v)
    xhr.setRequestHeader('Content-Type', 'application/octet-stream')
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && e.total > 0) onProgress(Math.round((e.loaded / e.total) * 100))
    }
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) return resolve()
      let reason = `The box answered ${xhr.status}`
      try {
        reason = JSON.parse(xhr.responseText).error || reason
      } catch {
        /* not JSON */
      }
      reject(new Error(reason))
    }
    xhr.onerror = () => reject(new Error('The upload could not reach the box.'))
    xhr.send(bytes as XMLHttpRequestBodyInit)
  })
}

export default function UploadPage() {
  const base = getBaseUrl()
  const [phase, setPhase] = useState<Phase>({ kind: 'loading' })
  const keyRef = useRef<BrowserKey | null>(null)
  const [scanError, setScanError] = useState('')

  const startScan = useCallback(async () => {
    const key = keyRef.current
    if (!key) return
    setScanError('')
    try {
      const started = await beginSignin(base, boxOrigin(base, window.location.origin), key, browserLabel(navigator.userAgent))
      const qr = await QRCode.toDataURL(started.qrText, { width: 480, margin: 2 })
      setPhase({ kind: 'scan', qr, expiresAt: started.expiresAt })
      // Ask until the phone answers or the request runs out.
      const poll = async (): Promise<void> => {
        const status = await signinStatus(base, started.requestId)
        if (status.status === 'approved') {
          const me = await whoAmI(base, key)
          if (me) return setPhase({ kind: 'in', me, key })
        }
        if (status.status === 'gone') return startScan()
        setTimeout(() => void poll().catch((e) => setScanError(String((e as Error).message))), POLL_MS)
      }
      setTimeout(() => void poll().catch((e) => setScanError(String((e as Error).message))), POLL_MS)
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
        if (me) setPhase({ kind: 'in', me, key })
        else await startScan()
      } catch (e) {
        if (!cancelled) setPhase({ kind: 'cannot', message: (e as Error).message })
      }
    })()
    return () => {
      cancelled = true
    }
  }, [base, startScan])

  const signOut = async () => {
    const key = keyRef.current
    if (!key) return
    try {
      await webFetch(base, key, 'POST', '/web/signout')
    } finally {
      await startScan()
    }
  }

  return (
    <main style={{ maxWidth: 640, margin: '40px auto', padding: '0 20px', fontFamily: 'system-ui, sans-serif' }}>
      <h1>Living Room uploads</h1>
      {phase.kind === 'loading' && <p>One moment…</p>}
      {phase.kind === 'cannot' && <p role="alert">{phase.message}</p>}
      {phase.kind === 'scan' && (
        <section>
          <p>Open TinyWeb on your phone, tap Scan, and point it at this code. Your phone will ask you to confirm.</p>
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
