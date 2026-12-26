import { useCallback, useEffect, useRef, useState } from 'react'
import QRCode from 'qrcode'
import { getBaseUrl } from '../api'
import { toHex } from '../utils/hex'
import HouseApp, { TopBar } from './HouseApp'
import { AppFrame, Bones, Btn, RoomHead } from '../ui'
import { UploadCard, VideoForm, sizeText, type VideoChoice } from '../ui/video'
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
import { uploadInPieces, xhrPieceSender, type UploadSource } from '../utils/pieceUpload'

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

/** PUT the file in pieces with progress, signed with this browser's key. */
async function uploadBytes(base: string, key: BrowserKey, blobIdHex: string, source: UploadSource, onProgress: (pct: number) => void): Promise<void> {
  const path = `/blobs/${blobIdHex}`
  const send = xhrPieceSender(`${base}${path}`, (query, piece) => webPassHeaders(key, 'PUT', path, query, piece))
  await uploadInPieces(source, send, onProgress)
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

  let body
  if (phase.kind === 'in' && phase.me.scope === HOUSEHOLD_SCOPE) {
    body = <HouseApp keyPair={phase.key} me={phase.me} onSignOut={() => void signOut()} onEnded={() => void startScan()} />
  } else if (phase.kind === 'in') {
    body = (
      <div className="shell">
        <TopBar
          family=""
          me={phase.me}
          onSignOut={() => void signOut()}
          rooms={false}
          note="This computer can only add movies and shows to the Living Room."
        />
        <main className="view" tabIndex={-1}>
          <div className="wrap">
            <SignedIn base={base} keyPair={phase.key} me={phase.me} onSignOut={signOut} onEnded={startScan} />
          </div>
        </main>
      </div>
    )
  } else {
    body = (
      <div className="shell">
        <main className="signin">
          <div className="card">
            <div className="qr">
              {phase.kind === 'scan' ? (
                <img src={phase.qr} alt="Sign-in code for your phone" width={300} height={300} />
              ) : phase.kind === 'loading' ? (
                <Bones n={1} />
              ) : (
                <p>No code yet</p>
              )}
            </div>
            <div>
              <h1>Sign in with your phone</h1>
              {phase.kind === 'cannot' ? (
                <>
                  <p role="alert">This page couldn’t reach the box, so there’s no code yet. ({phase.message})</p>
                  <Btn onClick={() => window.location.reload()}>Try again</Btn>
                </>
              ) : (
                <>
                  <ol>
                    <li>Open TinyWeb on your phone.</li>
                    <li>Go to Settings and tap Scan the computer’s code.</li>
                    <li>Point it at this code, check what it asks for, and confirm.</li>
                  </ol>
                  <p className="fine">The code works for five minutes, then a new one appears.</p>
                  {scanError && <p role="alert">{scanError}</p>}
                </>
              )}
            </div>
          </div>
        </main>
      </div>
    )
  }
  return <AppFrame>{body}</AppFrame>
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
  const [pct, setPct] = useState<number | null>(null)
  const [busy, setBusy] = useState(false)
  const [loadErr, setLoadErr] = useState('')
  const [formKey, setFormKey] = useState(0)

  const load = useCallback(async () => {
    try {
      const { body } = await webFetch(base, keyPair, 'GET', '/watch/items')
      setItems((body.items as LibraryRow[]) ?? [])
      setLoadErr('')
    } catch (e) {
      if ((e as { status?: number }).status === 401) onEnded()
      else setLoadErr((e as Error).message)
    }
  }, [base, keyPair, onEnded])

  useEffect(() => {
    void load()
  }, [load])

  const submit = async (envelope: Uint8Array) => {
    await webFetch(base, keyPair, 'POST', '/content/submit', envelope, { 'Content-Type': 'application/octet-stream' })
  }

  /** Put the video, its picture and its library entry on the box, saying how it goes. */
  const add = async (v: VideoChoice, say: (line: string, state?: 'done' | 'failed') => void) => {
    const { file } = v
    const signer = webRecordSigner(keyPair, me.memberPubkey)
    setBusy(true)
    setPct(null)
    let posterNote = ''
    try {
      const { hash, size } = await sha256File(file, (p) => say(`Checking the file… ${p}%`))
      const runtime = await probeRuntimeSeconds(file)
      let poster: PosterFrame | null = null
      try {
        poster = await capturePosterFrame(file)
      } catch {
        posterNote = ' It has no picture yet.'
      }
      say(`Uploading ${sizeText(size)}…`)
      setPct(0)
      await submit(await buildLibraryBlobEnvelope({ blobId: hash, size, filename: file.name }, signer))
      await uploadBytes(base, keyPair, toHex(hash), file, (p) => {
        setPct(p)
        say(`${Math.floor(p)}% · ${sizeText((size * p) / 100)} of ${sizeText(size)}`)
      })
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
      say('Adding it to the library…')
      await submit(
        await buildWatchItemEnvelope(
          {
            itemId: crypto.getRandomValues(new Uint8Array(16)),
            title: v.title,
            kind: v.kind,
            showTitle: v.showTitle,
            season: v.season,
            episode: v.episode,
            runtimeSeconds: runtime,
            mediaBlobId: hash,
            posterBlobId,
          },
          signer,
        ),
      )
      say(`It’s in the Living Room.${posterNote}`, 'done')
      setFormKey((k) => k + 1)
      await load()
    } catch (e) {
      if ((e as { status?: number }).status === 401) onEnded()
      else say(`${(e as Error).message}. Nothing was added; try again.`, 'failed')
    } finally {
      setPct(null)
      setBusy(false)
    }
  }

  const [job, setJob] = useState<{ title: string; line: string; done: boolean; failed: boolean } | null>(null)
  return (
    <>
      <RoomHead title="Living Room uploads" />
      <section className="card notice" role="note">
        <div>
          <b>This computer can only add movies and shows.</b>
          <p>
            Your phone let it in for Living Room uploads only. To use the Kitchen, the Game Room, the Living Room and the photo
            wall here, sign in again and scan the new code. If your phone still offers uploads only, update the TinyWeb app on
            that phone first.
          </p>
        </div>
        <Btn onClick={onSignOut}>Sign in for the whole house</Btn>
      </section>
      {job && <UploadCard title={job.title} line={job.line} pct={pct} done={job.done} failed={job.failed} onDismiss={() => setJob(null)} />}
      <section className="card">
        <h2>Add a movie or show</h2>
        <VideoForm
          key={formKey}
          busy={busy}
          submitLabel={busy ? 'Adding…' : 'Add to the Living Room'}
          titlePlaceholder="Title"
          onSubmit={(v) => {
            setJob({ title: v.title, line: 'Reading the file…', done: false, failed: false })
            void add(v, (line, state) => setJob({ title: v.title, line, done: state === 'done', failed: state === 'failed' }))
          }}
        />
      </section>
      <section className="card">
        <h2>In the Living Room</h2>
        {loadErr && (
          <p className="errline" role="alert">
            The library couldn’t load just now. ({loadErr})
          </p>
        )}
        {items.length === 0 ? (
          <p className="none">Nothing yet.</p>
        ) : (
          <ul className="rows plain">
            {items.map((i) => (
              <li key={i.item_id}>{i.kind === 'episode' ? `${i.show_title} · S${i.season} E${i.episode} · ${i.title}` : i.title}</li>
            ))}
          </ul>
        )}
      </section>
    </>
  )
}
