import { useCallback, useEffect, useRef, useState } from 'react'
import sodium from 'libsodium-wrappers'
import {
  blobStreamUrl,
  fetchBlobBytes,
  getWatchItems,
  getWatchProgress,
  requestStreamToken,
  submitContent,
  uploadBlob,
  type WatchItem,
  type WatchProgressRow,
} from '../api'
import TvPanel from './TvPanel'
import { fromHex, toHex } from '../utils/hex'
import {
  buildLibraryBlobEnvelope,
  buildWatchItemEnvelope,
  buildWatchProgressEnvelope,
  probeRuntimeSeconds,
  sha256File,
  watchIdentityReady,
} from '../utils/watch'

interface Props {
  identity: string | null
}

function formatRuntime(seconds: number): string {
  if (!seconds) return ''
  const h = Math.floor(seconds / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  return h > 0 ? `${h}h ${m}m` : `${m}m`
}

function fail(context: string, e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e)
  console.error(`Watch: ${context}:`, e)
  return `${context}: ${msg}`
}

export default function Watch({ identity }: Props) {
  const [items, setItems] = useState<WatchItem[]>([])
  const [progress, setProgress] = useState<WatchProgressRow[]>([])
  const [loaded, setLoaded] = useState(false)
  const [listErr, setListErr] = useState('')
  const [playErr, setPlayErr] = useState('')
  const [progressErr, setProgressErr] = useState('')
  const [enrolled, setEnrolled] = useState<boolean | null>(null)
  const [posters, setPosters] = useState<Record<string, string>>({})

  const [playing, setPlaying] = useState<WatchItem | null>(null)
  const [streamUrl, setStreamUrl] = useState('')
  const videoRef = useRef<HTMLVideoElement | null>(null)
  const playingRef = useRef<WatchItem | null>(null)
  const resumeRef = useRef(0)
  const progressTimer = useRef<number | null>(null)

  const [file, setFile] = useState<File | null>(null)
  const [title, setTitle] = useState('')
  const [kind, setKind] = useState<'movie' | 'episode'>('movie')
  const [showTitle, setShowTitle] = useState('')
  const [season, setSeason] = useState(1)
  const [episode, setEpisode] = useState(1)
  const [addStatus, setAddStatus] = useState('')
  const [uploadPct, setUploadPct] = useState<number | null>(null)
  const [adding, setAdding] = useState(false)

  const load = useCallback(async () => {
    setListErr('')
    try {
      const [its, rows] = await Promise.all([getWatchItems(), getWatchProgress()])
      setItems(its)
      setProgress(rows)
    } catch (e) {
      setItems([])
      setProgress([])
      setListErr(fail('Failed to load library', e))
    } finally {
      setLoaded(true)
    }
  }, [])

  useEffect(() => {
    if (identity) void load()
    else setLoaded(true)
  }, [identity, load])

  useEffect(() => {
    void watchIdentityReady().then(setEnrolled)
  }, [])

  // Poster object URLs, revoked when the item set changes.
  useEffect(() => {
    let cancelled = false
    const urls: string[] = []
    const withPosters = items.filter((i) => i.poster_blob_id)
    if (withPosters.length === 0) return
    void (async () => {
      const next: Record<string, string> = {}
      for (const item of withPosters) {
        try {
          const bytes = await fetchBlobBytes(item.poster_blob_id)
          const url = URL.createObjectURL(new Blob([bytes.buffer as ArrayBuffer]))
          urls.push(url)
          next[item.item_id] = url
        } catch (e) {
          console.error(`Watch: poster fetch failed for ${item.title}:`, e)
        }
      }
      if (!cancelled) setPosters(next)
      else for (const u of urls) URL.revokeObjectURL(u)
    })()
    return () => {
      cancelled = true
      for (const u of urls) URL.revokeObjectURL(u)
    }
  }, [items])

  const progressByItem = new Map(progress.map((p) => [p.item_id, p]))

  const submitProgress = useCallback(async (item: WatchItem, position: number, duration: number) => {
    try {
      const watched = duration > 0 && position >= duration * 0.9
      const envelope = await buildWatchProgressEnvelope({
        itemId: fromHex(item.item_id),
        positionSeconds: position,
        watched,
      })
      await submitContent(envelope)
      setProgressErr('')
      setProgress((rows) => {
        const row: WatchProgressRow = {
          item_id: item.item_id,
          member_pubkey: identity || '',
          position_seconds: Math.floor(position),
          watched,
          updated_at: Math.floor(Date.now() / 1000),
        }
        return [...rows.filter((r) => r.item_id !== item.item_id), row]
      })
    } catch (e) {
      setProgressErr(fail('Failed to save progress', e))
    }
  }, [identity])

  const stopProgressTimer = useCallback(() => {
    if (progressTimer.current !== null) {
      window.clearInterval(progressTimer.current)
      progressTimer.current = null
    }
  }, [])

  useEffect(() => stopProgressTimer, [stopProgressTimer])

  const play = async (item: WatchItem) => {
    setPlayErr('')
    setProgressErr('')
    try {
      const { stream_token } = await requestStreamToken(item.media_blob_id)
      const saved = progressByItem.get(item.item_id)
      resumeRef.current = saved && !saved.watched ? saved.position_seconds : 0
      playingRef.current = item
      setPlaying(item)
      setStreamUrl(blobStreamUrl(item.media_blob_id, stream_token))
    } catch (e) {
      setPlayErr(fail('Failed to start playback', e))
    }
  }

  const onLoadedMetadata = () => {
    const video = videoRef.current
    const item = playingRef.current
    if (!video || !item) return
    if (resumeRef.current > 0 && resumeRef.current < (video.duration || Infinity)) {
      video.currentTime = resumeRef.current
    }
    stopProgressTimer()
    progressTimer.current = window.setInterval(() => {
      const v = videoRef.current
      const it = playingRef.current
      if (v && it && !v.paused) void submitProgress(it, v.currentTime, v.duration)
    }, 15000)
  }

  const onPauseOrEnded = () => {
    const video = videoRef.current
    const item = playingRef.current
    if (video && item) void submitProgress(item, video.currentTime, video.duration)
    if (video?.ended) stopProgressTimer()
  }

  const closePlayer = () => {
    stopProgressTimer()
    playingRef.current = null
    setPlaying(null)
    setStreamUrl('')
  }

  const addItem = async () => {
    setAddStatus('')
    setUploadPct(null)
    if (!file) return setAddStatus('Choose an MP4 file first.')
    if (!title.trim()) return setAddStatus('Enter a title.')
    if (kind === 'episode' && !showTitle.trim()) return setAddStatus('Enter a show title.')
    setAdding(true)
    try {
      await sodium.ready
      setAddStatus('Hashing file…')
      const { hash, bytes } = await sha256File(file)
      const blobIdHex = toHex(hash)
      const runtime = await probeRuntimeSeconds(file)
      const itemId = sodium.randombytes_buf(16)
      setAddStatus('Announcing library blob…')
      await submitContent(await buildLibraryBlobEnvelope({ blobId: hash, size: bytes.length, filename: file.name }))
      setAddStatus('Uploading file…')
      await uploadBlob(blobIdHex, bytes, setUploadPct)
      setAddStatus('Creating library item…')
      await submitContent(
        await buildWatchItemEnvelope({
          itemId,
          title: title.trim(),
          kind,
          showTitle: showTitle.trim(),
          season,
          episode,
          runtimeSeconds: runtime,
          mediaBlobId: hash,
        }),
      )
      setAddStatus(`Added “${title.trim()}”.`)
      setFile(null)
      setTitle('')
      setShowTitle('')
      setUploadPct(null)
      await load()
    } catch (e) {
      setAddStatus(fail('Add failed', e))
    } finally {
      setAdding(false)
    }
  }

  const continueWatching = items.filter((i) => {
    const p = progressByItem.get(i.item_id)
    return p && !p.watched && p.position_seconds > 0
  })
  const movies = items.filter((i) => i.kind === 'movie')
  const episodes = items.filter((i) => i.kind === 'episode')
  const shows = new Map<string, WatchItem[]>()
  for (const ep of episodes) {
    const list = shows.get(ep.show_title) || []
    list.push(ep)
    shows.set(ep.show_title, list)
  }
  for (const list of shows.values()) list.sort((a, b) => a.season - b.season || a.episode - b.episode)

  const tile = (item: WatchItem) => (
    <div key={item.item_id} className="watch-tile">
      {posters[item.item_id] ? (
        <img className="watch-poster" src={posters[item.item_id]} alt={item.title} />
      ) : (
        <div className="watch-poster watch-poster-empty">{item.title}</div>
      )}
      <div className="watch-tile-title">{item.title}</div>
      <div className="watch-tile-meta">
        {item.kind === 'episode' ? `S${item.season} E${item.episode} · ` : ''}
        {formatRuntime(item.runtime_seconds)}
        {progressByItem.get(item.item_id)?.watched ? ' · Watched' : ''}
      </div>
      <button onClick={() => void play(item)}>Play</button>
    </div>
  )

  if (!identity) {
    return (
      <div className="card">
        <h2>Watch</h2>
        <p className="status-line">Enroll from the Enroll tab first — Watch needs an enrolled identity.</p>
      </div>
    )
  }

  return (
    <div>
      {enrolled === false && (
        <div className="banner">No enrolled device keys in this browser — playback progress and adding items will fail. Enroll from the Enroll tab.</div>
      )}
      {playing && (
        <div className="card">
          <h2>{playing.title}</h2>
          <video
            ref={videoRef}
            className="watch-video"
            controls
            autoPlay
            src={streamUrl}
            onLoadedMetadata={onLoadedMetadata}
            onPause={onPauseOrEnded}
            onEnded={onPauseOrEnded}
          />
          <div className="row" style={{ marginTop: 8 }}>
            <button className="secondary" onClick={closePlayer}>Close player</button>
          </div>
          {progressErr && <p className="status-line status-bad">{progressErr}</p>}
        </div>
      )}
      {playErr && <p className="status-line status-bad">{playErr}</p>}

      <TvPanel identity={identity} items={items} />

      <div className="card">
        <h2>Library</h2>
        {!loaded && <p className="status-line">Loading…</p>}
        {listErr && <p className="status-line status-bad">{listErr}</p>}
        {loaded && !listErr && items.length === 0 && <p className="status-line">No items yet. Add one below.</p>}
        {continueWatching.length > 0 && (
          <>
            <h3>Continue Watching</h3>
            <div className="watch-grid">{continueWatching.map(tile)}</div>
          </>
        )}
        {movies.length > 0 && (
          <>
            <h3>Movies</h3>
            <div className="watch-grid">{movies.map(tile)}</div>
          </>
        )}
        {[...shows.entries()].map(([show, eps]) => (
          <div key={show}>
            <h3>{show}</h3>
            <div className="watch-grid">{eps.map(tile)}</div>
          </div>
        ))}
        <div className="row" style={{ marginTop: 10 }}>
          <button className="secondary" onClick={() => void load()}>Refresh</button>
        </div>
      </div>

      <div className="card">
        <h2>Add to library</h2>
        <p className="status-line">
          The file must already be an MP4 (H.264 video + AAC audio). Conversion tools come later — this form does not convert anything.
        </p>
        <label className="field">File (MP4 only)</label>
        <input type="file" accept=".mp4,video/mp4" onChange={(e) => setFile(e.target.files?.[0] || null)} />
        <label className="field">Title</label>
        <input type="text" value={title} onChange={(e) => setTitle(e.target.value)} style={{ width: 320 }} />
        <label className="field">Kind</label>
        <select value={kind} onChange={(e) => setKind(e.target.value as 'movie' | 'episode')}>
          <option value="movie">Movie</option>
          <option value="episode">Episode</option>
        </select>
        {kind === 'episode' && (
          <>
            <label className="field">Show title</label>
            <input type="text" value={showTitle} onChange={(e) => setShowTitle(e.target.value)} style={{ width: 320 }} />
            <div className="row">
              <span>
                <label className="field">Season</label>
                <input type="number" min={0} value={season} onChange={(e) => setSeason(Number(e.target.value))} style={{ width: 80 }} />
              </span>
              <span>
                <label className="field">Episode</label>
                <input type="number" min={0} value={episode} onChange={(e) => setEpisode(Number(e.target.value))} style={{ width: 80 }} />
              </span>
            </div>
          </>
        )}
        <div className="row" style={{ marginTop: 12 }}>
          <button disabled={adding} onClick={() => void addItem()}>{adding ? 'Adding…' : 'Add item'}</button>
          {uploadPct !== null && <span className="status-line">Upload: {uploadPct}%</span>}
        </div>
        {addStatus && <p className="status-line">{addStatus}</p>}
      </div>
    </div>
  )
}

