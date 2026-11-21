import { useCallback, useEffect, useRef, useState } from 'react'
import sodium from 'libsodium-wrappers'
import {
  blobStreamUrl,
  deleteWatchItem,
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
  capturePosterFrame,
  probeRuntimeSeconds,
  sha256Bytes,
  sha256File,
  watchIdentityReady,
  type PosterFrame,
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
  const [deletingId, setDeletingId] = useState('')
  const [deleteErr, setDeleteErr] = useState('')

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

  const removeMovie = async (item: WatchItem) => {
    if (item.kind !== 'movie') return
    const question = `Remove “${item.title}” from the library? This cannot be undone.`
    if (!window.confirm(question)) return
    setDeleteErr('')
    setDeletingId(item.item_id)
    try {
      await deleteWatchItem(item.item_id)
      setItems((rows) => rows.filter((i) => i.item_id !== item.item_id))
      setProgress((rows) => rows.filter((p) => p.item_id !== item.item_id))
      if (playing?.item_id === item.item_id) closePlayer()
    } catch (e) {
      setDeleteErr(fail('Could not remove movie', e))
    } finally {
      setDeletingId('')
    }
  }

  const addItem = async () => {
    setAddStatus('')
    setUploadPct(null)
    if (!file) return setAddStatus('Choose an MP4 file first.')
    if (!title.trim()) return setAddStatus('Enter a title.')
    if (kind === 'episode' && !showTitle.trim()) return setAddStatus('Enter a show title.')
    const isMp4 = file.type === 'video/mp4' || /\.mp4$/i.test(file.name)
    if (!isMp4) {
      return setAddStatus(
        'That file is not an MP4. This page does not convert video — convert it to MP4 (H.264 + AAC) first, then add it.',
      )
    }
    setAdding(true)
    let posterNote = ''
    try {
      await sodium.ready
      setAddStatus('Preparing… hashing file.')
      const { hash, bytes } = await sha256File(file)
      const blobIdHex = toHex(hash)
      const runtime = await probeRuntimeSeconds(file)
      const itemId = sodium.randombytes_buf(16)

      // Automatic poster: grab a frame on this device. Any failure
      // here is not fatal — the item is added without a picture.
      let poster: PosterFrame | null = null
      setAddStatus('Preparing… grabbing poster frame.')
      try {
        poster = await capturePosterFrame(file)
      } catch (e) {
        console.error('Watch: poster grab failed:', e)
        posterNote = ' It has no picture yet (the poster frame could not be grabbed).'
      }

      setAddStatus('Uploading video…')
      await submitContent(await buildLibraryBlobEnvelope({ blobId: hash, size: bytes.length, filename: file.name }))
      await uploadBlob(blobIdHex, bytes, setUploadPct)

      let posterBlobId: Uint8Array | undefined
      if (poster) {
        const posterHash = sha256Bytes(poster.bytes)
        const posterName = `${file.name.replace(/\.mp4$/i, '')}-poster.jpg`
        setUploadPct(null)
        setAddStatus('Uploading poster…')
        try {
          await submitContent(
            await buildLibraryBlobEnvelope({ blobId: posterHash, size: poster.bytes.length, filename: posterName }),
          )
          await uploadBlob(toHex(posterHash), poster.bytes, setUploadPct)
          posterBlobId = posterHash
        } catch (e) {
          console.error('Watch: poster upload failed:', e)
          posterNote = ' It has no picture yet (the poster could not be uploaded).'
        }
      }

      setUploadPct(null)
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
          posterBlobId,
        }),
      )
      setAddStatus(`Added “${title.trim()}”.${posterNote}`)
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
      <div className="row">
        <button onClick={() => void play(item)}>Play</button>
        {item.kind === 'movie' && (
          <button
            className="secondary"
            disabled={deletingId === item.item_id}
            onClick={() => void removeMovie(item)}
          >
            {deletingId === item.item_id ? 'Removing…' : 'Delete'}
          </button>
        )}
      </div>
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
        {deleteErr && <p className="status-line status-bad">{deleteErr}</p>}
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
          A poster picture is grabbed automatically from the video while adding; if that fails, the item is still added with no picture yet.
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

