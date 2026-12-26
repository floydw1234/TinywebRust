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
import { Ask, Bones, Btn, Empty, ErrLine, Icon, IconBtn, Layer, RoomHead, Sheet, useFullLayer } from '../ui'
import { UploadCard, VideoForm, sizeText, type VideoChoice } from '../ui/video'
import { fromHex, toHex } from '../utils/hex'
import {
  bufferedFraction,
  clampSeekTime,
  formatClock,
  formatRemaining,
  playedFraction,
  PLAYBACK_RATES,
  type TimeRange,
} from '../utils/player'
import {
  buildLibraryBlobEnvelope,
  buildWatchItemEnvelope,
  buildWatchItemTombstone,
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
  /** Show what only a developer wants: blob ids, formats, raw errors. */
  dev?: boolean
  /** False while another room is showing: the TV stops asking the box. */
  active?: boolean
}

function formatRuntime(seconds: number): string {
  if (!seconds) return ''
  const h = Math.floor(seconds / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  return h > 0 ? `${h}h ${m}m` : m > 0 ? `${m}m` : 'Under a minute'
}

function fail(context: string, e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e)
  console.error(`Watch: ${context}:`, e)
  return `${context}: ${msg}`
}

function leftText(seconds: number): string {
  const m = Math.max(1, Math.round(seconds / 60))
  return m >= 60 ? `${Math.floor(m / 60)}h ${m % 60}m left` : `${m}m left`
}

export default function Watch({ identity, dev = false, active = true }: Props) {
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
  const [isPaused, setIsPaused] = useState(true)
  const [currentTime, setCurrentTime] = useState(0)
  const [duration, setDuration] = useState(0)
  const [bufferedRanges, setBufferedRanges] = useState<TimeRange[]>([])
  const [playbackRate, setPlaybackRate] = useState(1)
  const [chromeVisible, setChromeVisible] = useState(true)
  const videoRef = useRef<HTMLVideoElement | null>(null)
  const playerRef = useRef<HTMLDivElement | null>(null)
  const hideTimer = useRef<number | null>(null)
  const playingRef = useRef<WatchItem | null>(null)
  const resumeRef = useRef(0)
  const progressTimer = useRef<number | null>(null)

  const [job, setJob] = useState<{ title: string; line: string; done: boolean; failed: boolean } | null>(null)
  const [uploadPct, setUploadPct] = useState<number | null>(null)
  const [adding, setAdding] = useState(false)
  const [composing, setComposing] = useState(false)
  const [deletingId, setDeletingId] = useState('')
  const [deleteErr, setDeleteErr] = useState('')
  const [asking, setAsking] = useState<WatchItem | null>(null)

  const load = useCallback(async () => {
    setListErr('')
    try {
      const [its, rows] = await Promise.all([getWatchItems(), getWatchProgress()])
      setItems(its)
      setProgress(rows)
    } catch (e) {
      // the last good library stays on screen under the error line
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

  const clearHideTimer = useCallback(() => {
    if (hideTimer.current !== null) {
      window.clearTimeout(hideTimer.current)
      hideTimer.current = null
    }
  }, [])

  // Show chrome; re-arm the ~3s auto-hide only while actually playing.
  const pokeChrome = useCallback(() => {
    setChromeVisible(true)
    clearHideTimer()
    hideTimer.current = window.setTimeout(() => {
      const v = videoRef.current
      if (v && !v.paused && !v.ended) setChromeVisible(false)
    }, 3000)
  }, [clearHideTimer])

  useEffect(() => clearHideTimer, [clearHideTimer])

  const play = async (item: WatchItem) => {
    setPlayErr('')
    setProgressErr('')
    try {
      const { stream_token } = await requestStreamToken(item.media_blob_id)
      const saved = progressByItem.get(item.item_id)
      resumeRef.current = saved && !saved.watched ? saved.position_seconds : 0
      playingRef.current = item
      setPlaying(item)
      setIsPaused(true)
      setCurrentTime(0)
      setDuration(0)
      setBufferedRanges([])
      setPlaybackRate(1)
      setChromeVisible(true)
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
    video.playbackRate = playbackRate
    setDuration(video.duration || 0)
    setCurrentTime(video.currentTime || 0)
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
    setIsPaused(true)
    setChromeVisible(true)
    clearHideTimer()
    if (video) {
      setCurrentTime(video.currentTime || 0)
      setDuration(video.duration || 0)
    }
    if (video && item) void submitProgress(item, video.currentTime, video.duration)
    if (video?.ended) stopProgressTimer()
  }

  const closePlayer = () => {
    stopProgressTimer()
    clearHideTimer()
    playingRef.current = null
    setPlaying(null)
    setStreamUrl('')
    setIsPaused(true)
    setCurrentTime(0)
    setDuration(0)
    setBufferedRanges([])
    setPlaybackRate(1)
    setChromeVisible(true)
  }

  const syncFromVideo = () => {
    const video = videoRef.current
    if (!video) return
    setCurrentTime(video.currentTime || 0)
    setDuration(video.duration || 0)
    const ranges: TimeRange[] = []
    for (let i = 0; i < video.buffered.length; i++) {
      ranges.push({ start: video.buffered.start(i), end: video.buffered.end(i) })
    }
    setBufferedRanges(ranges)
  }

  const togglePlay = () => {
    const video = videoRef.current
    if (!video) return
    if (video.paused || video.ended) void video.play()
    else video.pause()
  }

  const skipBy = (delta: number) => {
    const video = videoRef.current
    if (!video) return
    video.currentTime = clampSeekTime(video.currentTime || 0, delta, video.duration || 0)
    setCurrentTime(video.currentTime)
    pokeChrome()
  }

  const onSeek = (value: number) => {
    const video = videoRef.current
    if (!video) return
    video.currentTime = value
    setCurrentTime(value)
    pokeChrome()
  }

  const onRateChange = (rate: number) => {
    setPlaybackRate(rate)
    if (videoRef.current) videoRef.current.playbackRate = rate
    pokeChrome()
  }

  const toggleFullscreen = () => {
    const wrapper = playerRef.current
    if (!wrapper) return
    const asked = document.fullscreenElement ? document.exitFullscreen() : wrapper.requestFullscreen()
    asked.catch((e) => console.error('Watch: full screen refused:', e))
    pokeChrome()
  }

  // Space toggles only when the wrapper itself (or the video) has focus,
  // so it never fights page inputs, buttons, or the speed select.
  const onPlayerKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== ' ' && e.code !== 'Space') return
    if (e.target !== e.currentTarget && e.target !== videoRef.current) return
    e.preventDefault()
    togglePlay()
  }

  /** Who may delete is the box's answer; this page offers it for movies, as it always has. */
  const canDelete = (item: WatchItem) => item.kind === 'movie' && (item.capabilities?.can_delete ?? true)

  const removeMovie = async (item: WatchItem) => {
    if (!canDelete(item)) return
    setDeleteErr('')
    setDeletingId(item.item_id)
    try {
      await deleteWatchItem(item.item_id, await buildWatchItemTombstone(item))
      setItems((rows) => rows.filter((i) => i.item_id !== item.item_id))
      setProgress((rows) => rows.filter((p) => p.item_id !== item.item_id))
      if (playing?.item_id === item.item_id) closePlayer()
    } catch (e) {
      setDeleteErr(fail(`“${item.title}” wasn’t removed`, e))
    } finally {
      setDeletingId('')
    }
  }

  /** Put the video, its picture and its library entry on the box, saying how it goes on the upload card. */
  const addItem = async (v: VideoChoice) => {
    const { file } = v
    const say = (line: string, state?: 'done' | 'failed') => setJob({ title: v.title, line, done: state === 'done', failed: state === 'failed' })
    setComposing(false)
    setUploadPct(null)
    setAdding(true)
    let posterNote = ''
    try {
      await sodium.ready
      say('Checking the file…')
      const { hash, size } = await sha256File(file, (p) => say(`Checking the file… ${p}%`))
      const blobIdHex = toHex(hash)
      const runtime = await probeRuntimeSeconds(file)
      const itemId = sodium.randombytes_buf(16)

      // Automatic poster: grab a frame on this device. Any failure
      // here is not fatal — the item is added without a picture.
      let poster: PosterFrame | null = null
      try {
        poster = await capturePosterFrame(file)
      } catch (e) {
        console.error('Watch: poster grab failed:', e)
        posterNote = ' It has no picture yet.'
      }

      say(`Uploading ${sizeText(size)}…`)
      setUploadPct(0)
      await submitContent(await buildLibraryBlobEnvelope({ blobId: hash, size, filename: file.name }))
      await uploadBlob(blobIdHex, file, (p) => {
        setUploadPct(p)
        say(`${Math.floor(p)}% · ${sizeText((size * p) / 100)} of ${sizeText(size)}`)
      })

      let posterBlobId: Uint8Array | undefined
      if (poster) {
        const posterHash = sha256Bytes(poster.bytes)
        const posterName = `${file.name.replace(/\.mp4$/i, '')}-poster.jpg`
        say('Uploading the picture…')
        try {
          await submitContent(await buildLibraryBlobEnvelope({ blobId: posterHash, size: poster.bytes.length, filename: posterName }))
          await uploadBlob(toHex(posterHash), poster.bytes, setUploadPct)
          posterBlobId = posterHash
        } catch (e) {
          console.error('Watch: poster upload failed:', e)
          posterNote = ' It has no picture yet.'
        }
      }

      say('Adding it to the library…')
      await submitContent(
        await buildWatchItemEnvelope({
          itemId,
          title: v.title,
          kind: v.kind,
          showTitle: v.showTitle,
          season: v.season,
          episode: v.episode,
          runtimeSeconds: runtime,
          mediaBlobId: hash,
          posterBlobId,
        }),
      )
      say(`It’s in the library.${posterNote}`, 'done')
      await load()
    } catch (e) {
      say(`${fail('Add failed', e)}. Nothing was added; try again.`, 'failed')
    } finally {
      setUploadPct(null)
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

  const tile = (item: WatchItem) => {
    const p = progressByItem.get(item.item_id)
    const frac = p?.watched ? 1 : p && item.runtime_seconds ? Math.min(1, p.position_seconds / item.runtime_seconds) : 0
    const meta = p?.watched ? 'Watched' : frac > 0 ? leftText(item.runtime_seconds - (p?.position_seconds || 0)) : formatRuntime(item.runtime_seconds)
    return (
      <li className="tile" key={item.item_id}>
        <button type="button" onClick={() => void play(item)} aria-label={`Play ${item.title}`}>
          <span className="thumb">
            {posters[item.item_id] ? <img className="pic" src={posters[item.item_id]} alt="" /> : <span className="noposter">{item.title}</span>}
            <span className="pl">
              <Icon n="play" />
            </span>
            {frac > 0 && frac < 1 && (
              <span className="bar">
                <i style={{ width: `${frac * 100}%` }} />
              </span>
            )}
          </span>
          <b>{item.title}</b>
          <span>
            {item.kind === 'episode' ? `S${item.season} E${item.episode} · ` : ''}
            {meta}
          </span>
          {dev && (
            <span className="devline">
              {item.format} · media {item.media_blob_id.slice(0, 12)}
              {item.poster_blob_id ? ` · poster ${item.poster_blob_id.slice(0, 12)}` : ' · no poster'}
            </span>
          )}
        </button>
        {canDelete(item) && (
          <IconBtn icon="bin" kind="quiet" label={`Delete ${item.title}`} disabled={deletingId === item.item_id} onClick={() => setAsking(item)} />
        )}
      </li>
    )
  }

  if (!identity) {
    return (
      <section className="card">
        <h2>Living Room</h2>
        <p className="bad">Enroll from the Enroll tab first — the Living Room needs an enrolled identity.</p>
      </section>
    )
  }

  const row = (name: string, list: WatchItem[]) =>
    list.length > 0 && (
      <section key={name}>
        <h2>{name}</h2>
        <ul className="tiles">{list.map(tile)}</ul>
      </section>
    )

  const busyUploading = adding

  return (
    <>
      <RoomHead title="Living Room" onRefresh={() => void load()}>
        <Btn kind="pri" icon="plus" onClick={() => setComposing(true)} disabled={busyUploading}>
          Add a video
        </Btn>
      </RoomHead>
      {dev && enrolled === false && <p className="bad">No enrolled device keys in this browser — playback progress and adding items will fail. Enroll from the Enroll tab.</p>}
      <ErrLine what="The library" error={listErr} onRetry={() => void load()} dev={dev} />
      {playErr && (
        <p className="errline" role="alert">
          {dev ? playErr : 'That video couldn’t start just now. Try again in a moment.'}
        </p>
      )}
      {deleteErr && (
        <p className="errline" role="alert">
          {deleteErr}
        </p>
      )}
      {job && <UploadCard title={job.title} line={job.line} pct={uploadPct} done={job.done} failed={job.failed} onDismiss={() => setJob(null)} />}
      <TvPanel identity={identity} items={items} posters={posters} active={active} dev={dev} />
      {!loaded ? (
        <Bones n={6} tall />
      ) : items.length ? (
        <>
          {row('Continue watching', continueWatching)}
          {row('Movies', movies)}
          {[...shows.entries()].map(([show, eps]) => row(show || 'Episodes', eps))}
        </>
      ) : (
        !listErr && (
          <section className="card">
            <Empty title="Nothing in the library yet" text="Add an MP4 from this computer.">
              <Btn onClick={() => setComposing(true)} disabled={busyUploading}>
                Add a video
              </Btn>
            </Empty>
          </section>
        )
      )}
      {composing && (
        <Sheet title="Add a video" onClose={() => setComposing(false)}>
          <VideoForm busy={adding} submitLabel="Add to the library" onSubmit={(v) => void addItem(v)} onCancel={() => setComposing(false)} dev={dev} />
        </Sheet>
      )}
      {asking && (
        <Ask
          title={`Delete “${asking.title}”?`}
          text="It’s removed from the library for everyone. This can’t be undone."
          yes="Delete"
          onYes={() => void removeMovie(asking)}
          onClose={() => setAsking(null)}
        />
      )}
      {playing && (
        <Player
          title={playing.title}
          subtitle={playing.kind === 'episode' ? `${playing.show_title} · S${playing.season} E${playing.episode}` : formatRuntime(playing.runtime_seconds)}
          videoRef={videoRef}
          playerRef={playerRef}
          streamUrl={streamUrl}
          isPaused={isPaused}
          chromeVisible={chromeVisible}
          currentTime={currentTime}
          duration={duration}
          bufferedRanges={bufferedRanges}
          playbackRate={playbackRate}
          progressErr={progressErr}
          onClose={closePlayer}
          onPoke={pokeChrome}
          onKeyDown={onPlayerKeyDown}
          onLoadedMetadata={onLoadedMetadata}
          onPauseOrEnded={onPauseOrEnded}
          onPlay={() => {
            setIsPaused(false)
            pokeChrome()
          }}
          onSync={syncFromVideo}
          onToggle={togglePlay}
          onSkip={skipBy}
          onSeek={onSeek}
          onRate={onRateChange}
          onFullscreen={toggleFullscreen}
        />
      )}
    </>
  )
}

interface PlayerProps {
  title: string
  subtitle: string
  videoRef: React.RefObject<HTMLVideoElement | null>
  playerRef: React.RefObject<HTMLDivElement | null>
  streamUrl: string
  isPaused: boolean
  chromeVisible: boolean
  currentTime: number
  duration: number
  bufferedRanges: TimeRange[]
  playbackRate: number
  progressErr: string
  onClose: () => void
  onPoke: () => void
  onKeyDown: (e: React.KeyboardEvent<HTMLDivElement>) => void
  onLoadedMetadata: () => void
  onPauseOrEnded: () => void
  onPlay: () => void
  onSync: () => void
  onToggle: () => void
  onSkip: (delta: number) => void
  onSeek: (value: number) => void
  onRate: (rate: number) => void
  onFullscreen: () => void
}

/** The video over the whole window. Its controls hide after three seconds of playing untouched. */
function Player(props: PlayerProps) {
  const { videoRef, playerRef, isPaused, chromeVisible, currentTime, duration } = props
  useFullLayer(playerRef, props.onClose)
  const played = playedFraction(currentTime, duration) * 100
  const buffered = Math.max(played, bufferedFraction(props.bufferedRanges, currentTime, duration) * 100)
  return (
    <Layer>
      <div
        ref={playerRef}
        className={`player${chromeVisible || isPaused ? '' : ' bare'}`}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label={`Watching ${props.title}`}
        onMouseMove={props.onPoke}
        onKeyDown={(e) => {
          props.onKeyDown(e)
          const at = e.target as HTMLElement
          if (at.tagName !== 'SELECT' && (at as HTMLInputElement).type !== 'range') {
            if (e.key === 'ArrowLeft') props.onSkip(-10)
            if (e.key === 'ArrowRight') props.onSkip(30)
          }
          props.onPoke()
        }}
      >
        <video
          ref={videoRef}
          className="pic"
          autoPlay
          src={props.streamUrl}
          onLoadedMetadata={props.onLoadedMetadata}
          onPause={props.onPauseOrEnded}
          onEnded={props.onPauseOrEnded}
          onPlay={props.onPlay}
          onTimeUpdate={props.onSync}
          onProgress={props.onSync}
          onDurationChange={props.onSync}
          onClick={props.onToggle}
        />
        <div className="ptop">
          <IconBtn icon="back" label="Close player" onClick={props.onClose} />
          <div>
            <b>{props.title}</b>
            <span>{props.subtitle}</span>
          </div>
        </div>
        {isPaused && (
          <span className="bigplay" aria-hidden="true">
            <Icon n="play" s={56} />
          </span>
        )}
        <div className="pbar">
          {props.progressErr && <p role="alert">Where you are couldn’t be saved just now.</p>}
          <div className="scrub">
            <span>{formatClock(currentTime)}</span>
            <input
              type="range"
              aria-label="Where you are"
              aria-valuetext={`${formatClock(currentTime)} of ${formatClock(duration)}`}
              min={0}
              max={duration || 0}
              step={0.1}
              value={Math.min(currentTime, duration || 0)}
              style={{ ['--p' as string]: `${played}%`, ['--b' as string]: `${buffered}%` }}
              onChange={(e) => props.onSeek(Number(e.target.value))}
            />
            <span>{formatRemaining(Math.max(0, (duration || 0) - currentTime))}</span>
          </div>
          <div className="ctl">
            <Btn onClick={() => props.onSkip(-10)} aria-label="Back 10 seconds">
              −10 s
            </Btn>
            <IconBtn icon={isPaused ? 'play' : 'pause'} kind="main" label={isPaused ? 'Play' : 'Pause'} onClick={props.onToggle} />
            <Btn onClick={() => props.onSkip(30)} aria-label="Forward 30 seconds">
              +30 s
            </Btn>
            <span className="gap" />
            <label className="speed">
              Speed
              <select value={props.playbackRate} onChange={(e) => props.onRate(Number(e.target.value))}>
                {PLAYBACK_RATES.map((rate) => (
                  <option key={rate} value={rate}>
                    {rate}×
                  </option>
                ))}
              </select>
            </label>
            <IconBtn icon="full" label="Full screen" onClick={props.onFullscreen} />
          </div>
        </div>
      </div>
    </Layer>
  )
}
