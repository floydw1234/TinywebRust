import { useRef, useState, type ReactNode } from 'react'
import { Btn, Field, Pick } from '.'

/** A file picker you can also drop a file on. The input itself stays for tests and screen readers. */
export function FilePick(props: { accept: string; onFile: (f: File) => void; have: boolean; disabled?: boolean; children: (pick: () => void) => ReactNode }) {
  const input = useRef<HTMLInputElement | null>(null)
  return (
    <div
      className={`drop ${props.have ? 'have' : ''}`}
      onDragOver={(ev) => ev.preventDefault()}
      onDrop={(ev) => {
        ev.preventDefault()
        const f = ev.dataTransfer.files[0]
        if (f && !props.disabled) props.onFile(f)
      }}
    >
      <input
        type="file"
        accept={props.accept}
        ref={input}
        className="vh"
        tabIndex={-1}
        aria-hidden="true"
        disabled={props.disabled}
        onChange={(ev) => {
          const f = ev.target.files?.[0]
          if (f) props.onFile(f)
          ev.target.value = ''
        }}
      />
      {props.children(() => input.current?.click())}
    </div>
  )
}

/** The biggest movie the box takes (its MAX_BLOB_BYTES, 10 GiB). */
export const MAX_MOVIE_BYTES = 10 * 1024 * 1024 * 1024

export function sizeText(n: number): string {
  return n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : `${Math.max(1, Math.round(n / 1e6))} MB`
}

/** "my_movie.final.mp4" → "My movie final" */
export function niceTitle(fileName: string): string {
  return fileName
    .replace(/\.[^.]+$/, '')
    .replace(/[._-]+/g, ' ')
    .trim()
    .replace(/^./, (c) => c.toUpperCase())
}

export interface VideoChoice {
  file: File
  title: string
  kind: 'movie' | 'episode'
  showTitle: string
  season: number
  episode: number
}

export function isMp4(f: File): boolean {
  return f.type === 'video/mp4' || /\.mp4$/i.test(f.name)
}

/**
 * What a movie or episode needs before it goes up: an MP4, a title and,
 * for an episode, the show, season and episode. The caller does the work.
 */
export function VideoForm(props: {
  busy: boolean
  submitLabel: string
  onSubmit: (v: VideoChoice) => void
  onCancel?: () => void
  titlePlaceholder?: string
  dev?: boolean
}) {
  const [file, setFile] = useState<File | null>(null)
  const [title, setTitle] = useState('')
  const [kind, setKind] = useState<'movie' | 'episode'>('movie')
  const [showTitle, setShowTitle] = useState('')
  const [season, setSeason] = useState(1)
  const [episode, setEpisode] = useState(1)
  const [bad, setBad] = useState('')
  const take = (f: File) => {
    if (!isMp4(f)) {
      setBad('That file is not an MP4. Convert it to MP4 (H.264 and AAC) first, then add it.')
      return
    }
    if (f.size > MAX_MOVIE_BYTES) {
      setBad(`That file is ${sizeText(f.size)}; the most a movie can be is 10 GB. Make a smaller copy first, then add it.`)
      return
    }
    setBad('')
    setFile(f)
    if (!title.trim()) setTitle(niceTitle(f.name))
  }
  const ok = !!file && !!title.trim() && (kind === 'movie' || !!showTitle.trim())
  return (
    <form
      className="form"
      onSubmit={(ev) => {
        ev.preventDefault()
        if (!file || !ok || props.busy) return
        props.onSubmit({ file, title: title.trim(), kind, showTitle: showTitle.trim(), season, episode })
      }}
    >
      <FilePick accept="video/mp4,.mp4" onFile={take} have={!!file} disabled={props.busy}>
        {(pick) =>
          file ? (
            <>
              <p>
                <b>{file.name}</b>
                <small>{sizeText(file.size)}</small>
              </p>
              <Btn onClick={pick} disabled={props.busy}>
                Choose another
              </Btn>
            </>
          ) : (
            <>
              <div className="acts">
                <Btn data-first onClick={pick} disabled={props.busy}>
                  Choose an MP4
                </Btn>
              </div>
              <small>Or drop the file here. It has to be an MP4 (H.264 and AAC); this page doesn’t convert video.</small>
            </>
          )
        }
      </FilePick>
      {bad && (
        <p className="bad" role="alert">
          {bad}
        </p>
      )}
      <Field label="Title">
        <input value={title} onChange={(e) => setTitle(e.target.value)} placeholder={props.titlePlaceholder} autoComplete="off" disabled={props.busy} />
      </Field>
      <Pick
        label="Kind"
        value={kind}
        on={setKind}
        disabled={props.busy}
        opts={[
          ['movie', 'Movie'],
          ['episode', 'Episode of a show'],
        ]}
      />
      {kind === 'episode' && (
        <div className="trio wide">
          <Field label="Show">
            <input value={showTitle} onChange={(e) => setShowTitle(e.target.value)} autoComplete="off" disabled={props.busy} />
          </Field>
          <Field label="Season">
            <input type="number" min={props.dev ? 0 : 1} value={season} onChange={(e) => setSeason(Number(e.target.value))} disabled={props.busy} />
          </Field>
          <Field label="Episode">
            <input type="number" min={props.dev ? 0 : 1} value={episode} onChange={(e) => setEpisode(Number(e.target.value))} disabled={props.busy} />
          </Field>
        </div>
      )}
      <div className="end">
        <small>The picture is taken from the video.</small>
        {props.onCancel && <Btn onClick={props.onCancel}>Cancel</Btn>}
        <Btn kind="pri" type="submit" disabled={!ok || props.busy}>
          {props.submitLabel}
        </Btn>
      </div>
    </form>
  )
}

/** The card that follows a video up to the box. */
export function UploadCard(props: { title: string; line: string; pct: number | null; done: boolean; failed: boolean; onDismiss?: () => void }) {
  return (
    <section className="card up" role="status">
      <div>
        <b>{props.done ? `Added “${props.title}”` : props.failed ? `“${props.title}” didn’t go up` : `Adding “${props.title}”`}</b>
        <span>{props.line}</span>
        {!props.done && !props.failed && (
          <span className="bar">
            <i style={{ width: `${props.pct ?? 0}%` }} />
          </span>
        )}
      </div>
      {(props.done || props.failed) && props.onDismiss && <Btn onClick={props.onDismiss}>Dismiss</Btn>}
    </section>
  )
}
