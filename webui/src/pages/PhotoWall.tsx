import { useEffect, useRef, useState } from 'react'
import { fetchBlobBytes, getUsers, type NodeUser, type PhotoPost } from '../api'
import { nextWallIndex, prevWallIndex, WALL_ADVANCE_MS } from '../utils/photoWall'
import { IconBtn, Layer, errText, sameHex, useFullLayer } from '../ui'

interface Props {
  posts: PhotoPost[]
  onClose: () => void
}

/**
 * Photo Wall: an auto-advancing slideshow over the same PhotoPost[] the
 * Photos page loads. One photo at a time, as large as it goes; click the
 * photo (or the pause button) to pause, arrows and Previous/Next step and
 * reset the timer, Escape or the cross closes.
 */
export default function PhotoWall({ posts, onClose }: Props) {
  const [index, setIndex] = useState(0)
  const [paused, setPaused] = useState(false)
  const [users, setUsers] = useState<NodeUser[]>([])
  const [imageUrl, setImageUrl] = useState('')
  const [imageErr, setImageErr] = useState('')
  const box = useRef<HTMLDivElement | null>(null)
  useFullLayer(box, onClose)

  const count = posts.length
  const safeIndex = count > 0 ? Math.min(Math.max(index, 0), count - 1) : 0
  const current = count > 0 ? posts[safeIndex] : undefined
  const blobId = current?.blob_id

  useEffect(() => {
    getUsers()
      .then(setUsers)
      .catch(() => {
        // names are decoration
      })
  }, [])

  const nameOf = (pubkeyHex: string): string => users.find((u) => sameHex(u.pubkey, pubkeyHex))?.username || 'Someone'

  // Photo object URL, revoked when the photo changes or on unmount.
  useEffect(() => {
    if (!blobId) {
      setImageUrl('')
      setImageErr('')
      return
    }
    let cancelled = false
    let url = ''
    setImageErr('')
    void (async () => {
      try {
        const bytes = await fetchBlobBytes(blobId)
        url = URL.createObjectURL(new Blob([bytes.buffer as ArrayBuffer]))
        if (cancelled) {
          URL.revokeObjectURL(url)
          url = ''
        } else {
          setImageUrl(url)
        }
      } catch (e) {
        if (!cancelled) setImageErr(errText(e))
      }
    })()
    return () => {
      cancelled = true
      if (url) URL.revokeObjectURL(url)
    }
  }, [blobId])

  // Auto-advance; depending on safeIndex resets the timer on every
  // advance and on manual Prev/Next navigation.
  useEffect(() => {
    if (paused || count <= 1) return
    const id = window.setInterval(() => setIndex((cur) => nextWallIndex(cur, count)), WALL_ADVANCE_MS)
    return () => window.clearInterval(id)
  }, [paused, count, safeIndex])

  const goPrev = () => setIndex(prevWallIndex(safeIndex, count))
  const goNext = () => setIndex(nextWallIndex(safeIndex, count))

  useEffect(() => {
    const key = (ev: KeyboardEvent) => {
      if (ev.key === 'ArrowLeft') setIndex((cur) => prevWallIndex(cur, count))
      if (ev.key === 'ArrowRight') setIndex((cur) => nextWallIndex(cur, count))
    }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  }, [count])

  return (
    <Layer>
      <div className="wallshow" role="dialog" aria-modal="true" aria-label="Photo Wall" tabIndex={-1} ref={box}>
        <div className="hang" key={blobId || 'none'} onClick={() => setPaused((p) => !p)}>
          {count === 0 ? (
            <p>No photos on the wall yet</p>
          ) : imageUrl ? (
            <img src={imageUrl} alt={current?.caption || 'Photo'} />
          ) : (
            <p>{imageErr ? 'This photo couldn’t load.' : ''}</p>
          )}
        </div>
        <footer>
          <p>
            <b>{current?.caption || 'No caption'}</b>
            <span>
              {current ? nameOf(current.poster_member_pubkey) : ''}
              {count ? ` · ${safeIndex + 1} of ${count}` : ''}
              {paused ? ' · Paused' : ''}
            </span>
          </p>
          <div>
            <IconBtn icon="back" label="Previous" onClick={goPrev} disabled={count <= 1} />
            <IconBtn icon={paused ? 'play' : 'pause'} label={paused ? 'Resume' : 'Pause'} onClick={() => setPaused((p) => !p)} />
            <IconBtn icon="next" label="Next" onClick={goNext} disabled={count <= 1} />
            <IconBtn icon="x" label="Close" onClick={onClose} />
          </div>
        </footer>
      </div>
    </Layer>
  )
}
