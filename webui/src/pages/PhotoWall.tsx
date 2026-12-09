import { useEffect, useState } from 'react'
import { fetchBlobBytes, getUsers, type NodeUser, type PhotoPost } from '../api'
import { shortHex } from '../utils/hex'
import { nextWallIndex, prevWallIndex, WALL_ADVANCE_MS } from '../utils/photoWall'

interface Props {
  posts: PhotoPost[]
  onClose: () => void
}

function sameHex(a: string, b: string): boolean {
  return !!a && !!b && a.toLowerCase() === b.toLowerCase()
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/**
 * Photo Wall: auto-advancing slideshow over the same PhotoPost[]
 * the Photos page loads via getPhotoPosts(). One photo at a time,
 * large; click the photo to pause/resume, Prev/Next reset the
 * timer, X closes.
 */
export default function PhotoWall({ posts, onClose }: Props) {
  const [index, setIndex] = useState(0)
  const [paused, setPaused] = useState(false)
  const [users, setUsers] = useState<NodeUser[]>([])
  const [imageUrl, setImageUrl] = useState('')
  const [imageErr, setImageErr] = useState('')

  const count = posts.length
  const safeIndex = count > 0 ? Math.min(Math.max(index, 0), count - 1) : 0
  const current = count > 0 ? posts[safeIndex] : undefined
  const blobId = current?.blob_id

  // Poster names, resolved exactly as Photos.tsx resolves them for
  // the feed: getUsers() username by member pubkey, short hex fallback.
  useEffect(() => {
    getUsers()
      .then(setUsers)
      .catch(() => {
        // names are decoration; short pubkeys still show
      })
  }, [])

  const nameOf = (pubkeyHex: string): string => {
    const user = users.find((u) => sameHex(u.pubkey, pubkeyHex))
    return user ? user.username : shortHex(pubkeyHex)
  }

  // Photo object URL, revoked when the photo changes or on unmount.
  useEffect(() => {
    if (!blobId) {
      setImageUrl('')
      setImageErr('')
      return
    }
    let cancelled = false
    let url = ''
    setImageUrl('')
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
    const id = window.setInterval(() => {
      setIndex((cur) => nextWallIndex(cur, count))
    }, WALL_ADVANCE_MS)
    return () => window.clearInterval(id)
  }, [paused, count, safeIndex])

  if (count === 0) {
    return (
      <div className="photo-wall">
        <p className="photo-wall-empty">No photos on the wall yet</p>
        <button onClick={onClose}>Close</button>
      </div>
    )
  }

  const goPrev = () => setIndex(prevWallIndex(safeIndex, count))
  const goNext = () => setIndex(nextWallIndex(safeIndex, count))
  const togglePaused = () => setPaused((p) => !p)

  return (
    <div className="photo-wall">
      <button
        className="photo-wall-close"
        aria-label="Close photo wall"
        onClick={onClose}
      >
        ×
      </button>
      {imageUrl ? (
        <img
          className="photo-wall-img"
          src={imageUrl}
          alt={current?.filename || current?.blob_id || 'photo'}
          onClick={togglePaused}
        />
      ) : (
        <div className="photo-wall-img photo-wall-placeholder" onClick={togglePaused}>
          {imageErr || current?.filename || 'photo'}
        </div>
      )}
      <div className="photo-wall-overlay">
        <div className="photo-wall-poster">{current ? nameOf(current.poster_member_pubkey) : ''}</div>
        {current?.caption ? <div className="photo-wall-caption">{current.caption}</div> : null}
        <div className="photo-wall-meta">
          {safeIndex + 1} / {count}
          {paused ? ' · Paused' : ''}
        </div>
      </div>
      <div className="photo-wall-controls">
        <button className="secondary" onClick={goPrev}>
          Prev
        </button>
        <button className="secondary" onClick={goNext}>
          Next
        </button>
      </div>
    </div>
  )
}
