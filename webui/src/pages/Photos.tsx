import { useCallback, useEffect, useState } from 'react'
import {
  fetchBlobBytes,
  getPhotoComments,
  getPhotoPosts,
  getUsers,
  postPhoto,
  submitPhotoComment,
  submitPhotoPost,
  uploadBlob,
  type NodeUser,
  type PhotoComment,
  type PhotoPost,
} from '../api'
import { shortHex, toHex } from '../utils/hex'
import { sha256Bytes } from '../utils/watch'
import { photoCommentsIdentityReady } from '../utils/photoComments'
import PhotoWall from './PhotoWall'

interface Props {
  identity: string | null
}

function sameHex(a: string, b: string): boolean {
  return !!a && !!b && a.toLowerCase() === b.toLowerCase()
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

/**
 * Photos tab: the family photo wall feed (GET /photo-posts:
 * live type-165 photo blobs left-joined with type-184 posts)
 * plus photo comments (type 176, GET /photo-comments). Posting
 * shows every step's result or error verbatim — nothing fails
 * silently.
 */
export default function Photos({ identity }: Props) {
  const [photos, setPhotos] = useState<PhotoPost[]>([])
  const [loaded, setLoaded] = useState(false)
  const [wallErr, setWallErr] = useState('')
  const [users, setUsers] = useState<NodeUser[]>([])
  const [enrolled, setEnrolled] = useState<boolean | null>(null)
  const [images, setImages] = useState<Record<string, string>>({})
  const [imageErr, setImageErr] = useState<Record<string, string>>({})

  const [file, setFile] = useState<File | null>(null)
  const [caption, setCaption] = useState('')
  const [postSteps, setPostSteps] = useState<string[]>([])
  const [posting, setPosting] = useState(false)
  const [uploadPct, setUploadPct] = useState<number | null>(null)

  const [comments, setComments] = useState<Record<string, PhotoComment[]>>({})
  const [commentsErr, setCommentsErr] = useState<Record<string, string>>({})
  const [drafts, setDrafts] = useState<Record<string, string>>({})
  const [commentStatus, setCommentStatus] = useState<Record<string, string>>({})
  const [commenting, setCommenting] = useState('')
  const [wallOpen, setWallOpen] = useState(false)

  const loadWall = useCallback(async () => {
    setWallErr('')
    try {
      setPhotos(await getPhotoPosts())
    } catch (e) {
      setPhotos([])
      setWallErr(errText(e))
    } finally {
      setLoaded(true)
    }
  }, [])

  const loadComments = useCallback(async (photoIdHex: string) => {
    try {
      const rows = await getPhotoComments(photoIdHex)
      setComments((c) => ({ ...c, [photoIdHex]: rows }))
      setCommentsErr((c) => ({ ...c, [photoIdHex]: '' }))
    } catch (e) {
      setCommentsErr((c) => ({ ...c, [photoIdHex]: errText(e) }))
    }
  }, [])

  useEffect(() => {
    if (identity) void loadWall()
  }, [identity, loadWall])

  useEffect(() => {
    void photoCommentsIdentityReady().then(setEnrolled)
    getUsers()
      .then(setUsers)
      .catch(() => {
        // names are decoration; short pubkeys still show
      })
  }, [])

  useEffect(() => {
    for (const p of photos) void loadComments(p.blob_id)
  }, [photos, loadComments])

  // Photo object URLs, revoked when the photo set changes.
  useEffect(() => {
    let cancelled = false
    const urls: string[] = []
    void (async () => {
      const next: Record<string, string> = {}
      const errs: Record<string, string> = {}
      for (const photo of photos) {
        try {
          const bytes = await fetchBlobBytes(photo.blob_id)
          const url = URL.createObjectURL(new Blob([bytes.buffer as ArrayBuffer]))
          urls.push(url)
          next[photo.blob_id] = url
        } catch (e) {
          errs[photo.blob_id] = errText(e)
        }
      }
      if (!cancelled) {
        setImages(next)
        setImageErr(errs)
      } else {
        for (const u of urls) URL.revokeObjectURL(u)
      }
    })()
    return () => {
      cancelled = true
      for (const u of urls) URL.revokeObjectURL(u)
    }
  }, [photos])

  const nameOf = (pubkeyHex: string): string => {
    const user = users.find((u) => sameHex(u.pubkey, pubkeyHex))
    return user ? user.username : shortHex(pubkeyHex)
  }

  const doPost = async () => {
    if (!file) {
      setPostSteps(['Choose a photo file first.'])
      return
    }
    setPosting(true)
    setUploadPct(null)
    const steps: string[] = []
    const note = (s: string) => {
      steps.push(s)
      setPostSteps([...steps])
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer())
      const blobIdHex = toHex(sha256Bytes(bytes))
      note(`blob id (SHA-256 of file bytes): ${blobIdHex}`)
      // The box refuses bytes for an unannounced blob, so the
      // announcement goes first, then the upload (Watch order).
      try {
        const res = await postPhoto(blobIdHex, bytes.length, file.name)
        note(`announcement (type 165): ${JSON.stringify(res)}`)
      } catch (e) {
        note(`announcement failed: ${errText(e)}`)
        return
      }
      try {
        const res = await uploadBlob(blobIdHex, bytes, setUploadPct)
        note(`upload (PUT /blobs/${blobIdHex}): ${JSON.stringify(res)}`)
      } catch (e) {
        note(`upload failed: ${errText(e)}`)
        return
      }
      try {
        const res = await submitPhotoPost(blobIdHex, caption)
        note(`post (type 184): ${JSON.stringify(res)}`)
      } catch (e) {
        note(`post (type 184) failed: ${errText(e)}`)
        note('photo remains as a legacy caption-less entry (no post record)')
        return
      }
      note('posted — refreshing the wall')
    } catch (e) {
      note(`post failed: ${errText(e)}`)
    } finally {
      setPosting(false)
      setUploadPct(null)
      await loadWall()
    }
  }

  const doComment = async (photo: PhotoPost) => {
    const text = (drafts[photo.blob_id] || '').trim()
    if (!text) {
      setCommentStatus((s) => ({ ...s, [photo.blob_id]: 'Enter a comment.' }))
      return
    }
    setCommenting(photo.blob_id)
    setCommentStatus((s) => ({ ...s, [photo.blob_id]: 'Signing and posting…' }))
    try {
      const res = await submitPhotoComment(photo.blob_id, text)
      setCommentStatus((s) => ({
        ...s,
        [photo.blob_id]: `Posted: ${JSON.stringify(res)}`,
      }))
      setDrafts((d) => ({ ...d, [photo.blob_id]: '' }))
    } catch (e) {
      setCommentStatus((s) => ({
        ...s,
        [photo.blob_id]: `Post failed: ${errText(e)}`,
      }))
    } finally {
      setCommenting('')
      await loadComments(photo.blob_id)
    }
  }

  if (!identity) {
    return (
      <div className="card">
        <h2>Photos</h2>
        <p className="status-line status-bad">
          No identity loaded. Generate or import one on the Dashboard tab first.
        </p>
      </div>
    )
  }

  return (
    <div>
      <div className="card">
        <h2>Post a photo</h2>
        {enrolled === false && (
          <p className="status-line status-bad">
            Listing works with the active identity, but posting needs the enrolled member +
            device keys from the Enroll tab.
          </p>
        )}
        <label className="field">Photo file</label>
        <input
          type="file"
          accept="image/*"
          onChange={(e) => setFile(e.target.files?.[0] || null)}
        />
        <label className="field">Caption (optional)</label>
        <input
          type="text"
          value={caption}
          onChange={(e) => setCaption(e.target.value)}
          style={{ width: '100%', boxSizing: 'border-box' }}
          placeholder="Add a caption…"
        />
        <div className="row">
          <button onClick={() => void doPost()} disabled={posting}>
            {posting ? 'Posting…' : 'Post photo'}
          </button>
          {uploadPct !== null && <span className="status-line">Upload: {uploadPct}%</span>}
        </div>
        {postSteps.map((s, i) => (
          <p className="status-line" key={i}>
            {s}
          </p>
        ))}
        <p className="status-line">
          Note: the iPhone recompresses photos to JPEG before posting; this bench uploads the
          file as-is (announcement first, then the bytes, both shown above).
        </p>
      </div>

      <div className="card">
        <h2>Photo wall (GET /photo-posts)</h2>
        <div className="row">
          <button onClick={() => void loadWall()}>Refresh</button>
          {photos.length > 0 && <button onClick={() => setWallOpen(true)}>Photo Wall</button>}
          <span className="status-line">
            {!loaded ? 'Loading…' : `${photos.length} photo${photos.length === 1 ? '' : 's'}`}
          </span>
        </div>
        {wallErr && <p className="status-line status-bad">{wallErr}</p>}
        {!loaded && !wallErr && <p className="status-line">Loading…</p>}
        {loaded && photos.length === 0 && !wallErr && (
          <p className="status-line">No photos yet. Post one above.</p>
        )}
        <div className="watch-grid">
          {photos.map((photo) => (
            <div className="watch-tile" key={photo.blob_id}>
              {images[photo.blob_id] ? (
                <img className="watch-poster" src={images[photo.blob_id]} alt={photo.filename || photo.blob_id} />
              ) : (
                <div className="watch-poster watch-poster-empty">
                  {imageErr[photo.blob_id] || photo.filename || 'photo'}
                </div>
              )}
              {imageErr[photo.blob_id] && images[photo.blob_id] && (
                <p className="status-line status-bad">{imageErr[photo.blob_id]}</p>
              )}
              <div className="watch-tile-meta">
                by {nameOf(photo.poster_member_pubkey)} ·{' '}
                {new Date(photo.created_at * 1000).toLocaleString()}
                {photo.filename ? ` · ${photo.filename}` : ''} · {photo.size} bytes ·{' '}
                {photo.comment_count} comment{photo.comment_count === 1 ? '' : 's'}
              </div>
              {photo.caption ? (
                <div className="watch-tile-meta">
                  {nameOf(photo.poster_member_pubkey)}: {photo.caption}
                </div>
              ) : null}
              <div>
                {(comments[photo.blob_id] || []).map((c) => (
                  <div className="msg" key={c.comment_id}>
                    <div>{c.text}</div>
                    <div className="meta">
                      by {nameOf(c.member_pubkey)} ·{' '}
                      {new Date(c.created_at * 1000).toLocaleString()}
                    </div>
                  </div>
                ))}
                {commentsErr[photo.blob_id] && (
                  <p className="status-line status-bad">{commentsErr[photo.blob_id]}</p>
                )}
                {!commentsErr[photo.blob_id] && (comments[photo.blob_id] || []).length === 0 && (
                  <p className="status-line">No comments yet.</p>
                )}
                <label className="field">Add a comment</label>
                <input
                  type="text"
                  value={drafts[photo.blob_id] || ''}
                  onChange={(e) =>
                    setDrafts((d) => ({ ...d, [photo.blob_id]: e.target.value }))
                  }
                  style={{ width: '100%', boxSizing: 'border-box' }}
                  placeholder="Say something…"
                />
                <div className="row">
                  <button
                    className="secondary"
                    onClick={() => void doComment(photo)}
                    disabled={commenting === photo.blob_id}
                  >
                    Comment
                  </button>
                  <button
                    className="secondary"
                    onClick={() => void loadComments(photo.blob_id)}
                  >
                    Refresh comments
                  </button>
                </div>
                {commentStatus[photo.blob_id] && (
                  <p className="status-line">{commentStatus[photo.blob_id]}</p>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
      {wallOpen && <PhotoWall posts={photos} onClose={() => setWallOpen(false)} />}
    </div>
  )
}
