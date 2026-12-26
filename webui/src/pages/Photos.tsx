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
import { Avatar, Bones, Btn, Empty, ErrLine, Field, IconBtn, RoomHead, Sheet, Talk, errText, sameHex, since, type Person } from '../ui'
import { FilePick, sizeText } from '../ui/video'

interface Props {
  identity: string | null
  /** Show what only a developer wants: file names, sizes, blob ids, each step's raw answer. */
  dev?: boolean
}

/** Post a photo: the announcement first, then the bytes, then the post with its caption. */
function PhotoSheet(props: { dev: boolean; onClose: () => void; onPosted: () => Promise<void> }) {
  const [file, setFile] = useState<File | null>(null)
  const [preview, setPreview] = useState('')
  const [caption, setCaption] = useState('')
  const [bad, setBad] = useState('')
  const [steps, setSteps] = useState<string[]>([])
  const [line, setLine] = useState('')
  const [pct, setPct] = useState<number | null>(null)
  const [posting, setPosting] = useState(false)

  useEffect(() => {
    if (!file) return
    const url = URL.createObjectURL(file)
    setPreview(url)
    return () => URL.revokeObjectURL(url)
  }, [file])

  const take = (f: File) => {
    if (!/^image\//.test(f.type)) return setBad('That file isn’t a picture.')
    setBad('')
    setFile(f)
  }

  const post = async () => {
    if (!file || posting) return
    setPosting(true)
    setBad('')
    setPct(null)
    const done: string[] = []
    const note = (s: string) => {
      done.push(s)
      setSteps([...done])
    }
    let ok = false
    try {
      setLine('Reading the photo…')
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
        setBad(`The photo wasn’t posted: ${errText(e)}`)
        return
      }
      setLine(`Uploading ${sizeText(bytes.length)}…`)
      try {
        const res = await uploadBlob(blobIdHex, bytes, setPct)
        note(`upload (PUT /blobs/${blobIdHex}): ${JSON.stringify(res)}`)
      } catch (e) {
        note(`upload failed: ${errText(e)}`)
        setBad(`The photo didn’t go up: ${errText(e)}`)
        return
      }
      setLine('Putting it on the wall…')
      try {
        const res = await submitPhotoPost(blobIdHex, caption)
        note(`post (type 184): ${JSON.stringify(res)}`)
      } catch (e) {
        note(`post (type 184) failed: ${errText(e)}`)
        note('photo remains as a legacy caption-less entry (no post record)')
        setBad(`The photo is on the wall, but its caption didn’t save: ${errText(e)}`)
        return
      }
      note('posted — refreshing the wall')
      ok = true
    } catch (e) {
      note(`post failed: ${errText(e)}`)
      setBad(`The photo wasn’t posted: ${errText(e)}`)
    } finally {
      setPosting(false)
      setPct(null)
      setLine('')
      await props.onPosted()
    }
    if (ok && !props.dev) props.onClose()
  }

  return (
    <Sheet title="Post a photo" onClose={props.onClose}>
      <form
        className="form"
        onSubmit={(ev) => {
          ev.preventDefault()
          void post()
        }}
      >
        <FilePick accept="image/*" onFile={take} have={!!file} disabled={posting}>
          {(pick) =>
            file ? (
              <>
                {preview && <img src={preview} alt="The photo you picked" />}
                <Btn onClick={pick} disabled={posting}>
                  Choose another
                </Btn>
              </>
            ) : (
              <>
                <div className="acts">
                  <Btn data-first onClick={pick}>
                    Choose a photo
                  </Btn>
                </div>
                <small>Or drop it here.</small>
              </>
            )
          }
        </FilePick>
        <Field label="Caption">
          <input value={caption} onChange={(e) => setCaption(e.target.value)} placeholder="Optional" autoComplete="off" disabled={posting} />
        </Field>
        {line && (
          <div className="up" role="status">
            <div>
              <span>
                {line}
                {pct !== null ? ` ${Math.floor(pct)}%` : ''}
              </span>
              <span className="bar">
                <i style={{ width: `${pct ?? 0}%` }} />
              </span>
            </div>
          </div>
        )}
        {bad && (
          <p className="bad" role="alert">
            {bad}
          </p>
        )}
        {props.dev && steps.map((s, i) => <p className="devline" key={i}>{s}</p>)}
        {props.dev && <p className="devline">The iPhone recompresses photos to JPEG before posting; this page uploads the file as it is.</p>}
        <div className="end">
          <Btn onClick={props.onClose}>{props.dev && steps.length ? 'Close' : 'Cancel'}</Btn>
          <Btn kind="pri" type="submit" disabled={!file || posting}>
            {posting ? 'Posting…' : 'Post photo'}
          </Btn>
        </div>
      </form>
    </Sheet>
  )
}

/**
 * Photos: the family photo wall (GET /photo-posts: live type-165 photo
 * blobs left-joined with type-184 posts) and each photo's comments
 * (type 176, GET /photo-comments).
 */
export default function Photos({ identity, dev = false }: Props) {
  const [photos, setPhotos] = useState<PhotoPost[]>([])
  const [loaded, setLoaded] = useState(false)
  const [wallErr, setWallErr] = useState('')
  const [users, setUsers] = useState<NodeUser[]>([])
  const [enrolled, setEnrolled] = useState<boolean | null>(null)
  const [images, setImages] = useState<Record<string, string>>({})
  const [imageErr, setImageErr] = useState<Record<string, string>>({})
  const [comments, setComments] = useState<Record<string, PhotoComment[]>>({})
  const [commentsErr, setCommentsErr] = useState<Record<string, string>>({})
  const [commentErr, setCommentErr] = useState('')
  const [posting, setPosting] = useState(false)
  const [open, setOpen] = useState('') // blob id of the photo shown large
  const [wallOpen, setWallOpen] = useState(false)

  const loadWall = useCallback(async () => {
    setWallErr('')
    try {
      setPhotos(await getPhotoPosts())
    } catch (e) {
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
    if (dev) void photoCommentsIdentityReady().then(setEnrolled)
    getUsers()
      .then(setUsers)
      .catch(() => {
        // names are decoration
      })
  }, [dev])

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
          if (!cancelled) setImages((cur) => ({ ...cur, [photo.blob_id]: url }))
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

  const person = (pubkeyHex: string): Person => {
    const user = users.find((u) => sameHex(u.pubkey, pubkeyHex))
    return { pubkey: pubkeyHex, name: user ? user.username : dev ? shortHex(pubkeyHex) : 'Someone' }
  }
  const who = (pubkeyHex: string) => (identity && sameHex(pubkeyHex, identity) ? 'You' : person(pubkeyHex).name)

  const comment = async (photo: PhotoPost, text: string): Promise<boolean> => {
    setCommentErr('')
    try {
      await submitPhotoComment(photo.blob_id, text)
      await loadComments(photo.blob_id)
      return true
    } catch (e) {
      setCommentErr(`Your comment didn’t go through: ${errText(e)}`)
      return false
    }
  }

  if (!identity) {
    return (
      <section className="card">
        <h2>Photos</h2>
        <p className="bad">No identity loaded. Generate or import one on the Dashboard tab first.</p>
      </section>
    )
  }

  const pic = (photo: PhotoPost, cls = '') =>
    images[photo.blob_id] ? (
      <img className={`pic ${cls}`} src={images[photo.blob_id]} alt={photo.caption || (dev ? photo.filename : '') || 'Photo'} />
    ) : (
      <span className="nopic">{imageErr[photo.blob_id] ? 'This photo couldn’t load.' : 'Loading…'}</span>
    )

  const shownAt = photos.findIndex((p) => p.blob_id === open)
  const shown = shownAt >= 0 ? photos[shownAt] : null
  const step = (n: number) => {
    if (shownAt < 0 || photos.length === 0) return
    setOpen(photos[(shownAt + n + photos.length) % photos.length].blob_id)
    setCommentErr('')
  }

  return (
    <>
      <RoomHead title="Photos" onRefresh={() => void loadWall()}>
        {photos.length > 0 && (
          <Btn icon="play" onClick={() => setWallOpen(true)}>
            Photo Wall
          </Btn>
        )}
        <Btn kind="pri" icon="plus" onClick={() => setPosting(true)}>
          Post a photo
        </Btn>
      </RoomHead>
      {dev && enrolled === false && <p className="bad">Posting needs the enrolled member and device keys from the Enroll tab.</p>}
      <ErrLine what="Photos" error={wallErr} onRetry={() => void loadWall()} dev={dev} />
      {!loaded ? (
        <Bones n={8} tall />
      ) : photos.length ? (
        <ul className="gallery">
          {photos.map((photo) => {
            const n = (comments[photo.blob_id] || []).length || photo.comment_count
            return (
              <li key={photo.blob_id}>
                <button type="button" onClick={() => setOpen(photo.blob_id)}>
                  {pic(photo)}
                  <b>{photo.caption || 'No caption'}</b>
                  <span>
                    {who(photo.poster_member_pubkey)} · {since(photo.created_at)}
                    {n ? ` · ${n} comment${n === 1 ? '' : 's'}` : ''}
                  </span>
                  {dev && (
                    <span className="devline">
                      {photo.filename} · {photo.size} bytes · {shortHex(photo.blob_id)}
                    </span>
                  )}
                </button>
              </li>
            )
          })}
        </ul>
      ) : (
        !wallErr && (
          <section className="card">
            <Empty title="No photos yet" text="Post one and it shows up for the whole family.">
              <Btn onClick={() => setPosting(true)}>Post a photo</Btn>
            </Empty>
          </section>
        )
      )}
      {posting && <PhotoSheet dev={dev} onClose={() => setPosting(false)} onPosted={loadWall} />}
      {shown && (
        <Sheet title={shown.caption || 'Photo'} cls="shot" onClose={() => setOpen('')}>
          <PhotoKeys onStep={step} />
          <div className="frame">
            {pic(shown)}
            {photos.length > 1 && (
              <>
                <IconBtn icon="back" kind="over prev" label="Previous photo" onClick={() => step(-1)} />
                <IconBtn icon="next" kind="over nxt" label="Next photo" onClick={() => step(1)} />
              </>
            )}
          </div>
          <aside>
            <p className="by">
              <Avatar who={person(shown.poster_member_pubkey)} />
              <span>
                {who(shown.poster_member_pubkey)} · {since(shown.created_at)}
              </span>
            </p>
            {commentsErr[shown.blob_id] && <p className="errline">Comments couldn’t load just now.</p>}
            <Talk
              key={shown.blob_id}
              id="photo"
              hint="Add a comment"
              none="No comments yet."
              error={commentErr}
              lines={(comments[shown.blob_id] || []).map((c) => ({
                key: c.comment_id,
                who: person(c.member_pubkey),
                mine: sameHex(c.member_pubkey, identity),
                at: c.created_at,
                text: c.text,
              }))}
              onSay={(t) => comment(shown, t)}
            />
          </aside>
        </Sheet>
      )}
      {wallOpen && <PhotoWall posts={photos} onClose={() => setWallOpen(false)} />}
    </>
  )
}

/** Left and right arrows step through the photos while one is open (not while typing). */
function PhotoKeys({ onStep }: { onStep: (n: number) => void }) {
  useEffect(() => {
    const key = (ev: KeyboardEvent) => {
      const at = document.activeElement
      if (at && /^(INPUT|TEXTAREA|SELECT)$/.test(at.tagName)) return
      if (ev.key === 'ArrowLeft') onStep(-1)
      if (ev.key === 'ArrowRight') onStep(1)
    }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  }, [onStep])
  return null
}
