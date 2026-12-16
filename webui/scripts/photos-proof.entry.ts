import keyStore from '../src/utils/keystore'
import {
  getPhotoCommentsRaw,
  getPhotoWall,
  getPhotoWallRaw,
  postPhotoRaw,
  submitPhotoCommentRaw,
  uploadBlob,
  type ApiResult,
  type PhotoComment,
} from '../src/api'
import { toHex } from '../src/utils/hex'
import { sha256Bytes } from '../src/utils/watch'

function recordError(step: string, e: unknown) {
  return {
    step,
    status: null,
    body: { error: e instanceof Error ? e.message : String(e) },
  }
}

function commentsOf(r: ApiResult): PhotoComment[] {
  return (r.json?.comments || []) as PhotoComment[]
}

// Tiny valid 1x1 PNG, embedded so the harness needs no fixture file.
const PNG_BASE64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII='

function tinyPngBytes(): Uint8Array {
  const bin = atob(PNG_BASE64)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
  return bytes
}

export async function runPhotosProof(step: string) {
  await keyStore.init()
  if (!keyStore.isKeypairLoaded()) throw new Error('No identity loaded from proof state')
  const steps: unknown[] = []
  const ts = Math.floor(Date.now() / 1000)

  if (step === 'post-photo') {
    const bytes = tinyPngBytes()
    const photoId = toHex(sha256Bytes(bytes))
    try {
      // Page path (Photos.tsx): announce first (the box refuses
      // bytes for an unannounced blob), then upload the bytes.
      const announce = await postPhotoRaw(photoId, bytes.length, 'bench-tiny.png')
      let uploadBody: unknown = null
      let uploadError: unknown = null
      try {
        uploadBody = await uploadBlob(photoId, bytes, () => {})
      } catch (e) {
        uploadError = e instanceof Error ? e.message : String(e)
      }
      const wallRaw = await getPhotoWallRaw()
      const wall = await getPhotoWall()
      const found = wall.some((p) => p.blob_id === photoId)
      steps.push({
        step,
        photo_id: photoId,
        announce_status: announce.status,
        announce_body: announce.json ?? announce.text,
        upload_status: uploadError ? null : 200,
        upload_body: uploadBody,
        upload_error: uploadError,
        wall_status: wallRaw.status,
        wall_count: wall.length,
        found,
      })
    } catch (e) {
      steps.push({ ...recordError(step, e), photo_id: photoId, found: false })
    }
    return { steps }
  }

  if (step === 'comment') {
    const photoId = process.env.TW_PHOTO_ID || ''
    const text = `bench comment ${ts}`
    if (!photoId) {
      steps.push({ step, status: null, body: { error: 'TW_PHOTO_ID is not set' }, text })
      return { steps }
    }
    try {
      const submit = await submitPhotoCommentRaw(photoId, text)
      const list = await getPhotoCommentsRaw(photoId)
      const found = commentsOf(list).some((c) => c.text === text)
      steps.push({
        step,
        photo_id: photoId,
        text,
        submit_status: submit.status,
        submit_body: submit.json ?? submit.text,
        list_status: list.status,
        count: list.json?.count ?? commentsOf(list).length,
        found,
      })
    } catch (e) {
      steps.push({ ...recordError(step, e), photo_id: photoId, text, found: false })
    }
    return { steps }
  }

  if (step === 'read-comments') {
    const photoId = process.env.TW_PHOTO_ID || ''
    if (!photoId) {
      steps.push({ step, status: null, body: { error: 'TW_PHOTO_ID is not set' } })
      return { steps }
    }
    try {
      const list = await getPhotoCommentsRaw(photoId)
      const comments = commentsOf(list)
      steps.push({
        step,
        photo_id: photoId,
        status: list.status,
        count: list.json?.count ?? comments.length,
        texts: comments.map((c) => c.text),
        comments,
      })
    } catch (e) {
      steps.push({ ...recordError(step, e), photo_id: photoId })
    }
    return { steps }
  }

  throw new Error(`Unknown TW_STEP: ${step}`)
}
