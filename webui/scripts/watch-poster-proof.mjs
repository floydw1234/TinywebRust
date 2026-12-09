// Headless end-to-end proof for the Watch add-to-library poster
// flow, using the page's REAL modules (only localStorage and
// XMLHttpRequest are shimmed; the latter backs the page's real
// uploadBlob, which needs XHR for upload progress in a browser).
//
// The browser grabs the poster with a <video> + <canvas> in
// capturePosterFrame(); Node has neither, so this runner produces
// the poster bytes with ffmpeg using the same rule the page's own
// helpers state (posterSeekSeconds / posterCanvasSize: earlier of
// 45 s or 10% of duration, 640 px wide, JPEG). Everything after
// the frame grab — blob announcements, blob uploads, the library
// item envelope, and the read-back — is the page's own code path.
//
// Identity: reuses the enrolled "Muse (browser)" joiner identity
// from /tmp/tw-joiner-state.json, copied to a temp file so the
// original is never written.
//
// Usage: node scripts/watch-poster-proof.mjs <file.mp4> <title>
// Prints PASS/FAIL lines and a MANIFEST JSON line.
import { rolldown } from 'rolldown'
import { execFileSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { pathToFileURL } from 'node:url'

const JOINER_STATE = '/tmp/tw-joiner-state.json'
const mp4Path = process.argv[2]
const title = process.argv[3]
if (!mp4Path || !title) {
  console.error('usage: node scripts/watch-poster-proof.mjs <file.mp4> <title>')
  process.exit(2)
}
if (!existsSync(JOINER_STATE)) {
  console.error(`joiner state not found: ${JOINER_STATE}`)
  process.exit(2)
}

const work = mkdtempSync(join(tmpdir(), 'tw-watch-poster-'))
const stateFile = join(work, 'state.json')
copyFileSync(JOINER_STATE, stateFile)

class FileStorage {
  constructor() {
    this.map = new Map(JSON.parse(readFileSync(stateFile, 'utf8')))
    if (!this.map.has('tinyweb_node_base')) this.map.set('tinyweb_node_base', 'http://localhost:8000')
  }
  getItem(k) {
    return this.map.has(k) ? this.map.get(k) : null
  }
  setItem(k, v) {
    this.map.set(k, String(v))
    writeFileSync(stateFile, JSON.stringify([...this.map]))
  }
  removeItem(k) {
    this.map.delete(k)
    writeFileSync(stateFile, JSON.stringify([...this.map]))
  }
  clear() {
    this.map.clear()
    writeFileSync(stateFile, JSON.stringify([...this.map]))
  }
}
globalThis.localStorage = new FileStorage()

// Minimal XHR backed by fetch, sufficient for api.ts uploadBlob.
class XHRShim {
  constructor() {
    this.upload = {}
    this.headers = {}
    this.status = 0
    this.responseText = ''
  }
  open(method, url) {
    this.method = method
    this.url = url
  }
  setRequestHeader(k, v) {
    this.headers[k] = v
  }
  send(body) {
    const total = body?.byteLength || 0
    this.upload.onprogress?.({ lengthComputable: true, loaded: total, total })
    fetch(this.url, { method: this.method, headers: this.headers, body })
      .then(async (res) => {
        this.status = res.status
        this.responseText = await res.text()
        this.onload?.()
      })
      .catch((e) => {
        this.error = e
        this.onerror?.(e)
      })
  }
}
globalThis.XMLHttpRequest = XHRShim

const entry = new URL('./watch-poster.entry.ts', import.meta.url).pathname
const bundle = await rolldown({ input: entry, platform: 'node', logLevel: 'silent' })
const bundleFile = join(work, 'bundle.mjs')
await bundle.write({ file: bundleFile, format: 'esm' })
const mod = await import(pathToFileURL(bundleFile).href)

const log = (...a) => console.log(...a)
let failures = 0
function expect(cond, label) {
  log(`${cond ? 'PASS' : 'FAIL'} ${label}`)
  if (!cond) failures++
}

// Pure-rule checks, against the page's own helpers.
expect(mod.posterSeekSeconds(600) === 45, 'seek: 600 s video -> 45 s')
expect(mod.posterSeekSeconds(100) === 10, 'seek: 100 s video -> 10 s (10%)')
expect(Math.abs(mod.posterSeekSeconds(6) - 0.6) < 1e-9, 'seek: 6 s video -> 0.6 s (10%)')
const size = mod.posterCanvasSize(1280, 720)
expect(size.width === 640 && size.height === 360, `canvas: 1280x720 -> ${size.width}x${size.height}`)

const meta = mod.getEnrollmentMeta()
expect(!!meta && meta.phase === 'enrolled', `enrolled identity present (${meta?.memberPubkey?.slice(0, 8)}…)`)

// Media bytes through the page's own hashing path.
const mediaBytes = new Uint8Array(readFileSync(mp4Path))
const file = new File([mediaBytes], basename(mp4Path), { type: 'video/mp4' })
const { hash, bytes } = await mod.sha256File(file)
const mediaHex = mod.toHex(hash)
log(`media blob ${mediaHex} (${bytes.length} bytes)`)

// Runtime + poster via ffmpeg, mirroring capturePosterFrame's rule.
const probe = JSON.parse(
  execFileSync('ffprobe', ['-v', 'quiet', '-print_format', 'json', '-show_format', '-show_streams', mp4Path]).toString(),
)
const duration = Number(probe.format.duration)
const vstream = probe.streams.find((s) => s.codec_type === 'video')
const runtime = Math.round(duration)
const seek = mod.posterSeekSeconds(duration)
const expected = mod.posterCanvasSize(vstream.width, vstream.height)
const posterPath = join(work, 'poster.jpg')
execFileSync('ffmpeg', [
  '-v', 'error', '-ss', String(seek), '-i', mp4Path,
  '-frames:v', '1', '-vf', `scale=${expected.width}:-2`, '-q:v', '4', '-y', posterPath,
])
const posterBytes = new Uint8Array(readFileSync(posterPath))
const posterHash = mod.sha256Bytes(posterBytes)
const posterHex = mod.toHex(posterHash)
log(`poster blob ${posterHex} (${posterBytes.length} bytes, seek ${seek}s of ${duration}s)`)

// The add flow's own sequence: announce + upload media, announce +
// upload poster, then create the item carrying the poster blob id.
const itemId = new Uint8Array(16)
crypto.getRandomValues(itemId)
const itemHex = mod.toHex(itemId)
const noop = () => {}
await mod.submitContent(
  await mod.buildLibraryBlobEnvelope({ blobId: hash, size: bytes.length, filename: basename(mp4Path) }),
)
await mod.uploadBlob(mediaHex, bytes, noop)
log('media announced + uploaded')
await mod.submitContent(
  await mod.buildLibraryBlobEnvelope({
    blobId: posterHash,
    size: posterBytes.length,
    filename: `${basename(mp4Path).replace(/\.mp4$/i, '')}-poster.jpg`,
  }),
)
await mod.uploadBlob(posterHex, posterBytes, noop)
log('poster announced + uploaded')
await mod.submitContent(
  await mod.buildWatchItemEnvelope({
    itemId,
    title,
    kind: 'movie',
    showTitle: '',
    season: 0,
    episode: 0,
    runtimeSeconds: runtime,
    mediaBlobId: hash,
    posterBlobId: posterHash,
  }),
)
log(`item created ${itemHex}`)

// Read back through the page's own client functions.
const items = await mod.getWatchItems()
const item = items.find((i) => i.item_id === itemHex)
expect(!!item, 'GET /watch/items contains the new item')
if (item) {
  expect(item.title === title, `title matches (${item.title})`)
  expect(item.media_blob_id === mediaHex, 'media_blob_id matches the uploaded video')
  expect(item.poster_blob_id === posterHex, 'poster_blob_id matches the uploaded poster')
  expect(item.runtime_seconds === runtime, `runtime_seconds ${item.runtime_seconds} == ${runtime}`)
}

function jpegSize(buf) {
  if (buf[0] !== 0xff || buf[1] !== 0xd8) return null
  let off = 2
  while (off + 9 < buf.length) {
    if (buf[off] !== 0xff) return null
    const marker = buf[off + 1]
    const len = (buf[off + 2] << 8) | buf[off + 3]
    if (marker === 0xc0 || marker === 0xc2) {
      return { height: (buf[off + 5] << 8) | buf[off + 6], width: (buf[off + 7] << 8) | buf[off + 8] }
    }
    off += 2 + len
  }
  return null
}

const fetched = await mod.fetchBlobBytes(posterHex)
const dims = jpegSize(fetched)
expect(!!dims, 'fetched poster is a valid JPEG (SOI + SOF found)')
if (dims) {
  expect(dims.width === 640, `poster width ${dims.width} == 640`)
  expect(dims.height === expected.height, `poster height ${dims.height} == ${expected.height}`)
  expect(mod.toHex(mod.sha256Bytes(fetched)) === posterHex, 'fetched poster hashes to its blob id')
}

log('MANIFEST ' + JSON.stringify({
  item_id: itemHex,
  title,
  media_blob_id: mediaHex,
  poster_blob_id: posterHex,
  poster_bytes: posterBytes.length,
  jpeg: dims,
  runtime_seconds: runtime,
  member: meta?.memberPubkey,
}))
log(failures === 0 ? 'PROOF PASS' : `PROOF FAILED (${failures} checks)`)
process.exit(failures === 0 ? 0 : 1)
