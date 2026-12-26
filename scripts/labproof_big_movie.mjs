// The browser half of labproof_big_movie.py: Chromium adds a movie of more
// than 2 GB on the upload page, then plays it from the box and seeks near
// its end. Prints "BEGIN <json>" for the sign-in code, "PUT <path?query>"
// for each upload request, "RANGE <range>" for each range the player asks
// for, "TOKEN?" when it needs a playback token (read back on stdin), and
// "PAGE <name>\t<ok|fail> <detail>" for each step.
import { createRequire } from 'node:module'
import { createInterface } from 'node:readline'

const require = createRequire(import.meta.url)
const { chromium } = require('playwright')

const PAGE = process.env.PAGE
const MOVIE = process.env.MOVIE
const DURATION = Number(process.env.DURATION)
const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]()

let failed = false
function step(name, ok, detail = '') {
  if (!ok) failed = true
  console.log(`PAGE ${name}\t${ok ? 'ok' : 'fail'} ${detail}`)
}

const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {})
const context = await browser.newContext({ ignoreHTTPSErrors: true })
const page = await context.newPage()
const pageErrors = []
page.on('pageerror', (e) => pageErrors.push(String(e)))
page.on('console', (m) => { if (m.type() === 'error') pageErrors.push(m.text()) })
context.on('request', (r) => {
  const url = new URL(r.url())
  if (r.method() === 'POST' && url.pathname.endsWith('/api/web/signin/begin')) console.log('BEGIN ' + r.postData())
  if (r.method() === 'PUT' && url.pathname.includes('/blobs/')) console.log(`PUT ${url.pathname}?${url.search.slice(1)}`)
  if (r.method() === 'GET' && url.pathname.includes('/blobs/') && url.searchParams.has('stream_token')) {
    console.log(`RANGE ${r.headers()['range'] ?? '(none)'}`)
  }
})

try {
  await page.goto(PAGE)
  await page.getByAltText('Sign-in code for your phone').waitFor({ timeout: 15000 })
  await page.getByRole('button', { name: 'Add to the Living Room' }).waitFor({ timeout: 30000 })
  step('signs in with the phone', true)
  await page.locator('input[type=file]').setInputFiles(MOVIE)
  await page.getByPlaceholder('Title').fill('Excalibur')
  const began = Date.now()
  await page.getByRole('button', { name: 'Add to the Living Room' }).click()
  const said = page.getByRole('status')
  let last = ''
  const watch = setInterval(async () => {
    const now = await said.innerText().catch(() => '')
    if (now && now !== last) {
      last = now
      console.log(`    page says: ${now.replace(/\s+/g, ' ').slice(0, 120)}`)
    }
  }, 5000)
  await page.getByText(/^Added “Excalibur”/).waitFor({ timeout: 20 * 60 * 1000 }).then(
    () => step('adds the 2.3 GB movie', true),
    async (e) => step('adds the 2.3 GB movie', false, `${String(e.message).split('\n')[0]} · page says: ${await said.innerText().catch(() => '')}`),
  )
  clearInterval(watch)
  console.log(`    added in ${Math.round((Date.now() - began) / 1000)} s`)
  const notReadable = pageErrors.filter((e) => /NotReadable|could not be read/.test(e))
  step('no file-reading error on the page', notReadable.length === 0, notReadable.join(' | '))

  // Play it from the box and seek near the end (more than 2 GiB in).
  console.log('TOKEN?')
  const { value } = await lines.next()
  const { status, token, blob } = JSON.parse(value)
  step('the phone gets a playback token', status === 200 && !!token, `${status}`)
  const src = `${new URL(PAGE).origin}/blobs/${blob}?stream_token=${encodeURIComponent(token)}`
  const played = await page.evaluate(async ({ src, duration }) => {
    const v = document.createElement('video')
    v.muted = true
    v.preload = 'metadata'
    document.body.appendChild(v)
    const once = (ev, ms) => new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error(`no ${ev} in ${ms} ms (error ${v.error?.code ?? '-'})`)), ms)
      v.addEventListener(ev, () => { clearTimeout(t); res() }, { once: true })
    })
    v.src = src
    await once('loadedmetadata', 30000)
    const target = v.duration * 0.97
    v.currentTime = target
    await once('seeked', 30000)
    await v.play()
    const from = v.currentTime
    await new Promise((r) => setTimeout(r, 2500))
    return { duration: v.duration, target, from, now: v.currentTime, width: v.videoWidth, ready: v.readyState, error: v.error?.code ?? null, expected: duration }
  }, { src, duration: DURATION }).catch((e) => ({ error: String(e.message || e) }))
  step('plays the movie and seeks to near its end',
    !played.error && played.width > 0 && played.now > played.from && Math.abs(played.duration - DURATION) < 2 && played.target > DURATION * 0.9,
    JSON.stringify(played))
  console.log(`    player: ${JSON.stringify(played)}`)
} catch (e) {
  step('ran', false, String(e && e.message ? e.message : e).split('\n')[0])
} finally {
  await browser.close()
}
process.exit(failed ? 1 : 0)
