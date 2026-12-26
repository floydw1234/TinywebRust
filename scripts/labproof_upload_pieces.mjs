// The browser half of labproof_upload_pieces.py: Chromium on the upload
// page adds a movie too big for one request. Prints "BEGIN <json>" for the
// sign-in code (the Python half answers it as the phone), "PIECE <method
// path?query> <bytes>" for each piece sent, and "PAGE <name>\t<ok|fail>
// <detail>" for each step.
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)
const { chromium } = require('playwright')

const PAGE = process.env.PAGE
const MOVIE = process.env.MOVIE

let failed = false
function step(name, ok, detail = '') {
  if (!ok) failed = true
  console.log(`PAGE ${name}\t${ok ? 'ok' : 'fail'} ${detail}`)
}

const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {})
const context = await browser.newContext({ ignoreHTTPSErrors: true })
const page = await context.newPage()
page.on('request', (r) => {
  if (r.method() === 'POST' && r.url().endsWith('/api/web/signin/begin')) console.log('BEGIN ' + r.postData())
})

// The first "did the phone say yes" check fails, as a dropped connection would.
let statusCut = false
await page.route('**/api/web/signin/status**', (route) => {
  if (!statusCut) {
    statusCut = true
    return route.abort('connectionreset')
  }
  return route.continue()
})
// The second piece of the movie is cut off once, after it reached the box.
let pieceCut = false
await page.route('**/api/blobs/**', async (route) => {
  const req = route.request()
  const url = new URL(req.url())
  const bytes = req.postDataBuffer()?.length ?? 0
  const offset = Number(url.searchParams.get('offset') ?? '-1')
  if (req.method() === 'PUT' && offset > 0 && !pieceCut) {
    pieceCut = true
    // Let the box keep it, but lose the answer.
    await route.fetch()
    console.log(`PIECE PUT ${url.pathname}?${url.search.slice(1)} ${bytes} (answer cut)`)
    return route.abort('connectionreset')
  }
  console.log(`PIECE ${req.method()} ${url.pathname}?${url.search.slice(1)} ${bytes}`)
  return route.continue()
})

try {
  await page.goto(PAGE)
  await page.getByAltText('Sign-in code for your phone').waitFor({ timeout: 15000 })
  step('shows a sign-in code', true)
  try {
    await page.getByRole('button', { name: 'Add to the Living Room' }).waitFor({ timeout: 30000 })
    step('keeps asking after a failed check, and gets in once the phone says yes', statusCut)
  } catch (e) {
    step('keeps asking after a failed check, and gets in once the phone says yes', false, String(e.message).split('\n')[0])
    throw e
  }
  await page.locator('input[type=file]').setInputFiles(MOVIE)
  await page.getByPlaceholder('Title').fill('Big movie')
  await page.getByRole('button', { name: 'Add to the Living Room' }).click()
  const said = page.getByRole('status')
  await page.getByText(/^Added “Big movie”/).waitFor({ timeout: 240000 }).then(
    () => step('adds the big movie', true),
    async (e) => step('adds the big movie', false, `${String(e.message).split('\n')[0]} · page says: ${await said.innerText().catch(() => '')}`),
  )
  await page.locator('li', { hasText: 'Big movie' }).waitFor({ timeout: 10000 }).then(
    () => step('lists it in the Living Room', true),
    (e) => step('lists it in the Living Room', false, String(e.message).split('\n')[0]),
  )
} catch (e) {
  step('ran', false, String(e && e.message ? e.message : e).split('\n')[0])
} finally {
  await browser.close()
}
process.exit(failed ? 1 : 0)
