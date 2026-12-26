// The browser half of labproof_web_household.py: Chromium on the family's
// page, signed in by the parent's phone, using each room. Prints
// "BEGIN <json>" for each sign-in code the page registers (the Python half
// answers the first as the phone) and "PAGE <name>\t<ok|fail> <detail>" for
// each step.
import { createRequire } from 'node:module'

const require = createRequire(import.meta.url)
const { chromium } = require('playwright')

const PAGE = process.env.PAGE
const MOVIE = process.env.MOVIE
const KID = process.env.KID_NAME || 'Kid'
const PHOTO = process.env.PHOTO

let failed = false
function step(name, ok, detail = '') {
  if (!ok) failed = true
  console.log(`PAGE ${name}\t${ok ? 'ok' : 'fail'} ${detail}`)
}

async function attempt(name, run) {
  try {
    await run()
    step(name, true)
  } catch (e) {
    // What the page itself says, to see why.
    const said = await page
      .locator('.status-line, [role=status], [role=alert]')
      .allInnerTexts()
      .then((t) => t.filter((x) => x.trim()).slice(-4).join(' | '))
      .catch(() => '')
    step(name, false, String(e && e.message ? e.message : e).split('\n')[0].slice(0, 200) + ' · page says: ' + said.slice(0, 400))
  }
}

// CHROMIUM names a browser binary when the Playwright found has no matching download.
const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {})
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 1600 } })
const page = await context.newPage()
const consoleErrors = []
page.on('console', (m) => {
  if (m.type() === 'error') consoleErrors.push(m.text())
})
page.on('request', (r) => {
  if (r.method() === 'POST' && r.url().endsWith('/api/web/signin/begin')) {
    console.log('BEGIN ' + r.postData())
  }
})

try {
  await page.goto(PAGE)
  await attempt('shows a sign-in code', () => page.getByAltText('Sign-in code for your phone').waitFor({ timeout: 15000 }))
  await attempt('opens the house once the phone says yes', () =>
    page.getByRole('button', { name: 'Kitchen' }).waitFor({ timeout: 20000 }),
  )
  await attempt('says what stays on the phone', () =>
    page.getByText('Messages, group chats and calls stay on your phone').waitFor({ timeout: 5000 }),
  )

  // Kitchen: an event, an answer to it, an announcement and a chore.
  await attempt('Kitchen: adds an event', async () => {
    const card = page.locator('.card', { has: page.getByRole('heading', { name: /New event/ }) })
    await page.getByPlaceholder('Family hike').fill('Web hike')
    const tomorrow = new Date(Date.now() + 86400000).toISOString().slice(0, 10)
    await card.locator('input[type=datetime-local]').first().fill(`${tomorrow}T10:00`)
    await card.locator('input[type=datetime-local]').nth(1).fill(`${tomorrow}T11:00`)
    await page.getByRole('button', { name: 'Create event' }).click()
    try {
      await page.locator('.msg', { hasText: 'Web hike' }).first().waitFor({ timeout: 10000 })
    } catch (e) {
      throw new Error('not listed; the form says: ' + (await card.innerText()).split('\n').slice(-3).join(' | '))
    }
  })
  await attempt('Kitchen: answers the event', async () => {
    const row = page.locator('.msg', { hasText: 'Web hike' }).first()
    await row.getByRole('button', { name: 'Yes', exact: true }).first().click()
    const said = page.getByText(/^RSVP (yes|failed)/).first()
    await said.waitFor({ timeout: 10000 })
    const text = await said.innerText()
    if (!text.startsWith('RSVP yes')) throw new Error(text)
  })
  await attempt('Kitchen: posts a house announcement', async () => {
    await page.getByPlaceholder('Dinner at six…').fill('Web dinner')
    await page.getByRole('button', { name: 'Post', exact: true }).click()
    await page.getByText('Web dinner').first().waitFor({ timeout: 10000 })
  })
  await attempt('Kitchen: makes a chore for the kid', async () => {
    await page.getByPlaceholder('Take out the trash').fill('Web chore')
    const select = page.locator('select', { has: page.locator('option', { hasText: '— select member —' }) })
    const kidValue = await select.locator('option', { hasText: KID }).first().getAttribute('value')
    await select.selectOption(kidValue)
    await page.getByRole('button', { name: 'Create chore' }).click()
    await page.getByText('Web chore').first().waitFor({ timeout: 10000 })
  })

  // Game Room: set out Connect Four against the kid; no voice lobby here.
  await page.getByRole('button', { name: 'Game Room' }).click()
  await attempt('Game Room: no voice lobby', async () => {
    await page.getByText('Games — Connect Four').waitFor({ timeout: 10000 })
    if (await page.getByText('Voice lobby').count()) throw new Error('the voice lobby is shown')
  })
  await attempt('Game Room: sets out a game against the kid', async () => {
    const opponent = page.locator('select', { has: page.locator('option', { hasText: '(first other member)' }) })
    await opponent.locator('option', { hasText: KID }).first().waitFor({ state: 'attached', timeout: 10000 })
    await opponent.selectOption(await opponent.locator('option', { hasText: KID }).first().getAttribute('value'))
    await page.getByRole('button', { name: 'Create Connect Four game' }).click()
    await page.getByText('Your games (1)').waitFor({ timeout: 10000 })
  })

  // Living Room: add a movie, signed by the browser.
  await page.getByRole('button', { name: 'Living Room' }).click()
  await attempt('Living Room: adds a movie', async () => {
    await page.getByRole('heading', { name: 'Add to library' }).waitFor({ timeout: 10000 })
    await page.locator('input[type=file][accept=".mp4,video/mp4"]').setInputFiles(MOVIE)
    const card = page.locator('.card', { has: page.getByRole('heading', { name: 'Add to library' }) })
    await card.locator('input[type=text]').first().fill('Web movie')
    await page.getByRole('button', { name: 'Add item' }).click()
    await page.getByText('Added “Web movie”').waitFor({ timeout: 30000 })
    const library = page.locator('.card', { has: page.getByRole('heading', { name: 'Library' }) })
    await library.getByText('Web movie').first().waitFor({ timeout: 10000 })
  })

  // Photos: post a photo with a caption and comment on it.
  await page.getByRole('button', { name: 'Photos' }).click()
  await attempt('Photos: posts a photo', async () => {
    await page.getByRole('heading', { name: 'Post a photo' }).waitFor({ timeout: 10000 })
    await page.locator('input[type=file][accept="image/*"]').setInputFiles(PHOTO)
    await page.getByPlaceholder('Add a caption…').fill('Web photo')
    await page.getByRole('button', { name: 'Post photo' }).click()
    await page.getByText('posted — refreshing the wall').waitFor({ timeout: 30000 })
    await page.getByText(': Web photo').first().waitFor({ timeout: 10000 })
    // The picture itself loads, signed with the browser's key.
    await page.locator('img.watch-poster').first().waitFor({ timeout: 10000 })
  })
  await attempt('Photos: comments on it', async () => {
    await page.getByPlaceholder('Say something…').first().fill('Web comment')
    await page.getByRole('button', { name: 'Comment', exact: true }).first().click()
    await page.locator('.msg', { hasText: 'Web comment' }).first().waitFor({ timeout: 10000 })
  })

  // Sign out: the code comes back, for a new key.
  await attempt('signs out and shows a new code', async () => {
    await page.getByRole('button', { name: 'Sign out' }).click()
    await page.getByAltText('Sign-in code for your phone').waitFor({ timeout: 15000 })
    await page.waitForTimeout(1000)
  })
  // Let in for uploads only (the phone's choice): the upload form, and how to get the rest.
  await attempt('an uploads-only sign-in keeps to the upload form', async () => {
    await page.getByText('This computer can only add movies and shows.').waitFor({ timeout: 20000 })
    await page.getByRole('button', { name: 'Add to the Living Room' }).waitFor({ timeout: 5000 })
    if (await page.getByRole('button', { name: 'Kitchen' }).count()) throw new Error('the house is shown')
    await page.getByRole('button', { name: 'Sign in for the whole house' }).click()
    await page.getByAltText('Sign-in code for your phone').waitFor({ timeout: 15000 })
  })
  await page.screenshot({ path: `${process.env.MOVIE}.png` }).catch(() => {})
} finally {
  if (consoleErrors.length) console.log(`console errors (${consoleErrors.length}):\n  ` + [...new Set(consoleErrors)].slice(0, 20).join('\n  '))
  await browser.close()
}
process.exit(failed ? 1 : 0)
