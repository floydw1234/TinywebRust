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
const MOVIE_NOW = process.env.MOVIE_NOW
const MOVIE_LATER = process.env.MOVIE_LATER
const KID = process.env.KID_NAME || 'Kid'
const PHOTO = process.env.PHOTO

const SHOTS = process.env.SHOTS || ''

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
      .locator('[role=status], [role=alert], .bad, .errline')
      .allInnerTexts()
      .then((t) => t.filter((x) => x.trim()).slice(-4).join(' | '))
      .catch(() => '')
    step(name, false, String(e && e.message ? e.message : e).split('\n')[0].slice(0, 200) + ' · page says: ' + said.slice(0, 400))
  }
}

// CHROMIUM names a browser binary when the Playwright found has no matching download.
const browser = await chromium.launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {})
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } })
const page = await context.newPage()
const consoleErrors = []
page.on('console', (m) => {
  if (m.type() === 'error') consoleErrors.push(`${m.text()} @ ${m.location().url}`)
})
page.on('pageerror', (e) => consoleErrors.push(`page error: ${e.message}`))
const refusals = []
page.on('response', (r) => {
  if (r.status() >= 400) refusals.push(`${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`)
})
// The first sign-in code waits for its pictures before the phone answers it.
let holdFirst = !!SHOTS
const held = []
page.on('request', (r) => {
  if (r.method() === 'POST' && r.url().endsWith('/api/web/signin/begin')) {
    if (holdFirst) held.push(r.postData())
    else console.log('BEGIN ' + r.postData())
  }
})

const WIDTHS = [
  ['1280', 1280, 900],
  ['800', 800, 1000],
  ['390', 390, 844],
]
/** Pictures of what is on screen now, at three widths, light and dark. */
async function shoot(name, widths = WIDTHS) {
  if (!SHOTS) return
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    for (const [w, width, height] of widths) {
      await page.setViewportSize({ width, height })
      await page.waitForTimeout(250)
      await page.screenshot({ path: `${SHOTS}/${name}-${w}-${scheme}.png` })
    }
  }
  await page.emulateMedia({ colorScheme: 'light' })
  await page.setViewportSize({ width: 1280, height: 900 })
}

const menu = () => page.getByRole('button', { name: /^Signed in as / })
async function signOut() {
  await menu().click()
  await page.getByRole('button', { name: 'Sign out' }).click()
  await page.getByAltText('Sign-in code for your phone').waitFor({ timeout: 15000 })
  await page.waitForTimeout(500)
}
async function deleteMovie(title) {
  await page.getByRole('button', { name: `Delete ${title}` }).first().click()
  const ask = page.getByRole('dialog', { name: `Delete “${title}”?` })
  await ask.getByRole('button', { name: 'Delete', exact: true }).click()
  await page.locator('.tile', { hasText: title }).first().waitFor({ state: 'detached', timeout: 15000 })
  // Still gone once the page asks the box again.
  await page.reload()
  await page.getByRole('button', { name: 'Play Web movie' }).first().waitFor({ timeout: 20000 })
  if (await page.locator('.tile', { hasText: title }).count()) throw new Error(`${title} is back after reloading`)
}

const room = (name) => page.getByRole('navigation', { name: 'Rooms' }).getByRole('link', { name })

try {
  await page.goto(PAGE)
  await attempt('shows a sign-in code', () => page.getByAltText('Sign-in code for your phone').waitFor({ timeout: 15000 }))
  await attempt('the page and its font load without a developer key', async () => {
    const ok = await page.evaluate(async () => {
      await document.fonts.ready
      return document.fonts.check('16px "Figtree Variable"')
    })
    if (!ok) throw new Error('Figtree did not load')
  })
  await shoot('signin')
  holdFirst = false
  for (const b of held.splice(0)) console.log('BEGIN ' + b)

  await attempt('opens the house once the phone says yes', () => room('Kitchen').waitFor({ timeout: 20000 }))
  await attempt('says what stays on the phone', async () => {
    await menu().click()
    await page.getByText('Messages, group chats and calls stay on your phone').waitFor({ timeout: 5000 })
    await page.keyboard.press('Escape')
  })

  // Kitchen: an event, an answer to it, an announcement and a chore.
  await attempt('Kitchen: a dialog closes on Escape and gives focus back', async () => {
    const opener = page.getByRole('button', { name: 'New event' }).first()
    await opener.click()
    await page.getByRole('dialog', { name: 'New event' }).waitFor({ timeout: 5000 })
    if (!(await page.locator('.shell[inert]').count())) throw new Error('the room behind stays usable')
    await page.keyboard.press('Escape')
    await page.getByRole('dialog', { name: 'New event' }).waitFor({ state: 'detached', timeout: 5000 })
    if (!(await opener.evaluate((el) => el === document.activeElement))) throw new Error('focus did not come back to the button')
  })
  await attempt('Kitchen: adds an event', async () => {
    await page.getByRole('button', { name: 'New event' }).first().click()
    const dialog = page.getByRole('dialog', { name: 'New event' })
    await dialog.getByPlaceholder('Family hike').fill('Web hike')
    const tomorrow = new Date(Date.now() + 86400000)
    const iso = `${tomorrow.getFullYear()}-${String(tomorrow.getMonth() + 1).padStart(2, '0')}-${String(tomorrow.getDate()).padStart(2, '0')}`
    await dialog.getByLabel('Date', { exact: true }).fill(iso)
    await dialog.getByLabel('Starts', { exact: true }).fill('10:00')
    await dialog.getByLabel('Ends', { exact: true }).fill('11:00')
    if (SHOTS) await shoot('kitchen-new-event', [WIDTHS[0], WIDTHS[2]])
    await dialog.getByRole('button', { name: 'Create event' }).click()
    await page.locator('.ev', { hasText: 'Web hike' }).first().waitFor({ timeout: 10000 })
  })
  await attempt('Kitchen: answers the event', async () => {
    const row = page.locator('.ev', { hasText: 'Web hike' }).first()
    await row.getByRole('button', { name: 'Going', exact: true }).click()
    await row.locator('button[aria-pressed=true]', { hasText: 'Going' }).waitFor({ timeout: 10000 })
    await row.getByText('You going').waitFor({ timeout: 5000 })
  })
  await attempt('Kitchen: posts a house announcement', async () => {
    await page.getByPlaceholder('Tell the whole house').fill('Web dinner')
    await page.getByRole('button', { name: 'Announce', exact: true }).click()
    await page.locator('.notes', { hasText: 'Web dinner' }).waitFor({ timeout: 10000 })
  })
  await attempt('Kitchen: makes a chore for the kid', async () => {
    await page.getByRole('button', { name: 'New chore' }).click()
    const dialog = page.getByRole('dialog', { name: 'New chore' })
    await dialog.getByPlaceholder('Take out the trash').fill('Web chore')
    await dialog.getByRole('button', { name: KID, exact: true }).click()
    await dialog.getByRole('button', { name: 'Create chore' }).click()
    await page.locator('.chore', { hasText: 'Web chore' }).waitFor({ timeout: 10000 })
  })

  // Game Room: set out Connect Four against the kid; no voice lobby here.
  await room('Game Room').click()
  await attempt('Game Room: no voice lobby', async () => {
    await page.getByRole('heading', { name: 'Game Room', level: 1 }).waitFor({ timeout: 10000 })
    if (await page.getByText('Voice lobby').count()) throw new Error('the voice lobby is shown')
  })
  await attempt('Game Room: sets out a game against the kid and moves', async () => {
    await page.getByRole('button', { name: 'New game' }).first().click()
    const dialog = page.getByRole('dialog', { name: 'New game' })
    await dialog.getByRole('button', { name: KID, exact: true }).click()
    await dialog.getByRole('button', { name: 'Start game' }).click()
    await page.getByRole('heading', { name: 'Connect Four', level: 1 }).waitFor({ timeout: 10000 })
    await page.getByRole('status').filter({ hasText: 'Your turn' }).waitFor({ timeout: 10000 })
    // Keyboard: the columns are buttons, the arrows move between them.
    await page.getByRole('button', { name: /^Column 1,/ }).focus()
    await page.keyboard.press('ArrowRight')
    await page.keyboard.press('ArrowRight')
    await page.keyboard.press('ArrowRight')
    await page.keyboard.press('Enter')
    await page.getByRole('status').filter({ hasText: `${KID}’s turn` }).waitFor({ timeout: 10000 })
    if (!(await page.getByRole('button', { name: /^Column 4, 1 disc/ }).count())) throw new Error('the disc is not in column 4')
  })
  await shoot('game-four')
  await attempt('Game Room: lists the game', async () => {
    await page.getByRole('button', { name: 'Back to the Game Room' }).click()
    await page.locator('.tables li', { hasText: 'Connect Four' }).waitFor({ timeout: 10000 })
  })
  await shoot('gameroom')

  // Living Room: add a movie, signed by the browser, and play it.
  await room('Living Room').click()
  await attempt('Living Room: adds a movie', async () => {
    await page.getByRole('button', { name: 'Add a video' }).first().click()
    const dialog = page.getByRole('dialog', { name: 'Add a video' })
    await dialog.locator('input[type=file][accept="video/mp4,.mp4"]').setInputFiles(MOVIE)
    await dialog.getByLabel('Title', { exact: true }).fill('Web movie')
    await dialog.getByRole('button', { name: 'Add to the library' }).click()
    await page.getByText('Added “Web movie”').waitFor({ timeout: 30000 })
    await page.locator('.tile', { hasText: 'Web movie' }).first().waitFor({ timeout: 10000 })
  })
  await attempt('Living Room: plays it and closes on Escape', async () => {
    await page.getByRole('button', { name: 'Play Web movie' }).first().click()
    const player = page.getByRole('dialog', { name: 'Watching Web movie' })
    await player.waitFor({ timeout: 10000 })
    await page.waitForFunction(() => {
      const v = document.querySelector('.player video')
      return v && v.readyState >= 1 && v.duration > 0
    }, null, { timeout: 15000 })
    await player.focus()
    await page.keyboard.press('Space')
    await page.waitForTimeout(300)
    if (SHOTS) await shoot('player', [WIDTHS[0], WIDTHS[2]])
    await page.keyboard.press('Escape')
    await player.waitFor({ state: 'detached', timeout: 5000 })
  })
  // Deleting: one movie in this sign-in, another after signing in again
  // with a new browser key (another device of the same parent).
  const addMovie = async (file, title) => {
    await page.getByRole('button', { name: 'Add a video' }).first().click()
    const dialog = page.getByRole('dialog', { name: 'Add a video' })
    await dialog.locator('input[type=file][accept="video/mp4,.mp4"]').setInputFiles(file)
    await dialog.getByLabel('Title', { exact: true }).fill(title)
    await dialog.getByRole('button', { name: 'Add to the library' }).click()
    await page.getByText(`Added “${title}”`).waitFor({ timeout: 30000 })
    await page.locator('.tile', { hasText: title }).first().waitFor({ timeout: 10000 })
  }
  await attempt('Living Room: adds two movies to delete', async () => {
    await addMovie(MOVIE_NOW, 'Delete me now')
    await addMovie(MOVIE_LATER, 'Delete me later')
  })
  await attempt('Living Room: deletes a movie from this computer', async () => {
    await deleteMovie('Delete me now')
  })
  await attempt('Living Room: turns the TV on', async () => {
    await page.getByRole('button', { name: 'Turn TV on' }).click()
    await page.getByText('Living Room TV · Playing').waitFor({ timeout: 10000 })
  })
  await shoot('livingroom')

  // Photos: post a photo with a caption and comment on it.
  await room('Photos').click()
  await attempt('Photos: posts a photo', async () => {
    await page.getByRole('button', { name: 'Post a photo' }).first().click()
    const dialog = page.getByRole('dialog', { name: 'Post a photo' })
    await dialog.locator('input[type=file][accept="image/*"]').setInputFiles(PHOTO)
    await dialog.getByLabel('Caption', { exact: true }).fill('Web photo')
    await dialog.getByRole('button', { name: 'Post photo' }).click()
    await dialog.waitFor({ state: 'detached', timeout: 30000 })
    await page.locator('.gallery li', { hasText: 'Web photo' }).waitFor({ timeout: 10000 })
    // The picture itself loads, signed with the browser's key.
    await page.locator('.gallery img.pic').first().waitFor({ timeout: 10000 })
  })
  await shoot('photos')
  await attempt('Photos: comments on it', async () => {
    await page.locator('.gallery li', { hasText: 'Web photo' }).getByRole('button').click()
    const dialog = page.getByRole('dialog', { name: 'Web photo' })
    await dialog.getByPlaceholder('Add a comment').fill('Web comment')
    await dialog.getByRole('button', { name: 'Send' }).click()
    await dialog.locator('.talk li', { hasText: 'Web comment' }).waitFor({ timeout: 10000 })
    if (SHOTS) await shoot('photo-open', [WIDTHS[0], WIDTHS[2]])
    await page.keyboard.press('Escape')
  })
  await attempt('Photos: the photo wall opens and closes', async () => {
    await page.getByRole('button', { name: 'Photo Wall' }).click()
    await page.getByRole('dialog', { name: 'Photo Wall' }).waitFor({ timeout: 5000 })
    await page.keyboard.press('Escape')
    await page.getByRole('dialog', { name: 'Photo Wall' }).waitFor({ state: 'detached', timeout: 5000 })
  })

  await room('Kitchen').click()
  await page.locator('.chore', { hasText: 'Web chore' }).waitFor({ timeout: 10000 }).catch(() => {})
  await shoot('kitchen')

  // Sign out: the code comes back, for a new key.
  await attempt('signs out and shows a new code', signOut)
  // Let in for uploads only (the phone's choice): the upload form, and how to get the rest.
  await attempt('an uploads-only sign-in keeps to the upload form', async () => {
    await page.getByText('This computer can only add movies and shows.').waitFor({ timeout: 20000 })
    await page.getByRole('button', { name: 'Add to the Living Room' }).waitFor({ timeout: 5000 })
    if (await page.getByRole('link', { name: 'Kitchen' }).count()) throw new Error('the house is shown')
    await shoot('uploads')
    await page.getByRole('button', { name: 'Sign in for the whole house' }).click()
    await page.getByAltText('Sign-in code for your phone').waitFor({ timeout: 15000 })
  })

  // The kid's phone lets it in: their chore, no parent controls.
  await attempt('the kid sees their chore and no parent controls', async () => {
    await room('Kitchen').click({ timeout: 20000 })
    const chore = page.locator('.chore', { hasText: 'Web chore' })
    await chore.waitFor({ timeout: 10000 })
    if (await page.getByRole('button', { name: 'New chore' }).count()) throw new Error('a child is offered New chore')
    if (await page.getByPlaceholder('Tell the whole house').count()) throw new Error('a child is offered announcements')
    await shoot('kitchen-kid')
    await room('Living Room').click()
    await page.getByRole('button', { name: 'Play Web movie' }).first().waitFor({ timeout: 10000 })
    if (await page.getByRole('button', { name: 'Delete Web movie' }).count()) throw new Error('a child is offered Delete on the parent’s movie')
    await room('Kitchen').click()
    await chore.getByRole('button', { name: 'Mark done' }).click()
    await chore.getByText('Waiting to be confirmed').waitFor({ timeout: 10000 })
  })
  await attempt('the kid takes their turn', async () => {
    await room('Game Room').click()
    await page.locator('.tables li', { hasText: 'Your turn' }).getByRole('button').click()
    await page.getByRole('button', { name: /^Column 4, 1 disc/ }).click()
    await page.getByRole('status').filter({ hasText: `${process.env.PARENT_NAME || 'Parent'}’s turn` }).waitFor({ timeout: 10000 })
  })
  await attempt('the kid signs out', signOut)

  // The parent again: confirm the chore.
  await attempt('the parent confirms the chore', async () => {
    await room('Kitchen').click({ timeout: 20000 })
    const chore = page.locator('.chore', { hasText: 'Web chore' })
    await chore.getByRole('button', { name: 'Confirm' }).click()
    await chore.getByText('Done').waitFor({ timeout: 10000 })
  })
  await attempt('the parent deletes a movie added from the earlier sign-in', async () => {
    await room('Living Room').click()
    await deleteMovie('Delete me later')
  })
  await attempt('the parent signs out', signOut)
} finally {
  if (refusals.length) console.log(`refused (${refusals.length}):\n  ` + refusals.join('\n  '))
  if (consoleErrors.length) console.log(`console errors (${consoleErrors.length}):\n  ` + [...new Set(consoleErrors)].slice(0, 20).join('\n  '))
  await browser.close()
}
process.exit(failed ? 1 : 0)
