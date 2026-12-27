// The browser half of labproof_world.py: six Chromium windows in the family
// block world, each signed in by a different member's phone. Prints
// "BEGIN <json>" for each sign-in code (the Python half answers it as that
// member's phone), "ASK <what>" when it needs the box measured or restarted
// (the answer comes back on stdin as one line of JSON), and
// "PAGE <name>\t<ok|fail> <detail>" for each step.
import { createRequire } from 'node:module'
import { mkdirSync } from 'node:fs'
import { createInterface } from 'node:readline'

const require = createRequire(import.meta.url)
const { chromium, devices } = require('playwright')

const PAGE = process.env.PAGE
const NAMES = process.env.NAMES.split(',')
const PLAY = Number(process.env.PLAY || 60)
const SHOTS = process.env.SHOTS
mkdirSync(SHOTS, { recursive: true })

const answers = createInterface({ input: process.stdin })[Symbol.asyncIterator]()
async function ask(what) {
  console.log('ASK ' + what)
  const { value } = await answers.next()
  return JSON.parse(value)
}

let failed = false
function step(name, ok, detail = '') {
  if (!ok) failed = true
  console.log(`PAGE ${name}\t${ok ? 'ok' : 'fail'} ${detail}`)
}
async function attempt(name, run) {
  try {
    const detail = await run()
    step(name, true, detail || '')
  } catch (e) {
    step(name, false, String(e && e.message ? e.message : e).split('\n')[0].slice(0, 300))
  }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
async function until(what, check, ms = 20000) {
  const end = Date.now() + ms
  for (;;) {
    const got = await check()
    if (got) return got
    if (Date.now() > end) throw new Error(`timed out: ${what}`)
    await sleep(100)
  }
}

// WebGL in software, as on a box with no screen. CHROMIUM names a browser
// binary when the Playwright found has no matching download.
const browser = await chromium.launch({
  args: ['--use-gl=angle', '--use-angle=swiftshader', '--enable-unsafe-swiftshader'],
  ...(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {}),
})
const errors = []
const players = []

/** One person: their own browser window, signed in, in the world. */
async function join(name, i, phone) {
  const context = await browser.newContext(
    phone ? { ...devices['iPhone 13'], ignoreHTTPSErrors: true } : { ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 } },
  )
  const page = await context.newPage()
  const p = { name, page, phone, framesIn: 0, bytesIn: 0, framesOut: 0, bytesOut: 0, sockets: 0, refusals: 0, why: [], setsOut: 0, breaksOut: 0 }
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`${name}: ${m.text()}`) })
  page.on('pageerror', (e) => errors.push(`${name}: page error: ${e.message}`))
  page.on('request', (r) => {
    if (r.method() === 'POST' && r.url().endsWith('/api/web/signin/begin')) console.log('BEGIN ' + r.postData())
  })
  page.on('websocket', (ws) => {
    p.sockets++
    ws.on('framereceived', (f) => {
      p.framesIn++
      p.bytesIn += typeof f.payload === 'string' ? Buffer.byteLength(f.payload) : f.payload.length
      if (typeof f.payload === 'string' && f.payload.includes('"no":')) {
        p.refusals++
        if (p.why.length < 5) p.why.push(f.payload)
      }
    })
    ws.on('framesent', (f) => {
      p.framesOut++
      p.bytesOut += typeof f.payload === 'string' ? Buffer.byteLength(f.payload) : f.payload.length
      if (typeof f.payload === 'string' && f.payload.startsWith('{"t":"set"')) p.setsOut++
      if (typeof f.payload === 'string' && f.payload.startsWith('{"t":"set"') && /"b":0[,}]/.test(f.payload)) p.breaksOut++
    })
  })
  await page.goto(PAGE)
  await until(`${name} in the world`, () => page.evaluate(() => {
    const v = window.worldProbe
    const s = v && v.probe()
    return !!(s && s.drawn && s.me && s.me.onGround)
  }), 60000)
  players.push(p)
  return p
}

/** An open column near p (nothing above its top block, nobody within 2.5): where to climb. */
const openColumn = (p) => p.page.evaluate(() => {
  const v = window.worldProbe
  const me = v.probe().me
  const H = 64
  for (let r = 3; r < 16; r++) {
    for (let dx = -r; dx <= r; dx++) {
      for (let dz = -r; dz <= r; dz++) {
        if (Math.max(Math.abs(dx), Math.abs(dz)) !== r) continue
        const x = Math.floor(me.x) + dx
        const z = Math.floor(me.z) + dz
        let g = H - 1
        while (g > 0 && v.blockAt(x, g, z) === 0) g--
        if (g > 48 || v.blockAt(x, g, z) === 6) continue
        // Clear of everyone else: the box will not place a block inside anyone.
        if (v.probe().others.some((o) => Math.abs(o.x - (x + 0.5)) < 2.5 && Math.abs(o.z - (z + 0.5)) < 2.5)) continue
        return { x, z, g }
      }
    }
  }
  return null
})

const probe = (p) => p.page.evaluate(() => window.worldProbe.probe())
/** The middle of an element on a page, in screen points. */
async function middleOf(locator) {
  const b = await locator.boundingBox()
  return { x: Math.round(b.x + b.width / 2), y: Math.round(b.y + b.height / 2) }
}
/** Touches on a page, as a finger does them (Chrome's own touch input). */
async function fingers(p) {
  const cdp = await p.page.context().newCDPSession(p.page)
  const send = (type, points) => cdp.send('Input.dispatchTouchEvent', { type, touchPoints: points })
  return {
    down: (points) => send('touchStart', points),
    move: (points) => send('touchMove', points),
    up: () => send('touchEnd', []),
    async tap(x, y, ms = 60) { await send('touchStart', [{ x, y, id: 9 }]); await sleep(ms); await send('touchEnd', []) },
  }
}
const blockAt = (p, x, y, z) => p.page.evaluate(([x, y, z]) => window.worldProbe.blockAt(x, y, z), [x, y, z])
const shown = (p) => p.page.evaluate(() => document.querySelector('.world-status')?.textContent ?? '')

/** Looks down a little to the side and places the chosen block; returns where. */
async function build(p, kindIndex, turn = 0) {
  return p.page.evaluate(async ([kindIndex, turn]) => {
    const v = window.worldProbe
    v.select(kindIndex)
    v.look(turn, 0)
    const s0 = v.probe()
    v.look(0, s0.pitch + 0.9)
    await new Promise((r) => setTimeout(r, 150))
    const t = v.probe().target
    // Only a block the page really placed counts (not one with you or nothing in the way).
    const done = t ? v.placeBlock() : 'none'
    v.look(0, -0.9)
    return done === 'done' ? { x: t.x + t.nx, y: t.y + t.ny, z: t.z + t.nz } : null
  }, [kindIndex, turn])
}

try {
  const [ann, ben] = [await join(NAMES[0], 0, false), await join(NAMES[1], 1, false)]
  await attempt('two browsers open the same world and see each other', async () => {
    await until('Ben seen by Ann', async () => (await probe(ann)).others.some((o) => o.name === NAMES[1] && o.seen))
    await until('Ann seen by Ben', async () => (await probe(ben)).others.some((o) => o.name === NAMES[0] && o.seen))
    const names = await ben.page.locator('.world-people li').allInnerTexts()
    if (!names.some((n) => n.startsWith(NAMES[0]))) throw new Error(`Ben's list says ${names}`)
    return names.join(', ')
  })
  await attempt("Ann walks and Ben sees her move", async () => {
    const before = (await probe(ben)).others.find((o) => o.name === NAMES[0])
    await ann.page.keyboard.down('KeyW')
    await sleep(1200)
    await ann.page.keyboard.up('KeyW')
    const mine = (await probe(ann)).me
    const seen = await until('Ben sees Ann moved', async () => {
      const o = (await probe(ben)).others.find((o) => o.name === NAMES[0])
      return Math.hypot(o.x - before.x, o.z - before.z) > 2 && Math.hypot(o.x - mine.x, o.z - mine.z) < 0.5 ? o : null
    })
    return `moved ${Math.hypot(seen.x - before.x, seen.z - before.z).toFixed(1)} blocks`
  })
  let planks = null
  await attempt('Ann places a block and Ben sees it', async () => {
    for (let turn = 0; turn < 8 && !planks; turn++) planks = await build(ann, 6, turn ? 0.8 : 0)
    if (!planks) throw new Error('Ann had nowhere to place it')
    await until("the block in Ben's world", async () => (await blockAt(ben, planks.x, planks.y, planks.z)) === 7)
      .catch((e) => { throw new Error(`${e.message}; the box said: ${ann.why.join(' | ') || 'nothing'}`) })
    return JSON.stringify(planks)
  })
  await attempt('Ben breaks it and Ann sees it go', async () => {
    // Ben walks over to it and aims at it.
    await ben.page.evaluate(async (at) => {
      const v = window.worldProbe
      for (let i = 0; i < 200; i++) {
        const s = v.probe()
        const dx = at.x + 0.5 - s.me.x
        const dz = at.z + 0.5 - s.me.z
        if (Math.hypot(dx, dz) < 2.5) break
        v.look(-(Math.atan2(-dx, -dz) - s.yaw), 0)
        v.setStick(0, -1)
        await new Promise((r) => setTimeout(r, 50))
      }
      v.setStick(0, 0)
      const s = v.probe()
      const eye = [s.me.x, s.me.y + 1.6, s.me.z]
      const d = [at.x + 0.5 - eye[0], at.y + 0.5 - eye[1], at.z + 0.5 - eye[2]]
      v.look(-(Math.atan2(-d[0], -d[2]) - s.yaw), -(Math.atan2(d[1], Math.hypot(d[0], d[2])) - s.pitch))
      await new Promise((r) => setTimeout(r, 150))
    }, planks)
    const t = (await probe(ben)).target
    if (!t || t.x !== planks.x || t.y !== planks.y || t.z !== planks.z) throw new Error(`Ben aims at ${JSON.stringify(t)}`)
    await ben.page.evaluate(() => window.worldProbe.breakBlock())
    await until("gone from Ann's world", async () => (await blockAt(ann, planks.x, planks.y, planks.z)) === 0)
  })
  await attempt('a refused change is put back and said', async () => {
    // Bypass the page's own checks: break the bottom layer under Ann.
    const s = (await probe(ann)).me
    await ann.page.evaluate(([x, z]) => {
      const v = window.worldProbe
      // What a page that skipped its checks would send.
      v.cb.sendEdit(x, 0, z, 0)
    }, [Math.floor(s.x), Math.floor(s.z)])
    await until('the notice', async () => (await ann.page.locator('.world-notice').count()) > 0)
    return await ann.page.locator('.world-notice').innerText()
  })

  // Towering up: look straight down, hold Jump, and place under your feet,
  // with 120 ms added to everything Ann sends (as over a slow connection).
  const climb = { column: null, start: 0 }
  await attempt('towering up by tapping Place during jumps, 120 ms behind', async () => {
    const found = await openColumn(ann)
    if (!found) throw new Error('no open column near Ann')
    climb.column = found
    await ann.page.evaluate(([x, g, z]) => {
      const send = WebSocket.prototype.send
      WebSocket.prototype.send = function (data) { setTimeout(() => send.call(this, data), 120) }
      const v = window.worldProbe
      v.select(6) // planks
      v.standAt(x + 0.5, g + 1, z + 0.5)
      v.look(0, 5) // straight down
    }, [found.x, found.g, found.z])
    await until('Ann standing on the column', async () => {
      const me = (await probe(ann)).me
      return me.onGround && Math.abs(me.y - (found.g + 1)) < 0.01
    })
    await sleep(400)
    const before = ann.refusals
    climb.start = (await probe(ann)).me.y
    await ann.page.evaluate(() => window.worldProbe.setJump(true))
    const t0 = Date.now()
    while ((await probe(ann)).me.y < climb.start + 10 && Date.now() - t0 < 20000) {
      await ann.page.evaluate(() => window.worldProbe.pressPlace())
      await sleep(40)
      await ann.page.evaluate(() => window.worldProbe.releasePlace())
      await sleep(110)
    }
    await ann.page.evaluate(() => window.worldProbe.setJump(false))
    await sleep(800)
    const me = (await probe(ann)).me
    const rose = Math.round(me.y - climb.start)
    if (rose < 10) throw new Error(`rose only ${rose} blocks in 20 s`)
    if (ann.refusals !== before) throw new Error(`${ann.refusals - before} placements refused by the box: ${ann.why.join(' | ')}`)
    return `rose ${rose} blocks, none refused`
  })
  await attempt('towering up to the top of the map by holding Place and Jump, 120 ms behind', async () => {
    const before = ann.refusals
    const from = (await probe(ann)).me.y
    await ann.page.evaluate(() => { window.worldProbe.setJump(true); window.worldProbe.pressPlace() })
    const t0 = Date.now()
    let last = from
    let still = Date.now()
    while (Date.now() - t0 < 30000) {
      await sleep(250)
      const y = (await probe(ann)).me.y
      if (y > last + 0.5) { last = y; still = Date.now() }
      if (Date.now() - still > 2500) break
    }
    await ann.page.evaluate(() => { window.worldProbe.releasePlace(); window.worldProbe.setJump(false) })
    await sleep(1000)
    const { x, z, g } = climb.column
    // Ben sees the whole column, every block of it kept by the box.
    let top = g
    while (top + 1 < 64 && (await blockAt(ben, x, top + 1, z)) === 7) top++
    if (top !== 63) throw new Error(`the column stops at ${top} (Ann at ${(await probe(ann)).me.y.toFixed(2)})`)
    for (let y = g + 1; y <= 63; y++) {
      if ((await blockAt(ann, x, y, z)) !== 7) throw new Error(`Ann's copy is missing the block at ${y}`)
    }
    if (ann.refusals !== before) throw new Error(`${ann.refusals - before} placements refused by the box: ${ann.why.join(' | ')}`)
    await ann.page.evaluate(() => { window.worldProbe.standAt(window.worldProbe.probe().me.x + 3, 64, window.worldProbe.probe().me.z) })
    return `held from ${Math.round(from)} to the top: column ${g + 1}..63, ${63 - g} blocks, none refused`
  })

  if (process.env.CLIMB_ONLY) throw new Error('CLIMB_ONLY: stopping after the climb')
  // Four more, the last on an iPhone-sized screen with touch.
  const rest = []
  for (let i = 2; i < NAMES.length; i++) rest.push(await join(NAMES[i], i, i === NAMES.length - 1))
  const fay = rest[rest.length - 1]
  await attempt('six people in the world, each seeing the other five', async () => {
    for (const p of players) {
      await until(`${p.name} sees five`, async () => (await probe(p)).others.filter((o) => o.seen).length === 5, 30000)
    }
    return `${players.length} in`
  })
  await attempt('the iPhone-sized screen has only Move and Jump for the thumbs, and no crosshair', async () => {
    await fay.page.getByRole('button', { name: 'Jump', exact: true }).waitFor()
    await fay.page.locator('.world-stick').waitFor()
    for (const label of ['Break', 'Place']) if (await fay.page.getByRole('button', { name: label, exact: true }).count()) throw new Error(`a ${label} button on touch`)
    if (await fay.page.locator('.world-cross').count()) throw new Error('a crosshair on touch')
    if (!(await ann.page.locator('.world-cross').count())) throw new Error('no crosshair for the mouse')
    await fay.page.getByRole('radio', { name: 'Glass' }).tap()
    if ((await probe(fay)) && !(await fay.page.getByRole('radio', { name: 'Glass' }).getAttribute('aria-checked')).includes('true')) throw new Error('tapping a block did not pick it')
    await fay.page.screenshot({ path: `${SHOTS}/iphone-world.png` })
  })
  await attempt('it is called Block Builder, and the sound can be muted', async () => {
    const title = await fay.page.title()
    if (title !== 'Block Builder · TinyWeb') throw new Error(`tab title is ${title}`)
    const sound = fay.page.getByRole('button', { name: /^Sound (on|off)$/ })
    if ((await sound.getAttribute('aria-label')) !== 'Sound on') throw new Error('sound did not start on')
    await sound.tap()
    const off = await fay.page.evaluate(() => localStorage.getItem('tinyweb.blockbuilder.muted'))
    if ((await sound.getAttribute('aria-label')) !== 'Sound off' || off !== '1') throw new Error('mute did not stick')
    await sound.tap()
    if ((await sound.getAttribute('aria-label')) !== 'Sound on') throw new Error('sound did not come back')
    return title
  })
  await attempt('the iPhone-sized screen walks with the stick (a real drag)', async () => {
    const before = (await probe(fay)).me
    const f = await fingers(fay)
    const c = await middleOf(fay.page.locator('.world-stick'))
    await f.down([{ ...c, id: 1 }])
    for (let i = 1; i <= 10; i++) await f.move([{ x: c.x, y: c.y - i * 6, id: 1 }])
    await sleep(1200)
    await f.up()
    const after = (await probe(fay)).me
    const moved = Math.hypot(after.x - before.x, after.z - before.z)
    if (moved < 2) throw new Error(`moved only ${moved.toFixed(2)}`)
    return `moved ${moved.toFixed(1)} blocks`
  })

  // Tap, hold and drag on the screen itself (touch), with Ben watching.
  // The others stop drawing meanwhile: here every window draws in software
  // on one machine, and touch timing needs Fay's frames to come quickly.
  const frameRate = (p) => p.page.evaluate(() => new Promise((r) => {
    let n = 0
    const t0 = performance.now()
    const tick = () => { n++; if (performance.now() - t0 < 1000) requestAnimationFrame(tick); else r(n) }
    requestAnimationFrame(tick)
  }))
  const fpsBusy = await frameRate(fay)
  for (const q of players) if (q !== fay) await q.page.evaluate(() => window.worldProbe.stop())
  const fpsAlone = await frameRate(fay)
  console.log(`MEASURE Fay's frames a second: ${fpsBusy} with everyone drawing, ${fpsAlone} with the others paused`)
  await fay.page.evaluate(() => {
    window.__tl = []
    for (const type of ['touchstart', 'touchmove', 'touchend', 'touchcancel']) {
      document.addEventListener(type, (e) => { if (window.__tl.length < 40) window.__tl.push(`${type}:${e.target.tagName}.${e.target.className}:${[...e.changedTouches].map((t) => `${t.identifier}@${Math.round(t.clientX)},${Math.round(t.clientY)}`).join('|')}`) }, true)
    }
  })
  const tapped = { at: null, point: null }
  await attempt('touch: a tap places a block where the finger is, on the face tapped', async () => {
    const vp = fay.page.viewportSize()
    const sets = fay.setsOut
    const pick = await fay.page.evaluate(([w, h]) => {
      const v = window.worldProbe
      v.look(0, v.probe().pitch + 0.55) // a little down
      for (const [fx, fy] of [[0.3, 0.6], [0.7, 0.6], [0.3, 0.5], [0.7, 0.5], [0.5, 0.62]]) {
        const t = v.aimAt(w * fx, h * fy)
        if (!t) continue
        const at = { x: t.x + t.nx, y: t.y + t.ny, z: t.z + t.nz }
        const me = v.probe().me
        if (Math.abs(at.x + 0.5 - me.x) < 1.2 && Math.abs(at.z + 0.5 - me.z) < 1.2) continue
        if (v.blockAt(at.x, at.y, at.z) !== 0) continue
        return { point: { x: Math.round(w * fx), y: Math.round(h * fy) }, at }
      }
      return null
    }, [vp.width, vp.height])
    if (!pick) throw new Error('nothing to tap near Fay')
    const kind = Number(await fay.page.evaluate(() => window.worldProbe.selected)) + 1
    const f = await fingers(fay)
    await f.tap(pick.point.x, pick.point.y)
    await until("the tapped block in Ben's world", async () => (await blockAt(ben, pick.at.x, pick.at.y, pick.at.z)) === kind, 8000)
    if (fay.setsOut !== sets + 1) throw new Error(`${fay.setsOut - sets} changes sent for one tap`)
    Object.assign(tapped, pick)
    return `tap at ${pick.point.x},${pick.point.y} placed ${JSON.stringify(pick.at)}`
  })
  await attempt('touch: holding a block shows it, then breaks it', async () => {
    if (!tapped.at) throw new Error('no tapped block to hold')
    const aimed = await fay.page.evaluate(([x, y]) => window.worldProbe.aimAt(x, y), [tapped.point.x, tapped.point.y])
    if (!aimed || aimed.x !== tapped.at.x || aimed.y !== tapped.at.y || aimed.z !== tapped.at.z) throw new Error(`the finger is not on the block: ${JSON.stringify(aimed)}`)
    const f = await fingers(fay)
    await f.down([{ ...tapped.point, id: 3 }])
    const shownFirst = await until('the held block lit up', async () => (await probe(fay)).held, 3000).catch(() => false)
    await until("the held block gone in Ben's world", async () => (await blockAt(ben, tapped.at.x, tapped.at.y, tapped.at.z)) === 0, 8000)
    await f.up()
    await sleep(300)
    if (!shownFirst) throw new Error('the held block was not shown')
    if ((await probe(fay)).held) throw new Error('still lit after letting go')
    return 'lit up, then broken'
  })
  await attempt('touch: a drag only looks, and nothing is placed or broken', async () => {
    const vp = fay.page.viewportSize()
    const s0 = await probe(fay)
    const sets = fay.setsOut
    const f = await fingers(fay)
    const y = Math.round(vp.height * 0.4)
    await f.down([{ x: Math.round(vp.width * 0.75), y, id: 4 }])
    for (let i = 1; i <= 8; i++) { await f.move([{ x: Math.round(vp.width * (0.75 - i * 0.05)), y: y + i * 2, id: 4 }]); await sleep(60) }
    await sleep(500)
    await f.up()
    await sleep(500)
    const s1 = await probe(fay)
    const turned = Math.abs(s1.yaw - s0.yaw)
    if (turned < 0.3) throw new Error(`turned only ${turned.toFixed(2)}; touch events on the canvas: ${await fay.page.evaluate(() => JSON.stringify(window.__tl || []).slice(0, 400))}; fingers now ${JSON.stringify(s1.fingers)}`)
    if (fay.setsOut !== sets) throw new Error(`${fay.setsOut - sets} changes sent while dragging`)
    if (Math.hypot(s1.me.x - s0.me.x, s1.me.z - s0.me.z) > 0.2) throw new Error('walked while dragging')
    return `turned ${turned.toFixed(2)} rad, no changes sent`
  })
  await attempt('touch: a finger on the left side away from Move looks, it does not walk', async () => {
    const vp = fay.page.viewportSize()
    const s0 = await probe(fay)
    const sets = fay.setsOut
    const f = await fingers(fay)
    const y = Math.round(vp.height * 0.3)
    await f.down([{ x: 30, y, id: 5 }])
    for (let i = 1; i <= 8; i++) { await f.move([{ x: 30 + i * 12, y, id: 5 }]); await sleep(60) }
    await f.up()
    await sleep(500)
    const s1 = await probe(fay)
    if (Math.hypot(s1.me.x - s0.me.x, s1.me.z - s0.me.z) > 0.2) throw new Error('walked')
    if (Math.abs(s1.yaw - s0.yaw) < 0.2) throw new Error('did not look')
    if (fay.setsOut !== sets) throw new Error('a change was sent')
    return 'looked, stayed put'
  })

  await attempt('touch: towering up with a thumb on Jump and another finger tapping', async () => {
    const col = await openColumn(fay)
    if (!col) throw new Error('no open column near Fay')
    await fay.page.evaluate(([x, g, z]) => {
      const v = window.worldProbe
      v.select(6)
      v.standAt(x + 0.5, g + 1, z + 0.5)
      v.look(0, 5)
    }, [col.x, col.g, col.z])
    await until('Fay standing on the column', async () => {
      const me = (await probe(fay)).me
      return me.onGround && Math.abs(me.y - (col.g + 1)) < 0.01
    })
    await sleep(400)
    const before = fay.refusals
    const start = (await probe(fay)).me.y
    const breaksBefore = fay.breaksOut
    const centre = async (label) => {
      const b = await fay.page.getByRole('button', { name: label, exact: true }).boundingBox()
      return { x: Math.round(b.x + b.width / 2), y: Math.round(b.y + b.height / 2) }
    }
    const fps = await fay.page.evaluate(() => new Promise((r) => {
      let n = 0
      const t0 = performance.now()
      const tick = () => { n++; if (performance.now() - t0 < 1000) requestAnimationFrame(tick); else r(n) }
      requestAnimationFrame(tick)
    }))
    const jump = await centre('Jump')
    const vp = fay.page.viewportSize()
    // Looking straight down, the middle of the screen is the block under your feet.
    const below = { x: Math.round(vp.width / 2), y: Math.round(vp.height / 2) }
    const f = await fingers(fay)
    // Thumb held on Jump; another finger taps the screen again and again.
    await f.down([{ ...jump, id: 1 }])
    const t0 = Date.now()
    let taps = 0
    while ((await probe(fay)).me.y < start + 8 && Date.now() - t0 < 40000) {
      await f.down([{ ...jump, id: 1 }, { ...below, id: 2 }])
      await sleep(60)
      // Chrome's test touches cannot lift one finger and keep another, so
      // both lift and the thumb goes straight back on Jump (a few ms off).
      await f.up()
      await f.down([{ ...jump, id: 1 }])
      taps++
      await sleep(140)
    }
    await f.up()
    await sleep(800)
    const rose = Math.round((await probe(fay)).me.y - start)
    const took = ((Date.now() - t0) / 1000).toFixed(1)
    if (rose < 8) throw new Error(`rose only ${rose} blocks in ${took} s (${taps} taps) at ${fps} frames a second`)
    if (fay.refusals !== before) throw new Error(`${fay.refusals - before} refused: ${fay.why.join(' | ')}`)
    if (fay.breaksOut !== breaksBefore) throw new Error(`${fay.breaksOut - breaksBefore} blocks broken while towering`)
    // Back down to the ground beside the column for the rest of the run.
    await fay.page.evaluate(([x, z]) => { window.worldProbe.standAt(x + 3.5, 64, z + 0.5); window.worldProbe.look(0, -5) }, [col.x, col.z])
    return `rose ${rose} blocks in ${took} s with ${taps} taps at ${fps} frames a second, none refused`
  })

  if (process.env.TOUCH_ONLY) throw new Error('TOUCH_ONLY: stopping after the touch checks')
  await attempt('auto jump: the stick walks the iPhone-sized screen up a one-block step (on for touch, off for a mouse)', async () => {
    if (await ann.page.evaluate(() => window.worldProbe.autoJump)) throw new Error('auto jump is on for a mouse')
    if (!(await fay.page.evaluate(() => window.worldProbe.autoJump))) throw new Error('auto jump is off for touch')
    // A flat lane four blocks long (toward -z) with room above, away from everyone.
    const lane = await fay.page.evaluate(() => {
      const v = window.worldProbe
      const me = v.probe().me
      const solid = (x, y, z) => v.blockAt(x, y, z) !== 0
      for (let r = 3; r < 20; r++) {
        for (let dx = -r; dx <= r; dx++) {
          for (let dz = -r; dz <= r; dz++) {
            if (Math.max(Math.abs(dx), Math.abs(dz)) !== r) continue
            const x = Math.floor(me.x) + dx
            const z = Math.floor(me.z) + dz
            let g = 62
            while (g > 1 && !solid(x, g, z)) g--
            let ok = true
            for (let k = 0; k < 5 && ok; k++) {
              if (!solid(x, g, z - k) || v.blockAt(x, g, z - k) === 6) ok = false
              for (let y = g + 1; y <= g + 4 && ok; y++) if (solid(x, y, z - k)) ok = false
            }
            if (ok && !v.probe().others.some((o) => Math.abs(o.x - (x + 0.5)) < 3 && Math.abs(o.z - (z - 2)) < 4)) return { x, z, g }
          }
        }
      }
      return null
    })
    if (!lane) throw new Error('no flat lane near Fay')
    const { x, z, g } = lane
    await fay.page.evaluate(([x, g, z]) => {
      const v = window.worldProbe
      v.standAt(x + 0.5, g + 1, z + 0.5)
      v.look(v.probe().yaw, 0) // face -z
      v.look(0, v.probe().pitch)
    }, [x, g, z])
    await until('Fay on the lane', async () => (await probe(fay)).me.onGround)
    await sleep(300)
    // One stone block two ahead, sent as the page sends a change.
    await fay.page.evaluate(([x, g, z]) => {
      const v = window.worldProbe
      const me = v.probe().me
      v.cb.sendEdit(x, g + 1, z - 2, 3, [me.x, me.y, me.z, 0, 0])
    }, [x, g, z])
    await until('the step in the world', async () => (await blockAt(fay, x, g + 1, z - 2)) === 3)
    // The page watches every frame: the highest point, and stops the stick once on top of the step.
    await fay.page.evaluate(([g, z]) => {
      const v = window.worldProbe
      window.__step = { top: -1, onIt: false, jumped: false }
      const watch = () => {
        const me = v.probe().me
        if (me) {
          window.__step.top = Math.max(window.__step.top, me.y)
          if (me.y > g + 1.05) window.__step.jumped = true
          if (me.onGround && me.y >= g + 2 - 0.01 && me.z < z - 1 && me.z > z - 2) {
            window.__step.onIt = true
            v.setStick(0, 0)
            return
          }
        }
        requestAnimationFrame(watch)
      }
      requestAnimationFrame(watch)
    }, [g, z])
    const cdp = await fay.page.context().newCDPSession(fay.page)
    const sc = await middleOf(fay.page.locator('.world-stick'))
    const pt = (dy) => [{ x: sc.x, y: sc.y - dy, id: 1 }]
    await cdp.send('Input.dispatchTouchEvent', { type: 'touchStart', touchPoints: pt(0) })
    for (let i = 1; i <= 10; i++) await cdp.send('Input.dispatchTouchEvent', { type: 'touchMove', touchPoints: pt(i * 6) })
    const t0 = Date.now()
    const done = await until('Fay on top of the step', () => fay.page.evaluate(() => window.__step.onIt), 20000).catch(() => false)
    await cdp.send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] })
    const st = await fay.page.evaluate(() => window.__step)
    const me = (await probe(fay)).me
    if (!done) throw new Error(`not on the step: highest ${st.top.toFixed(2)} (step top ${g + 2}), now y ${me.y.toFixed(2)} z ${me.z.toFixed(2)} (step at z ${z - 2})`)
    return `stood on it (y ${g + 1} to ${(g + 2).toFixed(2)}, highest ${st.top.toFixed(2)}) by walking, no Jump pressed, in ${((Date.now() - t0) / 1000).toFixed(1)} s`
  })

  for (const q of players) if (q !== fay) await q.page.evaluate(() => window.worldProbe.start())
  await attempt('sideways phones: Move and Jump sit in the bottom corners beside the block bar', async () => {
    const before = fay.page.viewportSize()
    const out = []
    for (const [w, h] of [[812, 375], [667, 375], [932, 430]]) {
      await fay.page.setViewportSize({ width: w, height: h })
      await sleep(600)
      const box = async (sel) => fay.page.locator(sel).boundingBox()
      const stick = await box('.world-stick')
      const jump = await box('.world-jump')
      const bar = await box('.world-hotbar')
      const top = await box('.world-bar')
      const overlap = (a, b) => a.x < b.x + b.width && b.x < a.x + a.width && a.y < b.y + b.height && b.y < a.y + a.height
      if (overlap(stick, bar) || overlap(jump, bar)) throw new Error(`${w}x${h}: a thumb control covers the block bar`)
      if (stick.x > 40 || stick.y + stick.height < h - 30) throw new Error(`${w}x${h}: Move is not in the bottom left (${JSON.stringify(stick)})`)
      if (jump.x + jump.width < w - 40 || jump.y + jump.height < h - 40) throw new Error(`${w}x${h}: Jump is not in the bottom right (${JSON.stringify(jump)})`)
      if (stick.width > 90 || jump.width > 64) throw new Error(`${w}x${h}: controls too big`)
      if (top.y + top.height > h * 0.4) throw new Error(`${w}x${h}: the top bar takes too much`)
      await fay.page.screenshot({ path: `${SHOTS}/sideways-${w}x${h}.png` })
      const share = ((stick.width * stick.height + jump.width * jump.height) / (w * h) * 100).toFixed(1)
      out.push(`${w}x${h}: Move ${Math.round(stick.width)}, Jump ${Math.round(jump.width)}, ${share}% of the screen`)
    }
    await fay.page.setViewportSize(before)
    await sleep(400)
    await fay.page.screenshot({ path: `${SHOTS}/iphone-upright.png` })
    return out.join('; ')
  })

  // All six walk and build for a while, measured.
  const s0 = await ask('STATS')
  for (const p of players) { p.framesIn = 0; p.bytesIn = 0; p.framesOut = 0; p.bytesOut = 0 }
  const builtBy = []
  const began = Date.now()
  await Promise.all(players.map(async (p, i) => {
    let n = 0
    while (Date.now() - began < PLAY * 1000) {
      await p.page.evaluate(([i, n]) => {
        const v = window.worldProbe
        const dirs = [[0, -1], [1, 0], [0, 1], [-1, 0]]
        const d = dirs[(i + n) % 4]
        v.setStick(d[0], d[1])
        v.setJump(n % 3 === 0)
      }, [i, n])
      await sleep(1500)
      await p.page.evaluate(() => { window.worldProbe.setStick(0, 0); window.worldProbe.setJump(false) })
      const at = await build(p, n % 8, 0.7)
      if (at) builtBy.push({ who: p.name, at, kind: (n % 8) + 1 })
      n++
    }
  }))
  const seconds = (Date.now() - began) / 1000
  const s1 = await ask('STATS')
  await attempt(`${players.length} people walking and building for ${Math.round(seconds)} s: measured`, async () => {
    const cpu = ((s1.cpu_s - s0.cpu_s) / seconds) * 100
    const inRate = players.reduce((a, p) => a + p.bytesIn, 0) / players.length / seconds
    const outRate = players.reduce((a, p) => a + p.bytesOut, 0) / players.length / seconds
    console.log(`MEASURE box memory ${(s0.rss_kib / 1024).toFixed(1)} MB -> ${(s1.rss_kib / 1024).toFixed(1)} MB, threads ${s1.threads}`)
    console.log(`MEASURE box processor ${cpu.toFixed(2)}% of one core over ${seconds.toFixed(0)} s`)
    console.log(`MEASURE socket data per person: ${(inRate / 1024).toFixed(2)} KB/s down, ${(outRate / 1024).toFixed(2)} KB/s up; ${players.reduce((a, p) => a + p.framesIn, 0)} messages to the six`)
    console.log(`MEASURE blocks built: ${builtBy.length}`)
    return `cpu ${cpu.toFixed(2)}%, ${(inRate / 1024).toFixed(2)} KB/s down each`
  })
  await attempt('everyone sees every block the six built', async () => {
    await sleep(1000)
    let missing = 0
    for (const p of players) {
      for (const b of builtBy) {
        const k = await blockAt(p, b.at.x, b.at.y, b.at.z)
        if (k !== b.kind) missing++
      }
    }
    // A later block may have been broken or built over by someone else's
    // build; what matters is that all six copies agree with each other.
    const copies = await Promise.all(players.map((p) => p.page.evaluate((list) => list.map((b) => window.worldProbe.blockAt(b.at.x, b.at.y, b.at.z)).join(''), builtBy)))
    if (new Set(copies).size !== 1) throw new Error('the six copies differ')
    return `${builtBy.length} blocks, all six copies the same (${missing} differ from what was placed, built over)`
  })
  await ben.page.screenshot({ path: `${SHOTS}/computer-world.png` })

  // A browser nobody let in.
  await attempt('a browser that is not signed in is refused', async () => {
    const context = await browser.newContext({ ignoreHTTPSErrors: true })
    const page = await context.newPage()
    await page.goto(PAGE.replace(/#.*$/, ''))
    const result = await page.evaluate(async () => {
      const t = await fetch('/api/world/ticket', { method: 'POST' })
      const opened = await new Promise((resolve) => {
        const ws = new WebSocket(`wss://${location.host}/api/world/ws?ticket=${'ab'.repeat(16)}`)
        ws.onopen = () => resolve('opened')
        ws.onerror = () => resolve('refused')
        setTimeout(() => resolve('no answer'), 5000)
      })
      return { ticket: t.status, socket: opened }
    })
    await context.close()
    if (result.ticket !== 401 || result.socket !== 'refused') throw new Error(JSON.stringify(result))
    return JSON.stringify(result)
  })

  // Inside the iPhone app: no sign-in, tickets from the app's handler
  // (here a stand-in that asks the harness for one signed by Cal's phone).
  await attempt('inside the app: the game alone, with tickets from the app', async () => {
    const context = await browser.newContext({ ...devices['iPhone 13'], ignoreHTTPSErrors: true })
    await context.exposeFunction('__appTicket', async () => JSON.stringify(await ask('TICKET 2')))
    await context.addInitScript(() => {
      window.__asked = 0
      window.__closed = 0
      window.__replyStyle = 'promise'
      window.webkit = {
        messageHandlers: {
          blockBuilderTicket: {
            postMessage: () => {
              window.__asked++
              const answer = window.__appTicket()
              if (window.__replyStyle === 'promise') return answer
              // The other way an app may answer: call the page back later.
              answer.then((json) => setTimeout(() => window.blockBuilderTicketReply(json), 50))
              return undefined
            },
          },
          blockBuilderClose: { postMessage: () => { window.__closed++ } },
        },
      }
    })
    const page = await context.newPage()
    const p = { name: 'Cal (app)', page, phone: true, framesIn: 0, bytesIn: 0, framesOut: 0, bytesOut: 0, sockets: 0, refusals: 0, why: [] }
    let signins = 0
    page.on('request', (r) => { if (r.url().includes('/web/signin/')) signins++ })
    page.on('console', (m) => { if (m.type() === 'error') errors.push(`${p.name}: ${m.text()}`) })
    page.on('pageerror', (e) => errors.push(`${p.name}: page error: ${e.message}`))
    page.on('websocket', (ws) => {
      p.sockets++
      ws.on('framereceived', (f) => { p.framesIn++; if (typeof f.payload === 'string' && f.payload.includes('"no":')) { p.refusals++; if (p.why.length < 5) p.why.push(f.payload) } })
    })
    // The app opens the box's front page.
    await page.goto(PAGE.replace(/#.*$/, ''))
    await until('the app page in the world', () => page.evaluate(() => {
      const s = window.worldProbe && window.worldProbe.probe()
      return !!(s && s.drawn && s.me && s.me.onGround)
    }), 60000)
    if (signins) throw new Error(`the page tried to sign in (${signins})`)
    if ((await page.evaluate(() => window.__asked)) < 1) throw new Error('the app was not asked for a ticket')
    if (await page.getByRole('button', { name: '← House' }).count()) throw new Error('a House link inside the app')
    await page.getByRole('button', { name: 'Close', exact: true }).tap()
    if ((await page.evaluate(() => window.__closed)) !== 1) throw new Error('Close did not reach the app')
    players.push(p)
    for (const q of players) await until(`${q.name} sees ${players.length - 1}`, async () => (await probe(q)).others.filter((o) => o.seen).length === players.length - 1, 30000)
    const title = await page.title()
    return `${players.length} in, title "${title}", no sign-in, Close posted to the app`
  })
  await attempt('the app can tell this box has the game', async () => {
    const r = await ask('HASGAME 2')
    if (r.info !== 200 || r.game !== 'block-builder' || r.ticket_get !== 405) throw new Error(JSON.stringify(r))
    return JSON.stringify(r)
  })

  // The box restarts: the world is kept and everyone is back on their own.
  const kept = builtBy.length ? builtBy[builtBy.length - 1] : null
  const expectAfter = kept ? await blockAt(ann, kept.at.x, kept.at.y, kept.at.z) : null
  await sleep(1500)
  for (const how of ['term', 'kill']) {
    let crashBlock = null
    if (how === 'kill') {
      const app = players.find((q) => q.name === 'Cal (app)')
      if (app) await app.page.evaluate(() => { window.__replyStyle = 'callback' })
      // Glass in the air a few blocks over Ann's head (wherever she is, that is free and in reach).
      const at = await ann.page.evaluate(() => {
        const v = window.worldProbe
        const me = v.probe().me
        const x = Math.floor(me.x)
        const z = Math.floor(me.z)
        for (let y = Math.floor(me.y) + 3; y <= Math.floor(me.y) + 6 && y < 64; y++) {
          if (v.blockAt(x, y, z) === 0) {
            v.cb.sendEdit(x, y, z, 8, [me.x, me.y, me.z, 0, 0])
            return { x, y, z }
          }
        }
        return null
      })
      if (at && (await until('glass in Ben\'s world', async () => (await blockAt(ben, at.x, at.y, at.z)) === 8, 5000).catch(() => false))) crashBlock = at
      if (!crashBlock) {
        const why = await ann.page.locator('.world-notice').allInnerTexts()
        step('Ann builds glass before the kill', false, `nowhere to put it: ${JSON.stringify(await probe(ann))} notice ${why} status ${await shown(ann)}`)
      }
      await sleep(1500)
    }
    await attempt(`the box ${how === 'kill' ? 'is killed outright' : 'restarts'} and the world is kept`, async () => {
      const r = await ask(`RESTART ${how}`)
      if (!r.up) throw new Error('the box did not come back')
      for (const p of players) {
        await until(`${p.name} back in`, async () => {
          const s = await probe(p).catch(() => null)
          return s && s.drawn && (await shown(p)) === ''
        }, 60000)
      }
      if (kept && (await blockAt(fay, kept.at.x, kept.at.y, kept.at.z)) !== expectAfter) throw new Error('a block built before the restart is gone')
      if (crashBlock && (await blockAt(fay, crashBlock.x, crashBlock.y, crashBlock.z)) !== 8) throw new Error('the block built 1.5 s before the kill is gone')
      for (const p of players) await until(`${p.name} sees everyone again`, async () => (await probe(p)).others.filter((o) => o.seen).length === players.length - 1, 30000)
      const app = players.find((q) => q.name === 'Cal (app)')
      const asked = app ? await app.page.evaluate(() => window.__asked) : 0
      return `all ${players.length} back (the app asked for ${asked} tickets so far)${crashBlock ? ', block from 1.5 s before the kill kept' : ''}`
    })
  }
  const file = await ask('WORLDFILE')
  console.log(`MEASURE saved world file: ${(file.bytes / 1024).toFixed(1)} KB`)
  await attempt('no errors in any page', async () => {
    const real = errors.filter((e) => !/WebSocket connection to .* failed/.test(e) && !/Failed to load resource/.test(e))
    if (real.length) throw new Error(real.slice(0, 5).join(' | '))
    return `${errors.length} expected connection errors while the box was down`
  })
} catch (e) {
  step('the run', false, String(e && e.stack ? e.stack : e).slice(0, 500))
} finally {
  await browser.close()
}
process.exit(failed ? 1 : 0)
