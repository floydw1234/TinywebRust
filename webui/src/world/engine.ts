/**
 * The block world on screen: three.js drawing the map section by section,
 * you walking and building, and everyone else moving with their names
 * over their heads. Keyboard and mouse on a computer; a stick, dragging to
 * look and buttons on a phone. Edits show at once and go to the box,
 * which answers with what it kept.
 */
import * as THREE from 'three'
import { AIR, BEDROCK, KINDS, cell, type Pos, type Size } from './protocol'
import { SECTION, buildSection, type MeshData } from './mesher'
import { EYES, JUMP_SPEED, WALK_SPEED, aim, blockInBody, overlaps, shouldAutoJump, step, type Body, type Hit } from './physics'
import { ATLAS_H, ATLAS_W, buildAtlas } from './textures'

/** Something worth a sound (sounds.ts plays it). */
export type SoundEvent =
  | { kind: 'place'; block: number }
  | { kind: 'break'; block: number }
  | { kind: 'step'; block: number }
  | { kind: 'land'; speed: number }

export interface Callbacks {
  /** Where you are now, about ten times a second while you move. */
  sendPosition(p: Pos): void
  /** A block you placed (kind) or broke (0), with where you are at that moment. */
  sendEdit(x: number, y: number, z: number, b: number, p: Pos): void
  /** How much of the world is drawn, 0 to 1. */
  onProgress(done: number): void
  /** The kind in your hand changed. */
  onSelect(index: number): void
  /** Whether the mouse is held by the game (a computer only). */
  onLock(locked: boolean): void
  /** You placed, broke, stepped or landed. */
  onSound?(e: SoundEvent): void
  /** Where the Move stick is on screen (touch): only touches starting there walk. */
  stickZone?(): DOMRect | null
}

/** A finger on the screen (not on a button). */
interface Finger {
  kind: 'stick' | 'screen'
  x0: number
  y0: number
  x: number
  y: number
  /** When it went down (performance.now(), ms). */
  t0: number
  /** Moved far enough to be a drag: it only looks from then on. */
  moved: boolean
  /** Held still long enough: it breaks what is under it. */
  holding: boolean
}

/** Touch gestures: a tap is short and still; a hold is still and long; anything that moves is a drag. */
const TAP_MS = 250
const HOLD_MS = 350
/** The held block shows a moment before it goes. */
const PREVIEW_MS = 120
const STILL_PX = 10

interface Other {
  name: string
  group: THREE.Group
  target: THREE.Vector3
  yaw: number
  seen: boolean
}

const SKY = 0x9fd4f5
const REACH = 6
const SEND_EVERY = 0.1
/** Held Place or Break goes again this often (seconds). */
const REPEAT_EVERY = 0.2
/** After a quick tap, how long a blocked Place keeps trying (seconds): a tap a moment early in a jump still lands. */
const TAP_GRACE = 0.35

function personColour(id: number): number {
  const hues = [0.0, 0.08, 0.15, 0.55, 0.62, 0.75, 0.85, 0.33]
  return new THREE.Color().setHSL(hues[id % hues.length], 0.6, 0.55).getHex()
}

function nameTag(name: string): THREE.Sprite {
  const canvas = document.createElement('canvas')
  const ctx = canvas.getContext('2d')!
  const font = '600 40px system-ui, sans-serif'
  ctx.font = font
  const w = Math.ceil(ctx.measureText(name).width) + 32
  canvas.width = w
  canvas.height = 60
  ctx.font = font
  ctx.fillStyle = 'rgba(0,0,0,0.45)'
  ctx.beginPath()
  ctx.roundRect(0, 0, w, 60, 14)
  ctx.fill()
  ctx.fillStyle = '#fff'
  ctx.textBaseline = 'middle'
  ctx.fillText(name, 16, 31)
  const texture = new THREE.CanvasTexture(canvas)
  texture.colorSpace = THREE.SRGBColorSpace
  const sprite = new THREE.Sprite(new THREE.SpriteMaterial({ map: texture, depthTest: false }))
  sprite.scale.set((w / 60) * 0.45, 0.45, 1)
  sprite.renderOrder = 10
  return sprite
}

export class WorldView {
  readonly renderer: THREE.WebGLRenderer
  private scene = new THREE.Scene()
  private camera: THREE.PerspectiveCamera
  private blocks: Uint8Array = new Uint8Array(0)
  private size: Size = { w: 0, d: 0, h: 0 }
  private sections: { opaque: THREE.Mesh | null; glass: THREE.Mesh | null }[] = []
  private dirty = new Set<number>()
  private toBuild: number[] = []
  private builtCount = 0
  private atlas = patternAtlas()
  private solidMaterial = new THREE.MeshBasicMaterial({ vertexColors: true, map: this.atlas })
  // The glass pattern carries its own see-through: clear panes, firmer frame.
  private glassMaterial = new THREE.MeshBasicMaterial({ vertexColors: true, map: this.atlas, transparent: true, opacity: 0.9, depthWrite: false })
  private walked = 0
  // Holding Place or Break repeats; a quick tap keeps trying briefly if you are in the way.
  private placeHeld = false
  private breakHeld = false
  private placeGrace = 0
  private breakGrace = 0
  private actionWait = 0
  private outline: THREE.LineSegments
  private others = new Map<number, Other>()
  private body: Body | null = null
  private yaw = 0
  private pitch = 0
  private keys = new Set<string>()
  private stick = { x: 0, y: 0 }
  private jumpHeld = false
  private target: Hit | null = null
  private sinceSend = 0
  private lastSent = ''
  private frame = 0
  private last = 0
  private running = false
  selected = 0
  /** Touch controls in use (tap, hold, drag), not a mouse: set by the page from the last input. */
  touchMode = typeof window !== 'undefined' && !!window.matchMedia?.('(pointer: coarse)').matches
  /** Walking into a one-block step jumps by itself (on for touch; the stick only). */
  autoJump = this.touchMode
  private fingers = new Map<number, Finger>()
  /** Where a tap asked for a block (screen point), while its retry lasts. */
  private placeAim: { x: number; y: number } | null = null
  /** The finger held down to break (screen point). */
  private breakAim: { x: number; y: number } | null = null
  private holdBox: THREE.Mesh
  private cleanups: (() => void)[] = []

  private canvas: HTMLCanvasElement
  private cb: Callbacks

  constructor(canvas: HTMLCanvasElement, cb: Callbacks) {
    this.canvas = canvas
    this.cb = cb
    this.renderer = new THREE.WebGLRenderer({ canvas, antialias: window.devicePixelRatio < 2 })
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2))
    this.scene.background = new THREE.Color(SKY)
    this.scene.fog = new THREE.Fog(SKY, 48, 120)
    this.camera = new THREE.PerspectiveCamera(72, 1, 0.08, 200)
    const box = new THREE.EdgesGeometry(new THREE.BoxGeometry(1.004, 1.004, 1.004))
    this.outline = new THREE.LineSegments(box, new THREE.LineBasicMaterial({ color: 0x111111, transparent: true, opacity: 0.6 }))
    this.outline.visible = false
    this.scene.add(this.outline)
    // The block a finger is holding: a light box over it, so people see what will go.
    this.holdBox = new THREE.Mesh(
      new THREE.BoxGeometry(1.02, 1.02, 1.02),
      new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.35, depthWrite: false }),
    )
    this.holdBox.visible = false
    this.holdBox.renderOrder = 2
    this.scene.add(this.holdBox)
    this.listen()
  }

  // ---- The map ----

  /** A whole map from the box: drawn nearest-first over the next frames. */
  setMap(blocks: Uint8Array, size: Size, spawn: [number, number, number]) {
    for (const s of this.sections) {
      for (const m of [s.opaque, s.glass]) {
        if (m) {
          this.scene.remove(m)
          m.geometry.dispose()
        }
      }
    }
    this.blocks = blocks
    this.size = size
    const cols = Math.ceil(size.w / SECTION)
    const rows = Math.ceil(size.d / SECTION)
    this.sections = Array.from({ length: cols * rows }, () => ({ opaque: null, glass: null }))
    if (!this.body) {
      this.body = { x: spawn[0], y: spawn[1], z: spawn[2], vx: 0, vy: 0, vz: 0, onGround: false }
    }
    // Never start inside a block (someone may have built where you stood).
    while (overlaps(this.blocks, size, this.body.x, this.body.y, this.body.z) && this.body.y < size.h) this.body.y += 1
    const bx = Math.floor(this.body.x / SECTION)
    const bz = Math.floor(this.body.z / SECTION)
    this.toBuild = this.sections.map((_, i) => i).sort((a, b) => {
      const da = Math.hypot((a % cols) - bx, Math.floor(a / cols) - bz)
      const db = Math.hypot((b % cols) - bx, Math.floor(b / cols) - bz)
      return da - db
    })
    this.builtCount = 0
    this.dirty.clear()
  }

  /** The kind at a place in your copy of the map. */
  blockAt(x: number, y: number, z: number): number {
    if (x < 0 || y < 0 || z < 0 || x >= this.size.w || y >= this.size.h || z >= this.size.d) return AIR
    return this.blocks[cell(this.size, x, y, z)]
  }

  /** One block changed: redraw its section, and the next one over at an edge. */
  setBlock(x: number, y: number, z: number, b: number) {
    if (x < 0 || y < 0 || z < 0 || x >= this.size.w || y >= this.size.h || z >= this.size.d) return
    const i = cell(this.size, x, y, z)
    if (this.blocks[i] === b) return
    this.blocks[i] = b
    const cols = Math.ceil(this.size.w / SECTION)
    const mark = (cx: number, cz: number) => {
      if (cx >= 0 && cz >= 0 && cx < cols && cz < Math.ceil(this.size.d / SECTION)) this.dirty.add(cz * cols + cx)
    }
    const cx = Math.floor(x / SECTION)
    const cz = Math.floor(z / SECTION)
    mark(cx, cz)
    if (x % SECTION === 0) mark(cx - 1, cz)
    if (x % SECTION === SECTION - 1) mark(cx + 1, cz)
    if (z % SECTION === 0) mark(cx, cz - 1)
    if (z % SECTION === SECTION - 1) mark(cx, cz + 1)
  }

  private meshOf(data: MeshData, material: THREE.Material): THREE.Mesh | null {
    if (data.faces === 0) return null
    const g = new THREE.BufferGeometry()
    g.setAttribute('position', new THREE.BufferAttribute(data.positions, 3))
    g.setAttribute('color', new THREE.BufferAttribute(data.colors, 3))
    g.setAttribute('uv', new THREE.BufferAttribute(data.uvs, 2))
    g.setIndex(new THREE.BufferAttribute(data.indices, 1))
    g.computeBoundingSphere()
    const m = new THREE.Mesh(g, material)
    m.matrixAutoUpdate = false
    return m
  }

  private build(i: number) {
    const cols = Math.ceil(this.size.w / SECTION)
    const built = buildSection(this.blocks, this.size, i % cols, Math.floor(i / cols))
    const s = this.sections[i]
    for (const m of [s.opaque, s.glass]) {
      if (m) {
        this.scene.remove(m)
        m.geometry.dispose()
      }
    }
    s.opaque = this.meshOf(built.opaque, this.solidMaterial)
    s.glass = this.meshOf(built.glass, this.glassMaterial)
    if (s.opaque) this.scene.add(s.opaque)
    if (s.glass) {
      s.glass.renderOrder = 1
      this.scene.add(s.glass)
    }
  }

  // ---- Other people ----

  addPlayer(id: number, name: string, p: Pos | null) {
    this.removePlayer(id)
    const colour = personColour(id)
    const group = new THREE.Group()
    // Our own figure: a rounded bean in the person's colour with two big
    // eyes, facing the way they look (-z).
    const bodyMesh = new THREE.Mesh(new THREE.CapsuleGeometry(0.34, 0.95, 6, 14), new THREE.MeshBasicMaterial({ color: colour }))
    bodyMesh.position.y = 0.34 + 0.95 / 2
    const belly = new THREE.Mesh(new THREE.SphereGeometry(0.24, 14, 10), new THREE.MeshBasicMaterial({ color: new THREE.Color(colour).lerp(new THREE.Color(0xffffff), 0.45) }))
    belly.scale.set(1, 1.3, 0.5)
    belly.position.set(0, 0.72, -0.2)
    group.add(bodyMesh, belly)
    for (const side of [-1, 1]) {
      const white = new THREE.Mesh(new THREE.SphereGeometry(0.1, 12, 8), new THREE.MeshBasicMaterial({ color: 0xffffff }))
      white.position.set(side * 0.13, 1.34, -0.27)
      const pupil = new THREE.Mesh(new THREE.SphereGeometry(0.05, 10, 6), new THREE.MeshBasicMaterial({ color: 0x1d1d24 }))
      pupil.position.set(side * 0.13, 1.34, -0.355)
      group.add(white, pupil)
    }
    const tag = nameTag(name)
    tag.position.y = 2.15
    group.add(tag)
    const target = new THREE.Vector3()
    const seen = !!p
    if (p) {
      target.set(p[0], p[1], p[2])
      group.position.copy(target)
      group.rotation.y = p[3]
    }
    group.visible = seen
    this.scene.add(group)
    this.others.set(id, { name, group, target, yaw: p ? p[3] : 0, seen })
  }

  movePlayer(id: number, p: Pos) {
    const o = this.others.get(id)
    if (!o) return
    o.target.set(p[0], p[1], p[2])
    o.yaw = p[3]
    if (!o.seen) {
      o.group.position.copy(o.target)
      o.group.visible = true
      o.seen = true
    }
  }

  removePlayer(id: number) {
    const o = this.others.get(id)
    if (!o) return
    this.scene.remove(o.group)
    o.group.traverse((c) => {
      if (c instanceof THREE.Mesh || c instanceof THREE.Sprite) {
        c.geometry.dispose()
        const m = c.material as THREE.Material & { map?: THREE.Texture }
        m.map?.dispose()
        m.dispose()
      }
    })
    this.others.delete(id)
  }

  clearPlayers() {
    for (const id of [...this.others.keys()]) this.removePlayer(id)
  }

  // ---- Doing things ----

  select(index: number) {
    this.selected = ((index % KINDS.length) + KINDS.length) % KINDS.length
    this.cb.onSelect(this.selected)
  }

  /** Breaks the block under the crosshair, if there is one. */
  breakBlock(t: Hit | null = this.target): 'done' | 'none' {
    if (!t || !this.body) return 'none'
    const b = this.blockAt(t.x, t.y, t.z)
    if (b === AIR || b === BEDROCK) return 'none'
    this.setBlock(t.x, t.y, t.z, AIR)
    this.cb.sendEdit(t.x, t.y, t.z, AIR, this.positionNow(this.body))
    this.cb.onSound?.({ kind: 'break', block: b })
    return 'done'
  }

  /** Places the block in hand against the one under the crosshair; 'blocked' when you are in the way. */
  placeBlock(t: Hit | null = this.target): 'done' | 'blocked' | 'none' {
    if (!t || !this.body) return 'none'
    const x = t.x + t.nx
    const y = t.y + t.ny
    const z = t.z + t.nz
    if (y < 1 || y >= this.size.h || this.blockAt(x, y, z) !== AIR) return 'none'
    if (blockInBody(this.body, x, y, z)) return 'blocked'
    const kind = KINDS[this.selected].id
    this.setBlock(x, y, z, kind)
    // The box checks the block against where you are right now, not where
    // you last said you were: mid-jump that differs by a block.
    this.cb.sendEdit(x, y, z, kind, this.positionNow(this.body))
    this.cb.onSound?.({ kind: 'place', block: kind })
    return 'done'
  }

  /** Place pressed (mouse, touch button or test): tries now, then again while held. */
  pressPlace() {
    this.placeHeld = true
    this.placeGrace = TAP_GRACE
    this.actionWait = 0
    this.tryHeld()
  }

  releasePlace() {
    this.placeHeld = false
  }

  pressBreak() {
    this.breakHeld = true
    this.breakGrace = TAP_GRACE
    this.actionWait = 0
    this.tryHeld()
  }

  releaseBreak() {
    this.breakHeld = false
  }

  private releaseAll() {
    this.placeHeld = false
    this.breakHeld = false
    this.placeGrace = 0
    this.breakGrace = 0
    this.placeAim = null
    this.breakAim = null
  }

  /** One go at a held (or just tapped) Place or Break, if it is time. */
  private tryHeld() {
    if (this.actionWait > 0) return
    if (this.placeHeld || this.placeGrace > 0) {
      const t = this.placeAim ? this.aimAt(this.placeAim.x, this.placeAim.y) : this.target
      if (this.placeBlock(t) === 'done') {
        this.actionWait = REPEAT_EVERY
        this.placeGrace = 0
        this.placeAim = null
      }
      // Blocked (you are still in the way) or nothing in reach: try again next frame.
      return
    }
    if (this.breakHeld || this.breakGrace > 0) {
      const t = this.breakAim ? this.aimAt(this.breakAim.x, this.breakAim.y) : this.target
      if (this.breakBlock(t) === 'done') {
        this.actionWait = REPEAT_EVERY
        this.breakGrace = 0
      }
    }
  }

  /** The block under a point on the screen (client pixels), and the face there. */
  aimAt(px: number, py: number): Hit | null {
    if (!this.body) return null
    const r = this.canvas.getBoundingClientRect()
    if (r.width === 0 || r.height === 0) return null
    // The camera as you look now, not as the last frame drew it: a tap
    // can come between frames, right after a turn.
    this.camera.position.set(this.body.x, this.body.y + EYES, this.body.z)
    this.camera.rotation.set(this.pitch, this.yaw, 0, 'YXZ')
    this.camera.updateMatrixWorld()
    const ndc = new THREE.Vector3(((px - r.left) / r.width) * 2 - 1, -((py - r.top) / r.height) * 2 + 1, 0.5)
    const dir = ndc.unproject(this.camera).sub(this.camera.position).normalize()
    const b = this.body
    return aim(this.blocks, this.size, b.x, b.y + EYES, b.z, dir.x, dir.y, dir.z, REACH)
  }

  /** A tap at a screen point: place a block on the face tapped (retrying briefly if you are in the way). */
  tapAt(px: number, py: number) {
    this.placeAim = { x: px, y: py }
    this.placeGrace = TAP_GRACE
    this.actionWait = 0
    this.tryHeld()
  }

  /** For the live test only (scripts/labproof_world.mjs): stand at a spot. */
  standAt(x: number, y: number, z: number) {
    if (!this.body) return
    Object.assign(this.body, { x, y, z, vx: 0, vy: 0, vz: 0 })
  }

  private positionNow(body: Body): Pos {
    return [body.x, body.y, body.z, this.yaw, this.pitch].map((v) => Math.round(v * 100) / 100) as Pos
  }

  setStick(x: number, y: number) {
    this.stick.x = x
    this.stick.y = y
  }

  setJump(held: boolean) {
    this.jumpHeld = held
  }

  /** Draw at one pixel per point (the live test, where drawing is done in software and slow). */
  lowRes() {
    this.renderer.setPixelRatio(1)
    this.resize()
  }

  look(dx: number, dy: number) {
    this.yaw -= dx
    this.pitch = Math.max(-1.55, Math.min(1.55, this.pitch - dy))
  }

  // ---- Input ----

  private listen() {
    const on = (target: Window | Document | HTMLElement, type: string, fn: (e: never) => void, opts?: AddEventListenerOptions) => {
      target.addEventListener(type, fn as EventListener, opts)
      this.cleanups.push(() => target.removeEventListener(type, fn as EventListener, opts))
    }
    const typing = (e: KeyboardEvent) => e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement
    on(window, 'keydown', (e: KeyboardEvent) => {
      if (typing(e)) return
      this.keys.add(e.code)
      if (e.code === 'Space') e.preventDefault()
      const n = Number(e.key)
      if (n >= 1 && n <= KINDS.length) this.select(n - 1)
    })
    on(window, 'keyup', (e: KeyboardEvent) => this.keys.delete(e.code))
    on(window, 'blur', () => {
      this.keys.clear()
      this.releaseAll()
    })
    on(this.canvas, 'click', () => {
      if (!this.touchMode && matchMedia('(pointer: fine)').matches && document.pointerLockElement !== this.canvas) {
        void this.canvas.requestPointerLock?.()
      }
    })
    on(document, 'pointerlockchange', () => {
      if (document.pointerLockElement !== this.canvas) this.releaseAll()
      this.cb.onLock(document.pointerLockElement === this.canvas)
    })
    on(document, 'mousemove', (e: MouseEvent) => {
      if (document.pointerLockElement === this.canvas) this.look(e.movementX * 0.0025, e.movementY * 0.0025)
    })
    on(this.canvas, 'mousedown', (e: MouseEvent) => {
      if (document.pointerLockElement !== this.canvas) return
      if (e.button === 0) this.pressBreak()
      if (e.button === 2) this.pressPlace()
    })
    on(document, 'mouseup', (e: MouseEvent) => {
      if (e.button === 0) this.releaseBreak()
      if (e.button === 2) this.releasePlace()
    })
    on(this.canvas, 'contextmenu', (e: Event) => e.preventDefault())
    on(this.canvas, 'wheel', (e: WheelEvent) => {
      if (document.pointerLockElement === this.canvas) this.select(this.selected + Math.sign(e.deltaY))
    }, { passive: true })
    // Touch: the Move stick walks (only touches that start on it); anywhere
    // else a tap places a block where the finger is, a still hold breaks
    // what is under the finger (and the next, while held), and a drag looks.
    on(this.canvas, 'touchstart', (e: TouchEvent) => {
      e.preventDefault()
      const zone = this.cb.stickZone?.() ?? null
      for (const t of Array.from(e.changedTouches)) {
        const onStick = !!zone && t.clientX >= zone.left && t.clientX <= zone.right && t.clientY >= zone.top && t.clientY <= zone.bottom
        const kind = onStick && ![...this.fingers.values()].some((v) => v.kind === 'stick') ? 'stick' : 'screen'
        this.fingers.set(t.identifier, { kind, x0: t.clientX, y0: t.clientY, x: t.clientX, y: t.clientY, t0: performance.now(), moved: false, holding: false })
      }
    }, { passive: false })
    on(this.canvas, 'touchmove', (e: TouchEvent) => {
      e.preventDefault()
      for (const t of Array.from(e.changedTouches)) {
        const v = this.fingers.get(t.identifier)
        if (!v) continue
        if (v.kind === 'stick') {
          v.x = t.clientX
          v.y = t.clientY
          const dx = (v.x - v.x0) / 50
          const dy = (v.y - v.y0) / 50
          const len = Math.hypot(dx, dy)
          this.setStick(len > 1 ? dx / len : dx, len > 1 ? dy / len : dy)
          continue
        }
        if (v.holding) {
          // Breaking: the finger picks what goes next.
          v.x = t.clientX
          v.y = t.clientY
          this.breakAim = { x: v.x, y: v.y }
          continue
        }
        if (!v.moved && Math.hypot(t.clientX - v.x0, t.clientY - v.y0) > STILL_PX) v.moved = true
        if (v.moved) this.look((t.clientX - v.x) * 0.006, (t.clientY - v.y) * 0.006)
        v.x = t.clientX
        v.y = t.clientY
      }
    }, { passive: false })
    const end = (e: TouchEvent) => {
      for (const t of Array.from(e.changedTouches)) {
        const v = this.fingers.get(t.identifier)
        this.fingers.delete(t.identifier)
        if (!v) continue
        if (v.kind === 'stick') {
          this.setStick(0, 0)
          continue
        }
        if (v.holding) {
          this.breakHeld = false
          this.breakAim = null
          continue
        }
        if (e.type === 'touchend' && !v.moved && performance.now() - v.t0 < TAP_MS) this.tapAt(v.x, v.y)
      }
    }
    on(this.canvas, 'touchend', end)
    on(this.canvas, 'touchcancel', end)
  }

  /** Where the stick is now, for drawing it. */
  stickNow() {
    return { ...this.stick }
  }

  // ---- The loop ----

  resize() {
    const w = this.canvas.clientWidth
    const h = this.canvas.clientHeight
    if (w === 0 || h === 0) return
    this.renderer.setSize(w, h, false)
    this.camera.aspect = w / h
    this.camera.updateProjectionMatrix()
  }

  start() {
    if (this.running) return
    this.running = true
    this.last = performance.now()
    const tick = (now: number) => {
      if (!this.running) return
      this.frame = requestAnimationFrame(tick)
      const dt = Math.min(0.05, (now - this.last) / 1000)
      this.last = now
      this.update(dt)
      this.renderer.render(this.scene, this.camera)
    }
    this.frame = requestAnimationFrame(tick)
  }

  private update(dt: number) {
    // Draw the map a few sections a frame, nearest first, then any changes.
    const budget = performance.now() + 8
    while (this.toBuild.length && performance.now() < budget) {
      this.build(this.toBuild.shift()!)
      this.builtCount++
      this.cb.onProgress(this.builtCount / this.sections.length)
    }
    let redraws = 0
    for (const i of this.dirty) {
      if (redraws++ >= 6) break
      this.dirty.delete(i)
      this.build(i)
    }
    const body = this.body
    if (!body || this.toBuild.length > this.sections.length - 9) {
      // Wait for the ground under your feet before you can fall.
      return
    }
    let fx = this.stick.x
    let fz = this.stick.y
    if (this.keys.has('KeyW') || this.keys.has('ArrowUp')) fz -= 1
    if (this.keys.has('KeyS') || this.keys.has('ArrowDown')) fz += 1
    if (this.keys.has('KeyA') || this.keys.has('ArrowLeft')) fx -= 1
    if (this.keys.has('KeyD') || this.keys.has('ArrowRight')) fx += 1
    const len = Math.hypot(fx, fz)
    if (len > 1) {
      fx /= len
      fz /= len
    }
    const sin = Math.sin(this.yaw)
    const cos = Math.cos(this.yaw)
    body.vx = (fx * cos + fz * sin) * WALK_SPEED
    body.vz = (-fx * sin + fz * cos) * WALK_SPEED
    if ((this.jumpHeld || this.keys.has('Space')) && body.onGround) body.vy = JUMP_SPEED
    else if (this.autoJump && Math.hypot(this.stick.x, this.stick.y) > 0.3 && shouldAutoJump(this.blocks, this.size, body, body.vx, body.vz)) body.vy = JUMP_SPEED
    const wasOnGround = body.onGround
    const fallSpeed = -body.vy
    const fromX = body.x
    const fromZ = body.z
    step(this.blocks, this.size, body, dt)
    if (body.onGround && !wasOnGround && fallSpeed > 6) this.cb.onSound?.({ kind: 'land', speed: fallSpeed })
    if (body.onGround) {
      // A footstep every block and a half walked on the ground.
      this.walked += Math.hypot(body.x - fromX, body.z - fromZ)
      if (this.walked >= 1.5) {
        this.walked = 0
        this.cb.onSound?.({ kind: 'step', block: this.blockAt(Math.floor(body.x), Math.floor(body.y - 0.05), Math.floor(body.z)) })
      }
    }
    this.camera.position.set(body.x, body.y + EYES, body.z)
    this.camera.rotation.set(this.pitch, this.yaw, 0, 'YXZ')
    // What the crosshair is on.
    const dir = new THREE.Vector3(0, 0, -1).applyEuler(this.camera.rotation)
    this.target = aim(this.blocks, this.size, body.x, body.y + EYES, body.z, dir.x, dir.y, dir.z, REACH)
    // A finger held still turns into breaking; the block it holds is shown first.
    const now = performance.now()
    let held: { x: number; y: number } | null = null
    for (const f of this.fingers.values()) {
      if (f.kind !== 'screen' || f.moved) continue
      if (!f.holding && now - f.t0 >= HOLD_MS) {
        f.holding = true
        this.breakAim = { x: f.x, y: f.y }
        this.breakHeld = true
        this.breakGrace = 0
        this.actionWait = 0
      }
      if (f.holding || now - f.t0 >= PREVIEW_MS) held = { x: f.x, y: f.y }
    }
    // Mouse: the crosshair's block is outlined. Touch: only a held block, lit up.
    const heldHit = held ? this.aimAt(held.x, held.y) : null
    this.outline.visible = !this.touchMode && !!this.target
    if (this.target) this.outline.position.set(this.target.x + 0.5, this.target.y + 0.5, this.target.z + 0.5)
    this.holdBox.visible = !!heldHit
    if (heldHit) this.holdBox.position.set(heldHit.x + 0.5, heldHit.y + 0.5, heldHit.z + 0.5)
    // Held or just-tapped Place and Break, now that you and the crosshair are where they are.
    this.actionWait = Math.max(0, this.actionWait - dt)
    this.placeGrace = Math.max(0, this.placeGrace - dt)
    if (!this.placeHeld && this.placeGrace === 0) this.placeAim = null
    this.breakGrace = Math.max(0, this.breakGrace - dt)
    this.tryHeld()
    // Everyone else glides to where they last said they were.
    const k = 1 - Math.exp(-dt * 12)
    for (const o of this.others.values()) {
      o.group.position.lerp(o.target, k)
      let dy = o.yaw - o.group.rotation.y
      dy = Math.atan2(Math.sin(dy), Math.cos(dy))
      o.group.rotation.y += dy * k
    }
    this.sinceSend += dt
    if (this.sinceSend >= SEND_EVERY) {
      this.sinceSend = 0
      const p: Pos = [body.x, body.y, body.z, this.yaw, this.pitch].map((v) => Math.round(v * 100) / 100) as Pos
      const key = p.join(',')
      if (key !== this.lastSent) {
        this.lastSent = key
        this.cb.sendPosition(p)
      }
    }
  }

  /** What the view holds now, for the live test (labproof_world). */
  probe() {
    const b = this.body
    return {
      me: b ? { x: b.x, y: b.y, z: b.z, onGround: b.onGround } : null,
      yaw: this.yaw,
      pitch: this.pitch,
      drawn: this.sections.length > 0 && this.toBuild.length === 0,
      target: this.target,
      held: this.holdBox.visible,
      touchMode: this.touchMode,
      fingers: [...this.fingers.values()].map((f) => ({ ...f })),
      jumpHeld: this.jumpHeld,
      others: [...this.others].map(([id, o]) => ({ id, name: o.name, x: o.group.position.x, y: o.group.position.y, z: o.group.position.z, seen: o.seen })),
    }
  }

  /** Sends where you are on the next frame, even if you did not move (after a reconnect). */
  resendPosition() {
    this.lastSent = ''
  }

  stop() {
    this.running = false
    cancelAnimationFrame(this.frame)
  }

  dispose() {
    this.stop()
    for (const c of this.cleanups) c()
    this.cleanups = []
    this.clearPlayers()
    for (const s of this.sections) {
      for (const m of [s.opaque, s.glass]) m?.geometry.dispose()
    }
    this.solidMaterial.dispose()
    this.glassMaterial.dispose()
    this.atlas.dispose()
    this.holdBox.geometry.dispose()
    ;(this.holdBox.material as THREE.Material).dispose()
    this.renderer.dispose()
    if (document.pointerLockElement === this.canvas) document.exitPointerLock()
  }
}


/** The block patterns (textures.ts) as a texture: sharp up close, smoothed far away. */
function patternAtlas(): THREE.DataTexture {
  const t = new THREE.DataTexture(buildAtlas(), ATLAS_W, ATLAS_H, THREE.RGBAFormat)
  t.magFilter = THREE.NearestFilter
  t.minFilter = THREE.LinearMipmapLinearFilter
  t.generateMipmaps = true
  t.colorSpace = THREE.NoColorSpace
  t.needsUpdate = true
  return t
}
