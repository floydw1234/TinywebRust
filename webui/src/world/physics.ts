/**
 * Walking and aiming in the block world: a person is a box 0.6 wide and
 * 1.8 tall that falls, jumps and stops at blocks; the crosshair finds the
 * first block within reach and the face it hit.
 */
import { AIR, blockAt, type Size } from './protocol'

export const HALF_WIDTH = 0.3
export const TALL = 1.8
export const EYES = 1.6
export const GRAVITY = 28
export const JUMP_SPEED = 8.6
export const WALK_SPEED = 4.6

export interface Body {
  /** Feet: centre of the bottom of the box. */
  x: number
  y: number
  z: number
  vx: number
  vy: number
  vz: number
  onGround: boolean
}

export function solidAt(blocks: Uint8Array, size: Size, x: number, y: number, z: number): boolean {
  return blockAt(blocks, size, Math.floor(x), Math.floor(y), Math.floor(z)) !== AIR
}

/** Whether a box at feet (x, y, z) overlaps any block. */
export function overlaps(blocks: Uint8Array, size: Size, x: number, y: number, z: number): boolean {
  const eps = 1e-4
  for (let bx = Math.floor(x - HALF_WIDTH + eps); bx <= Math.floor(x + HALF_WIDTH - eps); bx++) {
    for (let by = Math.floor(y + eps); by <= Math.floor(y + TALL - eps); by++) {
      for (let bz = Math.floor(z - HALF_WIDTH + eps); bz <= Math.floor(z + HALF_WIDTH - eps); bz++) {
        if (blockAt(blocks, size, bx, by, bz) !== AIR) return true
      }
    }
  }
  return false
}

/**
 * Moves the body for `dt` seconds, one axis at a time so it slides along
 * walls, with gravity; it stops at blocks and stands on them.
 */
export function step(blocks: Uint8Array, size: Size, body: Body, dt: number): void {
  body.vy = Math.max(body.vy - GRAVITY * dt, -40)
  // Small steps, so a fast fall never passes through a block.
  const parts = Math.max(1, Math.ceil((Math.abs(body.vy) + Math.abs(body.vx) + Math.abs(body.vz)) * dt / 0.25))
  const h = dt / parts
  body.onGround = false
  for (let i = 0; i < parts; i++) {
    for (const axis of ['x', 'z', 'y'] as const) {
      const v = axis === 'x' ? body.vx : axis === 'y' ? body.vy : body.vz
      if (v === 0) continue
      const before = body[axis]
      body[axis] = before + v * h
      if (overlaps(blocks, size, body.x, body.y, body.z)) {
        // Up against a block: move flush to its face (faces are on whole
        // numbers, and a step is never longer than a quarter block).
        const reach = axis === 'y' ? (v > 0 ? TALL : 0) : HALF_WIDTH
        const flush = v > 0 ? Math.ceil(before + reach) - reach : Math.floor(before - reach) + reach
        body[axis] = flush
        if (overlaps(blocks, size, body.x, body.y, body.z) || Math.abs(flush - before) > Math.abs(v * h)) body[axis] = before
        if (axis === 'y') {
          if (v < 0) body.onGround = true
          body.vy = 0
        }
      }
    }
  }
  // The map's edges hold everyone in.
  body.x = Math.min(Math.max(body.x, HALF_WIDTH), size.w - HALF_WIDTH)
  body.z = Math.min(Math.max(body.z, HALF_WIDTH), size.d - HALF_WIDTH)
}

/**
 * Auto jump (touch controls): whether walking in direction (dx, dz) runs
 * you into a step one block high that you could stand on. Only on the
 * ground; a wall two high, a low ceiling above you or a wall you are only
 * walking along gives no jump.
 */
export function shouldAutoJump(blocks: Uint8Array, size: Size, body: Body, dx: number, dz: number): boolean {
  if (!body.onGround) return false
  const len = Math.hypot(dx, dz)
  if (len < 0.2) return false
  // A little ahead, the way you are walking.
  const ax = body.x + (dx / len) * AHEAD
  const az = body.z + (dz / len) * AHEAD
  // Something in the way at your feet...
  if (!overlaps(blocks, size, ax, body.y, az)) return false
  // ...room to stand one block up, there and on the way up (no ceiling, no second block).
  if (overlaps(blocks, size, body.x, body.y + 1, body.z)) return false
  if (overlaps(blocks, size, ax, body.y + 1, az)) return false
  return true
}

/** How far ahead auto jump looks for a step (blocks). */
const AHEAD = 0.12

export interface Hit {
  x: number
  y: number
  z: number
  /** The face it hit, as the step out of the block: where a new block goes. */
  nx: number
  ny: number
  nz: number
}

/** The first block along a ray within `reach` (stepping cell by cell). */
export function aim(
  blocks: Uint8Array,
  size: Size,
  ox: number,
  oy: number,
  oz: number,
  dx: number,
  dy: number,
  dz: number,
  reach: number,
): Hit | null {
  let x = Math.floor(ox)
  let y = Math.floor(oy)
  let z = Math.floor(oz)
  const sx = Math.sign(dx)
  const sy = Math.sign(dy)
  const sz = Math.sign(dz)
  const tdx = sx !== 0 ? Math.abs(1 / dx) : Infinity
  const tdy = sy !== 0 ? Math.abs(1 / dy) : Infinity
  const tdz = sz !== 0 ? Math.abs(1 / dz) : Infinity
  let tx = sx > 0 ? (x + 1 - ox) * tdx : sx < 0 ? (ox - x) * tdx : Infinity
  let ty = sy > 0 ? (y + 1 - oy) * tdy : sy < 0 ? (oy - y) * tdy : Infinity
  let tz = sz > 0 ? (z + 1 - oz) * tdz : sz < 0 ? (oz - z) * tdz : Infinity
  let nx = 0
  let ny = 0
  let nz = 0
  let t = 0
  while (t <= reach) {
    if (y >= 0 && y < size.h && x >= 0 && z >= 0 && x < size.w && z < size.d) {
      const b = blockAt(blocks, size, x, y, z)
      if (b !== AIR) return { x, y, z, nx, ny, nz }
    }
    if (tx < ty && tx < tz) {
      x += sx
      t = tx
      tx += tdx
      nx = -sx
      ny = 0
      nz = 0
    } else if (ty < tz) {
      y += sy
      t = ty
      ty += tdy
      nx = 0
      ny = -sy
      nz = 0
    } else {
      z += sz
      t = tz
      tz += tdz
      nx = 0
      ny = 0
      nz = -sz
    }
  }
  return null
}

/** Whether a new block at (x, y, z) would be inside the body. */
export function blockInBody(body: Body, x: number, y: number, z: number): boolean {
  return (
    x + 1 > body.x - HALF_WIDTH &&
    x < body.x + HALF_WIDTH &&
    z + 1 > body.z - HALF_WIDTH &&
    z < body.z + HALF_WIDTH &&
    y + 1 > body.y &&
    y < body.y + TALL
  )
}
