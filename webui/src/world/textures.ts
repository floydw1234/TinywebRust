/**
 * Block Builder's block patterns, drawn here in code: no image files. Each
 * kind of block gets a 16 x 16 pattern of light and shade (planks get
 * boards, stone gets specks and cracks, glass gets a frame and streaks),
 * which the drawing multiplies with the block's own colour. Two tiles per
 * kind: column 0 for the sides, column 1 for the top and bottom.
 *
 * Everything is greyscale near white, so the colours stay the ones in
 * protocol.ts, and blurring between neighbouring tiles far away (mipmaps)
 * only averages light, never colour.
 */
import { BEDROCK, DIRT, GLASS, GRASS, LEAVES, PLANKS, SAND, STONE, WOOD } from './protocol'

export const TILE = 16
/** Rows in the atlas: one per block id 0..9 (row 0, air, is unused). */
export const ROWS = 10
export const ATLAS_W = TILE * 2
export const ATLAS_H = TILE * ROWS

/** A steady pseudo-random number in [0, 1) for a tile pixel. */
function rand(kind: number, part: number, x: number, y: number, salt = 0): number {
  let h = (kind * 374761393) ^ (part * 668265263) ^ (x * 2246822519) ^ (y * 3266489917) ^ (salt * 1274126177)
  h = Math.imul(h ^ (h >>> 15), 2246822519)
  h = Math.imul(h ^ (h >>> 13), 3266489917)
  return ((h ^ (h >>> 16)) >>> 0) / 4294967296
}

/** Light (0..1) and see-through (0..1, glass only) of one pixel. y = 0 is the bottom row. */
function pixel(kind: number, top: boolean, x: number, y: number): [number, number] {
  const part = top ? 1 : 0
  const r = rand(kind, part, x, y)
  switch (kind) {
    case GRASS:
      if (top) return [r < 0.18 ? 0.84 : r > 0.9 ? 1 : 0.93, 1]
      return [r < 0.22 ? 0.82 : r > 0.92 ? 1 : 0.92, 1]
    case DIRT: {
      // Clumps: a speck darkens its right-hand neighbour too.
      const left = rand(kind, part, (x + TILE - 1) % TILE, y)
      return [r < 0.15 || left < 0.15 ? 0.8 : r > 0.93 ? 1 : 0.92, 1]
    }
    case STONE: {
      // Specks, plus two thin cracks of our own shape.
      const crack = top ? (x + y * 3) % 11 === 0 && y > 3 && y < 12 : (x * 2 + y) % 13 === 0 && x > 2 && x < 10
      if (crack) return [0.74, 1]
      return [r < 0.12 ? 0.82 : r > 0.88 ? 1 : 0.9 + r * 0.04, 1]
    }
    case SAND:
      return [r < 0.25 ? 0.9 : r > 0.85 ? 1 : 0.95, 1]
    case WOOD: {
      if (top) {
        // Rings around the middle.
        const d = Math.hypot(x - 7.5, y - 7.5)
        return [Math.floor(d) % 3 === 0 ? 0.8 : 0.95 - r * 0.04, 1]
      }
      // Bark: up-and-down grooves that wander a little.
      const groove = (x + Math.floor(rand(kind, 9, 0, Math.floor(y / 4)) * 2)) % 4 === 0
      return [groove ? 0.74 : 0.92 + r * 0.06, 1]
    }
    case LEAVES:
      // Blotchy: darker gaps between bunches.
      return [r < 0.28 ? 0.72 : r > 0.86 ? 1 : 0.9, 1]
    case PLANKS: {
      // Boards four pixels tall with a seam between them, each board's joint in its own place.
      if (y % 4 === 3) return [0.76, 1]
      const board = Math.floor(y / 4)
      const joint = Math.floor(rand(kind, part, 0, board, 7) * TILE)
      if (x === joint) return [0.8, 1]
      return [0.93 + rand(kind, part, x >> 2, y, 3) * 0.05, 1]
    }
    case GLASS: {
      // A frame round the edge and two slanting streaks; the rest mostly clear.
      const edge = x === 0 || y === 0 || x === TILE - 1 || y === TILE - 1
      if (edge) return [1, 1]
      const streak = x - y === 3 || x - y === 4 || x - y === -6
      return streak ? [1, 0.8] : [1, 0.45]
    }
    case BEDROCK:
      return [r < 0.35 ? 0.7 : r > 0.8 ? 1 : 0.85, 1]
    default:
      return [1, 1]
  }
}

/** The whole atlas as RGBA bytes, row 0 at the bottom (as WebGL reads it). */
export function buildAtlas(): Uint8Array {
  const data = new Uint8Array(ATLAS_W * ATLAS_H * 4)
  for (let kind = 0; kind < ROWS; kind++) {
    for (let col = 0; col < 2; col++) {
      for (let y = 0; y < TILE; y++) {
        for (let x = 0; x < TILE; x++) {
          const [light, alpha] = pixel(kind, col === 1, x, y)
          const i = ((kind * TILE + y) * ATLAS_W + col * TILE + x) * 4
          const g = Math.round(Math.min(1, Math.max(0, light)) * 255)
          data[i] = g
          data[i + 1] = g
          data[i + 2] = g
          data[i + 3] = Math.round(alpha * 255)
        }
      }
    }
  }
  return data
}

/** Atlas coordinates (0..1) of point (u, v) in 0..1 on a face of a kind. */
export function atlasUv(kind: number, top: boolean, u: number, v: number): [number, number] {
  // Kept a hair inside the tile so neighbours never bleed in up close.
  const e = 0.01
  const cu = Math.min(1 - e, Math.max(e, u))
  const cv = Math.min(1 - e, Math.max(e, v))
  return [((top ? 1 : 0) + cu) / 2, (kind + cv) / ROWS]
}
