/**
 * The family block world's map and messages, as the box sends them
 * (rust/src/world.rs). The box owns the world: the page shows it, sends
 * where you are and what you place or break, and the box answers with
 * every change anyone made (yours included).
 */

export const AIR = 0
export const GRASS = 1
export const DIRT = 2
export const STONE = 3
export const SAND = 4
export const WOOD = 5
export const LEAVES = 6
export const PLANKS = 7
export const GLASS = 8
export const BEDROCK = 9

export interface Kind {
  id: number
  name: string
  /** Colours for the top, the sides and the bottom. */
  top: number
  side: number
  bottom: number
}

/** The blocks people can place, in hotbar order. Our own look: plain colours. */
export const KINDS: Kind[] = [
  { id: GRASS, name: 'Grass', top: 0x6fbf4a, side: 0x7d6a3e, bottom: 0x8b5e3c },
  { id: DIRT, name: 'Dirt', top: 0x8b5e3c, side: 0x8b5e3c, bottom: 0x7a5234 },
  { id: STONE, name: 'Stone', top: 0x8d9095, side: 0x84878c, bottom: 0x7a7d82 },
  { id: SAND, name: 'Sand', top: 0xe6d6a0, side: 0xdcca92, bottom: 0xd2c088 },
  { id: WOOD, name: 'Wood', top: 0xb08a58, side: 0x6e4a2a, bottom: 0xb08a58 },
  { id: LEAVES, name: 'Leaves', top: 0x3f9a3c, side: 0x388a36, bottom: 0x2f7a2e },
  { id: PLANKS, name: 'Planks', top: 0xd1a868, side: 0xc49a5c, bottom: 0xb88e52 },
  { id: GLASS, name: 'Glass', top: 0xcdeef7, side: 0xcdeef7, bottom: 0xcdeef7 },
]

const BEDROCK_KIND: Kind = { id: BEDROCK, name: 'Bottom', top: 0x3b3b42, side: 0x3b3b42, bottom: 0x3b3b42 }

export function kindOf(id: number): Kind | undefined {
  return id === BEDROCK ? BEDROCK_KIND : KINDS.find((k) => k.id === id)
}

export interface Size {
  w: number
  d: number
  h: number
}

export function cell(size: Size, x: number, y: number, z: number): number {
  return (y * size.d + z) * size.w + x
}

/** The block at a place; outside the map is air (above) or solid (below and beside). */
export function blockAt(blocks: Uint8Array, size: Size, x: number, y: number, z: number): number {
  if (y < 0) return BEDROCK
  if (y >= size.h) return AIR
  if (x < 0 || z < 0 || x >= size.w || z >= size.d) return BEDROCK
  return blocks[cell(size, x, y, z)]
}

/**
 * The map from the box's first binary message: a 1, then (kind, run as a
 * LEB128 varint) pairs. Throws if it is broken or the wrong size.
 */
export function decodeMap(data: Uint8Array, size: Size): Uint8Array {
  if (data[0] !== 1) throw new Error('not a map')
  const total = size.w * size.d * size.h
  const out = new Uint8Array(total)
  let at = 0
  let i = 1
  while (i < data.length) {
    const kind = data[i++]
    let run = 0
    let shift = 0
    for (;;) {
      if (i >= data.length) throw new Error('map ends early')
      const byte = data[i++]
      run += (byte & 0x7f) * 2 ** shift
      if ((byte & 0x80) === 0) break
      shift += 7
      if (shift > 35) throw new Error('map run too long')
    }
    if (run === 0 || at + run > total) throw new Error('map is the wrong size')
    out.fill(kind, at, at + run)
    at += run
  }
  if (at !== total) throw new Error('map is the wrong size')
  return out
}

export type Pos = [number, number, number, number, number]

export type ServerMessage =
  | { t: 'hello'; you: number; name: string; spawn: [number, number, number]; players: { id: number; name: string; p: Pos | null }[]; size: [number, number, number]; reach: number }
  | { t: 'join'; id: number; name: string }
  | { t: 'leave'; id: number }
  | { t: 'pos'; id: number; p: Pos }
  | { t: 'set'; x: number; y: number; z: number; b: number; by?: number; no?: string }
  | { t: 'full'; why: string }

export function parseMessage(text: string): ServerMessage | null {
  try {
    const m = JSON.parse(text)
    return m && typeof m.t === 'string' ? (m as ServerMessage) : null
  } catch {
    return null
  }
}
