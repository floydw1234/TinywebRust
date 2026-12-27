import { describe, expect, it } from 'vitest'
import { AIR, BEDROCK, GLASS, PLANKS, STONE, cell, decodeMap, parseMessage, type Size } from './protocol'
import { buildSection } from './mesher'
import { JUMP_SPEED, WALK_SPEED, aim, blockInBody, overlaps, shouldAutoJump, step, type Body } from './physics'
import { worldSocketUrl } from '../api'
import { ATLAS_H, ATLAS_W, ROWS, TILE, atlasUv, buildAtlas } from './textures'
import { parseTicket } from './inapp'

const size: Size = { w: 32, d: 32, h: 16 }

/** The box's coding: (kind, run as LEB128) pairs after a 1. */
function encode(blocks: Uint8Array): Uint8Array {
  const out = [1]
  let i = 0
  while (i < blocks.length) {
    const kind = blocks[i]
    let run = 1
    while (i + run < blocks.length && blocks[i + run] === kind) run++
    out.push(kind)
    let n = run
    for (;;) {
      const byte = n & 0x7f
      n = Math.floor(n / 128)
      if (n === 0) {
        out.push(byte)
        break
      }
      out.push(byte | 0x80)
    }
    i += run
  }
  return new Uint8Array(out)
}

/** Flat ground: the bottom layer, stone up to y = 3, air above. */
function flat(): Uint8Array {
  const b = new Uint8Array(size.w * size.d * size.h)
  for (let z = 0; z < size.d; z++) {
    for (let x = 0; x < size.w; x++) {
      b[cell(size, x, 0, z)] = BEDROCK
      for (let y = 1; y <= 3; y++) b[cell(size, x, y, z)] = STONE
    }
  }
  return b
}

describe('the map from the box', () => {
  it('decodes exactly what the box coded', () => {
    const b = flat()
    b[cell(size, 5, 4, 5)] = PLANKS
    expect(decodeMap(encode(b), size)).toEqual(b)
  })
  it('refuses a broken or wrong-sized map', () => {
    const coded = encode(flat())
    expect(() => decodeMap(coded.slice(0, -1), size)).toThrow()
    expect(() => decodeMap(coded, { ...size, h: 17 })).toThrow()
    expect(() => decodeMap(new Uint8Array([2, 1, 1]), size)).toThrow()
  })
  it('reads messages and ignores anything else', () => {
    expect(parseMessage('{"t":"leave","id":3}')).toEqual({ t: 'leave', id: 3 })
    expect(parseMessage('nope')).toBeNull()
    expect(parseMessage('{"x":1}')).toBeNull()
  })
})

describe('drawing a section', () => {
  it('draws only the faces that show', () => {
    const b = new Uint8Array(size.w * size.d * size.h)
    b[cell(size, 4, 5, 4)] = STONE
    expect(buildSection(b, size, 0, 0).opaque.faces).toBe(6)
    b[cell(size, 5, 5, 4)] = STONE
    expect(buildSection(b, size, 0, 0).opaque.faces).toBe(10)
  })
  it('keeps glass apart, and shows what is behind it', () => {
    const b = new Uint8Array(size.w * size.d * size.h)
    b[cell(size, 4, 5, 4)] = STONE
    b[cell(size, 5, 5, 4)] = GLASS
    const m = buildSection(b, size, 0, 0)
    expect(m.opaque.faces).toBe(6)
    expect(m.glass.faces).toBe(5)
  })
  it('draws flat ground as its top only, and each section on its own', () => {
    const m = buildSection(flat(), size, 1, 0)
    expect(m.opaque.faces).toBe(16 * 16)
    expect(m.opaque.positions.length).toBe(16 * 16 * 4 * 3)
    expect(Math.min(...Array.from(m.opaque.positions.filter((_, i) => i % 3 === 0)))).toBe(16)
  })
})

describe('walking and aiming', () => {
  const body = (): Body => ({ x: 10.5, y: 8, z: 10.5, vx: 0, vy: 0, vz: 0, onGround: false })
  it('falls onto the ground and stands there', () => {
    const b = flat()
    const p = body()
    for (let i = 0; i < 120; i++) step(b, size, p, 1 / 60)
    expect(p.y).toBeCloseTo(4, 3)
    expect(p.onGround).toBe(true)
  })
  it('stops at a wall and slides along it', () => {
    const b = flat()
    for (let y = 4; y < 8; y++) b[cell(size, 12, y, 10)] = STONE
    const p = { ...body(), y: 4 }
    for (let i = 0; i < 120; i++) {
      p.vx = 4
      p.vz = 0
      step(b, size, p, 1 / 60)
    }
    expect(p.x).toBeLessThanOrEqual(12 - 0.3 + 1e-6)
    expect(overlaps(b, size, p.x, p.y, p.z)).toBe(false)
  })
  it('never leaves the map', () => {
    const p = { ...body(), x: 1, y: 4 }
    for (let i = 0; i < 120; i++) {
      p.vx = -5
      step(flat(), size, p, 1 / 60)
    }
    expect(p.x).toBeGreaterThanOrEqual(0.3)
  })
  it('aims at the first block and the face it hit', () => {
    const b = flat()
    const down = aim(b, size, 10.5, 5.6, 10.5, 0, -1, 0, 6)
    expect(down).toEqual({ x: 10, y: 3, z: 10, nx: 0, ny: 1, nz: 0 })
    b[cell(size, 13, 5, 10)] = PLANKS
    expect(aim(b, size, 10.5, 5.6, 10.5, 1, 0, 0, 6)).toEqual({ x: 13, y: 5, z: 10, nx: -1, ny: 0, nz: 0 })
    expect(aim(b, size, 10.5, 5.6, 10.5, 0, 1, 0, 6)).toBeNull()
    b[cell(size, 13, 5, 10)] = AIR
    expect(aim(b, size, 10.5, 5.6, 10.5, 1, 0, 0, 2)).toBeNull()
  })
  it('will not place a block inside you', () => {
    const p = { ...body(), y: 4 }
    expect(blockInBody(p, 10, 4, 10)).toBe(true)
    expect(blockInBody(p, 10, 5, 10)).toBe(true)
    expect(blockInBody(p, 10, 6, 10)).toBe(false)
    expect(blockInBody(p, 11, 4, 10)).toBe(false)
  })
})

describe('the socket address', () => {
  const page = (href: string) => new URL(href) as unknown as Location
  it('sits beside the API, over TLS when the page is', () => {
    expect(worldSocketUrl('ab12', '/api', page('https://box.example.test/#world'))).toBe('wss://box.example.test/api/world/ws?ticket=ab12')
    expect(worldSocketUrl('ab12', 'https://127.0.0.1:8000', page('http://localhost:5173/'))).toBe('wss://127.0.0.1:8000/world/ws?ticket=ab12')
    expect(worldSocketUrl('a b', '/api/', page('http://localhost:5173/'))).toBe('ws://localhost:5173/api/world/ws?ticket=a%20b')
  })
})

describe('block patterns, made in code', () => {
  const atlas = buildAtlas()
  const at = (kind: number, top: boolean, x: number, y: number) => {
    const i = ((kind * TILE + y) * ATLAS_W + (top ? TILE : 0) + x) * 4
    return { light: atlas[i], alpha: atlas[i + 3], grey: atlas[i] === atlas[i + 1] && atlas[i + 1] === atlas[i + 2] }
  }

  it('is greyscale near white, so the block colours stay ours', () => {
    expect(atlas.length).toBe(ATLAS_W * ATLAS_H * 4)
    for (let kind = 1; kind < ROWS; kind++) {
      for (const top of [false, true]) {
        let sum = 0
        for (let y = 0; y < TILE; y++) {
          for (let x = 0; x < TILE; x++) {
            const p = at(kind, top, x, y)
            expect(p.grey).toBe(true)
            expect(p.light).toBeGreaterThanOrEqual(170)
            sum += p.light
          }
        }
        // Each tile averages bright, so far-away blurring changes little.
        expect(sum / (TILE * TILE)).toBeGreaterThan(205)
      }
    }
  })

  it('gives planks seams, stone specks and glass a firm frame with clear panes', () => {
    expect(at(PLANKS, false, 5, 3).light).toBeLessThan(at(PLANKS, false, 5, 1).light)
    const stone = new Set<number>()
    for (let x = 0; x < TILE; x++) stone.add(at(STONE, false, x, 1).light)
    expect(stone.size).toBeGreaterThan(2)
    expect(at(GLASS, false, 0, 8).alpha).toBe(255)
    expect(at(GLASS, false, 10, 1).alpha).toBeLessThan(140)
    for (let y = 0; y < TILE; y++) expect(at(STONE, false, 3, y).alpha).toBe(255)
  })

  it('puts every face corner inside its own kind\'s tile', () => {
    const blocks = new Uint8Array(size.w * size.d * size.h)
    blocks[cell(size, 3, 4, 5)] = PLANKS
    blocks[cell(size, 8, 4, 5)] = GLASS
    const { opaque, glass } = buildSection(blocks, size, 0, 0)
    for (const [mesh, kind] of [[opaque, PLANKS], [glass, GLASS]] as const) {
      expect(mesh.uvs.length).toBe((mesh.positions.length / 3) * 2)
      for (let i = 0; i < mesh.uvs.length; i += 2) {
        const v = mesh.uvs[i + 1] * ROWS
        expect(v).toBeGreaterThan(kind)
        expect(v).toBeLessThan(kind + 1)
        expect(mesh.uvs[i]).toBeGreaterThan(0)
        expect(mesh.uvs[i]).toBeLessThan(1)
      }
    }
    // Tops use the second column, sides the first.
    expect(atlasUv(PLANKS, true, 0.5, 0.5)[0]).toBeGreaterThan(0.5)
    expect(atlasUv(PLANKS, false, 0.5, 0.5)[0]).toBeLessThan(0.5)
  })
})

describe('tickets from the iPhone app', () => {
  const t = 'ab'.repeat(16)
  it('takes the box\'s answer as text or as an object', () => {
    expect(parseTicket(JSON.stringify({ ticket: t, name: 'Cal', expires_in: 30 }))).toEqual({ ticket: t, name: 'Cal' })
    expect(parseTicket({ ticket: t })).toEqual({ ticket: t, name: '' })
  })
  it('says why when there is no ticket, keeping a refusal recognisable', () => {
    expect(() => parseTicket({ status: 401, error: 'Not enrolled' })).toThrow('401 Not enrolled')
    expect(() => parseTicket('not json')).toThrow('not a ticket')
    expect(() => parseTicket({ ticket: '../x' })).toThrow('no ticket')
    expect(() => parseTicket(null)).toThrow('no ticket')
  })
})

describe('auto jump (touch controls)', () => {
  /** Walks in direction (dx, dz) from (x, z) on the ground for some seconds, as the page does. */
  function walk(b: Uint8Array, x: number, z: number, dx: number, dz: number, seconds: number, auto = true) {
    const p: Body = { x, y: 4, z, vx: 0, vy: 0, vz: 0, onGround: false }
    for (let i = 0; i < 30; i++) step(b, size, p, 1 / 60)
    const len = Math.hypot(dx, dz)
    let jumps = 0
    let top = p.y
    for (let i = 0; i < seconds * 60; i++) {
      p.vx = (dx / len) * WALK_SPEED
      p.vz = (dz / len) * WALK_SPEED
      if (auto && shouldAutoJump(b, size, p, p.vx, p.vz)) {
        p.vy = JUMP_SPEED
        jumps++
      }
      step(b, size, p, 1 / 60)
      top = Math.max(top, p.y)
    }
    return { p, jumps, top }
  }
  const put = (b: Uint8Array, x: number, y: number, z: number, k = STONE) => { b[cell(size, x, y, z)] = k }

  it('steps up onto a block one high in the way', () => {
    const b = flat()
    put(b, 10, 4, 14)
    const { p, jumps } = walk(b, 10.5, 10.5, 0, 1, 2)
    expect(jumps).toBeGreaterThanOrEqual(1)
    expect(p.z).toBeGreaterThan(14.5)
  })

  it('does not hop at a wall two high, and stays put against it', () => {
    const b = flat()
    for (let x = 5; x < 16; x++) { put(b, x, 4, 14); put(b, x, 5, 14) }
    const { p, jumps, top } = walk(b, 10.5, 10.5, 0, 1, 2)
    expect(jumps).toBe(0)
    expect(top).toBeCloseTo(4, 3)
    expect(p.z).toBeLessThan(14)
  })

  it('does not hop under a low ceiling', () => {
    const b = flat()
    put(b, 10, 4, 14)
    // A roof two blocks over your head where you stand and beyond.
    for (let z = 9; z < 16; z++) put(b, 10, 6, z)
    const { jumps, top } = walk(b, 10.5, 10.5, 0, 1, 2)
    expect(jumps).toBe(0)
    expect(top).toBeCloseTo(4, 3)
  })

  it('does not hop walking along a wall', () => {
    const b = flat()
    for (let z = 5; z < 20; z++) put(b, 12, 4, z)
    const { p, jumps } = walk(b, 11.69, 6.5, 0, 1, 2)
    expect(jumps).toBe(0)
    expect(p.z).toBeGreaterThan(14)
  })

  it('steps up walking at an angle into it', () => {
    const b = flat()
    // A raised floor from z = 14 on, crossed at 45 degrees.
    for (let x = 5; x < 32; x++) for (let z = 14; z < 32; z++) put(b, x, 4, z)
    const { p, jumps } = walk(b, 8.5, 10.5, 1, 1, 1.5)
    expect(jumps).toBe(1)
    expect(p.y).toBeCloseTo(5, 3)
    expect(p.z).toBeGreaterThan(14)
  })

  it('climbs a stair one step after another, without extra hops', () => {
    const b = flat()
    // Five steps up along +z, each one higher and one block deep, landing on top.
    for (let k = 0; k < 5; k++) {
      for (let y = 4; y <= 4 + k; y++) put(b, 10, y, 13 + k)
    }
    for (let z = 18; z < 32; z++) for (let y = 4; y <= 8; y++) put(b, 10, y, z)
    const { p, jumps } = walk(b, 10.5, 10.5, 0, 1, 5)
    expect(p.y).toBeCloseTo(9, 3)
    expect(p.z).toBeGreaterThan(20)
    expect(jumps).toBe(5)
  })

  it('stays off for keyboard and mouse', () => {
    const b = flat()
    put(b, 10, 4, 14)
    const { jumps, top } = walk(b, 10.5, 10.5, 0, 1, 2, false)
    expect(jumps).toBe(0)
    expect(top).toBeCloseTo(4, 3)
  })
})
