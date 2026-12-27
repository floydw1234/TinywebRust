/**
 * Turns one 16 x 16 column section of the map into faces to draw: only
 * faces that border air (or glass) are made, each corner is shaded by how
 * closed in it is, and glass goes in a mesh of its own so it can be
 * drawn see-through. Each face also says where it falls in the pattern
 * atlas made in textures.ts.
 */
import { AIR, BEDROCK, GLASS, blockAt, kindOf, type Size } from './protocol'
import { atlasUv } from './textures'

export const SECTION = 16

export interface MeshData {
  positions: Float32Array
  colors: Float32Array
  /** Where each corner falls in the pattern atlas (textures.ts). */
  uvs: Float32Array
  indices: Uint32Array
  faces: number
}

export interface SectionMesh {
  opaque: MeshData
  glass: MeshData
}

interface Face {
  n: [number, number, number]
  axis: 0 | 1 | 2
  corners: [number, number, number][]
  /** Which of the kind's colours: 0 top, 1 side, 2 bottom. */
  part: 0 | 1 | 2
  light: number
}

/** Corners in counter-clockwise order seen from outside. */
const FACES: Face[] = [
  { n: [1, 0, 0], axis: 0, corners: [[1, 0, 0], [1, 1, 0], [1, 1, 1], [1, 0, 1]], part: 1, light: 0.82 },
  { n: [-1, 0, 0], axis: 0, corners: [[0, 0, 1], [0, 1, 1], [0, 1, 0], [0, 0, 0]], part: 1, light: 0.82 },
  { n: [0, 1, 0], axis: 1, corners: [[0, 1, 0], [0, 1, 1], [1, 1, 1], [1, 1, 0]], part: 0, light: 1.0 },
  { n: [0, -1, 0], axis: 1, corners: [[0, 0, 0], [1, 0, 0], [1, 0, 1], [0, 0, 1]], part: 2, light: 0.55 },
  { n: [0, 0, 1], axis: 2, corners: [[1, 0, 1], [1, 1, 1], [0, 1, 1], [0, 0, 1]], part: 1, light: 0.7 },
  { n: [0, 0, -1], axis: 2, corners: [[0, 0, 0], [0, 1, 0], [1, 1, 0], [1, 0, 0]], part: 1, light: 0.7 },
]

const AO = [0.5, 0.68, 0.84, 1]

/** Whether a block hides what is behind it (glass and air do not). */
function opaque(b: number): boolean {
  return b !== AIR && b !== GLASS
}

/** A small steady wobble per block, so flat colours read as texture. */
function wobble(x: number, y: number, z: number): number {
  let h = (x * 73856093) ^ (y * 19349663) ^ (z * 83492791)
  h = (h ^ (h >>> 13)) * 1274126177
  return 0.94 + ((h >>> 0) % 1000) / 1000 * 0.12
}

class Builder {
  positions: number[] = []
  colors: number[] = []
  uvs: number[] = []
  indices: number[] = []
  faces = 0

  quad(corners: number[][], rgb: [number, number, number], shade: number[], uvs: number[], flip: boolean) {
    const base = this.positions.length / 3
    for (let i = 0; i < 4; i++) {
      this.positions.push(corners[i][0], corners[i][1], corners[i][2])
      this.colors.push(rgb[0] * shade[i], rgb[1] * shade[i], rgb[2] * shade[i])
    }
    this.uvs.push(...uvs)
    if (flip) this.indices.push(base + 1, base + 2, base + 3, base + 1, base + 3, base)
    else this.indices.push(base, base + 1, base + 2, base, base + 2, base + 3)
    this.faces++
  }

  done(): MeshData {
    return {
      positions: new Float32Array(this.positions),
      colors: new Float32Array(this.colors),
      uvs: new Float32Array(this.uvs),
      indices: new Uint32Array(this.indices),
      faces: this.faces,
    }
  }
}

function rgbOf(hex: number): [number, number, number] {
  // To linear light, as three.js draws vertex colours.
  const lin = (c: number) => Math.pow(c / 255, 2.2)
  return [lin((hex >> 16) & 255), lin((hex >> 8) & 255), lin(hex & 255)]
}

const colourCache = new Map<number, [number, number, number]>()
function colour(hex: number): [number, number, number] {
  let c = colourCache.get(hex)
  if (!c) {
    c = rgbOf(hex)
    colourCache.set(hex, c)
  }
  return c
}

/** The faces of section (sx, sz): columns sx*16 .. sx*16+15 by sz*16 .. sz*16+15. */
export function buildSection(blocks: Uint8Array, size: Size, sx: number, sz: number): SectionMesh {
  const solid = new Builder()
  const glass = new Builder()
  const at = (x: number, y: number, z: number) => blockAt(blocks, size, x, y, z)
  const x0 = sx * SECTION
  const z0 = sz * SECTION
  for (let y = 0; y < size.h; y++) {
    for (let z = z0; z < Math.min(z0 + SECTION, size.d); z++) {
      for (let x = x0; x < Math.min(x0 + SECTION, size.w); x++) {
        const b = blocks[(y * size.d + z) * size.w + x]
        if (b === AIR) continue
        const kind = kindOf(b)
        if (!kind) continue
        const isGlass = b === GLASS
        for (const f of FACES) {
          const nb = at(x + f.n[0], y + f.n[1], z + f.n[2])
          // The bottom layer's underside and the map's outer walls are never seen.
          if (nb === BEDROCK && b === BEDROCK) continue
          if (isGlass ? nb !== AIR : opaque(nb)) continue
          if (y === 0 && f.n[1] === -1) continue
          const hex = f.part === 0 ? kind.top : f.part === 1 ? kind.side : kind.bottom
          const w = wobble(x, y, z)
          const base = colour(hex)
          const rgb: [number, number, number] = [base[0] * w * f.light, base[1] * w * f.light, base[2] * w * f.light]
          const shade: number[] = []
          const corners: number[][] = []
          const uvs: number[] = []
          for (const c of f.corners) {
            corners.push([x + c[0], y + c[1], z + c[2]])
            // Sides run the pattern upright; tops and bottoms lie flat.
            const [fu, fv] = f.axis === 0 ? [c[2], c[1]] : f.axis === 2 ? [c[0], c[1]] : [c[0], c[2]]
            uvs.push(...atlasUv(b, f.part !== 1, fu, fv))
            if (isGlass) {
              shade.push(1)
              continue
            }
            // The three cells around this corner, one step out from the face.
            const ox = x + f.n[0]
            const oy = y + f.n[1]
            const oz = z + f.n[2]
            const d = [c[0] * 2 - 1, c[1] * 2 - 1, c[2] * 2 - 1]
            const t = [0, 1, 2].filter((a) => a !== f.axis)
            const step = (a: number) => [a === 0 ? d[0] : 0, a === 1 ? d[1] : 0, a === 2 ? d[2] : 0]
            const u = step(t[0])
            const v = step(t[1])
            const s1 = opaque(at(ox + u[0], oy + u[1], oz + u[2])) ? 1 : 0
            const s2 = opaque(at(ox + v[0], oy + v[1], oz + v[2])) ? 1 : 0
            const cn = opaque(at(ox + u[0] + v[0], oy + u[1] + v[1], oz + u[2] + v[2])) ? 1 : 0
            shade.push(AO[s1 && s2 ? 0 : 3 - (s1 + s2 + cn)])
          }
          const flip = shade[0] + shade[2] < shade[1] + shade[3]
          ;(isGlass ? glass : solid).quad(corners, rgb, shade, uvs, flip)
        }
      }
    }
  }
  return { opaque: solid.done(), glass: glass.done() }
}
