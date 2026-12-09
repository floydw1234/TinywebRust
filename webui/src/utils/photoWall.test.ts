import { describe, expect, it } from 'vitest'
import { nextWallIndex, prevWallIndex, WALL_ADVANCE_MS } from './photoWall'

describe('photo wall rotation', () => {
  it('pins the advance interval to 6000 ms', () => {
    expect(WALL_ADVANCE_MS).toBe(6000)
  })

  it('next advances by one and wraps to 0 at the end', () => {
    expect(nextWallIndex(0, 3)).toBe(1)
    expect(nextWallIndex(1, 3)).toBe(2)
    expect(nextWallIndex(2, 3)).toBe(0)
  })

  it('prev goes back one and wraps to count - 1', () => {
    expect(prevWallIndex(2, 3)).toBe(1)
    expect(prevWallIndex(1, 3)).toBe(0)
    expect(prevWallIndex(0, 3)).toBe(2)
  })

  it('returns 0 when count is empty', () => {
    expect(nextWallIndex(0, 0)).toBe(0)
    expect(prevWallIndex(0, 0)).toBe(0)
    expect(nextWallIndex(2, 0)).toBe(0)
    expect(prevWallIndex(2, 0)).toBe(0)
    expect(nextWallIndex(0, -1)).toBe(0)
    expect(prevWallIndex(0, -1)).toBe(0)
  })

  it('returns 0 for a single photo', () => {
    expect(nextWallIndex(0, 1)).toBe(0)
    expect(prevWallIndex(0, 1)).toBe(0)
  })
})
