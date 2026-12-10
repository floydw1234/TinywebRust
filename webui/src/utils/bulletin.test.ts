import { describe, expect, it } from 'vitest'
import type { NodeGroup } from '../api'
import { bulletinGroup, isNeighborhoodKind, pinnedAdultsGroup } from './bulletin'

const g = (name: string): NodeGroup => ({
  group_id: name,
  name,
  creator: '',
  created_at: 0,
  members: [],
})

describe('bulletin board helpers (P5)', () => {
  it('recognizes only the neighborhood kind', () => {
    expect(isNeighborhoodKind('neighborhood')).toBe(true)
    expect(isNeighborhoodKind('home')).toBe(false)
    expect(isNeighborhoodKind(null)).toBe(false)
    expect(isNeighborhoodKind(undefined)).toBe(false)
  })

  it('pins the adults group and picks the bulletin group', () => {
    const groups = [g('Bulletin'), g('Adults'), g('Kids Corner')]
    expect(pinnedAdultsGroup(groups)?.name).toBe('Adults')
    expect(bulletinGroup(groups)?.name).toBe('Bulletin')
  })

  it('falls back to the first non-adults group for bulletin chat', () => {
    const groups = [g('Adults Chat'), g('Everyone')]
    expect(pinnedAdultsGroup(groups)?.name).toBe('Adults Chat')
    expect(bulletinGroup(groups)?.name).toBe('Everyone')
    expect(bulletinGroup([])).toBe(null)
  })
})
