import { describe, expect, it, vi } from 'vitest'
import {
  FAMILY_PROFILES,
  FAMILY_PROFILES_KEY,
  applySnapshot,
  getActiveFamilyId,
  getFamilyDisplayName,
  getFamilyKind,
  getFamilyMeta,
  isHostedBase,
  kindForBase,
  normalizeFamilyKind,
  recordFamilyBase,
  setFamilyMeta,
  snapshotIdentity,
  switchFamily,
  type StorageLike,
} from './families'

class FakeStorage implements StorageLike {
  private map = new Map<string, string>()

  getItem(key: string): string | null {
    return this.map.has(key) ? (this.map.get(key) as string) : null
  }

  setItem(key: string, value: string): void {
    this.map.set(key, String(value))
  }

  removeItem(key: string): void {
    this.map.delete(key)
  }

  key(index: number): string | null {
    return [...this.map.keys()][index] ?? null
  }

  get length(): number {
    return this.map.size
  }

  dump(): Record<string, string> {
    return Object.fromEntries(this.map)
  }
}

function seedBlob(
  storage: FakeStorage,
  active: 'A' | 'B',
  snapshots: Partial<Record<'A' | 'B', Record<string, string>>> = {},
): void {
  storage.setItem(FAMILY_PROFILES_KEY, JSON.stringify({ active, snapshots }))
}

function readBlob(storage: FakeStorage): {
  active: string
  snapshots: Partial<Record<'A' | 'B', Record<string, string>>>
} {
  return JSON.parse(storage.getItem(FAMILY_PROFILES_KEY) as string)
}

describe('families', () => {
  it('defaults the active family to A when absent or corrupt', () => {
    const absent = new FakeStorage()
    expect(getActiveFamilyId(absent)).toBe('A')

    const corrupt = new FakeStorage()
    corrupt.setItem(FAMILY_PROFILES_KEY, 'not json{')
    expect(getActiveFamilyId(corrupt)).toBe('A')

    const badId = new FakeStorage()
    badId.setItem(FAMILY_PROFILES_KEY, JSON.stringify({ active: 'C', snapshots: {} }))
    expect(getActiveFamilyId(badId)).toBe('A')
  })

  it('switch A->B stores A identity under A, restores a pre-seeded B snapshot and sets node base', () => {
    const storage = new FakeStorage()
    storage.setItem('tinyweb_keypair', 'A-keypair')
    storage.setItem('tinyweb_group_sessions_v1', 'A-sessions')
    storage.setItem('tinyweb_node_base', 'https://localhost:8001')
    storage.setItem('other_key', 'keep')
    seedBlob(storage, 'A', {
      B: { tinyweb_keypair: 'B-keypair', tinyweb_enrollment: 'B-enrollment' },
    })

    expect(switchFamily('B', storage)).toBe(true)

    expect(getActiveFamilyId(storage)).toBe('B')
    expect(storage.getItem('tinyweb_keypair')).toBe('B-keypair')
    expect(storage.getItem('tinyweb_enrollment')).toBe('B-enrollment')
    expect(storage.getItem('tinyweb_group_sessions_v1')).toBeNull()
    expect(storage.getItem('tinyweb_node_base')).toBe('https://localhost:8001/d/parents')
    expect(storage.getItem('other_key')).toBe('keep')
    expect(readBlob(storage).snapshots.A).toEqual({
      tinyweb_keypair: 'A-keypair',
      tinyweb_group_sessions_v1: 'A-sessions',
    })
  })

  it('switch B->A restores A exact keys', () => {
    const storage = new FakeStorage()
    storage.setItem('tinyweb_keypair', 'A-keypair')
    storage.setItem('tinyweb_member_keypair', 'A-member')
    storage.setItem('tinyweb_group_state_v2', 'A-state')
    seedBlob(storage, 'A', {
      B: { tinyweb_keypair: 'B-keypair', tinyweb_device_keypair: 'B-device' },
    })

    expect(switchFamily('B', storage)).toBe(true)
    expect(storage.getItem('tinyweb_keypair')).toBe('B-keypair')

    expect(switchFamily('A', storage)).toBe(true)

    expect(getActiveFamilyId(storage)).toBe('A')
    expect(snapshotIdentity(storage)).toEqual({
      tinyweb_keypair: 'A-keypair',
      tinyweb_member_keypair: 'A-member',
      tinyweb_group_state_v2: 'A-state',
    })
    expect(storage.getItem('tinyweb_device_keypair')).toBeNull()
    expect(storage.getItem('tinyweb_node_base')).toBe('https://localhost:8001')
    expect(readBlob(storage).snapshots.B).toEqual({
      tinyweb_keypair: 'B-keypair',
      tinyweb_device_keypair: 'B-device',
    })
  })

  it('snapshots never contain tinyweb_node_base or the profiles key itself', () => {
    const storage = new FakeStorage()
    storage.setItem('tinyweb_keypair', 'k')
    storage.setItem('tinyweb_node_base', 'https://localhost:8001')
    seedBlob(storage, 'A', {})

    const snap = snapshotIdentity(storage)
    expect(snap).toEqual({ tinyweb_keypair: 'k' })
    expect(snap).not.toHaveProperty('tinyweb_node_base')
    expect(snap).not.toHaveProperty(FAMILY_PROFILES_KEY)

    expect(switchFamily('B', storage)).toBe(true)
    const stored = readBlob(storage).snapshots.A ?? {}
    expect(stored).toEqual({ tinyweb_keypair: 'k' })
    expect(stored).not.toHaveProperty('tinyweb_node_base')
    expect(stored).not.toHaveProperty(FAMILY_PROFILES_KEY)
  })

  it('carries keys with version suffixes by the prefix rule', () => {
    const storage = new FakeStorage()
    storage.setItem('tinyweb_group_sessions_v1', 's1')
    storage.setItem('tinyweb_group_state_v12', 'st')
    storage.setItem('tinyweb_group_plaintext_v3', 'p')
    storage.setItem('tinyweb_enrollment', 'e')
    storage.setItem('tinywebx', 'not-identity')
    seedBlob(storage, 'A', {})

    expect(snapshotIdentity(storage)).toEqual({
      tinyweb_group_sessions_v1: 's1',
      tinyweb_group_state_v12: 'st',
      tinyweb_group_plaintext_v3: 'p',
      tinyweb_enrollment: 'e',
    })

    expect(switchFamily('B', storage)).toBe(true)
    // Empty B snapshot clears identity keys.
    expect(snapshotIdentity(storage)).toEqual({})
    expect(storage.getItem('tinywebx')).toBe('not-identity')

    expect(switchFamily('A', storage)).toBe(true)
    expect(snapshotIdentity(storage)).toEqual({
      tinyweb_group_sessions_v1: 's1',
      tinyweb_group_state_v12: 'st',
      tinyweb_group_plaintext_v3: 'p',
      tinyweb_enrollment: 'e',
    })
  })

  it('switching to the already-active family returns false and changes nothing', () => {
    const storage = new FakeStorage()
    storage.setItem('tinyweb_keypair', 'A-keypair')
    storage.setItem('tinyweb_node_base', 'https://localhost:8001')
    seedBlob(storage, 'A', { B: { tinyweb_keypair: 'B-keypair' } })
    const before = storage.dump()

    expect(switchFamily('A', storage)).toBe(false)
    expect(storage.dump()).toEqual(before)
  })

  it('profiles carry kind: A is home, B is hosted (P4)', () => {
    expect(FAMILY_PROFILES.A.kind).toBe('home')
    expect(FAMILY_PROFILES.B.kind).toBe('hosted')
    expect(FAMILY_PROFILES.B.nodeBase).toContain('/d/parents')
  })

  it('hosted-base detection and kind follow the /d/<name> base', () => {
    expect(isHostedBase('https://localhost:8001/d/parents')).toBe(true)
    expect(isHostedBase('https://localhost:8001')).toBe(false)
    expect(kindForBase('https://box.example/d/clan-x')).toBe('hosted')
    expect(kindForBase('https://box.example')).toBe('home')
  })

  it('recordFamilyBase stores a hosted base unchanged and switching uses it', () => {
    const storage = new FakeStorage()
    storage.setItem('tinyweb_keypair', 'A-keypair')
    seedBlob(storage, 'A', {})
    recordFamilyBase(storage, 'B', 'https://localhost:8001/d/parents')
    expect(getFamilyMeta(storage, 'B')).toEqual({
      kind: 'hosted',
      nodeBase: 'https://localhost:8001/d/parents',
    })
    expect(getFamilyKind(storage, 'B')).toBe('hosted')
    expect(switchFamily('B', storage)).toBe(true)
    expect(storage.getItem('tinyweb_node_base')).toBe('https://localhost:8001/d/parents')
  })

  it('display name prefers the box-served household name, then the label', () => {
    const storage = new FakeStorage()
    seedBlob(storage, 'A', {})
    expect(getFamilyDisplayName(storage, 'A')).toBe('Family A')
    setFamilyMeta(storage, 'A', { householdName: 'Lab House A' })
    expect(getFamilyDisplayName(storage, 'A')).toBe('Lab House A')
    // Kind and meta survive a switch round-trip.
    storage.setItem('tinyweb_keypair', 'k')
    expect(switchFamily('B', storage)).toBe(true)
    expect(getFamilyDisplayName(storage, 'A')).toBe('Lab House A')
    expect(getFamilyKind(storage, 'A')).toBe('home')
  })

  it('helper membership kind round-trips in family meta', () => {
    const storage = new FakeStorage()
    seedBlob(storage, 'A', {})
    setFamilyMeta(storage, 'B', { membershipKind: 'helper' })
    expect(getFamilyMeta(storage, 'B').membershipKind).toBe('helper')
    setFamilyMeta(storage, 'B', { membershipKind: 'resident' })
    expect(getFamilyMeta(storage, 'B').membershipKind).toBe('resident')
  })

  it('unknown record kind logs a real error and is not silently kept', () => {
    const err = vi.spyOn(console, 'error').mockImplementation(() => {})
    expect(normalizeFamilyKind('spaceship')).toBeNull()
    expect(err).toHaveBeenCalled()
    const storage = new FakeStorage()
    storage.setItem(
      FAMILY_PROFILES_KEY,
      JSON.stringify({ active: 'A', snapshots: {}, meta: { A: { kind: 'spaceship' } } }),
    )
    // Falls back to the profile kind for display; the bad value is dropped.
    expect(getFamilyKind(storage, 'A')).toBe('home')
    expect(getFamilyMeta(storage, 'A').kind).toBeUndefined()
    err.mockRestore()
  })

  it('applySnapshot removes current identity keys then writes the snapshot', () => {
    const storage = new FakeStorage()
    storage.setItem('tinyweb_keypair', 'old')
    storage.setItem('tinyweb_enrollment', 'old-meta')
    storage.setItem('tinyweb_node_base', 'https://localhost:8001')
    storage.setItem('unrelated', 'keep')

    applySnapshot(storage, { tinyweb_keypair: 'new' })

    expect(storage.getItem('tinyweb_keypair')).toBe('new')
    expect(storage.getItem('tinyweb_enrollment')).toBeNull()
    expect(storage.getItem('tinyweb_node_base')).toBe('https://localhost:8001')
    expect(storage.getItem('unrelated')).toBe('keep')
  })
})
