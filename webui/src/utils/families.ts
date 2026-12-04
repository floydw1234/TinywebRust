import { setBaseUrl } from '../api'

/**
 * Bench family switcher for the cross-family standing test fixture.
 *
 * Each family is a whole bench identity (keypairs, enrollment, group
 * sessions/state/plaintext) pointed at that family's node. Switching
 * snapshots every identity key for the current family into the
 * profiles blob, restores the target family's snapshot, re-points
 * the node base, and the caller reloads so every store re-initialises
 * from the restored keys.
 */

// Standing lab fixture bases (cross-family test net): A is the lab
// box's primary dataset, B its hosted `parents` dataset. Defined in
// ONE place so the fixture can be re-pointed without touching callers.
export const FAMILY_PROFILES: Record<
  FamilyId,
  { id: FamilyId; label: string; nodeBase: string }
> = {
  A: { id: 'A', label: 'Family A', nodeBase: 'https://localhost:8001' },
  B: { id: 'B', label: 'Family B', nodeBase: 'https://localhost:8001/d/parents' },
}

export type FamilyId = 'A' | 'B'

export const FAMILY_PROFILES_KEY = 'tinyweb_family_profiles_v1'

const NODE_BASE_KEY = 'tinyweb_node_base'
const IDENTITY_PREFIX = 'tinyweb_'

export interface FamilyProfilesBlob {
  active: FamilyId
  snapshots: Partial<Record<FamilyId, Record<string, string>>>
}

/** Minimal storage surface so the core logic is testable with a fake. */
export interface StorageLike {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
  removeItem(key: string): void
  key?(index: number): string | null
  readonly length?: number
  keys?(): Iterable<string>
}

function isFamilyId(v: unknown): v is FamilyId {
  return v === 'A' || v === 'B'
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function isIdentityKey(key: string): boolean {
  return (
    key.startsWith(IDENTITY_PREFIX) &&
    key !== NODE_BASE_KEY &&
    key !== FAMILY_PROFILES_KEY
  )
}

function listKeys(storage: StorageLike): string[] {
  if (typeof storage.keys === 'function') {
    return [...storage.keys()]
  }
  const out: string[] = []
  const len = storage.length ?? 0
  for (let i = 0; i < len; i++) {
    const k = typeof storage.key === 'function' ? storage.key(i) : null
    if (k != null) out.push(k)
  }
  return out
}

function readBlob(storage: StorageLike): FamilyProfilesBlob {
  try {
    const raw = storage.getItem(FAMILY_PROFILES_KEY)
    if (!raw) return { active: 'A', snapshots: {} }
    const parsed: unknown = JSON.parse(raw)
    if (!isRecord(parsed) || !isFamilyId(parsed.active)) {
      return { active: 'A', snapshots: {} }
    }
    const snapshots: Partial<Record<FamilyId, Record<string, string>>> = {}
    if (isRecord(parsed.snapshots)) {
      for (const id of ['A', 'B'] as const) {
        const snap = parsed.snapshots[id]
        if (!isRecord(snap)) continue
        const clean: Record<string, string> = {}
        for (const [k, v] of Object.entries(snap)) {
          if (isIdentityKey(k) && typeof v === 'string') clean[k] = v
        }
        snapshots[id] = clean
      }
    }
    return { active: parsed.active, snapshots }
  } catch {
    return { active: 'A', snapshots: {} }
  }
}

function defaultStorage(): StorageLike | undefined {
  return typeof localStorage !== 'undefined' ? localStorage : undefined
}

export function getActiveFamilyId(storage?: StorageLike): FamilyId {
  const s = storage ?? defaultStorage()
  if (!s) return 'A'
  return readBlob(s).active
}

export function snapshotIdentity(storage: StorageLike): Record<string, string> {
  const out: Record<string, string> = {}
  for (const key of listKeys(storage)) {
    if (!isIdentityKey(key)) continue
    const v = storage.getItem(key)
    if (v != null) out[key] = v
  }
  return out
}

export function applySnapshot(
  storage: StorageLike,
  snap: Record<string, string>,
): void {
  for (const key of listKeys(storage)) {
    if (isIdentityKey(key)) storage.removeItem(key)
  }
  for (const [key, value] of Object.entries(snap)) {
    if (isIdentityKey(key)) storage.setItem(key, value)
  }
}

export function switchFamily(
  id: FamilyId,
  storage: StorageLike = localStorage,
): boolean {
  const blob = readBlob(storage)
  const current = blob.active
  if (id === current) return false

  const snapshots: Partial<Record<FamilyId, Record<string, string>>> = {
    ...blob.snapshots,
    [current]: snapshotIdentity(storage),
  }
  applySnapshot(storage, snapshots[id] ?? {})

  const profile = FAMILY_PROFILES[id]
  if (
    typeof localStorage !== 'undefined' &&
    (storage as unknown) === (localStorage as unknown)
  ) {
    setBaseUrl(profile.nodeBase)
  } else {
    const v = profile.nodeBase.trim()
    if (!v || v === '/api') storage.removeItem(NODE_BASE_KEY)
    else storage.setItem(NODE_BASE_KEY, v.replace(/\/$/, ''))
  }

  storage.setItem(
    FAMILY_PROFILES_KEY,
    JSON.stringify({ active: id, snapshots } satisfies FamilyProfilesBlob),
  )
  return true
}
