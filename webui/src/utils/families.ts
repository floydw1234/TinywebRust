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

/** Record kind (P4): home box, hosted `/d/<name>` base, or clan (P5, display only). */
export type FamilyKind = 'home' | 'hosted' | 'clan'

export const FAMILY_KINDS: readonly FamilyKind[] = ['home', 'hosted', 'clan']

export type MembershipKind = 'resident' | 'helper'

export interface FamilyMeta {
  kind?: FamilyKind
  /** Box-served household name from GET /household/config, cached per family. */
  householdName?: string
  membershipKind?: MembershipKind | null
  nodeBase?: string
}

// Standing lab fixture bases (cross-family test net): A is the lab
// box's primary dataset, B its hosted `parents` dataset. Defined in
// ONE place so the fixture can be re-pointed without touching callers.
export const FAMILY_PROFILES: Record<
  FamilyId,
  { id: FamilyId; label: string; nodeBase: string; kind: FamilyKind }
> = {
  A: { id: 'A', label: 'Family A', nodeBase: 'https://localhost:8001', kind: 'home' },
  B: {
    id: 'B',
    label: 'Family B',
    nodeBase: 'https://localhost:8001/d/parents',
    kind: 'hosted',
  },
}

export type FamilyId = 'A' | 'B'

/** True when a node base is a hosted base (host URL + `/d/<name>`). */
export function isHostedBase(base: string): boolean {
  return /\/d\/[^/]+\/?$/.test(base.trim()) || base.includes('/d/')
}

/** Kind implied by a node base: hosted when it carries `/d/<name>`. */
export function kindForBase(base: string): FamilyKind {
  return isHostedBase(base) ? 'hosted' : 'home'
}

/**
 * Validate a stored kind. An unknown kind is a real error: it is
 * logged and reported (never silently coerced), and callers fall
 * back to the profile kind only for display continuity.
 */
export function normalizeFamilyKind(v: unknown): FamilyKind | null {
  if (v == null || v === '') return null
  if (v === 'home' || v === 'hosted' || v === 'clan') return v
  console.error(`families: unknown family record kind ${JSON.stringify(v)}`)
  return null
}

export const FAMILY_PROFILES_KEY = 'tinyweb_family_profiles_v1'

const NODE_BASE_KEY = 'tinyweb_node_base'
const IDENTITY_PREFIX = 'tinyweb_'

export interface FamilyProfilesBlob {
  active: FamilyId
  snapshots: Partial<Record<FamilyId, Record<string, string>>>
  meta?: Partial<Record<FamilyId, FamilyMeta>>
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
    const meta: Partial<Record<FamilyId, FamilyMeta>> = {}
    if (isRecord(parsed.meta)) {
      for (const id of ['A', 'B'] as const) {
        const m = parsed.meta[id]
        if (!isRecord(m)) continue
        const clean: FamilyMeta = {}
        const kind = normalizeFamilyKind(m.kind)
        if (kind) clean.kind = kind
        else if (m.kind != null && m.kind !== '') clean.kind = undefined
        if (typeof m.householdName === 'string') clean.householdName = m.householdName
        if (m.membershipKind === 'resident' || m.membershipKind === 'helper') {
          clean.membershipKind = m.membershipKind
        } else if (m.membershipKind === null) clean.membershipKind = null
        if (typeof m.nodeBase === 'string' && m.nodeBase) clean.nodeBase = m.nodeBase
        meta[id] = clean
      }
    }
    return { active: parsed.active, snapshots, meta }
  } catch {
    return { active: 'A', snapshots: {} }
  }
}

function writeBlob(storage: StorageLike, blob: FamilyProfilesBlob): void {
  storage.setItem(FAMILY_PROFILES_KEY, JSON.stringify(blob))
}

export function getFamilyMeta(storage: StorageLike, id: FamilyId): FamilyMeta {
  return readBlob(storage).meta?.[id] ?? {}
}

/** Effective kind: stored meta kind, else the profile kind for the id. */
export function getFamilyKind(storage: StorageLike, id: FamilyId): FamilyKind {
  return getFamilyMeta(storage, id).kind ?? FAMILY_PROFILES[id].kind
}

/** Display name: the box-served household name when known, else the profile label. */
export function getFamilyDisplayName(storage: StorageLike, id: FamilyId): string {
  const name = getFamilyMeta(storage, id).householdName?.trim()
  return name || FAMILY_PROFILES[id].label
}

export function setFamilyMeta(
  storage: StorageLike,
  id: FamilyId,
  patch: FamilyMeta,
): void {
  const blob = readBlob(storage)
  const meta: Partial<Record<FamilyId, FamilyMeta>> = {
    ...(blob.meta ?? {}),
    [id]: { ...(blob.meta?.[id] ?? {}), ...patch },
  }
  writeBlob(storage, { active: blob.active, snapshots: blob.snapshots, meta })
}

/**
 * Record the family implied by a node base (join/setup flows):
 * stores the base unchanged and the kind it implies, so every
 * later call for that family uses the same hosted base.
 */
export function recordFamilyBase(
  storage: StorageLike,
  id: FamilyId,
  nodeBase: string,
): FamilyMeta {
  const base = nodeBase.trim().replace(/\/$/, '')
  const patch: FamilyMeta = { nodeBase: base, kind: kindForBase(base) }
  setFamilyMeta(storage, id, patch)
  return patch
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
  // The recorded base wins (a hosted base is carried unchanged);
  // the standing profile is the fallback for a fresh family.
  const targetBase = blob.meta?.[id]?.nodeBase?.trim() || profile.nodeBase
  if (
    typeof localStorage !== 'undefined' &&
    (storage as unknown) === (localStorage as unknown)
  ) {
    setBaseUrl(targetBase)
  } else {
    const v = targetBase.trim()
    if (!v || v === '/api') storage.removeItem(NODE_BASE_KEY)
    else storage.setItem(NODE_BASE_KEY, v.replace(/\/$/, ''))
  }

  writeBlob(storage, { active: id, snapshots, meta: blob.meta })
  return true
}
