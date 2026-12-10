import type { NodeGroup } from '../api'

/** P5: the dataset kind served on GET /household/config. */
export function isNeighborhoodKind(kind: string | null | undefined): boolean {
  return kind === 'neighborhood'
}

/** The adults' group chat, pinned on the bulletin board: the group named Adults (any case) or containing "adult". */
export function pinnedAdultsGroup(groups: NodeGroup[]): NodeGroup | null {
  return (
    groups.find((g) => g.name.trim().toLowerCase() === 'adults') ??
    groups.find((g) => g.name.toLowerCase().includes('adult')) ??
    null
  )
}

/** The all-neighborhood bulletin group chat: the group named Bulletin, else the first non-adults group. */
export function bulletinGroup(groups: NodeGroup[]): NodeGroup | null {
  const pinned = pinnedAdultsGroup(groups)
  return (
    groups.find((g) => g.name.trim().toLowerCase() === 'bulletin') ??
    groups.find((g) => g !== pinned) ??
    null
  )
}
