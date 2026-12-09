// Photo Wall rotation (pure slideshow index math).

export const WALL_ADVANCE_MS = 6000

/** Advance by one, wrapping to 0 at the end; 0 when there are no photos. */
export function nextWallIndex(current: number, count: number): number {
  if (count <= 0) return 0
  return (((current + 1) % count) + count) % count
}

/** Go back one, wrapping to count - 1; 0 when there are no photos. */
export function prevWallIndex(current: number, count: number): number {
  if (count <= 0) return 0
  return (((current - 1) % count) + count) % count
}
