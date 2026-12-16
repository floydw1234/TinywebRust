/** Pure helpers for the Watch page custom player chrome. */

export const PLAYBACK_RATES = [0.5, 0.75, 1, 1.25, 1.5, 2] as const

function pad2(n: number): string {
  return String(n).padStart(2, '0')
}

/** Elapsed-style clock: `m:ss`, or `h:mm:ss` at an hour or more. */
export function formatClock(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return '0:00'
  const total = Math.floor(seconds)
  const h = Math.floor(total / 3600)
  const m = Math.floor((total % 3600) / 60)
  const s = total % 60
  return h > 0 ? `${h}:${pad2(m)}:${pad2(s)}` : `${m}:${pad2(s)}`
}

/** Remaining-style clock: `-m:ss` (or `-h:mm:ss`). */
export function formatRemaining(seconds: number): string {
  return `-${formatClock(seconds)}`
}

/** Seek target clamped to [0, duration]; an unknown duration only clamps at 0. */
export function clampSeekTime(current: number, delta: number, duration: number): number {
  if (!Number.isFinite(current) || !Number.isFinite(delta)) return 0
  const target = current + delta
  const max = Number.isFinite(duration) && duration > 0 ? duration : Infinity
  return Math.min(max, Math.max(0, target))
}

export interface TimeRange {
  start: number
  end: number
}

/**
 * Buffered fraction (0..1) for the range covering `currentTime`; falls back
 * to the furthest buffered end at or before it, else the first range's end.
 */
export function bufferedFraction(ranges: TimeRange[], currentTime: number, duration: number): number {
  if (!Number.isFinite(duration) || duration <= 0 || ranges.length === 0) return 0
  let end = 0
  for (const r of ranges) {
    if (currentTime >= r.start && currentTime <= r.end) {
      end = r.end
      break
    }
    if (r.end <= currentTime && r.end > end) end = r.end
  }
  if (end === 0) end = ranges[0].end
  if (!Number.isFinite(end) || end <= 0) return 0
  return Math.min(1, Math.max(0, end / duration))
}

/** Played fraction (0..1). */
export function playedFraction(currentTime: number, duration: number): number {
  if (!Number.isFinite(duration) || duration <= 0 || !Number.isFinite(currentTime)) return 0
  return Math.min(1, Math.max(0, currentTime / duration))
}
