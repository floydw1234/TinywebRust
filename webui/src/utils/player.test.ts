import { describe, expect, it } from 'vitest'
import {
  bufferedFraction,
  clampSeekTime,
  formatClock,
  formatRemaining,
  playedFraction,
  PLAYBACK_RATES,
} from './player'

describe('player time formatting', () => {
  it('formats elapsed as m:ss and h:mm:ss', () => {
    expect(formatClock(0)).toBe('0:00')
    expect(formatClock(9)).toBe('0:09')
    expect(formatClock(65)).toBe('1:05')
    expect(formatClock(600)).toBe('10:00')
    expect(formatClock(3661)).toBe('1:01:01')
    expect(formatClock(65.9)).toBe('1:05')
  })

  it('formats invalid or negative elapsed as 0:00', () => {
    expect(formatClock(-5)).toBe('0:00')
    expect(formatClock(Number.NaN)).toBe('0:00')
    expect(formatClock(Number.POSITIVE_INFINITY)).toBe('0:00')
  })

  it('formats remaining with a leading minus', () => {
    expect(formatRemaining(65)).toBe('-1:05')
    expect(formatRemaining(3661)).toBe('-1:01:01')
    expect(formatRemaining(0)).toBe('-0:00')
    expect(formatRemaining(-3)).toBe('-0:00')
    expect(formatRemaining(Number.NaN)).toBe('-0:00')
  })
})

describe('player seek clamping', () => {
  it('clamps skip-back at 0 and skip-forward at duration', () => {
    expect(clampSeekTime(5, -10, 100)).toBe(0)
    expect(clampSeekTime(95, 30, 100)).toBe(100)
    expect(clampSeekTime(50, -10, 100)).toBe(40)
    expect(clampSeekTime(50, 30, 100)).toBe(80)
  })

  it('only clamps at 0 when duration is unknown', () => {
    expect(clampSeekTime(50, 30, 0)).toBe(80)
    expect(clampSeekTime(50, 30, Number.NaN)).toBe(80)
    expect(clampSeekTime(5, -10, Number.NaN)).toBe(0)
  })

  it('returns 0 for non-finite inputs', () => {
    expect(clampSeekTime(Number.NaN, 10, 100)).toBe(0)
    expect(clampSeekTime(10, Number.POSITIVE_INFINITY, 100)).toBe(0)
  })
})

describe('player buffered / played fractions', () => {
  const ranges = [
    { start: 0, end: 30 },
    { start: 50, end: 80 },
  ]

  it('uses the range covering the playhead', () => {
    expect(bufferedFraction(ranges, 10, 100)).toBeCloseTo(0.3)
    expect(bufferedFraction(ranges, 60, 100)).toBeCloseTo(0.8)
  })

  it('falls back outside ranges and handles empty/invalid input', () => {
    expect(bufferedFraction(ranges, 40, 100)).toBeCloseTo(0.3)
    expect(bufferedFraction(ranges, 90, 100)).toBeCloseTo(0.8)
    expect(bufferedFraction([], 10, 100)).toBe(0)
    expect(bufferedFraction(ranges, 10, 0)).toBe(0)
    expect(bufferedFraction(ranges, 10, Number.NaN)).toBe(0)
  })

  it('computes and clamps the played fraction', () => {
    expect(playedFraction(25, 100)).toBeCloseTo(0.25)
    expect(playedFraction(150, 100)).toBe(1)
    expect(playedFraction(-5, 100)).toBe(0)
    expect(playedFraction(10, 0)).toBe(0)
  })

  it('offers the brief playback rates', () => {
    expect([...PLAYBACK_RATES]).toEqual([0.5, 0.75, 1, 1.25, 1.5, 2])
  })
})
