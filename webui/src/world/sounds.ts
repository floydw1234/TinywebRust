/**
 * Block Builder's sounds, all made here in code with the browser's Web
 * Audio: short bursts of shaped noise and tones, no sound files. Quiet on
 * purpose, with a mute that is remembered on this device.
 *
 * Phones (iPhones above all) play nothing until a person touches the page,
 * so the sound starts on the first tap or key press (unlock()).
 */
import { DIRT, GLASS, GRASS, LEAVES, PLANKS, SAND, STONE, WOOD } from './protocol'

const MUTE_KEY = 'tinyweb.blockbuilder.muted'
const LOUDNESS = 0.22

/** How a kind of block sounds: the noise's centre pitch, how long it rings, and a tone under it. */
interface Voice {
  noise: number
  q: number
  ms: number
  tone: number
}

const VOICES: Record<number, Voice> = {
  [GRASS]: { noise: 900, q: 0.8, ms: 90, tone: 0 },
  [DIRT]: { noise: 600, q: 0.9, ms: 90, tone: 0 },
  [STONE]: { noise: 1700, q: 1.6, ms: 80, tone: 240 },
  [SAND]: { noise: 3200, q: 0.6, ms: 110, tone: 0 },
  [WOOD]: { noise: 1100, q: 2.2, ms: 90, tone: 170 },
  [LEAVES]: { noise: 4200, q: 0.7, ms: 80, tone: 0 },
  [PLANKS]: { noise: 1300, q: 2.4, ms: 80, tone: 200 },
  [GLASS]: { noise: 5200, q: 3, ms: 60, tone: 1400 },
}
const PLAIN: Voice = { noise: 1000, q: 1, ms: 80, tone: 0 }

/** Whether this device has Block Builder muted. */
export function storedMute(): boolean {
  try {
    return localStorage.getItem(MUTE_KEY) === '1'
  } catch {
    return false
  }
}

export class Sounds {
  private ctx: AudioContext | null = null
  private out: GainNode | null = null
  private noiseBuf: AudioBuffer | null = null
  muted = storedMute()

  /** Start (or wake) the sound after a person's tap or key press. */
  unlock() {
    if (this.muted) return
    if (!this.ctx) {
      const Ctx = window.AudioContext ?? (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext
      if (!Ctx) return
      this.ctx = new Ctx()
      this.out = this.ctx.createGain()
      this.out.gain.value = LOUDNESS
      this.out.connect(this.ctx.destination)
      // Half a second of white noise, shaped into every sound below.
      const n = Math.floor(this.ctx.sampleRate * 0.5)
      this.noiseBuf = this.ctx.createBuffer(1, n, this.ctx.sampleRate)
      const d = this.noiseBuf.getChannelData(0)
      for (let i = 0; i < n; i++) d[i] = Math.random() * 2 - 1
    }
    if (this.ctx.state === 'suspended') void this.ctx.resume()
  }

  setMuted(m: boolean) {
    this.muted = m
    try {
      localStorage.setItem(MUTE_KEY, m ? '1' : '0')
    } catch {
      // Private browsing: remembered for this visit only.
    }
    if (m) void this.ctx?.suspend()
    else this.unlock()
  }

  private ready(): AudioContext | null {
    if (this.muted || !this.ctx || !this.out || this.ctx.state !== 'running') return null
    return this.ctx
  }

  /** A burst of filtered noise: the body of every sound. */
  private burst(ctx: AudioContext, at: number, freq: number, q: number, ms: number, level: number, kind: BiquadFilterType = 'bandpass') {
    const src = ctx.createBufferSource()
    src.buffer = this.noiseBuf
    const f = ctx.createBiquadFilter()
    f.type = kind
    f.frequency.value = freq
    f.Q.value = q
    const g = ctx.createGain()
    g.gain.setValueAtTime(level, at)
    g.gain.exponentialRampToValueAtTime(0.0005, at + ms / 1000)
    src.connect(f).connect(g).connect(this.out!)
    src.start(at, Math.random() * 0.3, ms / 1000 + 0.02)
  }

  /** A short tone falling in pitch: the knock under wood, stone and glass. */
  private knock(ctx: AudioContext, at: number, freq: number, ms: number, level: number, type: OscillatorType = 'sine') {
    const o = ctx.createOscillator()
    o.type = type
    o.frequency.setValueAtTime(freq, at)
    o.frequency.exponentialRampToValueAtTime(freq * 0.6, at + ms / 1000)
    const g = ctx.createGain()
    g.gain.setValueAtTime(level, at)
    g.gain.exponentialRampToValueAtTime(0.0005, at + ms / 1000)
    o.connect(g).connect(this.out!)
    o.start(at)
    o.stop(at + ms / 1000 + 0.02)
  }

  /** Placing a block: a soft, low tap. volume 0..1 (quieter for someone else's, far away). */
  place(block: number, volume = 1) {
    const ctx = this.ready()
    if (!ctx) return
    const v = VOICES[block] ?? PLAIN
    const t = ctx.currentTime
    this.burst(ctx, t, v.noise * 0.6, v.q, v.ms * 0.7, 0.5 * volume)
    this.knock(ctx, t, v.tone || 150, 70, 0.6 * volume)
  }

  /** Breaking a block: a crunch, in a few quick pieces. */
  breakBlock(block: number, volume = 1) {
    const ctx = this.ready()
    if (!ctx) return
    const v = VOICES[block] ?? PLAIN
    const t = ctx.currentTime
    for (let i = 0; i < 3; i++) {
      const at = t + i * 0.035 + Math.random() * 0.01
      this.burst(ctx, at, v.noise * (0.85 + Math.random() * 0.3), v.q, v.ms, (0.7 - i * 0.18) * volume)
    }
    if (block === GLASS) {
      // A few small high rings for glass.
      for (let i = 0; i < 3; i++) this.knock(ctx, t + 0.02 + i * 0.05, 1800 + Math.random() * 1600, 120, 0.15 * volume, 'triangle')
    } else if (v.tone) {
      this.knock(ctx, t, v.tone, 90, 0.35 * volume)
    }
  }

  /** One footstep on a kind of block. */
  step(block: number) {
    const ctx = this.ready()
    if (!ctx) return
    const v = VOICES[block] ?? PLAIN
    this.burst(ctx, ctx.currentTime, Math.min(v.noise, 2400) * (0.8 + Math.random() * 0.4), 0.7, 55, 0.22, 'lowpass')
  }

  /** Landing after a fall: a dull thump, louder the faster you came down. */
  land(speed: number) {
    const ctx = this.ready()
    if (!ctx) return
    const level = Math.min(1, (speed - 5) / 12)
    const t = ctx.currentTime
    this.burst(ctx, t, 380, 0.7, 110, 0.6 * level, 'lowpass')
    this.knock(ctx, t, 90, 120, 0.7 * level)
  }

  dispose() {
    void this.ctx?.close()
    this.ctx = null
  }
}
