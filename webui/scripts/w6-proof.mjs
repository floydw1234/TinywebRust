import { existsSync, readFileSync, writeFileSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { rolldown } from 'rolldown'

const STATE = process.env.TW_STATE_FILE || '/tmp/tw-claude-proof-state.json'
const BASE_URL = process.env.TW_BASE_URL || 'https://localhost:8000'
const STEP = process.env.TW_STEP || undefined
const JOINER_STATE_FILE = process.env.TW_JOINER_STATE_FILE || undefined

class FileStorage {
  constructor() {
    this.map = new Map(
      existsSync(STATE) ? JSON.parse(readFileSync(STATE, 'utf8')) : [],
    )
    this.map.set('tinyweb_node_base', BASE_URL)
  }
  getItem(k) {
    return this.map.has(k) ? this.map.get(k) : null
  }
  setItem(k, v) {
    this.map.set(k, String(v))
    this.flush()
  }
  removeItem(k) {
    this.map.delete(k)
    this.flush()
  }
  clear() {
    this.map.clear()
    this.flush()
  }
  flush() {
    writeFileSync(STATE, JSON.stringify([...this.map]))
  }
}

const entry = new URL('./w6-proof.entry.ts', import.meta.url).pathname
const dir = mkdtempSync(join(tmpdir(), 'tw-w6-proof-'))
const bundle = await rolldown({ input: entry, platform: 'node', logLevel: 'silent' })
const file = join(dir, 'bundle.mjs')
await bundle.write({ file, format: 'esm' })
globalThis.localStorage = new FileStorage()
const mod = await import(pathToFileURL(file).href)
const result = await mod.runW6Proof({
  step: STEP,
  joiner: process.env.TW_JOINER || undefined,
  role: process.env.TW_ROLE || undefined,
  joinerState:
    JOINER_STATE_FILE && existsSync(JOINER_STATE_FILE)
      ? readFileSync(JOINER_STATE_FILE, 'utf8')
      : undefined,
  joinerDeviceSeed: process.env.TW_JOINER_DEVICE_SEED || undefined,
  presenceSignature: process.env.TW_PRESENCE_SIGNATURE || undefined,
})
console.log(JSON.stringify({ steps: result.steps }))
