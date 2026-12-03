import { existsSync, readFileSync, writeFileSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { rolldown } from 'rolldown'

const STATE = '/tmp/tw-claude-proof-state.json'
const CHILD_STATE = '/tmp/tw-joiner-child-state.json'

class FileStorage {
  constructor() {
    this.map = new Map(
      existsSync(STATE) ? JSON.parse(readFileSync(STATE, 'utf8')) : [],
    )
    this.map.set('tinyweb_node_base', 'https://localhost:8000')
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

function readChildPubkey() {
  const raw = JSON.parse(readFileSync(CHILD_STATE, 'utf8'))
  let enrollmentRaw = null
  if (Array.isArray(raw)) {
    const entry = raw.find(([k]) => k === 'tinyweb_enrollment')
    if (entry) enrollmentRaw = entry[1]
  } else if (raw && typeof raw === 'object') {
    enrollmentRaw = raw.tinyweb_enrollment
  }
  if (!enrollmentRaw) throw new Error('tinyweb_enrollment not found in child state')
  const meta = typeof enrollmentRaw === 'string' ? JSON.parse(enrollmentRaw) : enrollmentRaw
  if (!meta.memberPubkey) throw new Error('memberPubkey not found in child enrollment meta')
  return meta.memberPubkey
}

const entry = new URL('./monitoring-proof.entry.ts', import.meta.url).pathname
const dir = mkdtempSync(join(tmpdir(), 'tw-monitoring-proof-'))
const bundle = await rolldown({ input: entry, platform: 'node', logLevel: 'silent' })
const file = join(dir, 'bundle.mjs')
await bundle.write({ file, format: 'esm' })
globalThis.localStorage = new FileStorage()
const mod = await import(pathToFileURL(file).href)
const childPubkey = readChildPubkey()
console.log(JSON.stringify(await mod.runMonitoringProof(childPubkey)))
