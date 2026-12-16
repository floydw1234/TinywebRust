import { mkdtempSync, readFileSync, writeFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { rolldown } from 'rolldown'

const STATE = '/tmp/tw-joiner-state.json'

class FileStorage {
  constructor() {
    this.map = new Map(
      existsSync(STATE) ? JSON.parse(readFileSync(STATE, 'utf8')) : [],
    )
    if (!this.map.has('tinyweb_node_base')) {
      this.map.set('tinyweb_node_base', 'http://localhost:8000')
    }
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

const entry = new URL('./joiner.entry.ts', import.meta.url).pathname
const dir = mkdtempSync(join(tmpdir(), 'tw-joiner-'))
const bundle = await rolldown({ input: entry, platform: 'node', logLevel: 'silent' })
const file = join(dir, 'bundle.mjs')
await bundle.write({ file, format: 'esm' })
globalThis.localStorage = new FileStorage()
const mod = await import(pathToFileURL(file).href)
if (process.argv[2] === 'finish') {
  console.log(JSON.stringify(await mod.joinerFinish()))
} else {
  console.log(JSON.stringify(await mod.joinerBegin(Date.now())))
}
