import { existsSync, readFileSync, writeFileSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { rolldown } from 'rolldown'

const STATE = '/tmp/tw-claude-proof-state.json'
const BACKUP_FILE_OUT = '/tmp/tw-backup-proof-file.json'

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

const entry = new URL('./backup-proof.entry.ts', import.meta.url).pathname
const dir = mkdtempSync(join(tmpdir(), 'tw-backup-proof-'))
const bundle = await rolldown({ input: entry, platform: 'node', logLevel: 'silent' })
const file = join(dir, 'bundle.mjs')
await bundle.write({ file, format: 'esm' })
globalThis.localStorage = new FileStorage()
const mod = await import(pathToFileURL(file).href)
const result = await mod.runBackupProof()
if (result.backupFile) {
  writeFileSync(BACKUP_FILE_OUT, JSON.stringify(result.backupFile, null, 2))
}
console.log(JSON.stringify({ steps: result.steps }))
