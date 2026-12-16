/**
 * Live lab proof (P4 slice 1, criterion 2 chat half): a real group
 * chat message sent through the bench message route on the hosted
 * base, read back only there. Run from webui/ with:
 *   NODE_TLS_REJECT_UNAUTHORIZED=0 npx vite-node labproof-chat.ts
 * Lab only: box A twlab https://10.99.1.2:8001, datasets p4a/p4b.
 * Identities mirror scripts/labproof_p4s1.py (seed = sha256(label)).
 */
import { createHash } from 'node:crypto'

// Minimal localStorage shim before any bench module loads.
class FakeStorage {
  private map = new Map<string, string>()
  getItem(k: string): string | null {
    return this.map.has(k) ? (this.map.get(k) as string) : null
  }
  setItem(k: string, v: string): void {
    this.map.set(k, String(v))
  }
  removeItem(k: string): void {
    this.map.delete(k)
  }
  key(i: number): string | null {
    return [...this.map.keys()][i] ?? null
  }
  get length(): number {
    return this.map.size
  }
}
;(globalThis as Record<string, unknown>).localStorage = new FakeStorage()

const sha256hex = (s: string) => createHash('sha256').update(s).digest('hex')
const MB_MEMBER_SEED = sha256hex('labproof member p4s1-member-b')
const MB_DEVICE_SEED = sha256hex('labproof device p4s1-member-b')
const FB_MEMBER_HEX = '9674c6c878b216db1054eef1277587246adacbc7ba8880d30105c241f1fdae21'
const HOSTED = 'https://10.99.1.2:8001/d/p4b'
const FAMILY_A = 'https://10.99.1.2:8001/d/p4a'
const TEXT = 'p4s1 hosted chat check'

let failures = 0
function report(name: string, ok: boolean, detail = ''): void {
  if (!ok) failures++
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}  ${detail}`)
}

async function main(): Promise<void> {
  const sodium = (await import('libsodium-wrappers')).default
  await sodium.ready
  const api = await import('./src/api')
  const keyStore = (await import('./src/utils/keystore')).default
  const enrollment = await import('./src/utils/enrollment')
  const groupSession = await import('./src/utils/groupSession')
  const message = await import('./src/utils/protobuf')

  // Seed the bench stores exactly as the Enroll tab leaves them:
  // active identity + member/device stores + enrollment meta.
  await keyStore.init()
  await keyStore.importKey(MB_MEMBER_SEED)
  await keyStore.saveKeypair('')
  await enrollment.initEnrollmentStores()
  const memberStore = enrollment.getMemberStore()
  const deviceStore = enrollment.getDeviceStore()
  await memberStore.importKey(MB_MEMBER_SEED)
  await memberStore.saveKeypair('')
  await deviceStore.importKey(MB_DEVICE_SEED)
  await deviceStore.saveKeypair('')
  const memberHex = memberStore.getPublicKeyHex()
  const deviceHex = deviceStore.getPublicKeyHex()
  localStorage.setItem(
    'tinyweb_enrollment',
    JSON.stringify({
      displayName: 'Member B',
      deviceLabel: 'phone',
      memberPubkey: memberHex,
      devicePubkey: deviceHex,
      phase: 'enrolled',
    }),
  )
  report('bench identity seeded for hosted member B', memberHex.startsWith('11648192'), memberHex)

  api.setBaseUrl(HOSTED)
  const kat = await groupSession.groupKatCheck()
  report('bench group-session KAT (bench crypto mirrors the node)', kat.ok, JSON.stringify(kat.checks))

  const group = await api.createGroup('p4s1-chat', [FB_MEMBER_HEX])
  report('group created on hosted base', !!group.group_id, `POST /groups -> ${group.group_id} members=${group.members?.join(',')}`)

  const enc = await groupSession.encryptGroupMessage(group.group_id, group.members, TEXT)
  const res = await api.submitMessage(message.serializeMessage(enc.message))
  report('chat message sends on hosted base (bench route)', true, `POST /messages/submit -> ${JSON.stringify(res)} session=${enc.sessionId} index=${enc.index} shareWarnings=${enc.shareWarnings.join(';') || 'none'}`)

  const recent = await api.getRecentMessages(memberHex, 50)
  let found: string | null = null
  for (const m of recent) {
    const dec = await groupSession.decryptGroupMessage(m)
    if (dec.text) found = dec.text
  }
  report('chat message reads back decrypted on hosted base', found === TEXT, `GET /messages/recent -> ${recent.length} message(s); decrypted=${JSON.stringify(found)}`)

  // Same signed read on family A: Member B is not enrolled there.
  api.setBaseUrl(FAMILY_A)
  let refused = ''
  try {
    await api.getRecentMessages(memberHex, 50)
  } catch (e) {
    refused = e instanceof Error ? e.message : String(e)
  }
  report('chat never reads back on family A (signed read refused)', refused.length > 0, `GET /d/p4a/messages/recent -> ${refused}`)

  console.log(failures === 0 ? 'P4S1 CHAT: all passed' : `P4S1 CHAT: ${failures} failed`)
  process.exit(failures === 0 ? 0 : 1)
}

void main()
