import { sha256 } from '@noble/hashes/sha2.js'
import { fromHex, toHex } from './hex'
import { generateNonce, signWebPassRequest } from './requestAuth'
import type { RecordSigner } from './signer'

/**
 * Sign in on a computer with your phone (rust/src/webpass.rs).
 *
 * The browser makes one Ed25519 key of its own and keeps it where page
 * code cannot read the private half (WebCrypto, non-extractable, in
 * IndexedDB). To sign in it registers a fresh request with the box and
 * shows a QR code naming the box, the request and the key. The member's
 * phone shows what is asking and, once the person approves, signs a web
 * pass for that key with the member key, which never leaves the phone.
 * From then on the browser signs its requests with its own key under the
 * X-Web-Pass header, and the box lets it do what the pass covers (see
 * HOUSEHOLD_SCOPE), never what is encrypted and never letting anyone in.
 * A photographed QR is no use to anyone else:
 * the pass is for this browser's key, which never leaves it.
 */

/** The first pages' scope: adding to the Living Room only. */
export const WEB_PASS_SCOPE = 'living-room-uploads'
/**
 * The whole house without what is encrypted: the Kitchen, the Game Room
 * and the Living Room (rust/src/webpass.rs `Scope::Household`). The QR
 * asks for it by name; the phone shows the person what it means.
 */
export const HOUSEHOLD_SCOPE = 'household'
/** The QR names this scheme; the phones' scanners route it to sign-in. */
export const SIGNIN_QR_PREFIX = 'tinyweb://web-signin?'

const enc = new TextEncoder()

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let offset = 0
  for (const p of parts) {
    out.set(p, offset)
    offset += p.length
  }
  return out
}

function u64le(v: number): Uint8Array {
  const b = new Uint8Array(8)
  const view = new DataView(b.buffer)
  view.setUint32(0, v & 0xffffffff, true)
  view.setUint32(4, Math.floor(v / 0x100000000), true)
  return b
}

/** Must match `identity::web_signin_digest`. */
export function webSigninDigest(browserPubkey: Uint8Array, requestId: Uint8Array, timestamp: number, label: string): Uint8Array {
  if (browserPubkey.length !== 32) throw new Error('browser key is not 32 bytes')
  if (requestId.length !== 16) throw new Error('request id is not 16 bytes')
  return sha256(concat([enc.encode('TWWEBSIGNIN\0'), browserPubkey, requestId, u64le(timestamp), sha256(enc.encode(label))]))
}

/** Must match `identity::web_pass_digest` (the phones sign this). */
export function webPassDigest(
  memberPubkey: Uint8Array,
  browserPubkey: Uint8Array,
  scope: string,
  label: string,
  issuedAt: number,
  expiresAt: number,
): Uint8Array {
  return sha256(
    concat([
      enc.encode('TWWEBPASS\0'),
      memberPubkey,
      browserPubkey,
      u64le(issuedAt),
      u64le(expiresAt),
      sha256(enc.encode(scope)),
      sha256(enc.encode(label)),
    ]),
  )
}

/** A browser key: its public half, and signing with the private half it cannot hand out. */
export interface BrowserKey {
  publicKey: Uint8Array
  sign(data: Uint8Array): Promise<Uint8Array>
}

/** Where the key pair lives between visits. */
export interface KeyPairStore {
  load(): Promise<CryptoKeyPair | null>
  save(pair: CryptoKeyPair): Promise<void>
  clear(): Promise<void>
}

const DB_NAME = 'tinyweb-web-signin'
const DB_STORE = 'keys'
const DB_KEY = 'browser'

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1)
    req.onupgradeneeded = () => req.result.createObjectStore(DB_STORE)
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}

function inStore<T>(mode: IDBTransactionMode, run: (s: IDBObjectStore) => IDBRequest): Promise<T> {
  return openDb().then(
    (db) =>
      new Promise<T>((resolve, reject) => {
        const tx = db.transaction(DB_STORE, mode)
        const req = run(tx.objectStore(DB_STORE))
        tx.oncomplete = () => resolve(req.result as T)
        tx.onerror = () => reject(tx.error)
      }),
  )
}

/**
 * Forget this browser's key, so the next sign-in makes a new one. The box
 * ties a browser key to the member who first let it in for good, so a key
 * is dropped at every sign-out: the next person at this computer starts
 * fresh.
 */
export async function forgetBrowserKey(store: KeyPairStore = indexedDbKeyStore): Promise<void> {
  await store.clear()
}

/** The browser's own IndexedDB: a CryptoKey is stored as itself, never as bytes. */
export const indexedDbKeyStore: KeyPairStore = {
  load: async () => (await inStore<CryptoKeyPair | undefined>('readonly', (s) => s.get(DB_KEY))) ?? null,
  save: async (pair) => {
    await inStore('readwrite', (s) => s.put(pair, DB_KEY))
  },
  clear: async () => {
    await inStore('readwrite', (s) => s.delete(DB_KEY))
  },
}

/** Why this browser cannot sign in, or null when it can. */
export function signinUnsupportedReason(): string | null {
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    return 'This page must be opened over https (or on this computer) to sign in.'
  }
  return null
}

/**
 * This browser's key: the stored one, or a new non-extractable Ed25519
 * key. A browser without WebCrypto Ed25519 cannot sign in: there is no
 * weaker key kept in page storage instead.
 */
export async function loadOrCreateBrowserKey(store: KeyPairStore = indexedDbKeyStore): Promise<BrowserKey> {
  const unsupported = signinUnsupportedReason()
  if (unsupported) throw new Error(unsupported)
  let pair = await store.load()
  if (!pair) {
    try {
      pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])) as CryptoKeyPair
    } catch {
      throw new Error('This browser cannot keep a sign-in key safely. Use a current Chrome, Edge, Firefox or Safari.')
    }
    await store.save(pair)
  }
  const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))
  const privateKey = pair.privateKey
  return {
    publicKey,
    sign: async (data) => new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, data as BufferSource)),
  }
}

/** What the phone is shown as asking: "Chrome on Mac". */
export function browserLabel(userAgent: string): string {
  const ua = userAgent
  const browser = /Edg\//.test(ua)
    ? 'Edge'
    : /Firefox\//.test(ua)
      ? 'Firefox'
      : /Chrome\//.test(ua)
        ? 'Chrome'
        : /Safari\//.test(ua)
          ? 'Safari'
          : 'A web browser'
  const os = /Windows/.test(ua)
    ? 'Windows'
    : /iPhone|iPad/.test(ua)
      ? 'iPhone or iPad'
      : /Mac OS X|Macintosh/.test(ua)
        ? 'Mac'
        : /Android/.test(ua)
          ? 'Android'
          : /CrOS/.test(ua)
            ? 'Chromebook'
            : /Linux/.test(ua)
              ? 'Linux'
              : ''
  return os ? `${browser} on ${os}` : browser
}

/**
 * The QR text: which box, which request, which key, what it calls itself,
 * and what it asks to do. A code that names no scope asks for uploads, as
 * the first pages' codes did.
 */
export function signinQrText(box: string, requestId: Uint8Array, browserPubkey: Uint8Array, label: string, scope: string = WEB_PASS_SCOPE): string {
  const q = new URLSearchParams({ box, request: toHex(requestId), browser: toHex(browserPubkey), label })
  if (scope !== WEB_PASS_SCOPE) q.set('scope', scope)
  return SIGNIN_QR_PREFIX + q.toString()
}

/** The box this page talks to, as the phones know their families' boxes. */
export function boxOrigin(baseUrl: string, pageOrigin: string): string {
  return new URL(baseUrl, pageOrigin).origin
}

/** Headers for a request this browser signs with its own key. */
export async function webPassHeaders(
  key: BrowserKey,
  method: string,
  path: string,
  query: string,
  body: Uint8Array = new Uint8Array(0),
  now: number = Math.floor(Date.now() / 1000),
  nonce: Uint8Array = generateNonce(),
): Promise<Record<string, string>> {
  return signWebPassRequest(key, method, path, query, body, now, nonce)
}

/** The records this browser signs act for the member who let it in. */
export function webRecordSigner(key: BrowserKey, memberPubkeyHex: string): RecordSigner {
  return { memberPubkey: fromHex(memberPubkeyHex), devicePubkey: key.publicKey, sign: (d) => key.sign(d) }
}

export interface Started {
  requestId: Uint8Array
  qrText: string
  expiresAt: number
}

async function json(res: Response): Promise<Record<string, unknown>> {
  const text = await res.text()
  try {
    return JSON.parse(text)
  } catch {
    return { error: text }
  }
}

function refused(res: Response, body: Record<string, unknown>): Error {
  return new Error(typeof body.error === 'string' && body.error ? body.error : `The box answered ${res.status}`)
}

/** Register a fresh request with the box and make the QR for it. */
export async function beginSignin(
  baseUrl: string,
  box: string,
  key: BrowserKey,
  label: string,
  fetchFn: typeof fetch = fetch,
  scope: string = WEB_PASS_SCOPE,
): Promise<Started> {
  const requestId = crypto.getRandomValues(new Uint8Array(16))
  const timestamp = Math.floor(Date.now() / 1000)
  const signature = await key.sign(webSigninDigest(key.publicKey, requestId, timestamp, label))
  const res = await fetchFn(`${baseUrl}/web/signin/begin`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      request_id: toHex(requestId),
      browser_pubkey: toHex(key.publicKey),
      label,
      timestamp,
      signature: toHex(signature),
    }),
  })
  const body = await json(res)
  if (!res.ok) throw refused(res, body)
  return { requestId, qrText: signinQrText(box, requestId, key.publicKey, label, scope), expiresAt: Number(body.expires_at) }
}

export type SigninStatus =
  | { status: 'waiting'; expiresAt: number }
  | { status: 'approved'; memberPubkey: string; expiresAt: number }
  | { status: 'gone' }

export async function signinStatus(baseUrl: string, requestId: Uint8Array, fetchFn: typeof fetch = fetch): Promise<SigninStatus> {
  const res = await fetchFn(`${baseUrl}/web/signin/status?request=${toHex(requestId)}`)
  const body = await json(res)
  if (!res.ok) throw refused(res, body)
  if (body.status === 'approved') {
    return { status: 'approved', memberPubkey: String(body.member_pubkey), expiresAt: Number(body.expires_at) }
  }
  if (body.status === 'waiting') return { status: 'waiting', expiresAt: Number(body.expires_at) }
  return { status: 'gone' }
}

/** A request signed with this browser's key; the parsed answer, or an error naming the box's reason. */
export async function webFetch(
  baseUrl: string,
  key: BrowserKey,
  method: string,
  pathAndQuery: string,
  body?: Uint8Array,
  extraHeaders: Record<string, string> = {},
  fetchFn: typeof fetch = fetch,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const url = new URL(pathAndQuery, 'http://node.local')
  const headers = {
    ...extraHeaders,
    ...(await webPassHeaders(key, method, url.pathname, url.search.replace(/^\?/, ''), body ?? new Uint8Array(0))),
  }
  const res = await fetchFn(`${baseUrl}${pathAndQuery}`, { method, headers, body: body as BodyInit | undefined })
  const parsed = await json(res)
  if (!res.ok) {
    const err = refused(res, parsed) as Error & { status?: number }
    err.status = res.status
    throw err
  }
  return { status: res.status, body: parsed }
}

export interface Me {
  memberPubkey: string
  username: string
  /** What the phone let this browser do (WEB_PASS_SCOPE or HOUSEHOLD_SCOPE). */
  scope: string
  expiresAt: number
}

/** Who this browser is signed in as, or null when it is not (any more). */
export async function whoAmI(baseUrl: string, key: BrowserKey, fetchFn: typeof fetch = fetch): Promise<Me | null> {
  try {
    const { body } = await webFetch(baseUrl, key, 'GET', '/web/me', undefined, {}, fetchFn)
    return {
      memberPubkey: String(body.member_pubkey),
      username: String(body.username),
      scope: String(body.scope),
      expiresAt: Number(body.expires_at),
    }
  } catch (e) {
    if ((e as { status?: number }).status === 401) return null
    throw e
  }
}
