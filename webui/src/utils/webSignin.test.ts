import { describe, expect, it } from 'vitest'
import { fromHex, toHex } from './hex'
import { computeRequestDigest } from './requestAuth'
import {
  SIGNIN_QR_PREFIX,
  beginSignin,
  boxOrigin,
  browserLabel,
  loadOrCreateBrowserKey,
  signinQrText,
  webPassDigest,
  webPassHeaders,
  webSigninDigest,
  type KeyPairStore,
} from './webSignin'

const BROWSER = new Uint8Array(32).fill(1)
const REQUEST = new Uint8Array(16).fill(2)
const MEMBER = new Uint8Array(32).fill(3)

function memoryStore(): KeyPairStore & { saved: number } {
  let pair: CryptoKeyPair | null = null
  return {
    saved: 0,
    load: async () => pair,
    async save(p) {
      pair = p
      this.saved++
    },
    clear: async () => {
      pair = null
    },
  }
}

async function verifies(publicKey: Uint8Array, data: Uint8Array, signature: Uint8Array): Promise<boolean> {
  const key = await crypto.subtle.importKey('raw', publicKey as BufferSource, { name: 'Ed25519' }, false, ['verify'])
  return crypto.subtle.verify({ name: 'Ed25519' }, key, signature as BufferSource, data as BufferSource)
}

describe('web sign-in digests (pinned in rust/src/api/tests.rs too)', () => {
  it('the sign-in proof', () => {
    expect(toHex(webSigninDigest(BROWSER, REQUEST, 1800000000, 'Firefox on Linux'))).toBe(
      '3b868f4a9406a4f23d63b679f35c52f5e6016f757165b71cedeb07ed149d95b4',
    )
  })
  it('the pass the phone signs', () => {
    expect(toHex(webPassDigest(MEMBER, BROWSER, 'living-room-uploads', 'Firefox on Linux', 1800000000, 1802592000))).toBe(
      '68ff548c0681cb8d2194c90d120bf47a849abd21a87a8c8193a8cc2f57716d7d',
    )
  })
})

describe('the browser key', () => {
  it('is made once, kept, and its private half cannot be read out', async () => {
    const store = memoryStore()
    const first = await loadOrCreateBrowserKey(store)
    const again = await loadOrCreateBrowserKey(store)
    expect(store.saved).toBe(1)
    expect(toHex(again.publicKey)).toBe(toHex(first.publicKey))
    const data = new TextEncoder().encode('hello')
    expect(await verifies(first.publicKey, data, await again.sign(data))).toBe(true)
    const pair = await store.load()
    await expect(crypto.subtle.exportKey('pkcs8', pair!.privateKey)).rejects.toThrow()
  })

  it('signs requests under X-Web-Pass, never X-User-Pubkey', async () => {
    const key = await loadOrCreateBrowserKey(memoryStore())
    const body = new Uint8Array([1, 2, 3])
    const nonce = new Uint8Array(16).fill(9)
    const headers = await webPassHeaders(key, 'PUT', '/blobs/ab', '', body, 1800000000, nonce)
    expect(headers['X-User-Pubkey']).toBeUndefined()
    expect(headers['X-Web-Pass']).toBe(toHex(key.publicKey))
    expect(headers['X-Nonce']).toBe(toHex(nonce))
    const digest = computeRequestDigest('PUT', '/blobs/ab', '', '1800000000', key.publicKey, body, nonce)
    expect(await verifies(key.publicKey, digest, fromHex(headers['X-Signature']))).toBe(true)
  })
})

describe('the QR code and the request behind it', () => {
  it('names the box, the request, the key and the label', () => {
    const text = signinQrText('https://android.tinyweb.win', REQUEST, BROWSER, 'Chrome on Mac')
    expect(text.startsWith(SIGNIN_QR_PREFIX)).toBe(true)
    const q = new URLSearchParams(text.slice(SIGNIN_QR_PREFIX.length))
    expect(q.get('box')).toBe('https://android.tinyweb.win')
    expect(q.get('request')).toBe(toHex(REQUEST))
    expect(q.get('browser')).toBe(toHex(BROWSER))
    expect(q.get('label')).toBe('Chrome on Mac')
  })

  it('takes the box from where the page talks to', () => {
    expect(boxOrigin('/api', 'https://android.tinyweb.win')).toBe('https://android.tinyweb.win')
    expect(boxOrigin('https://devbox.tinyweb.win:8443', 'http://localhost:5173')).toBe('https://devbox.tinyweb.win:8443')
  })

  it('registers a request signed by the browser key', async () => {
    const key = await loadOrCreateBrowserKey(memoryStore())
    let sent: Record<string, unknown> = {}
    const fakeFetch = (async (_url: string, init: RequestInit) => {
      sent = JSON.parse(String(init.body))
      return new Response(JSON.stringify({ status: 'waiting', expires_at: 42 }), { status: 200 })
    }) as unknown as typeof fetch
    const started = await beginSignin('/api', 'https://box', key, 'Firefox on Linux', fakeFetch)
    expect(started.expiresAt).toBe(42)
    expect(sent.request_id).toBe(toHex(started.requestId))
    const digest = webSigninDigest(key.publicKey, started.requestId, Number(sent.timestamp), 'Firefox on Linux')
    expect(await verifies(key.publicKey, digest, fromHex(String(sent.signature)))).toBe(true)
  })

  it('says what is asking in plain words', () => {
    expect(browserLabel('Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15')).toBe('Safari on Mac')
    expect(browserLabel('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 Edg/130.0')).toBe('Edge on Windows')
    expect(browserLabel('Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0')).toBe('Firefox on Linux')
  })
})
