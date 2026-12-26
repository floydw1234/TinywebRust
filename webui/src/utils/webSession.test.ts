import { afterEach, describe, expect, it } from 'vitest'
import { fromHex, toHex } from './hex'
import { computeRequestDigest, signRequest } from './requestAuth'
import { currentSigner } from './signer'
import { getWebSession, setWebSession } from './webSession'
import {
  HOUSEHOLD_SCOPE,
  SIGNIN_QR_PREFIX,
  beginSignin,
  forgetBrowserKey,
  loadOrCreateBrowserKey,
  signinQrText,
  webPassDigest,
  type KeyPairStore,
} from './webSignin'
import { buildEventRsvpEnvelope } from './rsvp'
import { deserializeRawEnvelope } from './protobuf'

const MEMBER_HEX = '03'.repeat(32)

function memoryStore(): KeyPairStore {
  let pair: CryptoKeyPair | null = null
  return {
    load: async () => pair,
    save: async (p) => {
      pair = p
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

async function signedIn() {
  const key = await loadOrCreateBrowserKey(memoryStore())
  setWebSession({ key, memberPubkeyHex: MEMBER_HEX, username: 'Will', scope: HOUSEHOLD_SCOPE, expiresAt: 2_000_000_000 })
  return key
}

afterEach(() => setWebSession(null))

describe('asking for the whole house', () => {
  it('names the household scope in the code; the first pages named none', () => {
    const q = (text: string) => new URLSearchParams(text.slice(SIGNIN_QR_PREFIX.length))
    const box = 'https://android.tinyweb.win'
    expect(q(signinQrText(box, new Uint8Array(16), new Uint8Array(32), 'Chrome on Mac', HOUSEHOLD_SCOPE)).get('scope')).toBe('household')
    expect(q(signinQrText(box, new Uint8Array(16), new Uint8Array(32), 'Chrome on Mac')).has('scope')).toBe(false)
  })

  it('the begun request carries the scope into its code', async () => {
    const key = await loadOrCreateBrowserKey(memoryStore())
    const fakeFetch = (async () => new Response(JSON.stringify({ expires_at: 1 }), { status: 200 })) as unknown as typeof fetch
    const started = await beginSignin('/api', 'https://box', key, 'Firefox on Linux', fakeFetch, HOUSEHOLD_SCOPE)
    expect(started.qrText).toContain('scope=household')
  })

  it('the pass the phones sign for it (pinned in Android WebSigninTest and rust tests too)', () => {
    const digest = webPassDigest(new Uint8Array(32).fill(3), new Uint8Array(32).fill(1), 'household', 'Firefox on Linux', 1800000000, 1802592000)
    expect(toHex(digest)).toBe('8680ad89f89ffa16f8f5c96997f2268575551847c27e6cb686f15e85a265ca31')
  })
})

describe('a tab signed in with a phone', () => {
  it('signs every request with its own key under X-Web-Pass, never as a member', async () => {
    const key = await signedIn()
    const body = new TextEncoder().encode('{}')
    const headers = await signRequest('POST', '/content/submit', '', body)
    expect(headers['X-User-Pubkey']).toBeUndefined()
    expect(headers['X-Web-Pass']).toBe(toHex(key.publicKey))
    const digest = computeRequestDigest('POST', '/content/submit', '', headers['X-Timestamp'], key.publicKey, body, fromHex(headers['X-Nonce']))
    expect(await verifies(key.publicKey, digest, fromHex(headers['X-Signature']))).toBe(true)
  })

  it('signs records as the member who let it in, with its own key', async () => {
    const key = await signedIn()
    const signer = await currentSigner()
    expect(toHex(signer.memberPubkey)).toBe(MEMBER_HEX)
    expect(toHex(signer.devicePubkey)).toBe(toHex(key.publicKey))
    const env = deserializeRawEnvelope(await buildEventRsvpEnvelope('11'.repeat(16), 'yes', 1_800_000_000))
    expect(toHex(env.header.senderPubkey)).toBe(toHex(key.publicKey))
  })

  it('without a sign-in, nothing signs as one', async () => {
    expect(getWebSession()).toBeNull()
    await expect(currentSigner()).rejects.toThrow()
  })

  it('a sign-out drops the key, so the next person gets a new one', async () => {
    const store = memoryStore()
    const first = await loadOrCreateBrowserKey(store)
    await forgetBrowserKey(store)
    const next = await loadOrCreateBrowserKey(store)
    expect(toHex(next.publicKey)).not.toBe(toHex(first.publicKey))
  })
})
