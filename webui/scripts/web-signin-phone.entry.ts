// A stand-in phone for the web sign-in proof (scripts/web-signin-proof):
// it founds a throwaway box, then approves a browser's sign-in request
// the way the apps do, with the member key that never leaves it.
// Usage: vite-node web-signin-phone.entry.ts <box> <state.json> found|approve <begin json>|items
import sodium from 'libsodium-wrappers'
import { readFileSync, writeFileSync } from 'node:fs'
import { buildDeviceCertificate } from '../src/utils/deviceCert'
import { computeRequestDigest } from '../src/utils/requestAuth'
import { fromHex, toHex } from '../src/utils/hex'
import { webPassDigest, WEB_PASS_SCOPE } from '../src/utils/webSignin'

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'
const [box, statePath, command, arg] = process.argv.slice(2)

async function signed(member: { pk: Uint8Array; sk: Uint8Array }, method: string, path: string, body = '') {
  const ts = Math.floor(Date.now() / 1000).toString()
  const bytes = new TextEncoder().encode(body)
  const digest = computeRequestDigest(method, path, '', ts, member.pk, bytes)
  const res = await fetch(box + path, {
    method,
    headers: {
      'Content-Type': 'application/json',
      'X-User-Pubkey': toHex(member.pk),
      'X-Signature': toHex(sodium.crypto_sign_detached(digest, member.sk)),
      'X-Timestamp': ts,
    },
    body: method === 'GET' ? undefined : body,
  })
  return { status: res.status, body: await res.text() }
}

async function main() {
  await sodium.ready
  if (command === 'found') {
    const member = sodium.crypto_sign_keypair()
    const device = sodium.crypto_sign_keypair()
    const now = Math.floor(Date.now() / 1000)
    const cert = buildDeviceCertificate(member.privateKey, member.publicKey, device.publicKey, 'phone', now)
    const res = await fetch(box + '/setup/founder', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        display_name: 'Will',
        device_label: 'phone',
        member_pubkey: toHex(member.publicKey),
        device_pubkey: toHex(device.publicKey),
        device_cert: toHex(cert.bytes),
      }),
    })
    writeFileSync(statePath, JSON.stringify({ pk: toHex(member.publicKey), sk: toHex(member.privateKey) }))
    console.log('found', res.status, await res.text())
    return
  }
  const saved = JSON.parse(readFileSync(statePath, 'utf8'))
  const member = { pk: fromHex(saved.pk), sk: fromHex(saved.sk) }
  if (command === 'approve') {
    const begin = JSON.parse(arg)
    const issuedAt = Math.floor(Date.now() / 1000)
    const expiresAt = issuedAt + 30 * 24 * 60 * 60
    const digest = webPassDigest(member.pk, fromHex(begin.browser_pubkey), WEB_PASS_SCOPE, begin.label, issuedAt, expiresAt)
    const body = JSON.stringify({
      request_id: begin.request_id,
      browser_pubkey: begin.browser_pubkey,
      scope: WEB_PASS_SCOPE,
      label: begin.label,
      issued_at: issuedAt,
      expires_at: expiresAt,
      signature: toHex(sodium.crypto_sign_detached(digest, member.sk)),
    })
    const res = await signed(member, 'POST', '/web/signin/approve', body)
    console.log('approve', res.status, res.body)
    return
  }
  if (command === 'items') {
    const res = await signed(member, 'GET', '/watch/items')
    console.log('items', res.status, res.body)
  }
}
main()
