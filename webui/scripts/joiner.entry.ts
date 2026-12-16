import {
  createEnrollmentIdentity,
  beginEnrollment,
  checkEnrollment,
  activateEnrolledIdentity,
  getEnrollmentMeta,
  getMemberStore,
  getDeviceStore,
  initEnrollmentStores,
} from '../src/utils/enrollment'
import { buildDeviceCertificate } from '../src/utils/deviceCert'
import { toHex, fromHex } from '../src/utils/hex'
import { getUsers, submitMessage, submitEvent } from '../src/api'
import { createDirectMessage } from '../src/utils/message'
import { serializeMessage } from '../src/utils/protobuf'
import { buildEventEnvelope, zonedTimeToUnix } from '../src/utils/events'

/**
 * Headless joiner for the live unboxing test: creates (or reuses) an
 * enrollment identity, opens a pairing on the node, and returns the
 * JoinPayload JSON the parent app scans to approve — the exact fields
 * the app's own pending screen would show. Date.now is pinned during
 * beginEnrollment so the device certificate it submitted can be
 * rebuilt byte-for-byte here (Ed25519 signing is deterministic).
 */
export async function joinerBegin(fixedNowMs: number) {
  if (!getEnrollmentMeta()) {
    await createEnrollmentIdentity('Muse', 'browser')
  }
  const realNow = Date.now
  Date.now = () => fixedNowMs
  try {
    await beginEnrollment()
  } finally {
    Date.now = realNow
  }
  const meta = getEnrollmentMeta()
  if (!meta || !meta.code) throw new Error('begin did not produce a code')
  await initEnrollmentStores()
  const built = buildDeviceCertificate(
    getMemberStore()._getPrivateKey(),
    getMemberStore().getPublicKey(),
    getDeviceStore().getPublicKey(),
    meta.deviceLabel,
    Math.floor(fixedNowMs / 1000),
    0,
  )
  return {
    code: meta.code,
    displayName: meta.displayName,
    deviceLabel: meta.deviceLabel,
    memberPubkey: meta.memberPubkey,
    devicePubkey: meta.devicePubkey,
    deviceCertHex: toHex(built.bytes),
    expiresAt: meta.expiresAt,
  }
}

/**
 * After the parent approves: confirm enrollment, activate the
 * identity, send the founder two direct messages, and create one
 * event on the family calendar.
 */
export async function joinerFinish() {
  // checkEnrollment returns 'approved' on the call that first sees
  // the approval — and on that same call it activates the identity
  // and clears the pairing code, so on later runs it would throw
  // "No pending pairing to check." Skip it once the meta already
  // reads 'enrolled'.
  if (getEnrollmentMeta()?.phase !== 'enrolled') {
    const check = await checkEnrollment()
    if (check.state !== 'approved') return { state: check.state }
  }
  await activateEnrolledIdentity()
  const meta = getEnrollmentMeta()
  if (!meta) throw new Error('no enrollment meta after activation')
  const users = await getUsers()
  const other = users.find((u) => u.pubkey !== meta.memberPubkey)
  if (!other) throw new Error('no other member found on the node')
  const texts = [
    'Hello from the other side — this message reached you through your own family box, signed and encrypted, no cloud involved.',
    'Unboxing test, part two: you approved my join from your phone, and here we are talking. 🎉',
  ]
  for (const t of texts) {
    const msg = await createDirectMessage(fromHex(other.pubkey), t)
    await submitMessage(serializeMessage(msg))
  }
  const envelope = await buildEventEnvelope({
    fields: {
      title: 'TinyWeb unboxing party',
      notes:
        'Created by Muse from the test bench — setup, join approval, messages, and events all working on your own box.',
      location: 'Home',
      startUnix: zonedTimeToUnix('2026-11-16T18:30', 'America/Denver'),
      endUnix: zonedTimeToUnix('2026-11-16T19:30', 'America/Denver'),
      timezone: 'America/Denver',
      allDay: false,
      rrule: '',
    },
  })
  const eventRes = await submitEvent(envelope)
  return {
    state: 'enrolled',
    founder: other.username,
    messagesSent: texts.length,
    event: eventRes,
  }
}
