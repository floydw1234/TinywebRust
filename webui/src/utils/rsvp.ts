import sodium from 'libsodium-wrappers'
import {
  getDeviceStore,
  getEnrollmentMeta,
  getMemberStore,
  initEnrollmentStores,
} from './enrollment'
import { computeEnvelopeDigest } from './envelope'
import { fromHex, toHex } from './hex'
import { serializeRawEnvelope } from './protobuf'

/**
 * Event RSVPs (180) — the client half of rust/src/rsvp.rs.
 *
 * An RSVP is a signed envelope whose clear JSON payload is
 * exactly `{"event": "<32 hex>", "status": "yes"|"no"}`
 * (`event_rsvp_payload_json` / `parse_event_rsvp_payload` in
 * rsvp.rs: only those two fields, event is 16 bytes of hex,
 * status is yes/no — no maybe, no invites). The envelope is
 * type 180 (CONTENT_EVENT_RSVP), header version 1, schema
 * version 1, timestamp = the RSVP's updated_at version clock,
 * sender = the acting member's DEVICE pubkey, no recipients,
 * no group, a 24-byte zero payload nonce, ephemeral pubkey =
 * the device pubkey, no key wraps, and an Ed25519 device-key
 * signature over the envelope signing digest (utils/envelope.ts,
 * rust/src/validation.rs `compute_envelope_signing_digest`).
 * Submission is POST /content/submit via api.ts `submitContent`;
 * the node verifies the device is enrolled/trusted, derives the
 * actor member from the device, and requires that member to
 * equal the TWREQUEST requester. Latest RSVP per member per
 * event wins.
 */

export const CONTENT_EVENT_RSVP = 180
export const EVENT_ID_SIZE = 16

export const RSVP_STATUSES = ['yes', 'no'] as const
export type RsvpStatus = (typeof RSVP_STATUSES)[number]

function isRsvpStatus(v: string): v is RsvpStatus {
  return (RSVP_STATUSES as readonly string[]).includes(v)
}

/** The type-180 payload JSON; the event hex is lowercase. */
export function eventRsvpPayloadJson(eventId: Uint8Array, status: string): Uint8Array {
  if (eventId.length !== EVENT_ID_SIZE) throw new Error('event is not 16 bytes of hex')
  if (!isRsvpStatus(status)) throw new Error('rsvp status is not yes or no')
  return new TextEncoder().encode(
    JSON.stringify({
      event: toHex(eventId),
      status,
    }),
  )
}

export interface RsvpKeys {
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
  deviceSecret: Uint8Array
}

/** Build one signed type-180 RSVP envelope with explicit keys. */
export async function buildEventRsvpEnvelopeWithKeys(
  eventId: Uint8Array,
  status: string,
  keys: RsvpKeys,
  updatedAt: number,
): Promise<Uint8Array> {
  await sodium.ready
  const payload = eventRsvpPayloadJson(eventId, status)
  const header = {
    version: 1,
    contentType: CONTENT_EVENT_RSVP,
    schemaVersion: 1,
    timestamp: updatedAt,
    senderPubkey: keys.devicePubkey,
    recipientsPubkey: [] as Uint8Array[],
    groupId: null,
  }
  const envelopeDigest = computeEnvelopeDigest(header, payload)
  const signature = sodium.crypto_sign_detached(envelopeDigest, keys.deviceSecret)
  return serializeRawEnvelope({
    header,
    payloadNonce: new Uint8Array(24),
    ephemeralPubkey: keys.devicePubkey,
    payloadCiphertext: payload,
    keywraps: [],
    signature,
  })
}

async function enrolledKeys(): Promise<RsvpKeys> {
  await initEnrollmentStores()
  const meta = getEnrollmentMeta()
  if (!meta) {
    throw new Error(
      'Event RSVPs need the enrolled identity from the Enroll tab (member + device keys).',
    )
  }
  const memberStore = getMemberStore()
  const deviceStore = getDeviceStore()
  if (!memberStore.isKeypairLoaded() || !deviceStore.isKeypairLoaded()) {
    throw new Error(
      'Enrollment keys are not loaded in this browser (storage was cleared?). Reset and re-enroll from the Enroll tab.',
    )
  }
  return {
    memberPubkey: memberStore.getPublicKey(),
    devicePubkey: deviceStore.getPublicKey(),
    deviceSecret: deviceStore._getPrivateKey(),
  }
}

/** Whether the enrolled member + device keys are available. */
export async function rsvpIdentityReady(): Promise<boolean> {
  try {
    await enrolledKeys()
    return true
  } catch {
    return false
  }
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000)
}

/** Build a signed type-180 RSVP envelope as the enrolled identity. */
export async function buildEventRsvpEnvelope(
  eventIdHex: string,
  status: string,
  updatedAt: number = nowSeconds(),
): Promise<Uint8Array> {
  await sodium.ready
  let eventId: Uint8Array
  try {
    eventId = fromHex(eventIdHex)
  } catch {
    throw new Error('event is not 16 bytes of hex')
  }
  if (eventId.length !== EVENT_ID_SIZE) throw new Error('event is not 16 bytes of hex')
  if (!isRsvpStatus(status)) throw new Error('rsvp status is not yes or no')
  const keys = await enrolledKeys()
  return buildEventRsvpEnvelopeWithKeys(eventId, status, keys, updatedAt)
}
