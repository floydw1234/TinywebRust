import sodium from 'libsodium-wrappers'
import { currentSigner, signerReady, type RecordSigner } from './signer'
import { computeEnvelopeDigest } from './envelope'
import { fromHex, toHex } from './hex'
import { serializeRawEnvelope } from './protobuf'

/**
 * House announcements (179) + household chores (181/182) — the
 * client half of rust/src/intercom.rs and rust/src/chores.rs.
 *
 * All three records ride in the clear as the payload of a
 * broadcast Envelope: header version 1, schema version 1,
 * timestamp = created_at, sender = the acting member's DEVICE
 * pubkey, no recipients, no group, a 24-byte zero payload nonce,
 * ephemeral pubkey = the device pubkey, no key wraps, and an
 * Ed25519 device-key signature over the envelope signing digest
 * (see utils/envelope.ts). The node maps the device key to its
 * member, so no member pubkey appears on the wire.
 *
 * Payloads (byte-checked against the Rust parsers):
 * - 179 announcement: exactly `{"text": "..."}` — one field
 *   only, 1..=4096 UTF-8 bytes (intercom.rs
 *   `house_announcement_payload_json` /
 *   `parse_house_announcement_payload`).
 * - 181 chore definition: `{"title": "...", "kid": "<64 hex>",
 *   "repeat": "none"|"daily"|"weekly"}` — title 1..=512 UTF-8
 *   bytes (chores.rs `chore_definition_payload_json`).
 * - 182 chore update: `{"chore": "<decimal id as string>",
 *   "action": "mark_done"|"confirm"|"reopen"|"delete"}`
 *   (chores.rs `chore_update_payload_json`).
 *
 * Server-side authorization (never hidden client-side): posting
 * an announcement, creating a definition, and confirm / reopen /
 * delete updates require a household parent (admin role); a
 * mark_done update requires the acting member to be the assigned
 * kid. Refusals come back from POST /content/submit and are
 * surfaced verbatim by the callers.
 */

export const CONTENT_HOUSE_ANNOUNCEMENT = 179
export const CONTENT_CHORE_DEFINITION = 181
export const CONTENT_CHORE_UPDATE = 182

export const MAX_ANNOUNCEMENT_TEXT_BYTES = 4096
export const MAX_CHORE_TITLE_BYTES = 512

export type ChoreRepeat = 'none' | 'daily' | 'weekly'
export type ChoreAction = 'mark_done' | 'confirm' | 'reopen' | 'delete'

const CHORE_REPEATS: readonly ChoreRepeat[] = ['none', 'daily', 'weekly']
const CHORE_ACTIONS: readonly ChoreAction[] = ['mark_done', 'confirm', 'reopen', 'delete']

function utf8ByteLength(s: string): number {
  return new TextEncoder().encode(s).length
}

// ---- Payload builders (pure; the shapes above and nothing else) ----

/** The type-179 payload: exactly `{"text": text}`. */
/** How long a poster may ask a message to show: 4 hours, 1 day, 1 week (seconds). */
export const SHOW_FOR_CHOICES = [4 * 3600, 24 * 3600, 7 * 24 * 3600] as const
export type ShowFor = (typeof SHOW_FOR_CHOICES)[number]
/** Picked to start with; also what the box assumes when the field is left out. */
export const DEFAULT_SHOW_FOR: ShowFor = 24 * 3600

/**
 * The type-179 payload. 1 day leaves `show_for_seconds` out (the box
 * reads that as 1 day), so the Dec 20 iPhone app, which refuses any
 * other field, still shows it; 4 hours and 1 week name it.
 */
export function announcementPayloadJson(text: string, showFor: ShowFor = DEFAULT_SHOW_FOR): Uint8Array {
  if (text.length === 0 || utf8ByteLength(text) > MAX_ANNOUNCEMENT_TEXT_BYTES) {
    throw new Error('announcement text is empty or too long')
  }
  if (!SHOW_FOR_CHOICES.includes(showFor)) throw new Error('show for must be 4 hours, 1 day or 1 week')
  const body = showFor === DEFAULT_SHOW_FOR ? { text } : { text, show_for_seconds: showFor }
  return new TextEncoder().encode(JSON.stringify(body))
}

/** The type-181 payload; `kidMemberPubkeyHex` is normalized to lowercase hex. */
export function choreDefinitionPayloadJson(
  title: string,
  kidMemberPubkeyHex: string,
  repeat: ChoreRepeat,
): Uint8Array {
  if (title.length === 0 || utf8ByteLength(title) > MAX_CHORE_TITLE_BYTES) {
    throw new Error('chore title is empty or too long')
  }
  let kid: Uint8Array
  try {
    kid = fromHex(kidMemberPubkeyHex)
  } catch {
    throw new Error('kid is not 32 bytes of hex')
  }
  if (kid.length !== 32) throw new Error('kid is not 32 bytes of hex')
  if (!CHORE_REPEATS.includes(repeat)) {
    throw new Error('repeat must be none, daily, or weekly')
  }
  return new TextEncoder().encode(
    JSON.stringify({ title, kid: toHex(kid), repeat }),
  )
}

/** The type-182 payload; the chore id travels as a decimal string. */
export function choreUpdatePayloadJson(
  choreId: string | number,
  action: ChoreAction,
): Uint8Array {
  const idText = String(choreId).trim()
  if (!/^[0-9]+$/.test(idText) || Number(idText) <= 0) {
    throw new Error('chore id must be positive')
  }
  if (!CHORE_ACTIONS.includes(action)) {
    throw new Error('action must be mark_done, confirm, reopen, or delete')
  }
  return new TextEncoder().encode(
    JSON.stringify({ chore: idText, action }),
  )
}

// ---- Envelope construction (mirrors the Rust *_with_keys builders) ----

/** Who signs a house record: the enrolled device, or this tab's phone sign-in. */
export type HouseDeviceKeys = Pick<RecordSigner, 'devicePubkey' | 'sign'>

async function buildClearEnvelope(
  contentType: number,
  payload: Uint8Array,
  keys: HouseDeviceKeys,
  createdAt: number,
): Promise<Uint8Array> {
  const header = {
    version: 1,
    contentType,
    schemaVersion: 1,
    timestamp: createdAt,
    senderPubkey: keys.devicePubkey,
    recipientsPubkey: [] as Uint8Array[],
    groupId: null,
  }
  const envelopeDigest = computeEnvelopeDigest(header, payload)
  const signature = await keys.sign(envelopeDigest)
  return serializeRawEnvelope({
    header,
    payloadNonce: new Uint8Array(24),
    ephemeralPubkey: keys.devicePubkey,
    payloadCiphertext: payload,
    keywraps: [],
    signature,
  })
}

/** Build one signed type-179 announcement envelope with explicit device keys. */
export async function buildAnnouncementEnvelopeWithKeys(
  text: string,
  keys: HouseDeviceKeys,
  createdAt: number,
  showFor: ShowFor = DEFAULT_SHOW_FOR,
): Promise<Uint8Array> {
  await sodium.ready
  return buildClearEnvelope(
    CONTENT_HOUSE_ANNOUNCEMENT,
    announcementPayloadJson(text, showFor),
    keys,
    createdAt,
  )
}

/** Build one signed type-181 chore-definition envelope with explicit device keys. */
export async function buildChoreDefinitionEnvelopeWithKeys(
  title: string,
  kidMemberPubkeyHex: string,
  repeat: ChoreRepeat,
  keys: HouseDeviceKeys,
  createdAt: number,
): Promise<Uint8Array> {
  await sodium.ready
  return buildClearEnvelope(
    CONTENT_CHORE_DEFINITION,
    choreDefinitionPayloadJson(title, kidMemberPubkeyHex, repeat),
    keys,
    createdAt,
  )
}

/** Build one signed type-182 chore-update envelope with explicit device keys. */
export async function buildChoreUpdateEnvelopeWithKeys(
  choreId: string | number,
  action: ChoreAction,
  keys: HouseDeviceKeys,
  createdAt: number,
): Promise<Uint8Array> {
  await sodium.ready
  return buildClearEnvelope(
    CONTENT_CHORE_UPDATE,
    choreUpdatePayloadJson(choreId, action),
    keys,
    createdAt,
  )
}

// ---- Wrappers that sign as this tab (utils/signer.ts) ----

/** Whether this tab can sign house records. */
export async function houseIdentityReady(): Promise<boolean> {
  return signerReady()
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000)
}

/** Build a signed type-179 announcement envelope as the enrolled identity. */
export async function buildAnnouncementEnvelope(
  text: string,
  showFor: ShowFor = DEFAULT_SHOW_FOR,
  createdAt: number = nowSeconds(),
): Promise<Uint8Array> {
  await sodium.ready
  const keys = await currentSigner()
  return buildAnnouncementEnvelopeWithKeys(
    text,
    keys,
    createdAt,
    showFor,
  )
}

/** Build a signed type-181 chore-definition envelope as the enrolled identity. */
export async function buildChoreDefinitionEnvelope(
  title: string,
  kidMemberPubkeyHex: string,
  repeat: ChoreRepeat = 'none',
  createdAt: number = nowSeconds(),
): Promise<Uint8Array> {
  await sodium.ready
  const keys = await currentSigner()
  return buildChoreDefinitionEnvelopeWithKeys(
    title,
    kidMemberPubkeyHex,
    repeat,
    keys,
    createdAt,
  )
}

/** Build a signed type-182 chore-update envelope as the enrolled identity. */
export async function buildChoreUpdateEnvelope(
  choreId: string | number,
  action: ChoreAction,
  createdAt: number = nowSeconds(),
): Promise<Uint8Array> {
  await sodium.ready
  const keys = await currentSigner()
  return buildChoreUpdateEnvelopeWithKeys(
    choreId,
    action,
    keys,
    createdAt,
  )
}
