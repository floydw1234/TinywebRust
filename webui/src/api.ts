import { sha256 } from '@noble/hashes/sha2.js'
import sodium from 'libsodium-wrappers'
import { sourceSize, uploadInPieces, xhrPieceSender, type SendPiece, type UploadSource } from './utils/pieceUpload'
import { signRequest } from './utils/requestAuth'
import { buildDeviceRevocationAuth, type DeviceRevocationAuth } from './utils/deviceCert'
import { decryptPayload } from './utils/encryption'
import { fromHex, toHex } from './utils/hex'
import {
  buildAnnouncementEnvelope,
  buildChoreDefinitionEnvelope,
  buildChoreUpdateEnvelope,
  DEFAULT_SHOW_FOR,
  type ChoreRepeat,
  type ShowFor,
} from './utils/chores'
import {
  CONTENT_BLOB_ANNOUNCEMENT,
  deserializeBlobAnnouncement,
  deserializeMessageList,
  deserializeRawEnvelope,
  decodeConversationList,
  type ConversationSummary,
  type TinyMessage,
} from './utils/protobuf'
import { buildPhotoCommentEnvelope } from './utils/photoComments'
import { buildPhotoPostEnvelope } from './utils/photoPosts'
import {
  buildLobbyPresenceEnvelope,
  buildLobbySignalEnvelope,
  filterFreshPresence,
  LOBBY_ROOM,
  type LobbySignalKind,
  type PresenceAction,
} from './utils/lobby'
import {
  buildGameChatEnvelope,
  buildGameRecordEnvelope,
  type GameRecordEntryLike,
  type GameRecordInput,
} from './utils/games'
import { buildEventRsvpEnvelope, type RsvpStatus } from './utils/rsvp'
import { buildReactionEnvelope } from './utils/reactions'
import { buildMissedNoteEnvelope, CALL_ID_SIZE } from './utils/missedNotes'
import { buildLibraryBlobEnvelope, sha256Bytes } from './utils/watch'
import keyStore from './utils/keystore'
import {
  enrollmentKeysLoaded,
  getDeviceStore,
  getEnrollmentMeta,
  getMemberStore,
  initEnrollmentStores,
} from './utils/enrollment'

/**
 * Node API client.
 *
 * Base URL: stored in localStorage (`tinyweb_node_base`), default "/api".
 * The Vite dev server proxies /api/* to the node at http://localhost:8000
 * (prefix stripped), so the default path is same-origin. A direct node URL
 * (e.g. http://localhost:8001) also works — the node sends CORS headers.
 *
 * Signing always uses the path the NODE sees (e.g. /messages/recent),
 * never the /api-prefixed browser URL.
 */

const BASE_KEY = 'tinyweb_node_base'

export function getBaseUrl(): string {
  return localStorage.getItem(BASE_KEY) || '/api'
}

export function setBaseUrl(url: string): void {
  const v = url.trim()
  if (!v || v === '/api') localStorage.removeItem(BASE_KEY)
  else localStorage.setItem(BASE_KEY, v.replace(/\/$/, ''))
}

// ---- Raw call log (for the dashboard's raw response viewer) ----

export interface RawCall {
  id: number
  at: number
  method: string
  path: string // node path, e.g. /messages/recent?user=...
  url: string // actual URL fetched
  status: number | null
  ok: boolean
  body: string // text body, or a hex preview for binary bodies
  error?: string
}

const rawCalls: RawCall[] = []
const listeners = new Set<(calls: RawCall[]) => void>()
let nextId = 1

export function getRawCalls(): RawCall[] {
  return rawCalls
}

export function subscribeRawCalls(fn: (calls: RawCall[]) => void): () => void {
  listeners.add(fn)
  fn(rawCalls)
  return () => listeners.delete(fn)
}

function recordCall(call: RawCall): void {
  rawCalls.unshift(call)
  if (rawCalls.length > 50) rawCalls.length = 50
  for (const fn of listeners) fn(rawCalls)
}

// ---- Core fetch ----

export interface ApiResult {
  status: number
  ok: boolean
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  json: any
  text: string
  bytes: Uint8Array
}

function describeBody(bytes: Uint8Array, contentType: string | null): { text: string; isText: boolean } {
  if (contentType && (contentType.includes('json') || contentType.includes('text'))) {
    return { text: new TextDecoder().decode(bytes), isText: true }
  }
  // Heuristic: printable ASCII/UTF-8 JSON-ish bodies are shown as text.
  if (bytes.length > 0 && (bytes[0] === 0x7b || bytes[0] === 0x5b)) {
    try {
      return { text: new TextDecoder().decode(bytes), isText: true }
    } catch {
      /* fall through */
    }
  }
  if (bytes.length === 0) return { text: '', isText: true }
  const preview = bytes.slice(0, 256)
  return {
    text: `<binary ${bytes.length} bytes>\nhex preview: ${toHex(preview)}${bytes.length > 256 ? '…' : ''}`,
    isText: false,
  }
}

/** Bytes that fetch will send as the request body (for TWREQUEST body binding). */
function requestBodyBytes(body?: BodyInit): Uint8Array {
  if (body == null) return new Uint8Array(0)
  if (typeof body === 'string') return new TextEncoder().encode(body)
  if (body instanceof Uint8Array) return body
  if (body instanceof ArrayBuffer) return new Uint8Array(body)
  throw new Error('Unsupported request body type for signed request')
}

async function rawFetch(
  method: string,
  nodePath: string,
  opts: { signed?: boolean; body?: BodyInit; headers?: Record<string, string> } = {},
): Promise<ApiResult> {
  const base = getBaseUrl()
  const url = base + nodePath
  const parsed = new URL(nodePath, 'http://node.local')
  const pathOnly = parsed.pathname
  const query = parsed.search ? parsed.search.substring(1) : ''

  const headers: Record<string, string> = { ...(opts.headers || {}) }
  if (opts.signed) {
    const bodyBytes = requestBodyBytes(opts.body)
    const auth = await signRequest(method, pathOnly, query, bodyBytes)
    Object.assign(headers, auth)
  }

  const call: RawCall = {
    id: nextId++,
    at: Date.now(),
    method,
    path: nodePath,
    url,
    status: null,
    ok: false,
    body: '',
  }

  try {
    const response = await fetch(url, { method, headers, body: opts.body })
    const buf = new Uint8Array(await response.arrayBuffer())
    const { text } = describeBody(buf, response.headers.get('Content-Type'))
    call.status = response.status
    call.ok = response.ok
    call.body = text
    recordCall(call)

    let json = null
    try {
      json = JSON.parse(text)
    } catch {
      /* not JSON */
    }
    return { status: response.status, ok: response.ok, json, text, bytes: buf }
  } catch (e) {
    call.error = e instanceof Error ? e.message : String(e)
    call.body = `Network error: ${call.error}`
    recordCall(call)
    throw new Error(`Request to ${url} failed: ${call.error}`)
  }
}

function throwIfError(result: ApiResult, what: string): void {
  if (!result.ok) {
    const msg = result.json?.error || result.text || `HTTP ${result.status}`
    throw new Error(`${what}: ${msg}`)
  }
}

// ---- Endpoints ----

export async function getHealth(): Promise<unknown> {
  const r = await rawFetch('GET', '/health')
  throwIfError(r, 'Health check failed')
  return r.json ?? r.text
}

export interface SetupStatus {
  fresh: boolean
  member_count: number
}

/** GET /setup/status — whether the node still awaits first-run setup. Unauthenticated, like /health. */
export async function getSetupStatus(): Promise<SetupStatus> {
  const r = await rawFetch('GET', '/setup/status')
  throwIfError(r, 'Failed to get setup status')
  return r.json as SetupStatus
}

/** POST /auth/login — verifies the signed request against the node's user registry. */
export async function login(): Promise<unknown> {
  const r = await rawFetch('POST', '/auth/login', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  })
  throwIfError(r, 'Login failed')
  return r.json
}

export interface NodeUser {
  pubkey: string
  username: string
  age?: number
}

/** Raw GET /users — status + body, never throws on HTTP errors. */
export async function getUsersRaw(): Promise<ApiResult> {
  return rawFetch('GET', '/users', { signed: true })
}

export async function getUsers(): Promise<NodeUser[]> {
  const r = await getUsersRaw()
  throwIfError(r, 'Failed to get users')
  return (r.json?.users || []) as NodeUser[]
}

export async function submitMessage(messageBytes: Uint8Array): Promise<unknown> {
  const r = await rawFetch('POST', '/messages/submit', {
    signed: true,
    headers: { 'Content-Type': 'application/x-protobuf' },
    body: messageBytes as BodyInit,
  })
  throwIfError(r, 'Failed to send message')
  return r.json ?? r.text
}

export async function getRecentMessages(userPubkeyHex: string, limit = 50): Promise<TinyMessage[]> {
  const r = await rawFetch('GET', `/messages/recent?user=${userPubkeyHex}&limit=${limit}`, {
    signed: true,
    headers: { Accept: 'application/x-protobuf' },
  })
  throwIfError(r, 'Failed to get recent messages')
  return deserializeMessageList(r.bytes)
}

export async function getConversations(userPubkeyHex: string): Promise<ConversationSummary[]> {
  const r = await rawFetch('GET', `/messages/conversations?user=${userPubkeyHex}`, {
    signed: true,
    headers: { Accept: 'application/x-protobuf' },
  })
  throwIfError(r, 'Failed to get conversations')
  return decodeConversationList(r.bytes)
}

export async function getConversation(
  userPubkeyHex: string,
  withPubkeyHex: string,
): Promise<TinyMessage[]> {
  const r = await rawFetch(
    'GET',
    `/messages/conversation?user=${userPubkeyHex}&with=${withPubkeyHex}`,
    { signed: true, headers: { Accept: 'application/x-protobuf' } },
  )
  throwIfError(r, 'Failed to get conversation')
  return deserializeMessageList(r.bytes)
}

// ---- Enrollment (Phase B3/B5) ----

export interface EnrollBeginRequest {
  member_pubkey: string
  device_pubkey: string
  display_name: string
  device_cert: string // hex of the serialized DeviceCertificate protobuf
}

export interface EnrollBeginResult {
  status: string
  code: string
  expires_at: number
  member_pubkey: string
  device_pubkey: string
}

/**
 * POST /enroll/begin — open a pairing for a joining member/device.
 * Unauthenticated by design: the device has no credentials yet; the
 * returned single-use code is the capability, and nothing is
 * enrolled until an approver signs.
 */
export async function enrollBegin(body: EnrollBeginRequest): Promise<EnrollBeginResult> {
  const r = await rawFetch('POST', '/enroll/begin', {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  throwIfError(r, 'Enrollment begin failed')
  return r.json as EnrollBeginResult
}

export interface EnrollStatusResult {
  status: string // pending | approved | expired | unknown
  member_pubkey?: string
  device_pubkey?: string
  expires_at?: number
}

/** GET /enroll/status?code=... — poll a pairing (the code is the capability). */
export async function enrollStatus(code: string): Promise<EnrollStatusResult> {
  const r = await rawFetch('GET', `/enroll/status?code=${encodeURIComponent(code)}`)
  throwIfError(r, 'Enrollment status failed')
  return r.json as EnrollStatusResult
}

export interface EnrollPendingEntry {
  status: 'pending'
  display_name: string
  device_label: string
  member_pubkey: string // hex
  device_pubkey: string // hex
  cert_hash: string // hex, SHA-256 of the serialized device certificate
  code_hash: string // hex, stored pairing-code hash (the enrollment's canonical id)
  expires_at: number // unix seconds
  invite_id?: string
  is_fledgling?: boolean
  fledgling_sponsor_member_pubkey?: string // hex
}

export type EnrollPendingLookup = EnrollPendingEntry | { status: string }

/** Raw GET /enroll/pending — status + body, never throws on HTTP errors. Signed (TWREQUEST, member key); enrolled members only. With `code`, looks up one pairing; without, lists every still-pending enrollment. */
export async function getEnrollPendingRaw(code?: string): Promise<ApiResult> {
  const path = code ? `/enroll/pending?code=${encodeURIComponent(code)}` : '/enroll/pending'
  return rawFetch('GET', path, { signed: true })
}

export async function getEnrollPending(): Promise<EnrollPendingEntry[]>
export async function getEnrollPending(code: string): Promise<EnrollPendingLookup>
export async function getEnrollPending(code?: string): Promise<EnrollPendingEntry[] | EnrollPendingLookup> {
  const r = await getEnrollPendingRaw(code)
  throwIfError(r, 'Failed to get pending enrollments')
  if (code) return r.json as EnrollPendingLookup
  return (r.json?.pending || []) as EnrollPendingEntry[]
}

export interface EnrollPresenceChallengeRequest {
  /** The raw pairing code (exactly one of code / pairing_code / code_hash). */
  code?: string
  /** Alias for `code` accepted by this handler only. */
  pairing_code?: string
  /** 64 lowercase hex of the stored pairing code hash, as listed by GET /enroll/pending. */
  code_hash?: string
}

export interface EnrollPresenceChallengeResult {
  nonce: string // hex, 32 bytes
  expires_at: number // unix seconds, ~2 minutes out
}

/** Raw POST /enroll/presence-challenge — status + body, never throws on HTTP errors. Signed (TWREQUEST, member key); household admins with a trusted device only. Minting replaces any live challenge for the enrollment. */
export async function enrollPresenceChallengeRaw(
  body: EnrollPresenceChallengeRequest,
): Promise<ApiResult> {
  return rawFetch('POST', '/enroll/presence-challenge', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

/** POST /enroll/presence-challenge — mint a Bluetooth presence challenge for a pending enrollment. */
export async function enrollPresenceChallenge(
  body: EnrollPresenceChallengeRequest,
): Promise<EnrollPresenceChallengeResult> {
  const r = await enrollPresenceChallengeRaw(body)
  throwIfError(r, 'Presence challenge failed')
  return r.json as EnrollPresenceChallengeResult
}

export interface EnrollApproveRequest {
  /** Exactly one of code / code_hash. */
  code?: string
  code_hash?: string
  timestamp: number // unix seconds, within the node's window
  /** Hex Ed25519 signature by the approver's device key over the v2 digest (approval_version 2). */
  signature: string
  approver_member_pubkey: string // hex
  approver_device_pubkey: string // hex
  approval_version: 2
  role: AssignableRole
  /** Required when role is `fledgling`; omitted otherwise. */
  fledgling_sponsor_member_pubkey?: string
  presence_nonce?: string // hex, 32 bytes, from POST /enroll/presence-challenge
  /** Hex Ed25519 signature by the joiner's device key over the TWPRESENCE digest. */
  presence_signature?: string
}

export interface EnrollApproveResult {
  status: string // approved
  member_pubkey: string
  device_pubkey: string
  approver: string
  role?: string
  membership_kind?: string
  remote?: boolean
  remote_added?: boolean
}

/** Raw POST /enroll/approve — status + body, never throws on HTTP errors. UNSIGNED at the transport layer: the approver's device-key signature and the joiner's presence signature in the body are the authorization (rust/src/api.rs `handle_enroll_approve`). */
export async function enrollApproveRaw(body: EnrollApproveRequest): Promise<ApiResult> {
  return rawFetch('POST', '/enroll/approve', {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

/** POST /enroll/approve — complete a pairing with a v2 (role/sponsor-binding) approval plus the required presence proof. Enrolling a `super_user` additionally requires the approver to be the founder. */
export async function enrollApprove(body: EnrollApproveRequest): Promise<EnrollApproveResult> {
  const r = await enrollApproveRaw(body)
  throwIfError(r, 'Enrollment approve failed')
  return r.json as EnrollApproveResult
}

// ---- Remote introduction (founder-signed invites) ----

export interface RemoteAddSetting {
  enabled: boolean
  set_by: string | null
  updated_at: number
}

export async function getRemoteAdd(): Promise<RemoteAddSetting> {
  const r = await rawFetch('GET', '/family/remote-add', { signed: true })
  throwIfError(r, 'Failed to get remote-add switch')
  return r.json as RemoteAddSetting
}

export async function putRemoteAdd(enabled: boolean): Promise<RemoteAddSetting> {
  const r = await rawFetch('PUT', '/family/remote-add', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled }),
  })
  throwIfError(r, 'Failed to set remote-add switch')
  return r.json as RemoteAddSetting
}

export interface RemoteInvite {
  invite_id: string
  issuer: string
  role: string
  sponsor: string
  membership_kind: string
  household_id: string
  expires_at: number
  created_at: number
  signature: string
  /** Sealed link payload (ciphertext); the words are never stored. */
  sealed_payload: string
  failed_attempts: number
  failed_attempts_max: number
  status: string
  used_at: number | null
}

export interface RemoteInviteState {
  invite: RemoteInvite | null
  remote_add_enabled: boolean
  remote_used_last_24h: number
  remote_per_day_max: number
  household_id: string
}

export async function getRemoteInvite(): Promise<RemoteInviteState> {
  const r = await rawFetch('GET', '/enroll/remote-invite', { signed: true })
  throwIfError(r, 'Failed to get remote invite')
  return r.json as RemoteInviteState
}

export async function issueRemoteInvite(body: {
  invite_id: string
  role: string
  membership_kind: string
  fledgling_sponsor_member_pubkey?: string
  expires_at: number
  signature: string
  household_id: string
  verifier_hash: string
  sealed_payload: string
}): Promise<RemoteInvite> {
  const r = await rawFetch('POST', '/enroll/remote-invite', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  throwIfError(r, 'Failed to issue remote invite')
  return r.json as RemoteInvite
}

/** POST /enroll/remote-invite/cancel — founder cancels the outstanding invite. */
export async function cancelRemoteInvite(inviteId: string): Promise<{ status: string; invite_id: string }> {
  const r = await rawFetch('POST', '/enroll/remote-invite/cancel', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ invite_id: inviteId }),
  })
  throwIfError(r, 'Failed to cancel remote invite')
  return r.json as { status: string; invite_id: string }
}

export interface RemoteRedeemResult {
  status: string // enrolled
  member_pubkey: string
  device_pubkey: string
  role: string
  membership_kind: string
  sponsor: string
  household_id: string
  remote: boolean
  remote_added: boolean
}

/**
 * POST /enroll/remote-redeem — joiner redeems with the word key and
 * is enrolled automatically (no approval step). Unauthenticated:
 * the word key plus the member-signed device certificate are the
 * authorization.
 */
export async function redeemRemoteInvite(body: {
  invite_id: string
  word_key: string
  member_pubkey: string
  device_pubkey: string
  display_name: string
  device_cert: string
}): Promise<RemoteRedeemResult> {
  const r = await rawFetch('POST', '/enroll/remote-redeem', {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  throwIfError(r, 'Remote redemption failed')
  return r.json as RemoteRedeemResult
}

// ---- Message decryption helper ----

/** Decrypt a message's text with the loaded identity; null if not decryptable. */
export async function decryptMessageText(msg: TinyMessage): Promise<string | null> {
  try {
    await sodium.ready
    const recipientsX = msg.header.recipientsPubkey.map((pk) =>
      sodium.crypto_sign_ed25519_pk_to_curve25519(pk),
    )
    const plaintext = await decryptPayload(msg.encryptedPayload, recipientsX)
    return new TextDecoder().decode(plaintext)
  } catch {
    return null
  }
}

// ---- Groups (Phase C1) + content path (Phase C2) ----

export interface NodeGroup {
  group_id: string // hex, 16 bytes
  name: string
  creator: string // hex member pubkey
  created_at: number
  members: string[] // hex member pubkeys
}

/** GET /groups — the caller's groups, with member lists. */
export async function getGroups(): Promise<NodeGroup[]> {
  const r = await rawFetch('GET', '/groups', { signed: true })
  throwIfError(r, 'Failed to list groups')
  return (r.json?.groups || []) as NodeGroup[]
}

/** POST /groups — create a group; the creator is always a member. */
export async function createGroup(name: string, members: string[]): Promise<NodeGroup> {
  const r = await rawFetch('POST', '/groups', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, members }),
  })
  throwIfError(r, 'Failed to create group')
  return r.json as NodeGroup
}

/** POST /groups/:id/members — add a member (triggers session rotation node-side). */
export async function addGroupMember(groupId: string, memberPubkey: string): Promise<NodeGroup> {
  const r = await rawFetch('POST', `/groups/${groupId}/members`, {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ member_pubkey: memberPubkey }),
  })
  throwIfError(r, 'Failed to add group member')
  return r.json as NodeGroup
}

/** DELETE /groups/:id/members/:pubkey — remove a member (rotation node-side). */
export async function removeGroupMember(groupId: string, memberPubkey: string): Promise<unknown> {
  const r = await rawFetch('DELETE', `/groups/${groupId}/members/${memberPubkey}`, {
    signed: true,
  })
  throwIfError(r, 'Failed to remove group member')
  return r.json ?? r.text
}

export interface ShareRecipientSet {
  group_id: string
  /** Trusted devices that receive a session share, B4 distribution. */
  devices: Array<{ member_pubkey: string; device_pubkey: string }>
  /** Box reader pubkeys; each receives a share addressed to it as both member and device. */
  box_reader_pubkeys: string[]
  /** Non-member parents at "recipients and times": metadata records, never keys. */
  metadata_parents: string[]
  /** Non-member parents at "full": their devices are already in `devices`. */
  full_parents: string[]
}

/**
 * GET /groups/:id/share-recipients?sender_device=... — the node's
 * own B4 distribution for this group, for the caller as sender.
 * (GET /devices answers only for the caller or their children, so
 * this is how a sender learns the other members' device keys.)
 */
export async function getGroupShareRecipients(
  groupId: string,
  senderDeviceHex: string,
): Promise<ShareRecipientSet> {
  const r = await rawFetch(
    'GET',
    `/groups/${groupId}/share-recipients?sender_device=${senderDeviceHex}`,
    { signed: true },
  )
  throwIfError(r, 'Failed to get share recipients')
  return r.json as ShareRecipientSet
}

/** Raw POST /content/submit — status + body, never throws on HTTP errors. */
export async function submitContentRaw(envelopeBytes: Uint8Array): Promise<ApiResult> {
  return rawFetch('POST', '/content/submit', {
    signed: true,
    headers: { 'Content-Type': 'application/x-protobuf' },
    body: envelopeBytes as BodyInit,
  })
}

/** POST /content/submit — one signed Envelope (share or metadata). */
export async function submitContent(envelopeBytes: Uint8Array): Promise<unknown> {
  const r = await submitContentRaw(envelopeBytes)
  throwIfError(r, 'Failed to submit content')
  return r.json ?? r.text
}

export interface FetchedEnvelope {
  content_type: number
  timestamp: number
  /** Serialized Envelope, hex. */
  envelope: string
}

/**
 * GET /content/recent?for=... — envelopes sent by or addressed to
 * the `for` key (a member key or one of the caller's device keys).
 * Default content type 25 = group key shares.
 */
export async function getContentRecent(
  forHex: string,
  contentType = 25,
  limit = 100,
): Promise<FetchedEnvelope[]> {
  const r = await rawFetch(
    'GET',
    `/content/recent?for=${forHex}&content_type=${contentType}&limit=${limit}`,
    { signed: true },
  )
  throwIfError(r, 'Failed to fetch content')
  return (r.json?.envelopes || []) as FetchedEnvelope[]
}

// ---- Events (Phase C3) ----

export interface NodeEvent {
  event_id: string // hex, 16 bytes
  title: string
  notes: string
  location: string
  start_unix: number
  end_unix: number
  timezone: string
  all_day: boolean
  rrule: string
  recurring: boolean
  created_by: string // hex member pubkey
  created_at: number
  updated_at: number
  deleted: boolean
}

/** GET /events?from=&to= — the household calendar in a range. */
export async function getEvents(
  from: number,
  to: number,
  includeDeleted = false,
): Promise<NodeEvent[]> {
  const q = `from=${from}&to=${to}${includeDeleted ? '&include_deleted=1' : ''}`
  const r = await rawFetch('GET', `/events?${q}`, { signed: true })
  throwIfError(r, 'Failed to list events')
  return (r.json?.events || []) as NodeEvent[]
}

/** POST /events — issue an event version (body: signed event envelope). */
export async function submitEvent(envelopeBytes: Uint8Array): Promise<unknown> {
  const r = await rawFetch('POST', '/events', {
    signed: true,
    headers: { 'Content-Type': 'application/x-protobuf' },
    body: envelopeBytes as BodyInit,
  })
  throwIfError(r, 'Failed to create event')
  return r.json ?? r.text
}

export type { RsvpStatus }

export interface EventRsvp {
  event: string // hex, 16 bytes
  status: RsvpStatus
  member_pubkey: string // hex member pubkey
  device_pubkey: string // hex device pubkey
  updated_at: number
}

/** Raw GET /events/rsvps?event=... — status + body, never throws on HTTP errors. */
export async function getEventRsvpsRaw(eventIdHex: string): Promise<ApiResult> {
  return rawFetch('GET', `/events/rsvps?event=${encodeURIComponent(eventIdHex)}`, {
    signed: true,
  })
}

/**
 * GET /events/rsvps?event=<hex> — latest RSVP per member for one
 * event (rust/src/api.rs `handle_event_rsvps`). Any enrolled
 * member may read; members with no RSVP are omitted. The reply
 * is `{rsvps: [{event, status, member_pubkey, device_pubkey,
 * updated_at}], count}`.
 */
export async function getEventRsvps(eventIdHex: string): Promise<EventRsvp[]> {
  const r = await getEventRsvpsRaw(eventIdHex)
  throwIfError(r, 'Failed to list event RSVPs')
  return (r.json?.rsvps || []) as EventRsvp[]
}

/** Raw RSVP submit: build the type-180 envelope (utils/rsvp.ts) and submit it. */
export async function submitEventRsvpRaw(
  eventIdHex: string,
  response: RsvpStatus,
): Promise<ApiResult> {
  const envelope = await buildEventRsvpEnvelope(eventIdHex, response)
  return submitContentRaw(envelope)
}

/**
 * Submit an RSVP (type 180 via POST /content/submit,
 * rust/src/rsvp.rs). Responses are yes/no only. Throws with the
 * server's reason verbatim.
 */
export async function submitEventRsvp(
  eventIdHex: string,
  response: RsvpStatus,
): Promise<unknown> {
  const r = await submitEventRsvpRaw(eventIdHex, response)
  throwIfError(r, 'Failed to submit event RSVP')
  return r.json ?? r.text
}

/** DELETE /events/:id — the body carries the signed tombstone envelope. */
export async function deleteEvent(eventIdHex: string, envelopeBytes: Uint8Array): Promise<unknown> {
  const r = await rawFetch('DELETE', `/events/${eventIdHex}`, {
    signed: true,
    headers: { 'Content-Type': 'application/x-protobuf' },
    body: envelopeBytes as BodyInit,
  })
  throwIfError(r, 'Failed to delete event')
  return r.json ?? r.text
}

// ---- Devices & household overview (Phase C1/C4) ----

export interface NodeDevice {
  device_pubkey: string // hex
  label: string
  status: 'active' | 'revoked'
  issued_at: number // unix seconds
  expires_at: number // unix seconds, 0 = never
  revoked_at: number | null // unix seconds
}

export interface HouseholdMember {
  member: string // hex member pubkey
  username: string | null
  /** Recorded parents of this member (hex member pubkeys). */
  parents: string[]
  devices: NodeDevice[]
}

export interface HouseholdDevices {
  /** The household founder's member pubkey (hex), or null when the node reports none. */
  founder_member_pubkey: string | null
  members: HouseholdMember[]
}

/** Raw GET /household/devices — status + body, never throws on HTTP errors. */
export async function getHouseholdDevicesRaw(): Promise<ApiResult> {
  return rawFetch('GET', '/household/devices', { signed: true })
}

/**
 * GET /household/devices — every member with their devices
 * (Phase C4). Answers for any enrolled member: device pubkeys,
 * labels and statuses are household directory data. The reply
 * also carries the founder's member pubkey as a top-level
 * `founder_member_pubkey` (rust/src/api.rs
 * `handle_household_devices`) so a client can offer a founder
 * revoke exactly where the node will allow one.
 */
export async function getHouseholdDevices(): Promise<HouseholdMember[]> {
  const overview = await getHouseholdOverview()
  return overview.members
}

/** GET /household/devices, keeping the top-level founder pubkey. */
export async function getHouseholdOverview(): Promise<HouseholdDevices> {
  const r = await getHouseholdDevicesRaw()
  throwIfError(r, 'Failed to load household devices')
  return {
    founder_member_pubkey:
      typeof r.json?.founder_member_pubkey === 'string' ? r.json.founder_member_pubkey : null,
    members: (r.json?.members || []) as HouseholdMember[],
  }
}

export interface RevokeDeviceResult {
  status: 'revoked' | 'already_revoked'
  member_pubkey: string
  device_pubkey: string
}

async function buildFounderRevocationAuth(
  targetMemberHex: string,
  targetDeviceHex: string,
  reason: string,
): Promise<DeviceRevocationAuth> {
  await initEnrollmentStores()
  if (!enrollmentKeysLoaded()) {
    throw new Error(
      'Your device key is not loaded in this browser, so the founder authorization cannot be signed.',
    )
  }
  const memberStore = getMemberStore()
  const deviceStore = getDeviceStore()
  const timestamp = Math.floor(Date.now() / 1000)
  return buildDeviceRevocationAuth(
    deviceStore._getPrivateKey(),
    memberStore.getPublicKey(),
    deviceStore.getPublicKey(),
    fromHex(targetMemberHex),
    fromHex(targetDeviceHex),
    reason,
    timestamp,
  )
}

/**
 * Raw POST /devices/revoke, founder mode — status + body, never
 * throws on HTTP errors. The household founder is the only
 * revoker (rust/src/api.rs `handle_revoke_device`): the founder's
 * device key signs the revocation digest in the body; there is
 * no self-revocation and no parent mode, and the founder is
 * never a valid target. A repeat revoke is not an error — the
 * node answers 200 with status "already_revoked".
 */
export async function revokeDeviceAsFounderRaw(
  targetMemberHex: string,
  targetDeviceHex: string,
  reason: string,
): Promise<ApiResult> {
  const auth = await buildFounderRevocationAuth(targetMemberHex, targetDeviceHex, reason)
  return rawFetch('POST', '/devices/revoke', {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      member_pubkey: targetMemberHex,
      device_pubkey: targetDeviceHex,
      reason,
      founder_member_pubkey: auth.founder_member_pubkey,
      founder_device_pubkey: auth.founder_device_pubkey,
      timestamp: auth.timestamp,
      signature: auth.signature,
    }),
  })
}

/** POST /devices/revoke as the household founder; throws with the node's error verbatim. */
export async function revokeDeviceAsFounder(
  targetMemberHex: string,
  targetDeviceHex: string,
  reason: string,
): Promise<RevokeDeviceResult> {
  const r = await revokeDeviceAsFounderRaw(targetMemberHex, targetDeviceHex, reason)
  throwIfError(r, 'Failed to revoke device')
  return r.json as RevokeDeviceResult
}

// ---- Sync status ----

export interface SyncPeerStatus {
  hostname: string
  api_port: number
  trusted: boolean
  /** Unix seconds of the last sync round, or null when never attempted. */
  last_round_unix: number | null
  /** Whether the peer was in sync after the last round, or null when unknown/failed. */
  in_sync: boolean | null
  pulled: number | null
  refused: number | null
  blobs: number | null
  blobs_refused: number | null
  error: string | null
}

export interface SyncStatus {
  own_records: number
  own_blobs: number
  peers: SyncPeerStatus[]
}

/** Raw GET /sync/status — status + body, never throws on HTTP errors. */
export async function getSyncStatusRaw(): Promise<ApiResult> {
  return rawFetch('GET', '/sync/status', { signed: true })
}

/**
 * GET /sync/status — what this box holds and, per known peer
 * box, whether it is trusted and what the last sync round did
 * (rust/src/api.rs `handle_sync_status` +
 * rust/src/sync.rs `sync_status_response_json`).
 */
export async function getSyncStatus(): Promise<SyncStatus> {
  const r = await getSyncStatusRaw()
  throwIfError(r, 'Failed to get sync status')
  return r.json as SyncStatus
}

// ---- Household config ----

/**
 * The app-id vocabulary for GET|POST /household/config:
 * `DEFAULT_ENABLED_APPS` in rust/src/store.rs, enforced by
 * `handle_household_config_set` in rust/src/api.rs (an unknown
 * id is refused 400 `Unknown app id: ...`).
 */
export const HOUSEHOLD_APP_IDS = ['messages', 'calendar', 'photos', 'location', 'files'] as const

export interface HouseholdConfig {
  /** Enabled app ids, or null when the reply carries none (unrestricted). */
  enabled_apps: string[] | null
  /** Box-served household display name (P4); '' until an admin sets one. */
  household_name: string
  /** P5 dataset kind: 'neighborhood' for a shared space, else 'home'. */
  dataset_kind?: string
}

/** Raw GET /household/config — status + body, never throws on HTTP errors. */
export async function getHouseholdConfigRaw(): Promise<ApiResult> {
  return rawFetch('GET', '/household/config', { signed: true })
}

/** GET /household/config — enabled Apps + household name; any enrolled member may read it. */
export async function getHouseholdConfig(): Promise<HouseholdConfig> {
  const r = await getHouseholdConfigRaw()
  throwIfError(r, 'Failed to get household config')
  return {
    enabled_apps: Array.isArray(r.json?.enabled_apps) ? (r.json.enabled_apps as string[]) : null,
    household_name: typeof r.json?.household_name === 'string' ? r.json.household_name : '',
  }
}

/** Raw POST /household/config — status + body, never throws on HTTP errors. */
export async function postHouseholdConfigRaw(enabledApps: string[]): Promise<ApiResult> {
  return rawFetch('POST', '/household/config', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ enabled_apps: enabledApps }),
  })
}

/**
 * POST /household/config — replace the enabled-Apps list
 * (parent-only on the node). The node requires a non-empty list
 * and has no clear path; the node's answer or error is surfaced
 * verbatim by the caller.
 */
export async function postHouseholdConfig(enabledApps: string[]): Promise<HouseholdConfig> {
  const r = await postHouseholdConfigRaw(enabledApps)
  throwIfError(r, 'Failed to update household config')
  return {
    enabled_apps: Array.isArray(r.json?.enabled_apps) ? (r.json.enabled_apps as string[]) : null,
    household_name: typeof r.json?.household_name === 'string' ? r.json.household_name : '',
  }
}

/** Raw POST /household/config with only the household name — never throws on HTTP errors. */
export async function postHouseholdNameRaw(name: string): Promise<ApiResult> {
  return rawFetch('POST', '/household/config', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ household_name: name }),
  })
}

/**
 * POST /household/config — set the household display name
 * (admin-only on the node: founder/super_user/helper). A
 * refusal is thrown with the node's message verbatim.
 */
export async function postHouseholdName(name: string): Promise<HouseholdConfig> {
  const r = await postHouseholdNameRaw(name)
  throwIfError(r, 'Failed to set household name')
  return {
    enabled_apps: Array.isArray(r.json?.enabled_apps) ? (r.json.enabled_apps as string[]) : null,
    household_name: typeof r.json?.household_name === 'string' ? r.json.household_name : '',
  }
}

// ---- Family roles & member removal ----

/**
 * Flat household roles (rust/src/store.rs `HouseholdMemberRole`,
 * rust/src/api.rs `handle_family_roles_*`): `founder` |
 * `super_user` | `user` | `fledgling`. Founder is never
 * assignable — exactly one founder per household, and the
 * founder's role is immutable.
 */
export type HouseholdRole = 'founder' | 'super_user' | 'user' | 'fledgling'

/** Roles the picker may offer: every role except founder. */
export type AssignableRole = Exclude<HouseholdRole, 'founder'>

export interface FamilyRoleMember {
  member_pubkey: string // hex member pubkey
  role: HouseholdRole
  /** P3 membership kind; helpers display as helpers with no room entry. */
  membership_kind?: 'resident' | 'helper'
  /** Only present (hex or null) when role is `fledgling`. */
  fledgling_sponsor_member_pubkey?: string | null
  /** True until an in-person presence handshake clears the mark. */
  remote_added?: boolean
  remote_cleared_at?: number | null
}

export interface FamilyRemovalResult {
  status: 'removed' | 'already_removed'
  member_pubkey: string
  removed_at: number
  removed_by: string
}

/** Raw GET /family/roles — status + body, never throws on HTTP errors. */
export async function getFamilyRolesRaw(): Promise<ApiResult> {
  return rawFetch('GET', '/family/roles', { signed: true })
}

/**
 * GET /family/roles — every active member's assigned role
 * (`{members: [{member_pubkey, role, fledgling_sponsor_member_pubkey?}]}`;
 * the sponsor field appears only for fledglings). Any enrolled
 * member may read; removed members disappear from the roster.
 */
export async function getFamilyRoles(): Promise<FamilyRoleMember[]> {
  const r = await getFamilyRolesRaw()
  throwIfError(r, 'Failed to get family roles')
  return (r.json?.members || []) as FamilyRoleMember[]
}

/**
 * Raw POST /family/roles — status + body, never throws on HTTP
 * errors. Body is `{member_pubkey, role}`, plus
 * `fledgling_sponsor_member_pubkey` when (and only when) the
 * role is `fledgling`; the sponsor must be enrolled.
 */
export async function setFamilyRoleRaw(
  memberHex: string,
  role: AssignableRole,
  fledglingSponsorMemberHex?: string,
): Promise<ApiResult> {
  const body: Record<string, string> = { member_pubkey: memberHex, role }
  if (role === 'fledgling' && fledglingSponsorMemberHex) {
    body.fledgling_sponsor_member_pubkey = fledglingSponsorMemberHex
  }
  return rawFetch('POST', '/family/roles', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

/**
 * POST /family/roles — change a member's role (signed
 * TWREQUEST). Founder may set any assignable role on anyone but
 * themselves; a super user may set only `user`/`fledgling` and
 * only on non-admins (never grant `super_user`); `user` and
 * `fledgling` actors may set none. `founder` is refused 403
 * "Cannot assign founder role", self-changes 403, and a
 * fledgling assignment without an enrolled sponsor is refused
 * by the node — all surfaced verbatim. Returns the node's
 * `{member_pubkey, role, fledgling_sponsor_member_pubkey?}`.
 */
export async function setFamilyRole(
  memberHex: string,
  role: AssignableRole,
  fledglingSponsorMemberHex?: string,
): Promise<FamilyRoleMember> {
  const r = await setFamilyRoleRaw(memberHex, role, fledglingSponsorMemberHex)
  throwIfError(r, 'Failed to set family role')
  return r.json as FamilyRoleMember
}

/** Raw POST /family/remove — status + body, never throws on HTTP errors. */
export async function removeFamilyMemberRaw(memberHex: string): Promise<ApiResult> {
  return rawFetch('POST', '/family/remove', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ member_pubkey: memberHex }),
  })
}

/**
 * POST /family/remove — remove a household member; body is
 * exactly `{member_pubkey}`. The founder removes anyone except
 * themselves; a super user removes fledglings only; `user` and
 * `fledgling` remove nobody. Self-removal is refused 403. The
 * member is tombstoned (is_active = 0, removed_at/removed_by),
 * their devices are revoked and node trust dropped, they are
 * deleted from conversation members, groups they created are
 * archived (and affected group sessions rotated), and they
 * disappear from /users and /family/roles; records they already
 * sent stay readable, and removing a fledgling's sponsor does
 * not remove the fledgling. A repeat removal answers 200
 * `already_removed`. Returns `{status, member_pubkey,
 * removed_at, removed_by}`.
 */
export async function removeFamilyMember(memberHex: string): Promise<FamilyRemovalResult> {
  const r = await removeFamilyMemberRaw(memberHex)
  throwIfError(r, 'Failed to remove family member')
  return r.json as FamilyRemovalResult
}

// ---- Watch library (SETUP_API.md) ----

export interface WatchItem {
  item_id: string // hex, 16 bytes
  title: string
  kind: string // 'movie' | 'episode'
  show_title: string
  season: number
  episode: number
  runtime_seconds: number
  media_blob_id: string // hex, 32 bytes
  poster_blob_id: string // hex, 32 bytes, or ''
  format: string
  added_by_member_pubkey: string
  added_by_device_pubkey: string
  created_at: number
  updated_at: number
  /** The box's answer for the caller: may they delete it (parents, their own items). */
  capabilities?: { can_delete?: boolean }
}

export interface WatchProgressRow {
  item_id: string
  member_pubkey: string
  position_seconds: number
  watched: boolean
  updated_at: number
}

/** GET /watch/items — the whole library (enrolled members only). */
export async function getWatchItems(): Promise<WatchItem[]> {
  const r = await rawFetch('GET', '/watch/items', { signed: true })
  throwIfError(r, 'Failed to list Watch items')
  return (r.json?.items || []) as WatchItem[]
}

/**
 * DELETE /watch/items/:id — remove a library item. The body carries the
 * signed tombstone envelope (utils/watch.ts buildWatchItemTombstone);
 * the box takes it from the parent who added the item.
 */
export async function deleteWatchItem(idHex: string, envelopeBytes: Uint8Array): Promise<void> {
  const r = await rawFetch('DELETE', `/watch/items/${encodeURIComponent(idHex)}`, {
    signed: true,
    headers: { 'Content-Type': 'application/x-protobuf' },
    body: envelopeBytes as BodyInit,
  })
  throwIfError(r, 'Failed to remove library item')
}

/** GET /watch/progress — only the authenticated member's own rows. */
export async function getWatchProgress(): Promise<WatchProgressRow[]> {
  const r = await rawFetch('GET', '/watch/progress', { signed: true })
  throwIfError(r, 'Failed to get Watch progress')
  return (r.json?.progress || []) as WatchProgressRow[]
}

// ---- Watch Together TV (SETUP_API.md "Watch Together") ----

export interface TvStateRow {
  item_id: string // hex, 16 bytes; '' when off
  status: string // 'playing' | 'paused' | 'off'
  position_seconds: number
  playback_rate: number
  stamped_at: number
  remote_member_pubkey: string // hex; '' when never on
  remote_device_pubkey: string // hex; '' when never on
  session_id: string // hex, 16 bytes; '' when never on
  updated_at: number
  actor_member_pubkey: string
  actor_device_pubkey: string
  /** The box's answer for the caller: may they take the remote from whoever holds it. */
  capabilities?: { can_take_remote?: boolean }
}

/** GET /watch/tv — the held TV state (documented off shape when never published). */
export async function getWatchTv(): Promise<TvStateRow> {
  const r = await rawFetch('GET', '/watch/tv', { signed: true })
  throwIfError(r, 'Failed to get TV state')
  return r.json as TvStateRow
}

export interface CouchSeatRow {
  member_pubkey: string // hex
  updated_at: number
}

/** GET /watch/couch — currently seated members for the current TV session. */
export async function getWatchCouch(): Promise<CouchSeatRow[]> {
  const r = await rawFetch('GET', '/watch/couch', { signed: true })
  throwIfError(r, 'Failed to get couch seats')
  return (r.json?.seats || []) as CouchSeatRow[]
}

export interface CouchChatLine {
  message_id: string // hex, 16 bytes
  member_pubkey: string // hex
  kind: string // 'text' | 'remote_request'
  text: string
  created_at: number
}

/** GET /watch/chat?session=<hex>&since=<unix> — chat lines for one session. */
export async function getWatchChat(sessionHex: string, since = 0): Promise<CouchChatLine[]> {
  const r = await rawFetch(
    'GET',
    `/watch/chat?session=${encodeURIComponent(sessionHex)}&since=${Math.max(0, Math.floor(since))}`,
    { signed: true },
  )
  throwIfError(r, 'Failed to get couch chat')
  return (r.json?.lines || []) as CouchChatLine[]
}

/** POST /watch/stream-token — a 6-hour playback token for one blob. */
export async function requestStreamToken(blobIdHex: string): Promise<{ stream_token: string; expires_at: number }> {
  const r = await rawFetch('POST', '/watch/stream-token', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ blob_id: blobIdHex }),
  })
  throwIfError(r, 'Failed to get stream token')
  return r.json as { stream_token: string; expires_at: number }
}

// ---- Call signaling (Calls C1) ----

export interface CallSignalRow {
  call_id: string // hex, 16 bytes
  kind: string // invite|accept|decline|end|candidate
  from_member_pubkey: string // hex
  from_device_pubkey: string // hex
  media_fingerprint: string
  payload: string
  created_at: number
}

/** GET /calls/signals?since= — signals addressed to the caller's device, oldest first. */
export async function getCallSignals(since: number): Promise<CallSignalRow[]> {
  const r = await rawFetch('GET', `/calls/signals?since=${Math.max(0, Math.floor(since))}`, { signed: true })
  throwIfError(r, 'Failed to fetch call signals')
  return (r.json?.signals || []) as CallSignalRow[]
}

/** Playback URL the <video> element loads (gate cookie + stream token). */
export function blobStreamUrl(blobIdHex: string, streamToken: string): string {
  return `${getBaseUrl()}/blobs/${blobIdHex}?stream_token=${encodeURIComponent(streamToken)}`
}

/** GET /blobs/:id bytes with signed auth (poster images). */
export async function fetchBlobBytes(blobIdHex: string): Promise<Uint8Array> {
  const r = await rawFetch('GET', `/blobs/${blobIdHex}`, { signed: true })
  throwIfError(r, 'Failed to fetch blob')
  return r.bytes
}

/** What a piece hashes to, so the box can check who sent it before reading it. */
function pieceHash(piece: Uint8Array): Record<string, string> {
  return { 'X-Body-SHA256': toHex(sha256(piece)) }
}

/**
 * PUT /blobs/:id with upload progress, in pieces (`utils/pieceUpload.ts`:
 * a request through Cloudflare carries at most 100 MB). XMLHttpRequest
 * because fetch cannot report upload progress; headers are the usual
 * TWREQUEST auth for the path and query the node sees.
 */
export async function uploadBlob(
  blobIdHex: string,
  source: UploadSource,
  onProgress: (percent: number) => void,
): Promise<unknown> {
  const path = `/blobs/${blobIdHex}`
  // Node proof harnesses have no XMLHttpRequest: plain signed fetch PUTs
  // (no progress events outside a browser).
  const send: SendPiece =
    typeof XMLHttpRequest === 'undefined'
      ? async (offset, piece) => {
          const r = await rawFetch('PUT', `${path}?offset=${offset}`, {
            signed: true,
            headers: { 'Content-Type': 'application/octet-stream', ...pieceHash(piece) },
            body: piece.slice() as BodyInit,
          })
          return { status: r.status, json: r.json, text: r.text }
        }
      : xhrPieceSender(`${getBaseUrl()}${path}`, async (query, piece) => ({
          ...(await signRequest('PUT', path, query, piece)),
          ...pieceHash(piece),
        }))
  try {
    await uploadInPieces(source, send, onProgress)
  } catch (e) {
    throw new Error(`Blob upload failed: ${(e as Error).message}`)
  }
  return { status: 'stored', blob_id: blobIdHex, size: sourceSize(source) }
}

// ---- Backup keys (BK1) ----

/** Raw GET /members/backup-key?member=... — status + body, never throws on HTTP errors. */
export async function getBackupKeyRaw(memberHex: string): Promise<ApiResult> {
  return rawFetch('GET', `/members/backup-key?member=${encodeURIComponent(memberHex)}`, { signed: true })
}

/** Raw POST /members/backup-key — signed by the member key. */
export async function registerBackupKeyRaw(
  backupPubkeyHex: string,
  timestamp: number,
  signatureHex: string,
): Promise<ApiResult> {
  return rawFetch('POST', '/members/backup-key', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ backup_pubkey: backupPubkeyHex, timestamp, signature: signatureHex }),
  })
}

/** Raw DELETE /members/backup-key — self-clear, empty JSON body. */
export async function deleteBackupKeyRaw(): Promise<ApiResult> {
  return rawFetch('DELETE', '/members/backup-key', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  })
}

export interface BackupApproveBody {
  member_pubkey: string
  device_pubkey: string
  device_label: string
  timestamp: number
  signature: string
}

/** Raw POST /enroll/backup-approve — UNSIGNED (backup key signs the blessing digest in the body). */
export async function backupApproveRaw(bodyObject: BackupApproveBody): Promise<ApiResult> {
  return rawFetch('POST', '/enroll/backup-approve', {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(bodyObject),
  })
}

/** Raw GET /devices?member=... — signed; the member themself may list. */
export async function getDevicesRaw(memberHex: string): Promise<ApiResult> {
  return rawFetch('GET', `/devices?member=${encodeURIComponent(memberHex)}`, { signed: true })
}

// ---- Monitoring (S4 + S1/S1b) ----

export async function getMonitoringConversationsRaw(memberHex: string): Promise<ApiResult> {
  return rawFetch('GET', `/monitoring/conversations?member=${encodeURIComponent(memberHex)}`, { signed: true })
}

export async function getMonitoringThreadRaw(
  memberHex: string,
  groupHex: string,
  limit?: number,
  before?: number | string,
): Promise<ApiResult> {
  const params = new URLSearchParams({ member: memberHex, group: groupHex })
  if (limit != null) params.set('limit', String(limit))
  if (before != null) params.set('before', String(before))
  return rawFetch('GET', `/monitoring/thread?${params.toString()}`, { signed: true })
}

export async function getMonitoringMessagesRaw(memberHex: string, limit?: number): Promise<ApiResult> {
  const params = new URLSearchParams({ member: memberHex })
  if (limit != null) params.set('limit', String(limit))
  return rawFetch('GET', `/monitoring/messages?${params.toString()}`, { signed: true })
}

export async function getMonitoringFlagsRaw(memberHex: string): Promise<ApiResult> {
  return rawFetch('GET', `/monitoring/flags?member=${encodeURIComponent(memberHex)}`, { signed: true })
}

export async function getFamilyMonitoringRaw(): Promise<ApiResult> {
  return rawFetch('GET', '/family/monitoring', { signed: true })
}

export type VisibilityLevel = 'none' | 'recipients_and_times' | 'full'

export async function getVisibilityListRaw(): Promise<ApiResult> {
  return rawFetch('GET', '/family/visibility', { signed: true })
}

export async function getVisibilityForRaw(memberHex: string): Promise<ApiResult> {
  return rawFetch('GET', `/family/visibility?member=${encodeURIComponent(memberHex)}`, { signed: true })
}

export async function putVisibilityRaw(
  memberHex: string,
  level: VisibilityLevel,
  monitored?: boolean,
): Promise<ApiResult> {
  const body: { member_pubkey: string; level: VisibilityLevel; monitored?: boolean } = {
    member_pubkey: memberHex,
    level,
  }
  if (monitored !== undefined) body.monitored = monitored
  return rawFetch('PUT', '/family/visibility', {
    signed: true,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

// ---- House: announcements (179) + chores (181/182, W1) ----

export interface Announcement {
  text: string
  created_at: number // unix seconds
  member_pubkey: string // hex author member pubkey
  device_pubkey: string // hex author device pubkey
  show_until?: number // unix seconds; boxes before Dec 26 leave it out
}

/** Whether an announcement still shows at `now` (unix seconds). A box that sends no `show_until` filters for itself. */
export function announcementShows(a: Announcement, now: number = Math.floor(Date.now() / 1000)): boolean {
  return typeof a.show_until !== 'number' || now < a.show_until
}

/** Raw GET /announcements — status + body, never throws on HTTP errors. */
export async function getAnnouncementsRaw(): Promise<ApiResult> {
  return rawFetch('GET', '/announcements', { signed: true })
}

/** GET /announcements — house intercom lines, newest first (node cap 20). */
export async function getAnnouncements(): Promise<Announcement[]> {
  const r = await getAnnouncementsRaw()
  throwIfError(r, 'Failed to list announcements')
  return ((r.json?.announcements || []) as Announcement[]).filter((a) => announcementShows(a))
}

/** GET /announcements with the box's answer to whether the caller may post one. */
export async function getAnnouncementsBoard(): Promise<{ announcements: Announcement[]; canPost: boolean }> {
  const r = await getAnnouncementsRaw()
  throwIfError(r, 'Failed to list announcements')
  return {
    announcements: ((r.json?.announcements || []) as Announcement[]).filter((a) => announcementShows(a)),
    canPost: r.json?.capabilities?.can_post === true,
  }
}

/**
 * Raw announcement post: build the type-179 envelope (payload
 * `{"text": text}`, plus `show_for_seconds` for 4 hours or 1 week,
 * see utils/chores.ts) and POST it via
 * the content-submit path, signed as the current identity.
 * Posting is parents-only server-side; a member's refusal comes
 * back in this result, never hidden.
 */
export async function submitAnnouncementRaw(text: string, showFor: ShowFor = DEFAULT_SHOW_FOR): Promise<ApiResult> {
  const envelope = await buildAnnouncementEnvelope(text, showFor)
  return submitContentRaw(envelope)
}

/** POST an announcement (type 179 via /content/submit). Throws with the server's reason. */
export async function submitAnnouncement(text: string, showFor: ShowFor = DEFAULT_SHOW_FOR): Promise<unknown> {
  const r = await submitAnnouncementRaw(text, showFor)
  throwIfError(r, 'Failed to post announcement')
  return r.json ?? r.text
}

export interface Chore {
  chore_id: string // decimal id, as a string (node serializes it so)
  title: string
  kid_pubkey: string // hex member pubkey of the assignee
  repeat: string // 'none' | 'daily' | 'weekly'
  state: string // 'open' | 'awaiting_confirmation' | 'done'
  created_at: number // unix seconds
  creator_pubkey: string // hex member pubkey of the creator
  /** The box's answer for the caller: may they mark this one done (the person it is for). */
  capabilities?: { can_mark_done?: boolean }
}

/** Raw GET /chores — status + body, never throws on HTTP errors. */
export async function getChoresRaw(): Promise<ApiResult> {
  return rawFetch('GET', '/chores', { signed: true })
}

/** GET /chores — chore definitions with folded state. */
export async function getChores(): Promise<Chore[]> {
  const r = await getChoresRaw()
  throwIfError(r, 'Failed to list chores')
  return (r.json?.chores || []) as Chore[]
}

/** GET /chores with the box's answer to whether the caller may create, confirm and send back chores. */
export async function getChoresBoard(): Promise<{ chores: Chore[]; canManage: boolean }> {
  const r = await getChoresRaw()
  throwIfError(r, 'Failed to list chores')
  return {
    chores: (r.json?.chores || []) as Chore[],
    canManage: r.json?.capabilities?.can_manage === true,
  }
}

/** Raw chore-definition create (type 181 via /content/submit; parents only server-side). */
export async function createChoreRaw(
  title: string,
  assigneePubkeyHex: string,
  repeat: ChoreRepeat = 'none',
): Promise<ApiResult> {
  const envelope = await buildChoreDefinitionEnvelope(title, assigneePubkeyHex, repeat)
  return submitContentRaw(envelope)
}

/** Create a chore definition (type 181). Throws with the server's reason. */
export async function createChore(
  title: string,
  assigneePubkeyHex: string,
  repeat: ChoreRepeat = 'none',
): Promise<unknown> {
  const r = await createChoreRaw(title, assigneePubkeyHex, repeat)
  throwIfError(r, 'Failed to create chore')
  return r.json ?? r.text
}

/** Raw mark-done update (type 182; only the assigned kid may do this server-side). */
export async function markChoreDoneRaw(choreId: string): Promise<ApiResult> {
  const envelope = await buildChoreUpdateEnvelope(choreId, 'mark_done')
  return submitContentRaw(envelope)
}

/** Mark a chore done (type 182). Throws with the server's reason. */
export async function markChoreDone(choreId: string): Promise<unknown> {
  const r = await markChoreDoneRaw(choreId)
  throwIfError(r, 'Failed to mark chore done')
  return r.json ?? r.text
}

/** Raw confirm update (type 182; parents only server-side). */
export async function confirmChoreRaw(choreId: string): Promise<ApiResult> {
  const envelope = await buildChoreUpdateEnvelope(choreId, 'confirm')
  return submitContentRaw(envelope)
}

/** Confirm a marked-done chore (type 182). Throws with the server's reason. */
export async function confirmChore(choreId: string): Promise<unknown> {
  const r = await confirmChoreRaw(choreId)
  throwIfError(r, 'Failed to confirm chore')
  return r.json ?? r.text
}

/** Raw send-back (reopen) update (type 182; parents only server-side). */
export async function sendBackChoreRaw(choreId: string): Promise<ApiResult> {
  const envelope = await buildChoreUpdateEnvelope(choreId, 'reopen')
  return submitContentRaw(envelope)
}

/** Send a marked-done chore back to open (type 182). Throws with the server's reason. */
export async function sendBackChore(choreId: string): Promise<unknown> {
  const r = await sendBackChoreRaw(choreId)
  throwIfError(r, 'Failed to send chore back')
  return r.json ?? r.text
}

// ---- Photos: photo wall (165) + photo comments (176, W2) + photo posts (184, W9) ----

export interface PhotoWallPhoto {
  blob_id: string // hex, 32 bytes (SHA-256 of the blob bytes)
  size: number
  kind: string // 'photo' for wall entries
  filename: string
  sender_member_pubkey: string // hex author member pubkey
  sender_device_pubkey: string // hex author device pubkey
  created_at: number // unix seconds
  updated_at: number // unix seconds
  library: boolean
}

export interface PhotoComment {
  photo: string // hex blob id
  text: string
  comment_id: string // hex, 16 bytes
  member_pubkey: string // hex author member pubkey (GET /photo-comments field)
  device_pubkey: string // hex author device pubkey
  created_at: number // unix seconds
}

async function photoWallSelfHex(): Promise<string> {
  await keyStore.init()
  if (keyStore.isKeypairLoaded()) return keyStore.getPublicKeyHex()
  const meta = getEnrollmentMeta()
  if (meta?.memberPubkey) return meta.memberPubkey
  throw new Error('No identity loaded. Generate or import one on the Dashboard tab first.')
}

/**
 * Raw GET /content/recent?content_type=165 — the box has no
 * dedicated photo-wall projection; the wall is the household
 * broadcast listing of blob announcements (api.rs
 * `handle_content_recent` + `is_broadcast_content_type(165)`),
 * which is also what the iPhone reads. `for` must be the
 * requester (member key) or one of their device keys.
 */
export async function getPhotoWallRaw(limit = 100): Promise<ApiResult> {
  const self = await photoWallSelfHex()
  return rawFetch(
    'GET',
    `/content/recent?for=${encodeURIComponent(self)}&content_type=${CONTENT_BLOB_ANNOUNCEMENT}&limit=${limit}`,
    { signed: true },
  )
}

/**
 * GET the photo wall: decode every type-165 envelope payload as
 * a BlobAnnouncement, keep the newest version per blob id, and
 * keep live photos (`kind === 'photo'`, not tombstoned), newest
 * first. Watch-library blobs ride the same content type with
 * other kinds, so the kind filter is what makes this a wall.
 */
export async function getPhotoWall(limit = 100): Promise<PhotoWallPhoto[]> {
  const r = await getPhotoWallRaw(limit)
  throwIfError(r, 'Failed to list photo wall')
  const envelopes = (r.json?.envelopes || []) as FetchedEnvelope[]
  const byBlob = new Map<string, PhotoWallPhoto>()
  for (const item of envelopes) {
    if (item.content_type !== CONTENT_BLOB_ANNOUNCEMENT) continue
    const env = deserializeRawEnvelope(fromHex(item.envelope))
    const a = deserializeBlobAnnouncement(env.payloadCiphertext)
    if (a.kind !== 'photo' || a.deleted) continue
    const photo: PhotoWallPhoto = {
      blob_id: toHex(a.blobId),
      size: a.size,
      kind: a.kind,
      filename: a.filename,
      sender_member_pubkey: toHex(a.senderMemberPubkey),
      sender_device_pubkey: toHex(a.senderDevicePubkey),
      created_at: a.createdAt,
      updated_at: a.updatedAt,
      library: a.library,
    }
    const prev = byBlob.get(photo.blob_id)
    if (!prev || photo.updated_at >= prev.updated_at) byBlob.set(photo.blob_id, photo)
  }
  return [...byBlob.values()].sort((x, y) => y.created_at - x.created_at)
}

/**
 * Raw photo announcement: build the type-165 BlobAnnouncement
 * envelope and POST it via /content/submit. The record has no
 * caption or mime field (content.proto BlobAnnouncement): it
 * carries blob_id (SHA-256 of the bytes the caller uploads
 * with `uploadBlob`), size, kind 'photo', filename, the sender
 * member/device keys, created/updated clocks, and — because
 * the bench uploads the file bytes as-is and renders them
 * directly — library = true with no key wraps and no
 * group/session (the raw-bytes mode rust/src/blobs.rs allows
 * for exactly this; a non-library announcement would need
 * per-device key wraps or a session reference over encrypted
 * bytes). The announcement must reach the box BEFORE the
 * bytes: PUT /blobs/:id refuses unannounced blobs.
 */
export async function postPhotoRaw(
  blobIdHex: string,
  size: number,
  filename: string,
): Promise<ApiResult> {
  const blobId = fromHex(blobIdHex)
  if (blobId.length !== 32) throw new Error('blob id is not 32 bytes of hex')
  const envelope = await buildLibraryBlobEnvelope({
    blobId,
    size,
    filename,
    kind: 'photo',
  })
  return submitContentRaw(envelope)
}

/** Post a photo announcement (type 165 via /content/submit). Throws with the server's reason. */
export async function postPhoto(
  blobIdHex: string,
  size: number,
  filename: string,
): Promise<unknown> {
  const r = await postPhotoRaw(blobIdHex, size, filename)
  throwIfError(r, 'Failed to post photo')
  return r.json ?? r.text
}

/** Raw GET /photo-comments?photo=... — status + body, never throws on HTTP errors. */
export async function getPhotoCommentsRaw(
  photoIdHex: string,
  since = 0,
): Promise<ApiResult> {
  return rawFetch(
    'GET',
    `/photo-comments?photo=${encodeURIComponent(photoIdHex)}&since=${Math.max(0, Math.floor(since))}`,
    { signed: true },
  )
}

/** GET /photo-comments — comments on one photo blob, posting order. */
export async function getPhotoComments(
  photoIdHex: string,
  since = 0,
): Promise<PhotoComment[]> {
  const r = await getPhotoCommentsRaw(photoIdHex, since)
  throwIfError(r, 'Failed to list photo comments')
  return (r.json?.comments || []) as PhotoComment[]
}

/** Raw photo comment: build the type-176 envelope (utils/photoComments.ts) and submit it. */
export async function submitPhotoCommentRaw(
  photoIdHex: string,
  text: string,
): Promise<ApiResult> {
  const envelope = await buildPhotoCommentEnvelope(photoIdHex, text)
  return submitContentRaw(envelope)
}

/** Submit a photo comment (type 176 via /content/submit). Throws with the server's reason. */
export async function submitPhotoComment(photoIdHex: string, text: string): Promise<unknown> {
  const r = await submitPhotoCommentRaw(photoIdHex, text)
  throwIfError(r, 'Failed to post photo comment')
  return r.json ?? r.text
}

export interface PhotoPost {
  post_id: string | null // hex, 16 bytes; null for legacy photos with no post
  blob_id: string // hex, 32 bytes (SHA-256 of the blob bytes)
  caption: string // '' for legacy photos
  poster_member_pubkey: string // hex author member pubkey
  poster_device_pubkey: string // hex author device pubkey
  created_at: number // unix seconds (post clock, or blob clock for legacy)
  blob_created_at: number // unix seconds
  size: number
  kind: string // 'photo' for wall entries
  filename: string
  comment_count: number
}

/** Raw GET /photo-posts — status + body, never throws on HTTP errors. */
export async function getPhotoPostsRaw(): Promise<ApiResult> {
  return rawFetch('GET', '/photo-posts', { signed: true })
}

/**
 * GET /photo-posts — every live photo blob left-joined with its
 * post (if any), newest first (rust/src/api.rs
 * `handle_photo_posts`). Legacy photos have post_id null and
 * caption ''.
 */
export async function getPhotoPosts(): Promise<PhotoPost[]> {
  const r = await getPhotoPostsRaw()
  throwIfError(r, 'Failed to list photo posts')
  return (r.json?.posts || []) as PhotoPost[]
}

/** Raw photo post: build the type-184 envelope (utils/photoPosts.ts) and submit it. */
export async function submitPhotoPostRaw(
  blobIdHex: string,
  caption: string,
): Promise<ApiResult> {
  const envelope = await buildPhotoPostEnvelope(blobIdHex, caption)
  return submitContentRaw(envelope)
}

/** Submit a photo post (type 184 via /content/submit). Throws with the server's reason. */
export async function submitPhotoPost(blobIdHex: string, caption: string): Promise<unknown> {
  const r = await submitPhotoPostRaw(blobIdHex, caption)
  throwIfError(r, 'Failed to post photo post')
  return r.json ?? r.text
}

// ---- Reactions (163) + missed-call notes (172), W3 ----

export interface ReactionRecord {
  target_id: string // thread-item id of the message reacted to
  context: string // DM partner member hex or group id hex
  emoji: string // '' when removed
  removed: boolean
  actor_member_pubkey: string // hex member pubkey
  updated_at: number // unix seconds; the version clock
}

/** Raw GET /reactions — status + body, never throws on HTTP errors. */
export async function getReactionsRaw(
  context: string,
  targetId?: string,
  includeRemoved = false,
): Promise<ApiResult> {
  let path = `/reactions?context=${encodeURIComponent(context)}`
  if (targetId) path += `&target_id=${encodeURIComponent(targetId)}`
  if (includeRemoved) path += '&include_removed=1'
  return rawFetch('GET', path, { signed: true })
}

/**
 * GET /reactions?context=<id>[&target_id=<id>][&include_removed=1]
 * — the current reactions for one thread: the newest version
 * per (target_id, reacting member) in `context` (a DM partner
 * member hex or a group id hex; rust/src/api.rs
 * `handle_list_reactions`). Removed reactions are hidden
 * unless `includeRemoved` is set. Any enrolled household
 * member may read a context's reactions.
 */
export async function getReactions(
  context: string,
  targetId?: string,
  includeRemoved = false,
): Promise<ReactionRecord[]> {
  const r = await getReactionsRaw(context, targetId, includeRemoved)
  throwIfError(r, 'Failed to list reactions')
  return (r.json?.reactions || []) as ReactionRecord[]
}

/** Raw reaction submit: build the type-163 envelope (utils/reactions.ts) and submit it. */
export async function submitReactionRaw(
  targetId: string,
  context: string,
  emoji: string,
  removed: boolean,
  updatedAt?: number,
): Promise<ApiResult> {
  const envelope = await buildReactionEnvelope(targetId, context, emoji, removed, updatedAt)
  return submitContentRaw(envelope)
}

/**
 * Submit a reaction (type 163 via POST /content/submit,
 * rust/src/reactions.rs). Set/change/remove are the same
 * record re-issued with a later `updatedAt` version clock;
 * `removed: true` (emoji ignored) takes the caller's reaction
 * back. The reacting member is the signed-in member; the
 * node rejects a stale or same-clock-conflicting version —
 * surfaced verbatim. Throws with the server's reason.
 */
export async function submitReaction(
  targetId: string,
  context: string,
  emoji: string,
  removed: boolean,
  updatedAt?: number,
): Promise<unknown> {
  const r = await submitReactionRaw(targetId, context, emoji, removed, updatedAt)
  throwIfError(r, 'Failed to submit reaction')
  return r.json ?? r.text
}

export interface MissedNoteRecord {
  call_id: string // hex, 16 bytes
  caller_member_pubkey: string // hex
  caller_device_pubkey: string // hex
  callee_member_pubkey: string // hex
  created_at: number // unix seconds
  voice_blob_id: string // hex, 32 bytes; '' for a plain note
  voice_duration_seconds: number // 0 when no voice note
  voice_format: string // e.g. 'm4a'; '' when no voice note
}

/** Raw GET /missed-notes — status + body, never throws on HTTP errors. */
export async function getMissedNotesRaw(since = 0): Promise<ApiResult> {
  return rawFetch('GET', `/missed-notes?since=${Math.max(0, Math.floor(since))}`, {
    signed: true,
  })
}

/**
 * GET /missed-notes?since=<unix seconds> — missed-call notes
 * addressed TO the caller (as callee) with created_at > since,
 * newest first (rust/src/api.rs `handle_missed_notes`). A
 * member only ever receives their own notes.
 */
export async function getMissedNotes(since = 0): Promise<MissedNoteRecord[]> {
  const r = await getMissedNotesRaw(since)
  throwIfError(r, 'Failed to list missed-call notes')
  return (r.json?.notes || []) as MissedNoteRecord[]
}

export interface MissedNoteVoice {
  /** Raw audio bytes; their SHA-256 is the voice blob id. */
  bytes: Uint8Array
  durationSeconds: number
  /** Voice format, e.g. 'm4a'. */
  format: string
  filename?: string
}

export interface SubmitMissedNoteResult {
  callIdHex: string // hex, 16 bytes
  /** Hex voice blob id, or '' for a plain note. */
  voiceBlobIdHex: string
  result: unknown
}

/**
 * Raw missed-note submit with an optional voice blob: the
 * blob is announced (type 165, bench raw-bytes library mode
 * via utils/watch.ts `buildLibraryBlobEnvelope`, kind 'file'
 * as in iPhone `Client.uploadBlob`) and uploaded with
 * `uploadBlob` BEFORE the type-172 envelope is built — the
 * box refuses PUT /blobs/:id for unannounced blobs and the
 * note must name the stored blob (iPhone flow:
 * `sendVoiceNote` uploads, then posts the signed note).
 * Status + body, never throws on HTTP errors.
 */
export async function submitMissedNoteRaw(
  calleeMemberHex: string,
  voice?: MissedNoteVoice,
  callId?: Uint8Array,
  createdAt?: number,
): Promise<{ submit: ApiResult; callIdHex: string; voiceBlobIdHex: string }> {
  let callee: Uint8Array
  try {
    callee = fromHex(calleeMemberHex)
  } catch {
    throw new Error('callee member pubkey is not 32 bytes of hex')
  }
  if (callee.length !== 32) throw new Error('callee member pubkey is not 32 bytes of hex')
  await sodium.ready
  const id: Uint8Array =
    callId && callId.length === CALL_ID_SIZE
      ? new Uint8Array(callId)
      : sodium.randombytes_buf(CALL_ID_SIZE)
  let voiceBlobId: Uint8Array = new Uint8Array(0)
  if (voice) {
    voiceBlobId = new Uint8Array(sha256Bytes(voice.bytes))
    const announce = await buildLibraryBlobEnvelope({
      blobId: voiceBlobId,
      size: voice.bytes.length,
      filename: voice.filename || '',
      kind: 'file',
    })
    const ar = await submitContentRaw(announce)
    throwIfError(ar, 'Failed to announce voice blob')
    await uploadBlob(toHex(voiceBlobId), voice.bytes, () => {})
  }
  const envelope = await buildMissedNoteEnvelope({
    callId: id,
    calleeMemberPubkey: callee,
    createdAt,
    voiceBlobId,
    voiceDurationSeconds: voice ? voice.durationSeconds : 0,
    voiceFormat: voice ? voice.format : '',
  })
  const submit = await submitContentRaw(envelope)
  return {
    submit,
    callIdHex: toHex(id),
    voiceBlobIdHex: voice ? toHex(voiceBlobId) : '',
  }
}

// ---- Game room: lobby presence/signals (177/178) + games (174/175), W7 ----

export interface LobbyPresenceEntry {
  member_pubkey: string // hex member pubkey
  device_pubkey: string // hex device pubkey
  action: string // latest presence action
  ts: number // unix seconds, last-seen clock
}

export interface LobbySignalEntry {
  room: string
  kind: string // 'offer' | 'answer' | 'ice'
  to: string // hex device pubkey addressed to
  from_member_pubkey: string // hex
  from_device_pubkey: string // hex
  data: string
  ts: number // unix seconds
}

/** Raw GET /lobby/presence?room=... — status + body, never throws on HTTP errors. */
export async function getLobbyPresenceRaw(room: string = LOBBY_ROOM): Promise<ApiResult> {
  return rawFetch('GET', `/lobby/presence?room=${encodeURIComponent(room)}`, { signed: true })
}

/**
 * GET /lobby/presence?room=... — members currently present in
 * the lobby (rust/src/api.rs `handle_lobby_presence`). The node
 * already folds to the latest action per member and drops
 * stale entries; the bench filters again to fresh entries only
 * (join/heartbeat younger than 60 s, `filterFreshPresence`).
 */
export async function getLobbyPresence(room: string = LOBBY_ROOM): Promise<LobbyPresenceEntry[]> {
  const r = await getLobbyPresenceRaw(room)
  throwIfError(r, 'Failed to list lobby presence')
  return filterFreshPresence((r.json?.members || []) as LobbyPresenceEntry[])
}

/** Raw GET /lobby/signals?since=... — status + body, never throws on HTTP errors. */
export async function getLobbySignalsRaw(since = 0): Promise<ApiResult> {
  return rawFetch('GET', `/lobby/signals?since=${Math.max(0, Math.floor(since))}`, {
    signed: true,
  })
}

/** GET /lobby/signals?since=... — pending lobby mesh signals for the caller's devices. */
export async function getLobbySignals(since = 0): Promise<LobbySignalEntry[]> {
  const r = await getLobbySignalsRaw(since)
  throwIfError(r, 'Failed to list lobby signals')
  return (r.json?.signals || []) as LobbySignalEntry[]
}

/** Raw lobby presence: build the type-177 envelope (utils/lobby.ts) and submit it. */
export async function submitLobbyPresenceRaw(
  action: PresenceAction,
  room: string = LOBBY_ROOM,
): Promise<ApiResult> {
  const envelope = await buildLobbyPresenceEnvelope(action, room)
  return submitContentRaw(envelope)
}

/** Submit lobby presence (type 177 via /content/submit). Throws with the server's reason. */
export async function submitLobbyPresence(
  action: PresenceAction,
  room: string = LOBBY_ROOM,
): Promise<unknown> {
  const r = await submitLobbyPresenceRaw(action, room)
  throwIfError(r, 'Failed to submit lobby presence')
  return r.json ?? r.text
}

/** Raw lobby signal: build the type-178 envelope (utils/lobby.ts) and submit it. */
export async function submitLobbySignalRaw(args: {
  toMemberHex: string
  toDeviceHex: string
  kind: LobbySignalKind
  data: string
  room?: string
}): Promise<ApiResult> {
  const envelope = await buildLobbySignalEnvelope(args)
  return submitContentRaw(envelope)
}

/** Submit a lobby signal (type 178 via /content/submit). Throws with the server's reason. */
export async function submitLobbySignal(args: {
  toMemberHex: string
  toDeviceHex: string
  kind: LobbySignalKind
  data: string
  room?: string
}): Promise<unknown> {
  const r = await submitLobbySignalRaw(args)
  throwIfError(r, 'Failed to submit lobby signal')
  return r.json ?? r.text
}

/** One game record as GET /games returns it (api.rs `game_record_json`). */
export type GameRecordEntry = GameRecordEntryLike

export interface GameChatLine {
  chat_id: string // hex, 16 bytes
  member_pubkey: string // hex author member pubkey
  text: string
  created_at: number // unix seconds
}

/** Raw GET /games — status + body, never throws on HTTP errors. */
export async function getGamesRaw(): Promise<ApiResult> {
  return rawFetch('GET', '/games', { signed: true })
}

/** GET /games — every game record held, grouped by game client-side, ordered by seq. */
export async function getGames(): Promise<GameRecordEntry[]> {
  const r = await getGamesRaw()
  throwIfError(r, 'Failed to list games')
  return (r.json?.records || []) as GameRecordEntry[]
}

/** POST /world/ticket — a one-time ticket to open Block Builder's socket. */
export async function getWorldTicket(): Promise<{ ticket: string; name: string }> {
  const r = await rawFetch('POST', '/world/ticket', { signed: true })
  throwIfError(r, 'Could not open Block Builder')
  return r.json as { ticket: string; name: string }
}

/** The address of the block world's socket for a ticket, beside the API. */
export function worldSocketUrl(ticket: string, base = getBaseUrl(), page: Location = window.location): string {
  const api = new URL(base, page.href)
  api.protocol = api.protocol === 'https:' ? 'wss:' : 'ws:'
  api.pathname = api.pathname.replace(/\/$/, '') + '/world/ws'
  api.search = `?ticket=${encodeURIComponent(ticket)}`
  return api.toString()
}

/** Raw GET /game-chat?game=...&since=... — status + body, never throws on HTTP errors. */
export async function getGameChatRaw(gameIdHex: string, since = 0): Promise<ApiResult> {
  return rawFetch(
    'GET',
    `/game-chat?game=${encodeURIComponent(gameIdHex)}&since=${Math.max(0, Math.floor(since))}`,
    { signed: true },
  )
}

/** GET /game-chat?game=... — match-chat lines for one game, oldest first. */
export async function getGameChat(gameIdHex: string, since = 0): Promise<GameChatLine[]> {
  const r = await getGameChatRaw(gameIdHex, since)
  throwIfError(r, 'Failed to list game chat')
  return (r.json?.lines || []) as GameChatLine[]
}

export type SubmitGameRecordArgs = GameRecordInput

/** Raw game record: build the type-174 envelope (utils/games.ts) and submit it. */
export async function submitGameRecordRaw(input: SubmitGameRecordArgs): Promise<ApiResult> {
  const envelope = await buildGameRecordEnvelope(input)
  return submitContentRaw(envelope)
}

/**
 * Submit a game record (type 174 via /content/submit,
 * rust/src/games.rs). The chain rule is enforced server-side:
 * one setout (seq 0) per game, each later record takes exactly
 * the next seq, players only. Throws with the server's reason.
 */
export async function submitGameRecord(input: SubmitGameRecordArgs): Promise<unknown> {
  const r = await submitGameRecordRaw(input)
  throwIfError(r, 'Failed to submit game record')
  return r.json ?? r.text
}

/** Raw game chat: build the type-175 envelope (utils/games.ts) and submit it. */
export async function submitGameChatRaw(gameIdHex: string, text: string): Promise<ApiResult> {
  const envelope = await buildGameChatEnvelope(gameIdHex, text)
  return submitContentRaw(envelope)
}

/** Submit a game-chat line (type 175 via /content/submit). Throws with the server's reason. */
export async function submitGameChat(gameIdHex: string, text: string): Promise<unknown> {
  const r = await submitGameChatRaw(gameIdHex, text)
  throwIfError(r, 'Failed to post game chat')
  return r.json ?? r.text
}

/**
 * Post a missed-call note (type 172 via POST /content/submit,
 * rust/src/missed.rs) to `calleeMemberHex`, with an optional
 * voice blob uploaded first. Every note is a distinct record
 * (fresh random call id unless one is given); there is no
 * version rule. Throws with the server's reason verbatim.
 */
export async function submitMissedNote(
  calleeMemberHex: string,
  voice?: MissedNoteVoice,
  callId?: Uint8Array,
  createdAt?: number,
): Promise<SubmitMissedNoteResult> {
  const { submit, callIdHex, voiceBlobIdHex } = await submitMissedNoteRaw(
    calleeMemberHex,
    voice,
    callId,
    createdAt,
  )
  throwIfError(submit, 'Failed to post missed-call note')
  return { callIdHex, voiceBlobIdHex, result: submit.json ?? submit.text }
}
