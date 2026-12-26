import sodium from 'libsodium-wrappers'
import { sha256 } from '@noble/hashes/sha2.js'
import keyStore, { KeyStore } from './keystore'
import { buildDeviceCertificate } from './deviceCert'
import {
  enrollApprove,
  enrollBegin,
  enrollStatus,
  type EnrollApproveResult,
  type EnrollBeginResult,
  type EnrollPendingEntry,
} from '../api'
import { fromHex, toHex } from './hex'

/**
 * Enrollment state for the test page (Phase B5) — the client half
 * of the node's pairing flow (rust/src/api.rs, Phase B3):
 *
 *   1. This browser generates a member keypair + a device keypair,
 *      sealed in localStorage under their own keys (the active
 *      identity in `tinyweb_keypair` is NOT touched yet).
 *   2. The member key signs a device certificate for the device key
 *      (utils/deviceCert.ts) and POST /enroll/begin opens a pairing:
 *      the node returns a single-use code, good for ~10 minutes.
 *   3. The page polls GET /enroll/status. When an approver (a parent
 *      on their own device, or the backup-card recovery key) signs,
 *      the node enrolls the member + device atomically.
 *   4. Only then does the enrolled member key become the page's
 *      active identity, so Messages/Location sign as the member —
 *      one join lights up every feature.
 *
 * Non-secret bookkeeping (names, pubkeys, phase, the live code)
 * lives in localStorage `tinyweb_enrollment` so a page reload keeps
 * the flow resumable. Every failure throws with the node's reason;
 * callers surface it in the UI — nothing is swallowed here.
 */

const META_KEY = 'tinyweb_enrollment'
const MEMBER_STORAGE_KEY = 'tinyweb_member_keypair'
const DEVICE_STORAGE_KEY = 'tinyweb_device_keypair'

export type EnrollmentPhase = 'keys' | 'pending' | 'enrolled'

export interface EnrollmentMeta {
  displayName: string
  deviceLabel: string
  memberPubkey: string // hex
  devicePubkey: string // hex
  phase: EnrollmentPhase
  code?: string
  expiresAt?: number // unix seconds, from the node's begin reply
  enrolledAt?: number // unix seconds
}

const memberStore = new KeyStore(MEMBER_STORAGE_KEY)
const deviceStore = new KeyStore(DEVICE_STORAGE_KEY)

export function getEnrollmentMeta(): EnrollmentMeta | null {
  try {
    const raw = localStorage.getItem(META_KEY)
    return raw ? (JSON.parse(raw) as EnrollmentMeta) : null
  } catch {
    return null
  }
}

function saveMeta(meta: EnrollmentMeta): void {
  localStorage.setItem(META_KEY, JSON.stringify(meta))
}

export async function initEnrollmentStores(): Promise<void> {
  await memberStore.init()
  await deviceStore.init()
}

export function enrollmentKeysLoaded(): boolean {
  return memberStore.isKeypairLoaded() && deviceStore.isKeypairLoaded()
}

/** The store holding the enrollment member key (advanced/test use). */
export function getMemberStore(): KeyStore {
  return memberStore
}

/** The store holding the enrollment device key (advanced/test use). */
export function getDeviceStore(): KeyStore {
  return deviceStore
}

/**
 * Generate a fresh member + device keypair for joining and remember
 * the display name / device label. Any previous enrollment keys are
 * replaced. The active identity is not changed.
 */
export async function createEnrollmentIdentity(
  displayName: string,
  deviceLabel: string,
): Promise<EnrollmentMeta> {
  await initEnrollmentStores()
  await memberStore.generateKeypair()
  await memberStore.saveKeypair('')
  await deviceStore.generateKeypair()
  await deviceStore.saveKeypair('')
  const meta: EnrollmentMeta = {
    displayName,
    deviceLabel,
    memberPubkey: memberStore.getPublicKeyHex(),
    devicePubkey: deviceStore.getPublicKeyHex(),
    phase: 'keys',
  }
  saveMeta(meta)
  return meta
}

/**
 * Open a pairing on the node: build the member-signed device
 * certificate from the stored keys and POST /enroll/begin. On
 * success the meta moves to `pending` with the code to show a
 * parent. Re-beginning retires any earlier pending code for the
 * same member/device on the node, so this is also the retry path
 * after an expiry.
 */
export async function beginEnrollment(): Promise<EnrollBeginResult> {
  const meta = getEnrollmentMeta()
  if (!meta) throw new Error('No enrollment identity yet — create one first.')
  await initEnrollmentStores()
  if (!enrollmentKeysLoaded()) {
    throw new Error(
      'Enrollment keys are not loaded in this browser (storage was cleared?). Reset the enrollment identity and create a fresh one.',
    )
  }
  await sodium.ready
  const issuedAt = Math.floor(Date.now() / 1000)
  const built = buildDeviceCertificate(
    memberStore._getPrivateKey(),
    memberStore.getPublicKey(),
    deviceStore.getPublicKey(),
    meta.deviceLabel,
    issuedAt,
    0,
  )
  const res = await enrollBegin({
    member_pubkey: meta.memberPubkey,
    device_pubkey: meta.devicePubkey,
    display_name: meta.displayName,
    device_cert: toHex(built.bytes),
  })
  saveMeta({ ...meta, phase: 'pending', code: res.code, expiresAt: res.expires_at })
  return res
}

export type EnrollmentCheck =
  | { state: 'pending'; expiresAt: number }
  | { state: 'approved' }
  | { state: 'expired' }
  | { state: 'unknown' }

/**
 * Ask the node where the pending pairing stands. On `approved` the
 * enrolled member key is activated as the page identity before
 * returning. On `expired`/`unknown` the meta drops back to `keys`
 * so the view can offer a fresh begin.
 */
export async function checkEnrollment(): Promise<EnrollmentCheck> {
  const meta = getEnrollmentMeta()
  if (!meta?.code) throw new Error('No pending pairing to check.')
  const res = await enrollStatus(meta.code)
  if (res.status === 'approved') {
    await activateEnrolledIdentity()
    saveMeta({
      ...meta,
      phase: 'enrolled',
      code: undefined,
      expiresAt: undefined,
      enrolledAt: Math.floor(Date.now() / 1000),
    })
    return { state: 'approved' }
  }
  if (res.status === 'expired') {
    saveMeta({ ...meta, phase: 'keys', code: undefined, expiresAt: undefined })
    return { state: 'expired' }
  }
  if (res.status === 'unknown') {
    saveMeta({ ...meta, phase: 'keys', code: undefined, expiresAt: undefined })
    return { state: 'unknown' }
  }
  return { state: 'pending', expiresAt: res.expires_at ?? meta.expiresAt ?? 0 }
}

/**
 * Make the enrolled member key the page's active identity: import
 * it into the legacy singleton keystore (sealed as usual), so every
 * signed call — users, messages, location — goes out as the member.
 */
export async function activateEnrolledIdentity(): Promise<void> {
  await initEnrollmentStores()
  if (!memberStore.isKeypairLoaded()) {
    throw new Error('Member key is not loaded in this browser; cannot activate the enrolled identity.')
  }
  await keyStore.importKey(toHex(memberStore._getPrivateKey()))
  await keyStore.saveKeypair('')
}

/**
 * Forget the enrollment identity (member + device keys and the
 * bookkeeping). The active identity and the node-side enrollment
 * are deliberately NOT changed — this only clears the joining
 * material kept in this browser.
 */
export async function resetEnrollment(): Promise<void> {
  await initEnrollmentStores()
  memberStore.cleanup()
  memberStore.deleteStoredKeypair()
  deviceStore.cleanup()
  deviceStore.deleteStoredKeypair()
  localStorage.removeItem(META_KEY)
}

// ---- Approver side: v2 approval + presence proof ----
//
// The real sequence (rust/src/api.rs `handle_enroll_presence_challenge`
// + `handle_enroll_approve`, rust/src/identity.rs digests):
//   1. The approver (household admin with a trusted device) mints a
//      challenge: POST /enroll/presence-challenge {code_hash} -> nonce.
//   2. The JOINER's device key signs the TWPRESENCE digest over that
//      nonce (physically: Bluetooth proximity; on this bench: the
//      nonce travels to the joiner out-of-band and the signature
//      travels back — the node never stores the signature, so
//      /enroll/status cannot report "proof in").
//   3. The approver calls POST /enroll/approve carrying BOTH the
//      joiner's presence_nonce/presence_signature AND the approver's
//      own device-key signature over the TWENROLLAPPROVE2 digest,
//      which binds member, device, cert hash, timestamp, role byte
//      and sponsor. `approval_version` must be 2.

/** Roles an approver may grant; founder is never offered. */
export type EnrollApprovalRole = 'super_user' | 'user' | 'fledgling'

/** Role byte in the v2 digest (rust/src/identity.rs ENROLL_ROLE_BYTE_*). */
export const ENROLL_ROLE_BYTES: Record<EnrollApprovalRole, number> = {
  user: 0,
  super_user: 1,
  fledgling: 2,
}

function u64le(v: number): Uint8Array {
  const b = new Uint8Array(8)
  const view = new DataView(b.buffer)
  view.setUint32(0, v & 0xffffffff, true)
  view.setUint32(4, Math.floor(v / 0x100000000), true)
  return b
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0)
  const out = new Uint8Array(total)
  let offset = 0
  for (const p of parts) {
    out.set(p, offset)
    offset += p.length
  }
  return out
}

function require32(name: string, bytes: Uint8Array): void {
  if (bytes.length !== 32) throw new Error(`${name} must be 32 bytes, got ${bytes.length}`)
}

const APPROVE_V2_DOMAIN = new TextEncoder().encode('TWENROLLAPPROVE2\0')
const PRESENCE_DOMAIN = new TextEncoder().encode('TWPRESENCE\0')

/**
 * SHA256("TWENROLLAPPROVE2\0" || member_pubkey || device_pubkey ||
 * cert_hash || timestamp (LE u64) || role_byte || sponsor_or_zero)
 * — rust/src/identity.rs `enrollment_approval_digest_v2`.
 * `sponsorMemberPubkey` is used only for `fledgling` (required then);
 * for other roles the sponsor slot is 32 zero bytes.
 */
export function enrollmentApprovalDigestV2(
  memberPubkey: Uint8Array,
  devicePubkey: Uint8Array,
  certHash: Uint8Array,
  timestamp: number,
  role: EnrollApprovalRole,
  sponsorMemberPubkey?: Uint8Array,
): Uint8Array {
  require32('member_pubkey', memberPubkey)
  require32('device_pubkey', devicePubkey)
  require32('cert_hash', certHash)
  let sponsorOrZero: Uint8Array = new Uint8Array(32)
  if (role === 'fledgling') {
    if (!sponsorMemberPubkey) throw new Error('fledgling approval requires a sponsor member pubkey')
    require32('fledgling sponsor', sponsorMemberPubkey)
    sponsorOrZero = new Uint8Array(sponsorMemberPubkey)
  }
  return sha256(
    concatBytes([
      APPROVE_V2_DOMAIN,
      memberPubkey,
      devicePubkey,
      certHash,
      u64le(timestamp),
      new Uint8Array([ENROLL_ROLE_BYTES[role]]),
      sponsorOrZero,
    ]),
  )
}

/**
 * SHA256("TWPRESENCE\0" || nonce (32 raw) || enrollment_id (32 raw
 * code_hash) || approver_device_pubkey) — rust/src/identity.rs
 * `presence_digest`. Signed by the JOINER's device key.
 */
export function presenceDigest(
  nonce: Uint8Array,
  codeHash: Uint8Array,
  approverDevicePubkey: Uint8Array,
): Uint8Array {
  require32('presence nonce', nonce)
  require32('code_hash', codeHash)
  require32('approver device pubkey', approverDevicePubkey)
  return sha256(concatBytes([PRESENCE_DOMAIN, nonce, codeHash, approverDevicePubkey]))
}

/** Sign the v2 approval digest with an approver device secret key (64 bytes); returns signature hex. */
export function signEnrollmentApprovalV2(
  approverDeviceSecretKey: Uint8Array,
  memberPubkey: Uint8Array,
  devicePubkey: Uint8Array,
  certHash: Uint8Array,
  timestamp: number,
  role: EnrollApprovalRole,
  sponsorMemberPubkey?: Uint8Array,
): string {
  const digest = enrollmentApprovalDigestV2(
    memberPubkey,
    devicePubkey,
    certHash,
    timestamp,
    role,
    sponsorMemberPubkey,
  )
  return toHex(sodium.crypto_sign_detached(digest, approverDeviceSecretKey))
}

/** Sign the presence digest with the joiner's device secret key (64 bytes); returns signature hex. This is the joiner-side step — the approver's browser cannot do it for a remote joiner. */
export function signPresenceProof(
  joinerDeviceSecretKey: Uint8Array,
  nonceHex: string,
  codeHashHex: string,
  approverDevicePubkeyHex: string,
): string {
  const digest = presenceDigest(fromHex(nonceHex), fromHex(codeHashHex), fromHex(approverDevicePubkeyHex))
  return toHex(sodium.crypto_sign_detached(digest, joinerDeviceSecretKey))
}

async function approverIdentity(): Promise<{
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
  deviceSecret: Uint8Array
}> {
  await initEnrollmentStores()
  if (!enrollmentKeysLoaded()) {
    throw new Error(
      'Enrollment keys are not loaded in this browser, so the approval cannot be signed. Enroll this browser first (Enroll tab), or use the browser that holds the admin identity.',
    )
  }
  return {
    memberPubkey: memberStore.getPublicKey(),
    devicePubkey: deviceStore.getPublicKey(),
    deviceSecret: deviceStore._getPrivateKey(),
  }
}

/** The signed-in approver's member pubkey (hex), or null when the enrollment keys are not loaded. */
export async function approverMemberPubkey(): Promise<string | null> {
  await initEnrollmentStores()
  return enrollmentKeysLoaded() ? memberStore.getPublicKeyHex() : null
}

export interface SubmitEnrollmentApprovalArgs {
  pending: Pick<EnrollPendingEntry, 'code_hash' | 'member_pubkey' | 'device_pubkey' | 'cert_hash'>
  role: EnrollApprovalRole
  /** Required when role is `fledgling`; ignored otherwise. */
  sponsorMemberPubkey?: string
  presenceNonce: string // hex, from enrollPresenceChallenge
  presenceSignature: string // hex, joiner device signature over presenceDigest
}

/**
 * The founder/admin side of approval, after the presence challenge
 * has been minted and the joiner has signed it: sign the v2 digest
 * with this browser's enrolled device key and POST /enroll/approve
 * (approval_version 2). Throws with the node's error verbatim.
 */
export async function submitEnrollmentApproval(
  args: SubmitEnrollmentApprovalArgs,
): Promise<EnrollApproveResult> {
  await sodium.ready
  const { pending, role } = args
  if (role === 'fledgling' && !args.sponsorMemberPubkey) {
    throw new Error('fledgling approval requires a sponsor member')
  }
  const approver = await approverIdentity()
  const timestamp = Math.floor(Date.now() / 1000)
  const signature = signEnrollmentApprovalV2(
    approver.deviceSecret,
    fromHex(pending.member_pubkey),
    fromHex(pending.device_pubkey),
    fromHex(pending.cert_hash),
    timestamp,
    role,
    args.sponsorMemberPubkey ? fromHex(args.sponsorMemberPubkey) : undefined,
  )
  return enrollApprove({
    code_hash: pending.code_hash,
    timestamp,
    signature,
    approver_member_pubkey: toHex(approver.memberPubkey),
    approver_device_pubkey: toHex(approver.devicePubkey),
    approval_version: 2,
    role,
    ...(role === 'fledgling' ? { fledgling_sponsor_member_pubkey: args.sponsorMemberPubkey } : {}),
    presence_nonce: args.presenceNonce,
    presence_signature: args.presenceSignature,
  })
}

// ---- Remote introduction (UX revision 2: link + 3 words) ----

import {
  getRemoteInvite,
  issueRemoteInvite,
  redeemRemoteInvite,
  type RemoteInvite,
  type RemoteRedeemResult,
} from '../api'
import {
  buildRemoteInviteLink,
  generateInviteWords,
  newInviteId,
  remoteInviteDigest,
  sealInvitePayload,
  unsealInvitePayload,
  verifierHashFor,
  wordKeyFor,
  REMOTE_INVITE_TTL_SECONDS,
  type RemoteRole,
  type SealedInvitePayload,
} from './remote'

export interface CreatedRemoteInvite {
  invite: RemoteInvite
  /** The invite link (sealed payload; no words in it). Send this to the joiner. */
  link: string
  /** The 3 words. Shown only to the founder; tell the joiner by voice. */
  words: string[]
}

/**
 * Founder side: pick 3 words, seal the invite payload with the
 * word key, sign the invite digest (founder member key) and
 * register it with the box. The box stores only the verifier hash
 * and the sealed payload — never the words. No joiner key is
 * bound; the joiner's key is bound at redemption.
 */
export async function createRemoteInviteFor(args: {
  role: RemoteRole
  membershipKind?: 'resident' | 'helper'
  /** Required when role is `fledgling`: the sponsor the founder picked. */
  sponsorMemberPubkey?: string
}): Promise<CreatedRemoteInvite> {
  await sodium.ready
  await initEnrollmentStores()
  if (!enrollmentKeysLoaded()) {
    throw new Error('Enrollment keys are not loaded in this browser, so the invite cannot be signed.')
  }
  if (args.role === 'fledgling' && !args.sponsorMemberPubkey) {
    throw new Error('Pick a sponsor for the fledgling invite.')
  }
  const founderPubkey = memberStore.getPublicKeyHex()
  const sponsor = (args.role === 'fledgling' ? args.sponsorMemberPubkey! : founderPubkey).toLowerCase()
  const state = await getRemoteInvite()
  const householdId = state.household_id
  const inviteId = newInviteId()
  const words = generateInviteWords()
  const wordKey = wordKeyFor(inviteId, words)
  const verifierHash = toHex(verifierHashFor(wordKey))
  const expiresAt = Math.floor(Date.now() / 1000) + REMOTE_INVITE_TTL_SECONDS
  const kind = args.membershipKind || 'resident'
  const digest = remoteInviteDigest({
    inviteId,
    role: args.role,
    sponsor,
    membershipKind: kind,
    householdId,
    expiresAt,
    verifierHash,
  })
  const signature = toHex(sodium.crypto_sign_detached(digest, memberStore._getPrivateKey()))
  const payload: SealedInvitePayload = {
    v: 2,
    invite_id: inviteId,
    household_id: householdId,
    role: args.role,
    membership_kind: kind,
    sponsor,
    issuer: founderPubkey,
    expires_at: expiresAt,
    signature,
  }
  const sealed = await sealInvitePayload(payload, wordKey)
  const invite = await issueRemoteInvite({
    invite_id: inviteId,
    role: args.role,
    membership_kind: kind,
    ...(args.role === 'fledgling' ? { fledgling_sponsor_member_pubkey: sponsor } : {}),
    expires_at: expiresAt,
    signature,
    household_id: householdId,
    verifier_hash: verifierHash,
    sealed_payload: sealed,
  })
  return { invite, link: buildRemoteInviteLink(inviteId), words }
}

/** Make sure this browser holds a joining identity; returns its meta. */
export async function ensureEnrollmentIdentity(displayName: string, deviceLabel: string): Promise<EnrollmentMeta> {
  const existing = getEnrollmentMeta()
  if (existing) return existing
  return createEnrollmentIdentity(displayName, deviceLabel)
}

/** Update the joining identity's display name (the normal first-run step). */
export function setEnrollmentDisplayName(displayName: string): void {
  const meta = getEnrollmentMeta()
  if (!meta) throw new Error('No enrollment identity yet — create one first.')
  saveMeta({ ...meta, displayName })
}

export interface RedeemRemoteInviteArgs {
  inviteId: string
  /** Old links only; a new link carries no sealed payload and the box checks the words. */
  sealed?: string
  words: string[]
  displayName: string
}

/**
 * Joiner side: open the sealed payload with the 3 words, then
 * redeem on the box. The joiner is enrolled automatically with
 * the founder-picked role/sponsor — there is no approval step.
 * Wrong words still reach the box (with the wrong word key) so it
 * can count the failed attempt and burn the invite after 5; the
 * box's refusal is shown verbatim. On success the enrolled member
 * key becomes this browser's active identity.
 */
export async function redeemRemoteInviteFor(args: RedeemRemoteInviteArgs): Promise<RemoteRedeemResult> {
  await sodium.ready
  const meta = await ensureEnrollmentIdentity(args.displayName, 'browser')
  const wordKey = wordKeyFor(args.inviteId, args.words)
  let payload: SealedInvitePayload | null = null
  try {
    payload = args.sealed ? await unsealInvitePayload(args.sealed, wordKey) : null
  } catch {
    payload = null // wrong words: the box counts this attempt below
  }
  if (payload && payload.invite_id !== args.inviteId) {
    throw new Error('This link does not match its invite id — paste the whole link the founder sent you.')
  }
  await initEnrollmentStores()
  if (!enrollmentKeysLoaded()) {
    throw new Error('Enrollment keys are not loaded in this browser. Reset the enrollment identity and try again.')
  }
  const issuedAt = Math.floor(Date.now() / 1000)
  const built = buildDeviceCertificate(
    memberStore._getPrivateKey(),
    memberStore.getPublicKey(),
    deviceStore.getPublicKey(),
    meta.deviceLabel,
    issuedAt,
    0,
  )
  const result = await redeemRemoteInvite({
    invite_id: args.inviteId,
    word_key: toHex(wordKey),
    member_pubkey: meta.memberPubkey,
    device_pubkey: meta.devicePubkey,
    display_name: args.displayName,
    device_cert: toHex(built.bytes),
  })
  await activateEnrolledIdentity()
  saveMeta({
    ...getEnrollmentMeta()!,
    displayName: args.displayName,
    phase: 'enrolled',
    code: undefined,
    expiresAt: undefined,
    enrolledAt: Math.floor(Date.now() / 1000),
  })
  return result
}
