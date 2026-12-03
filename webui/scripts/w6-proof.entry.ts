import sodium from 'libsodium-wrappers'
import keyStore, { KeyStore } from '../src/utils/keystore'
import {
  enrollPresenceChallengeRaw,
  getEnrollPending,
  getEnrollPendingRaw,
  getFamilyRolesRaw,
  type ApiResult,
} from '../src/api'
import {
  approverMemberPubkey,
  getDeviceStore,
  initEnrollmentStores,
  signPresenceProof,
  submitEnrollmentApproval,
  type EnrollApprovalRole,
} from '../src/utils/enrollment'
import { fromHex } from '../src/utils/hex'

function record(step: string, r: ApiResult, extra: Record<string, unknown> = {}) {
  return { step, status: r.status, body: r.json ?? r.text, ...extra }
}

function recordError(step: string, e: unknown, extra: Record<string, unknown> = {}) {
  return {
    step,
    status: null,
    body: { error: e instanceof Error ? e.message : String(e) },
    ...extra,
  }
}

export interface W6ProofOptions {
  step?: string
  joiner?: string
  role?: string
  /** Raw contents of the joiner proof state file (FileStorage JSON), if supplied. */
  joinerState?: string
  joinerDeviceSeed?: string
  presenceSignature?: string
}

const ROLES: EnrollApprovalRole[] = ['super_user', 'user', 'fledgling']

function parseRole(raw: string | undefined): EnrollApprovalRole {
  const role = (raw || 'fledgling') as EnrollApprovalRole
  if (!ROLES.includes(role)) throw new Error(`Invalid TW_ROLE: ${raw}`)
  return role
}

/**
 * Load the joiner device secret from a second proof state file by
 * briefly swapping the localStorage backing. The approver's own
 * in-memory keys are separate KeyStore instances, so they are not
 * disturbed. This stands in for the Bluetooth hand-off on the bench:
 * the joiner device key signs, the approver never holds it in the UI.
 */
async function joinerDeviceSecretFromState(stateJson: string): Promise<Uint8Array> {
  const entries = JSON.parse(stateJson) as Array<[string, string]>
  const map = new Map(entries)
  const original = (globalThis as { localStorage?: unknown }).localStorage
  const shim = {
    getItem: (k: string) => (map.has(k) ? map.get(k)! : null),
    setItem: (k: string, v: string) => {
      map.set(k, String(v))
    },
    removeItem: (k: string) => {
      map.delete(k)
    },
    clear: () => map.clear(),
  }
  ;(globalThis as { localStorage?: unknown }).localStorage = shim
  try {
    const store = new KeyStore('tinyweb_device_keypair')
    await store.init()
    if (!store.isKeypairLoaded()) throw new Error('Joiner device key is not loaded from TW_JOINER_STATE_FILE')
    return new Uint8Array(store._getPrivateKey())
  } finally {
    ;(globalThis as { localStorage?: unknown }).localStorage = original
  }
}

async function presenceSignatureFor(
  opts: W6ProofOptions,
  nonceHex: string,
  codeHashHex: string,
  approverDevicePubkeyHex: string,
): Promise<string> {
  if (opts.presenceSignature) return opts.presenceSignature.trim().toLowerCase()
  await sodium.ready
  if (opts.joinerDeviceSeed) {
    const seed = fromHex(opts.joinerDeviceSeed)
    if (seed.length !== 32) throw new Error('TW_JOINER_DEVICE_SEED must be 32 bytes (64 hex chars)')
    const kp = sodium.crypto_sign_seed_keypair(seed)
    return signPresenceProof(kp.privateKey, nonceHex, codeHashHex, approverDevicePubkeyHex)
  }
  if (opts.joinerState) {
    const secret = await joinerDeviceSecretFromState(opts.joinerState)
    return signPresenceProof(secret, nonceHex, codeHashHex, approverDevicePubkeyHex)
  }
  throw new Error(
    'No joiner presence signature available: set TW_PRESENCE_SIGNATURE, TW_JOINER_STATE_FILE, or TW_JOINER_DEVICE_SEED. Ordering: joiner begin -> approver presence-challenge (nonce) -> joiner device signs TWPRESENCE -> approver approve.',
  )
}

export async function runW6Proof(opts: W6ProofOptions = {}) {
  await keyStore.init()
  if (!keyStore.isKeypairLoaded()) throw new Error('No identity loaded from proof state')
  await initEnrollmentStores()
  const steps: unknown[] = []
  const want = (name: string) => !opts.step || opts.step === name

  if (want('pending')) {
    try {
      const r = await getEnrollPendingRaw()
      const entries = Array.isArray(r.json?.pending) ? r.json.pending : []
      steps.push(record('pending', r, { count: entries.length, entries }))
    } catch (e) {
      steps.push(recordError('pending', e, { count: null, entries: [] }))
    }
  }

  if (want('approve')) {
    const role = parseRole(opts.role)
    const joiner = (opts.joiner || '').toLowerCase()
    if (!joiner) {
      steps.push(
        recordError('approve', new Error('TW_JOINER (joiner member pubkey) not set'), {
          joiner: null,
          role,
          role_ok: false,
        }),
      )
      return { steps }
    }
    try {
      const sponsor = (await approverMemberPubkey()) || keyStore.getPublicKeyHex()
      const pending = await getEnrollPending()
      const entry = pending.find((p) => p.member_pubkey.toLowerCase() === joiner)
      if (!entry) {
        steps.push(
          recordError('approve', new Error(`No pending enrollment for joiner ${joiner}`), {
            joiner,
            role,
            sponsor,
            role_ok: false,
          }),
        )
        return { steps }
      }

      // 1) Approver mints the presence challenge (signed, admin only).
      const challengeRaw = await enrollPresenceChallengeRaw({ code_hash: entry.code_hash })
      steps.push(
        record('presence-challenge', challengeRaw, {
          joiner,
          code_hash: entry.code_hash,
        }),
      )
      if (!challengeRaw.ok || !challengeRaw.json?.nonce) {
        steps.push(
          recordError('approve', new Error('presence-challenge did not return a nonce'), {
            joiner,
            role,
            sponsor,
            role_ok: false,
          }),
        )
        return { steps }
      }
      const nonce = String(challengeRaw.json.nonce)

      // 2) Joiner device signs TWPRESENCE (simulated hand-off in the harness).
      await initEnrollmentStores()
      const approverDevicePubkey = getDeviceStore().getPublicKeyHex()
      const presenceSignature = await presenceSignatureFor(opts, nonce, entry.code_hash, approverDevicePubkey)

      // 3) Approver signs TWENROLLAPPROVE2 and approves (same helper as the panel).
      let approveStatus: number | null = null
      let approveBody: unknown = null
      try {
        const result = await submitEnrollmentApproval({
          pending: entry,
          role,
          sponsorMemberPubkey: sponsor,
          presenceNonce: nonce,
          presenceSignature,
        })
        approveStatus = 200
        approveBody = result
      } catch (e) {
        approveBody = { error: e instanceof Error ? e.message : String(e) }
        steps.push(
          recordError('approve-call', e, { joiner, role, sponsor }),
        )
      }
      if (approveStatus !== null) {
        steps.push({
          step: 'approve-call',
          status: approveStatus,
          body: approveBody,
          joiner,
          role,
          sponsor,
        })
      }

      // 4) Verify: pending again + family roles.
      const pendingAfterRaw = await getEnrollPendingRaw()
      const pendingAfter = Array.isArray(pendingAfterRaw.json?.pending)
        ? pendingAfterRaw.json.pending
        : []
      const stillPending = pendingAfter.some(
        (p: { member_pubkey?: string }) => String(p.member_pubkey).toLowerCase() === joiner,
      )
      steps.push(
        record('pending_after', pendingAfterRaw, {
          count: pendingAfter.length,
          joiner_still_pending: stillPending,
        }),
      )

      const rolesRaw = await getFamilyRolesRaw()
      const members = Array.isArray(rolesRaw.json?.members) ? rolesRaw.json.members : []
      const roleRow = members.find(
        (m: { member_pubkey?: string }) => String(m.member_pubkey).toLowerCase() === joiner,
      )
      const joinerRole = roleRow && typeof roleRow.role === 'string' ? roleRow.role : null
      steps.push(
        record('family-roles', rolesRaw, {
          joiner,
          joiner_role: joinerRole,
          role_ok: approveStatus === 200 && joinerRole === role && !stillPending,
        }),
      )
      steps.push({
        step: 'approve',
        joiner,
        role,
        sponsor,
        approve_status: approveStatus,
        joiner_role: joinerRole,
        joiner_still_pending: stillPending,
        role_ok: approveStatus === 200 && joinerRole === role && !stillPending,
      })
    } catch (e) {
      steps.push(recordError('approve', e, { joiner, role, role_ok: false }))
    }
  }

  if (opts.step && opts.step !== 'pending' && opts.step !== 'approve') {
    steps.push(recordError(opts.step, new Error(`Unknown TW_STEP: ${opts.step}`)))
  }

  return { steps }
}
