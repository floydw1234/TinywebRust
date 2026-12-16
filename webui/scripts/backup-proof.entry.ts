import keyStore from '../src/utils/keystore'
import {
  backupApproveRaw,
  getBackupKeyRaw,
  getDevicesRaw,
  registerBackupKeyRaw,
  type ApiResult,
} from '../src/api'
import { fromHex, toHex } from '../src/utils/hex'
import {
  backupBlessingDigest,
  backupRegistrationDigest,
  generateSignKeypair,
  makeBackupFile,
  openBackupFile,
  signDigestWithSeed,
  signDigestWithSecretKey,
} from '../src/utils/backupFile'

function record(step: string, r: ApiResult) {
  return { step, status: r.status, body: r.json ?? r.text }
}

function recordError(step: string, e: unknown) {
  return {
    step,
    status: null,
    body: { error: e instanceof Error ? e.message : String(e) },
  }
}

export async function runBackupProof() {
  await keyStore.init()
  if (!keyStore.isKeypairLoaded()) throw new Error('No identity loaded from proof state')
  const self = keyStore.getPublicKeyHex()
  const steps: unknown[] = []

  // get_before
  try {
    steps.push(record('get_before', await getBackupKeyRaw(self)))
  } catch (e) {
    steps.push(recordError('get_before', e))
  }

  // register
  const backupKp = await generateSignKeypair()
  const backupPubkeyHex = toHex(backupKp.publicKey)
  let backupFile: unknown = null
  try {
    const timestamp = Math.floor(Date.now() / 1000)
    const digest = backupRegistrationDigest(fromHex(self), backupKp.publicKey, timestamp)
    const signature = await signDigestWithSecretKey(keyStore._getPrivateKey(), digest)
    const r = await registerBackupKeyRaw(backupPubkeyHex, timestamp, toHex(signature))
    steps.push({ ...record('register', r), backup_pubkey: backupPubkeyHex })
  } catch (e) {
    steps.push({ ...recordError('register', e), backup_pubkey: backupPubkeyHex })
  }

  // get_after
  try {
    steps.push(record('get_after', await getBackupKeyRaw(self)))
  } catch (e) {
    steps.push(recordError('get_after', e))
  }

  // export
  const passphrase = 'test-bench-passphrase'
  try {
    const memberSeed = keyStore._getPrivateKey().slice(0, 32)
    backupFile = await makeBackupFile({
      memberSeed,
      backupSeed: backupKp.seed,
      passphrase,
      createdAt: Math.floor(Date.now() / 1000),
    })
    const f = backupFile as {
      kind: string
      version: number
      member_pubkey: string
      backup_pubkey: string
      created_at: number
      kdf: { algorithm: string; iterations: number; salt: string }
      cipher: { algorithm: string; nonce: string; ciphertext: string }
    }
    steps.push({
      step: 'export',
      body: {
        kind: f.kind,
        version: f.version,
        member_pubkey: f.member_pubkey,
        backup_pubkey: f.backup_pubkey,
        created_at: f.created_at,
        kdf: f.kdf,
        cipher: {
          algorithm: f.cipher.algorithm,
          nonce: f.cipher.nonce,
          ciphertext_bytes: fromHex(f.cipher.ciphertext).length,
        },
      },
    })
  } catch (e) {
    steps.push(recordError('export', e))
  }

  // wrong_passphrase
  try {
    await openBackupFile(backupFile, 'wrong-passphrase')
    steps.push({ step: 'wrong_passphrase', threw: false, error_name: null, error_message: null })
  } catch (e) {
    steps.push({
      step: 'wrong_passphrase',
      threw: true,
      error_name: e instanceof Error ? e.name : 'Error',
      error_message: e instanceof Error ? e.message : String(e),
    })
  }

  // bless
  try {
    if (!backupFile) throw new Error('No backup file was exported')
    const exactJson = JSON.parse(JSON.stringify(backupFile)) as unknown
    const opened = await openBackupFile(exactJson, passphrase)
    const derivedMemberHex = toHex(opened.memberPubkey)
    const memberMatches = derivedMemberHex === self
    const deviceKp = await generateSignKeypair()
    const label = 'backup-proof'
    const timestamp = Math.floor(Date.now() / 1000)
    const digest = backupBlessingDigest(opened.memberPubkey, deviceKp.publicKey, label, timestamp)
    const signature = await signDigestWithSeed(opened.backupSeed, digest)
    const r = await backupApproveRaw({
      member_pubkey: derivedMemberHex,
      device_pubkey: toHex(deviceKp.publicKey),
      device_label: label,
      timestamp,
      signature: toHex(signature),
    })
    steps.push({
      ...record('bless', r),
      member_pubkey: derivedMemberHex,
      member_matches_signed_in: memberMatches,
      device_pubkey: toHex(deviceKp.publicKey),
    })
  } catch (e) {
    steps.push(recordError('bless', e))
  }

  // devices_after
  try {
    steps.push(record('devices_after', await getDevicesRaw(self)))
  } catch (e) {
    steps.push(recordError('devices_after', e))
  }

  return { steps, backupFile }
}
