import sodium from 'libsodium-wrappers'
import { sha256 } from '@noble/hashes/sha2.js'
import { pbkdf2 } from '@noble/hashes/pbkdf2.js'
import { fromHex, toHex } from './hex'

/**
 * Backup keys — file format and digests mirroring the node's
 * identity rules (rust/src/identity.rs) and iOS BackupFile.swift.
 *
 * A backup file encrypts the member seed + a backup seed under a
 * passphrase. Registering the backup pubkey on the node lets the
 * backup key bless a fresh device (POST /enroll/backup-approve)
 * without the member key being present.
 */

export class BackupFileError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'BackupFileError'
  }
}

export class BackupFileMalformedError extends BackupFileError {
  constructor(message: string) {
    super(message)
    this.name = 'BackupFileMalformedError'
  }
}

export class BackupDecryptionError extends BackupFileError {
  constructor(message: string) {
    super(message)
    this.name = 'BackupDecryptionError'
  }
}

export class BackupKeyMismatchError extends BackupFileError {
  constructor(message: string) {
    super(message)
    this.name = 'BackupKeyMismatchError'
  }
}

function u64le(v: number): Uint8Array {
  if (!Number.isFinite(v) || v < 0) throw new Error('timestamp must be a non-negative finite number')
  const b = new Uint8Array(8)
  const view = new DataView(b.buffer)
  const n = Math.floor(v)
  view.setUint32(0, n >>> 0, true)
  view.setUint32(4, Math.floor(n / 0x100000000) >>> 0, true)
  return b
}

function concat(parts: Uint8Array[]): Uint8Array {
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
  if (!bytes || bytes.length !== 32) throw new Error(`${name} must be 32 bytes, got ${bytes?.length ?? 0}`)
}

const REG_DOMAIN = new TextEncoder().encode('TWBACKUPREG\0')
const BLESS_DOMAIN = new TextEncoder().encode('TWBACKUPBLESS\0')

/** SHA256("TWBACKUPREG\0" || member_pubkey || backup_pubkey || timestamp LE u64). */
export function backupRegistrationDigest(
  memberPubkey: Uint8Array,
  backupPubkey: Uint8Array,
  timestamp: number,
): Uint8Array {
  require32('member_pubkey', memberPubkey)
  require32('backup_pubkey', backupPubkey)
  return sha256(concat([REG_DOMAIN, memberPubkey, backupPubkey, u64le(timestamp)]))
}

/** SHA256("TWBACKUPBLESS\0" || member_pubkey || device_pubkey || SHA256(label UTF-8) || timestamp LE u64). */
export function backupBlessingDigest(
  memberPubkey: Uint8Array,
  devicePubkey: Uint8Array,
  label: string,
  timestamp: number,
): Uint8Array {
  require32('member_pubkey', memberPubkey)
  require32('device_pubkey', devicePubkey)
  const labelHash = sha256(new TextEncoder().encode(label))
  return sha256(concat([BLESS_DOMAIN, memberPubkey, devicePubkey, labelHash, u64le(timestamp)]))
}

export interface SignKeypairFromSeed {
  publicKey: Uint8Array
  secretKey: Uint8Array
  seed: Uint8Array
}

/** Derive an Ed25519 keypair from a 32-byte seed. */
export async function keypairFromSeed(seed: Uint8Array): Promise<SignKeypairFromSeed> {
  await sodium.ready
  require32('seed', seed)
  const kp = sodium.crypto_sign_seed_keypair(seed)
  return { publicKey: kp.publicKey, secretKey: kp.privateKey, seed: new Uint8Array(seed) }
}

/** Generate a fresh Ed25519 keypair; seed is the first 32 bytes of the secret key. */
export async function generateSignKeypair(): Promise<{ publicKey: Uint8Array; seed: Uint8Array }> {
  await sodium.ready
  const kp = sodium.crypto_sign_keypair()
  return { publicKey: kp.publicKey, seed: kp.privateKey.slice(0, 32) }
}

/** Sign a digest with the keypair derived from a 32-byte seed. */
export async function signDigestWithSeed(seed: Uint8Array, digest: Uint8Array): Promise<Uint8Array> {
  await sodium.ready
  const kp = await keypairFromSeed(seed)
  return sodium.crypto_sign_detached(digest, kp.secretKey)
}

/** Sign a digest with a 64-byte libsodium secret key (or a 32-byte seed). */
export async function signDigestWithSecretKey(secretKey: Uint8Array, digest: Uint8Array): Promise<Uint8Array> {
  await sodium.ready
  if (secretKey.length === 32) return signDigestWithSeed(secretKey, digest)
  if (secretKey.length !== 64) throw new Error(`secret key must be 64 bytes (or 32-byte seed), got ${secretKey.length}`)
  return sodium.crypto_sign_detached(digest, secretKey)
}

export interface BackupFileObject {
  kind: 'tinyweb-backup'
  version: 1
  member_pubkey: string
  backup_pubkey: string
  created_at: number
  kdf: { algorithm: 'PBKDF2-HMAC-SHA256'; iterations: 210000; salt: string }
  cipher: { algorithm: 'ChaCha20-Poly1305'; nonce: string; ciphertext: string }
}

export const BACKUP_KDF_ITERATIONS = 210000

function parseHexField(value: unknown, field: string, expectedBytes?: number): Uint8Array {
  if (typeof value !== 'string') throw new BackupFileMalformedError(`Backup file: ${field} must be a hex string`)
  let bytes: Uint8Array
  try {
    bytes = fromHex(value)
  } catch {
    throw new BackupFileMalformedError(`Backup file: ${field} is not valid hex`)
  }
  if (expectedBytes != null && bytes.length !== expectedBytes) {
    throw new BackupFileMalformedError(`Backup file: ${field} must be ${expectedBytes} bytes, got ${bytes.length}`)
  }
  return bytes
}

export async function makeBackupFile(args: {
  memberSeed: Uint8Array
  backupSeed: Uint8Array
  passphrase: string
  createdAt: number
}): Promise<BackupFileObject> {
  await sodium.ready
  require32('memberSeed', args.memberSeed)
  require32('backupSeed', args.backupSeed)
  if (typeof args.passphrase !== 'string') throw new BackupFileMalformedError('passphrase must be a string')

  const memberKp = await keypairFromSeed(args.memberSeed)
  const backupKp = await keypairFromSeed(args.backupSeed)

  const salt = sodium.randombytes_buf(16)
  const nonce = sodium.randombytes_buf(12)
  const key = pbkdf2(sha256, new TextEncoder().encode(args.passphrase), salt, {
    c: BACKUP_KDF_ITERATIONS,
    dkLen: 32,
  })
  const plaintext = new TextEncoder().encode(
    JSON.stringify({ member_seed: toHex(args.memberSeed), backup_seed: toHex(args.backupSeed) }),
  )
  const ciphertext = sodium.crypto_aead_chacha20poly1305_ietf_encrypt(plaintext, null, null, nonce, key)

  return {
    kind: 'tinyweb-backup',
    version: 1,
    member_pubkey: toHex(memberKp.publicKey),
    backup_pubkey: toHex(backupKp.publicKey),
    created_at: Math.floor(args.createdAt),
    kdf: { algorithm: 'PBKDF2-HMAC-SHA256', iterations: BACKUP_KDF_ITERATIONS, salt: toHex(salt) },
    cipher: { algorithm: 'ChaCha20-Poly1305', nonce: toHex(nonce), ciphertext: toHex(ciphertext) },
  }
}

export interface OpenedBackupFile {
  memberSeed: Uint8Array
  backupSeed: Uint8Array
  memberPubkey: Uint8Array
  backupPubkey: Uint8Array
}

export async function openBackupFile(fileJson: unknown, passphrase: string): Promise<OpenedBackupFile> {
  await sodium.ready
  let file: Record<string, unknown>
  if (typeof fileJson === 'string') {
    try {
      file = JSON.parse(fileJson) as Record<string, unknown>
    } catch {
      throw new BackupFileMalformedError('Backup file is not valid JSON')
    }
  } else if (fileJson && typeof fileJson === 'object') {
    file = fileJson as Record<string, unknown>
  } else {
    throw new BackupFileMalformedError('Backup file must be a JSON object')
  }

  if (file.kind !== 'tinyweb-backup') throw new BackupFileMalformedError('Backup file: kind must be "tinyweb-backup"')
  if (file.version !== 1) throw new BackupFileMalformedError('Backup file: version must be 1')
  if (typeof file.created_at !== 'number' || !Number.isFinite(file.created_at)) {
    throw new BackupFileMalformedError('Backup file: created_at must be a number')
  }
  const kdf = file.kdf as Record<string, unknown> | undefined
  if (!kdf || typeof kdf !== 'object') throw new BackupFileMalformedError('Backup file: missing kdf object')
  if (kdf.algorithm !== 'PBKDF2-HMAC-SHA256') {
    throw new BackupFileMalformedError('Backup file: kdf.algorithm must be "PBKDF2-HMAC-SHA256"')
  }
  if (typeof kdf.iterations !== 'number' || !Number.isInteger(kdf.iterations) || kdf.iterations <= 0) {
    throw new BackupFileMalformedError('Backup file: kdf.iterations must be a positive integer')
  }
  const cipher = file.cipher as Record<string, unknown> | undefined
  if (!cipher || typeof cipher !== 'object') throw new BackupFileMalformedError('Backup file: missing cipher object')
  if (cipher.algorithm !== 'ChaCha20-Poly1305') {
    throw new BackupFileMalformedError('Backup file: cipher.algorithm must be "ChaCha20-Poly1305"')
  }

  const memberPubkey = parseHexField(file.member_pubkey, 'member_pubkey', 32)
  const backupPubkey = parseHexField(file.backup_pubkey, 'backup_pubkey', 32)
  const salt = parseHexField(kdf.salt, 'kdf.salt', 16)
  const nonce = parseHexField(cipher.nonce, 'cipher.nonce', 12)
  const ciphertext = parseHexField(cipher.ciphertext, 'cipher.ciphertext')
  if (ciphertext.length < 17) throw new BackupFileMalformedError('Backup file: cipher.ciphertext is too short')

  const key = pbkdf2(sha256, new TextEncoder().encode(passphrase), salt, {
    c: kdf.iterations,
    dkLen: 32,
  })

  let plaintext: Uint8Array
  try {
    plaintext = sodium.crypto_aead_chacha20poly1305_ietf_decrypt(null, ciphertext, null, nonce, key)
  } catch {
    throw new BackupDecryptionError('Failed to decrypt backup file — wrong passphrase or tampered data')
  }

  let parsed: Record<string, unknown>
  try {
    parsed = JSON.parse(new TextDecoder().decode(plaintext)) as Record<string, unknown>
  } catch {
    throw new BackupFileMalformedError('Backup file: decrypted plaintext is not valid JSON')
  }
  const memberSeed = parseHexField(parsed.member_seed, 'member_seed', 32)
  const backupSeed = parseHexField(parsed.backup_seed, 'backup_seed', 32)

  const memberKp = await keypairFromSeed(memberSeed)
  const backupKp = await keypairFromSeed(backupSeed)
  if (toHex(memberKp.publicKey) !== toHex(memberPubkey)) {
    throw new BackupKeyMismatchError('Backup file: derived member public key does not match file member_pubkey')
  }
  if (toHex(backupKp.publicKey) !== toHex(backupPubkey)) {
    throw new BackupKeyMismatchError('Backup file: derived backup public key does not match file backup_pubkey')
  }

  return { memberSeed, backupSeed, memberPubkey, backupPubkey }
}
