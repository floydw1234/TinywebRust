import { describe, expect, it } from 'vitest'
import { fromHex, toHex } from './hex'
import {
  BackupDecryptionError,
  BackupKeyMismatchError,
  backupBlessingDigest,
  backupRegistrationDigest,
  generateSignKeypair,
  keypairFromSeed,
  makeBackupFile,
  openBackupFile,
  signDigestWithSeed,
} from './backupFile'
import sodium from 'libsodium-wrappers'

function seq(start: number, len = 32): Uint8Array {
  const b = new Uint8Array(len)
  for (let i = 0; i < len; i++) b[i] = start + i
  return b
}

describe('backup digests (KAT)', () => {
  it('registration digest matches known answer', () => {
    const member = seq(0)
    const backup = seq(32)
    expect(toHex(backupRegistrationDigest(member, backup, 1700000000))).toBe(
      '7ab493af6bedef5ac5e04494fae7111b8d92eb366ca6db1abd0529292ff7f4d0',
    )
  })

  it('blessing digest matches known answer', () => {
    const member = seq(0)
    const device = seq(64)
    expect(toHex(backupBlessingDigest(member, device, 'Test Phone', 1700000000))).toBe(
      '5a00c774ba9c0636849ce2e349183cc546bc25462d7f47b1889a621d646cde7c',
    )
  })
})

describe('backup file', () => {
  it('make → open round-trip', async () => {
    const memberSeed = seq(0)
    const backupSeed = seq(32)
    const file = await makeBackupFile({
      memberSeed,
      backupSeed,
      passphrase: 'correct horse',
      createdAt: 1700000000,
    })
    expect(file.kind).toBe('tinyweb-backup')
    expect(file.version).toBe(1)
    expect(file.kdf.algorithm).toBe('PBKDF2-HMAC-SHA256')
    expect(file.kdf.iterations).toBe(210000)
    expect(fromHex(file.kdf.salt)).toHaveLength(16)
    expect(fromHex(file.cipher.nonce)).toHaveLength(12)
    expect(file.cipher.algorithm).toBe('ChaCha20-Poly1305')

    const opened = await openBackupFile(file, 'correct horse')
    expect(toHex(opened.memberSeed)).toBe(toHex(memberSeed))
    expect(toHex(opened.backupSeed)).toBe(toHex(backupSeed))
    expect(toHex(opened.memberPubkey)).toBe(file.member_pubkey)
    expect(toHex(opened.backupPubkey)).toBe(file.backup_pubkey)

    // Also opens from the exact JSON string form.
    const opened2 = await openBackupFile(JSON.stringify(file), 'correct horse')
    expect(toHex(opened2.memberSeed)).toBe(toHex(memberSeed))
  })

  it('wrong passphrase fails', async () => {
    const file = await makeBackupFile({
      memberSeed: seq(0),
      backupSeed: seq(32),
      passphrase: 'right',
      createdAt: 1700000000,
    })
    await expect(openBackupFile(file, 'wrong')).rejects.toBeInstanceOf(BackupDecryptionError)
  })

  it('flipped ciphertext byte fails', async () => {
    const file = await makeBackupFile({
      memberSeed: seq(0),
      backupSeed: seq(32),
      passphrase: 'pw',
      createdAt: 1700000000,
    })
    const ct = fromHex(file.cipher.ciphertext)
    ct[0] ^= 0x01
    const tampered = { ...file, cipher: { ...file.cipher, ciphertext: toHex(ct) } }
    await expect(openBackupFile(tampered, 'pw')).rejects.toBeInstanceOf(BackupDecryptionError)
  })

  it('swapped backup_pubkey fails with key mismatch', async () => {
    const file = await makeBackupFile({
      memberSeed: seq(0),
      backupSeed: seq(32),
      passphrase: 'pw',
      createdAt: 1700000000,
    })
    const other = await generateSignKeypair()
    const swapped = { ...file, backup_pubkey: toHex(other.publicKey) }
    await expect(openBackupFile(swapped, 'pw')).rejects.toBeInstanceOf(BackupKeyMismatchError)
  })

  it('signDigestWithSeed produces a verifiable signature', async () => {
    await sodium.ready
    const seed = seq(7)
    const kp = await keypairFromSeed(seed)
    const digest = backupRegistrationDigest(seq(0), seq(32), 1700000000)
    const sig = await signDigestWithSeed(seed, digest)
    expect(sodium.crypto_sign_verify_detached(sig, digest, kp.publicKey)).toBe(true)
  })
})
