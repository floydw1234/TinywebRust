import { useCallback, useEffect, useState } from 'react'
import sodium from 'libsodium-wrappers'
import keyStore from '../utils/keystore'
import {
  backupApproveRaw,
  deleteBackupKeyRaw,
  getBackupKeyRaw,
  registerBackupKeyRaw,
  type ApiResult,
} from '../api'
import { fromHex, shortHex, toHex } from '../utils/hex'
import {
  backupBlessingDigest,
  backupRegistrationDigest,
  generateSignKeypair,
  makeBackupFile,
  openBackupFile,
  signDigestWithSeed,
  signDigestWithSecretKey,
  type BackupFileObject,
  type OpenedBackupFile,
} from '../utils/backupFile'

interface Props {
  identity: string | null
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

function ResultBlock({ result }: { result: ApiResult | null }) {
  if (!result) return null
  const body = result.json != null ? JSON.stringify(result.json, null, 2) : result.text
  return (
    <div>
      <p className={`status-line ${result.ok ? 'status-ok' : 'status-bad'}`}>
        HTTP {result.status} {result.ok ? 'OK' : 'Error'}
      </p>
      <pre className="raw">{body}</pre>
    </div>
  )
}

export default function Backup({ identity }: Props) {
  const [backupResult, setBackupResult] = useState<ApiResult | null>(null)
  const [backupError, setBackupError] = useState('')
  const [busy, setBusy] = useState(false)
  const [backupSeed, setBackupSeed] = useState<Uint8Array | null>(null)
  const [backupPubkey, setBackupPubkey] = useState<string | null>(null)
  const [passphrase, setPassphrase] = useState('')

  const [recoveryFile, setRecoveryFile] = useState<File | null>(null)
  const [recoveryPassphrase, setRecoveryPassphrase] = useState('')
  const [opened, setOpened] = useState<OpenedBackupFile | null>(null)
  const [recoveryError, setRecoveryError] = useState('')
  const [recoveryResult, setRecoveryResult] = useState<ApiResult | null>(null)
  const [deviceLabel, setDeviceLabel] = useState('browser-recovery')
  const [newDevicePubkey, setNewDevicePubkey] = useState<string | null>(null)
  const [recoveryBusy, setRecoveryBusy] = useState(false)

  const loadBackupKey = useCallback(async () => {
    if (!identity) return
    setBackupError('')
    try {
      const r = await getBackupKeyRaw(identity)
      setBackupResult(r)
      if (r.ok && r.json?.backup_pubkey) setBackupPubkey(r.json.backup_pubkey as string)
      else if (r.ok) setBackupPubkey(null)
    } catch (e) {
      setBackupError(errText(e))
    }
  }, [identity])

  useEffect(() => {
    void loadBackupKey()
  }, [loadBackupKey])

  const registeredPubkey =
    backupResult?.ok && backupResult.json?.backup_pubkey
      ? (backupResult.json.backup_pubkey as string)
      : backupPubkey

  const doGenerateAndRegister = async () => {
    if (!identity) return
    setBusy(true)
    setBackupError('')
    try {
      await sodium.ready
      await keyStore.init()
      if (!keyStore.isKeypairLoaded()) throw new Error('No identity loaded')
      const kp = await generateSignKeypair()
      const timestamp = Math.floor(Date.now() / 1000)
      const digest = backupRegistrationDigest(fromHex(identity), kp.publicKey, timestamp)
      const signature = await signDigestWithSecretKey(keyStore._getPrivateKey(), digest)
      const r = await registerBackupKeyRaw(toHex(kp.publicKey), timestamp, toHex(signature))
      setBackupResult(r)
      if (r.ok) {
        setBackupSeed(kp.seed)
        setBackupPubkey(toHex(kp.publicKey))
      }
    } catch (e) {
      setBackupError(errText(e))
    } finally {
      setBusy(false)
    }
  }

  const doDownload = async () => {
    if (!backupSeed || !identity) return
    setBackupError('')
    try {
      await keyStore.init()
      if (!keyStore.isKeypairLoaded()) throw new Error('No identity loaded')
      const memberSeed = keyStore._getPrivateKey().slice(0, 32)
      const file: BackupFileObject = await makeBackupFile({
        memberSeed,
        backupSeed,
        passphrase,
        createdAt: Math.floor(Date.now() / 1000),
      })
      const blob = new Blob([JSON.stringify(file, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = 'tinyweb-backup.json'
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      setBackupError(errText(e))
    }
  }

  const doRemove = async () => {
    if (!window.confirm('Remove the registered backup key from the node?')) return
    setBusy(true)
    setBackupError('')
    try {
      const r = await deleteBackupKeyRaw()
      setBackupResult(r)
      if (r.ok) {
        setBackupPubkey(null)
        setBackupSeed(null)
      }
    } catch (e) {
      setBackupError(errText(e))
    } finally {
      setBusy(false)
    }
  }

  const doOpenFile = async () => {
    if (!recoveryFile) return
    setRecoveryError('')
    setOpened(null)
    setRecoveryResult(null)
    try {
      const text = await recoveryFile.text()
      const parsed: unknown = JSON.parse(text)
      const res = await openBackupFile(parsed, recoveryPassphrase)
      setOpened(res)
    } catch (e) {
      setRecoveryError(errText(e))
    }
  }

  const doBless = async () => {
    if (!opened) return
    const label = deviceLabel.trim()
    if (!label || label.length > 128) {
      setRecoveryError('Device label must be a non-empty string of at most 128 characters.')
      return
    }
    setRecoveryBusy(true)
    setRecoveryError('')
    try {
      const deviceKp = await generateSignKeypair()
      setNewDevicePubkey(toHex(deviceKp.publicKey))
      const timestamp = Math.floor(Date.now() / 1000)
      const digest = backupBlessingDigest(opened.memberPubkey, deviceKp.publicKey, label, timestamp)
      const signature = await signDigestWithSeed(opened.backupSeed, digest)
      const r = await backupApproveRaw({
        member_pubkey: toHex(opened.memberPubkey),
        device_pubkey: toHex(deviceKp.publicKey),
        device_label: label,
        timestamp,
        signature: toHex(signature),
      })
      setRecoveryResult(r)
    } catch (e) {
      setRecoveryError(errText(e))
    } finally {
      setRecoveryBusy(false)
    }
  }

  return (
    <div>
      <div className="card">
        <h2>Backup key</h2>
        {!identity ? (
          <p className="status-line status-bad">No identity loaded. Generate or import one first.</p>
        ) : (
          <div>
            <p className="status-line">
              Member: <span className="mono" title={identity}>{shortHex(identity)}</span>
            </p>
            <p className="status-line">
              Registered backup key:{' '}
              {registeredPubkey ? (
                <span className="mono" title={registeredPubkey}>{shortHex(registeredPubkey)}</span>
              ) : (
                'none'
              )}
            </p>
            <div className="row">
              <button onClick={() => void loadBackupKey()} disabled={busy}>Refresh</button>
              <button onClick={doGenerateAndRegister} disabled={busy}>
                {busy ? 'Working…' : 'Generate & register'}
              </button>
              <button className="danger" onClick={doRemove} disabled={busy}>
                Remove backup key
              </button>
            </div>
            <label className="field">Backup file passphrase</label>
            <div className="row">
              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                style={{ width: 260 }}
                placeholder="passphrase"
              />
              <button className="secondary" onClick={doDownload} disabled={!backupSeed || !passphrase}>
                Download backup file
              </button>
            </div>
            {!backupSeed && (
              <p className="status-line">
                The backup file can only be created at generation time — no backup seed is held in
                this page right now (it is kept in memory only, never in localStorage). Generate a
                backup key above to create a downloadable file.
              </p>
            )}
            <p className="status-line">
              Anyone with this file and its passphrase can become you — keep it somewhere safe and
              offline.
            </p>
            {backupError && <p className="status-line status-bad">{backupError}</p>}
            <ResultBlock result={backupResult} />
          </div>
        )}
      </div>

      <div className="card">
        <h2>Recovery — bless a new device from a backup file</h2>
        <label className="field">Backup file (tinyweb-backup.json)</label>
        <div className="row">
          <input
            type="file"
            accept="application/json,.json"
            onChange={(e) => setRecoveryFile(e.target.files?.[0] ?? null)}
          />
        </div>
        <label className="field">Passphrase</label>
        <div className="row">
          <input
            type="password"
            value={recoveryPassphrase}
            onChange={(e) => setRecoveryPassphrase(e.target.value)}
            style={{ width: 260 }}
            placeholder="passphrase"
          />
          <button onClick={doOpenFile} disabled={!recoveryFile}>Open backup file</button>
        </div>
        {opened && (
          <div>
            <p className="status-line status-ok">Backup file opened.</p>
            <p className="status-line">
              Member: <span className="mono" title={toHex(opened.memberPubkey)}>{shortHex(toHex(opened.memberPubkey))}</span>
              {' · '}Backup:{' '}
              <span className="mono" title={toHex(opened.backupPubkey)}>{shortHex(toHex(opened.backupPubkey))}</span>
            </p>
            <label className="field">Device label</label>
            <div className="row">
              <input
                type="text"
                value={deviceLabel}
                onChange={(e) => setDeviceLabel(e.target.value)}
                style={{ width: 260 }}
              />
              <button onClick={doBless} disabled={recoveryBusy}>
                {recoveryBusy ? 'Working…' : 'Bless new device'}
              </button>
            </div>
            {newDevicePubkey && (
              <p className="status-line">
                New device: <span className="mono" title={newDevicePubkey}>{shortHex(newDevicePubkey)}</span>
              </p>
            )}
          </div>
        )}
        {recoveryError && <p className="status-line status-bad">{recoveryError}</p>}
        <ResultBlock result={recoveryResult} />
      </div>
    </div>
  )
}
