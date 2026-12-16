import { useEffect, useState } from 'react'
import QRCode from 'qrcode'
import { getBaseUrl, getSetupStatus, type SetupStatus } from '../api'
import { getActiveFamilyId, recordFamilyBase } from '../utils/families'

/** Payload the phone scans to find this dev node for first-run setup. */
const SETUP_PAYLOAD = 'tinyweb://v1/setup?node=https://dev.tinyweb.win/api'

export default function Setup() {
  const [status, setStatus] = useState<SetupStatus | null>(null)
  const [error, setError] = useState('')
  const [qrDataUrl, setQrDataUrl] = useState('')
  const [qrError, setQrError] = useState('')

  useEffect(() => {
    // Setup flow: record the active family's base/kind unchanged.
    const base = getBaseUrl()
    if (base !== '/api') recordFamilyBase(localStorage, getActiveFamilyId(), base)
    let cancelled = false
    getSetupStatus()
      .then((s) => {
        if (!cancelled) setStatus(s)
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e))
      })
    return () => {
      cancelled = true
    }
  }, [])

  const isFresh = status !== null && status.member_count === 0

  useEffect(() => {
    if (!isFresh) return
    let cancelled = false
    QRCode.toDataURL(SETUP_PAYLOAD, { width: 1024, margin: 2 })
      .then((url) => {
        if (!cancelled) setQrDataUrl(url)
      })
      .catch((e: unknown) => {
        if (!cancelled) setQrError(e instanceof Error ? e.message : String(e))
      })
    return () => {
      cancelled = true
    }
  }, [isFresh])

  if (error) {
    return (
      <div className="card">
        <h2>Set up a new family</h2>
        <p className="status-line status-bad">Could not load setup status: {error}</p>
      </div>
    )
  }

  if (!status) {
    return (
      <div className="card">
        <h2>Set up a new family</h2>
        <p className="status-line">Loading…</p>
      </div>
    )
  }

  if (!isFresh) {
    return (
      <div className="card">
        <h2>Set up a new family</h2>
        <p className="status-line">
          This family is already set up — {status.member_count} member
          {status.member_count === 1 ? '' : 's'} enrolled.
        </p>
      </div>
    )
  }

  return (
    <div className="card">
      <h2>Set up a new family</h2>
      <p className="status-line">Scan with the TinyWeb app to set up this family.</p>
      {qrError && <p className="status-line status-bad">Could not render QR code: {qrError}</p>}
      {qrDataUrl ? (
        <>
          <div className="row">
            <img
              src={qrDataUrl}
              alt={`QR code: ${SETUP_PAYLOAD}`}
              style={{ width: 280, height: 280 }}
            />
          </div>
          <p className="mono">{SETUP_PAYLOAD}</p>
        </>
      ) : (
        !qrError && <p className="status-line">Preparing QR code…</p>
      )}
    </div>
  )
}
