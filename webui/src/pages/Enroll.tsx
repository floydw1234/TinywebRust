import { useEffect, useState } from 'react'
import {
  enrollPresenceChallenge,
  getBaseUrl,
  getEnrollPending,
  getFamilyRoles,
  type EnrollPendingEntry,
  type FamilyRoleMember,
} from '../api'
import { getActiveFamilyId, recordFamilyBase } from '../utils/families'
import {
  approverMemberPubkey,
  beginEnrollment,
  checkEnrollment,
  createEnrollmentIdentity,
  getEnrollmentMeta,
  resetEnrollment,
  submitEnrollmentApproval,
  type EnrollApprovalRole,
  type EnrollmentMeta,
} from '../utils/enrollment'
import { shortHex } from '../utils/hex'

interface Props {
  onIdentityChanged: () => void
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

function formatCountdown(totalSeconds: number): string {
  const s = Math.max(0, totalSeconds)
  const m = Math.floor(s / 60)
  const r = s % 60
  return `${m}:${r.toString().padStart(2, '0')}`
}

function groupCode(code: string): string {
  return (code.match(/.{1,4}/g) || []).join(' ')
}

interface ApproverEntryState {
  role: EnrollApprovalRole
  sponsor: string
  nonce: string
  nonceExpiresAt: number | null
  presenceSignature: string
  steps: string[]
  busy: boolean
  error: string
  note: string
}

function defaultEntryState(sponsor: string): ApproverEntryState {
  return {
    role: 'user',
    sponsor,
    nonce: '',
    nonceExpiresAt: null,
    presenceSignature: '',
    steps: [],
    busy: false,
    error: '',
    note: '',
  }
}

/**
 * Approve a joiner (admin) — the approver side of the pairing flow.
 * The sequence is the node's real one: mint a presence challenge for
 * the pending enrollment, the joiner signs it with their device key
 * (out-of-band on this bench — paste the signature back here), then
 * approve with this browser's device-key v2 signature. Server errors
 * are shown verbatim.
 */
function ApproverPanel() {
  const [pending, setPending] = useState<EnrollPendingEntry[]>([])
  const [roles, setRoles] = useState<FamilyRoleMember[]>([])
  const [selfPubkey, setSelfPubkey] = useState('')
  const [listBusy, setListBusy] = useState(false)
  const [listError, setListError] = useState('')
  const [entries, setEntries] = useState<Record<string, ApproverEntryState>>({})

  const loadPending = async () => {
    setListBusy(true)
    setListError('')
    try {
      const [list, roleList, self] = await Promise.all([
        getEnrollPending(),
        getFamilyRoles().catch(() => [] as FamilyRoleMember[]),
        approverMemberPubkey().catch(() => null),
      ])
      setPending(list)
      setRoles(roleList)
      const sponsorDefault = (self || '').toLowerCase()
      setSelfPubkey(sponsorDefault)
      setEntries((prev) => {
        const next: Record<string, ApproverEntryState> = {}
        for (const entry of list) {
          next[entry.code_hash] =
            prev[entry.code_hash] || defaultEntryState(sponsorDefault)
          if (!next[entry.code_hash].sponsor) next[entry.code_hash].sponsor = sponsorDefault
        }
        return next
      })
    } catch (e) {
      setListError(errText(e))
    } finally {
      setListBusy(false)
    }
  }

  useEffect(() => {
    // Join flow: record the active family's base/kind unchanged
    // (a hosted `/d/<name>` base stays hosted for every later call).
    const base = getBaseUrl()
    if (base !== '/api') recordFamilyBase(localStorage, getActiveFamilyId(), base)
    void loadPending()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const patchEntry = (codeHash: string, patch: Partial<ApproverEntryState>) =>
    setEntries((prev) => ({
      ...prev,
      [codeHash]: { ...(prev[codeHash] || defaultEntryState(selfPubkey)), ...patch },
    }))

  const sponsorOptions = (() => {
    const seen = new Map<string, string>()
    for (const m of roles) seen.set(m.member_pubkey.toLowerCase(), m.member_pubkey)
    if (selfPubkey) seen.set(selfPubkey, selfPubkey)
    for (const entry of pending) {
      if (entry.is_fledgling && entry.fledgling_sponsor_member_pubkey) {
        seen.set(
          entry.fledgling_sponsor_member_pubkey.toLowerCase(),
          entry.fledgling_sponsor_member_pubkey,
        )
      }
    }
    return [...seen.values()]
  })()

  const doMintChallenge = async (entry: EnrollPendingEntry) => {
    patchEntry(entry.code_hash, { busy: true, error: '', note: '' })
    try {
      const challenge = await enrollPresenceChallenge({ code_hash: entry.code_hash })
      patchEntry(entry.code_hash, {
        busy: false,
        nonce: challenge.nonce,
        nonceExpiresAt: challenge.expires_at,
        steps: [
          `presence-challenge: nonce minted, expires ${new Date(challenge.expires_at * 1000).toLocaleTimeString()}`,
          'Show the nonce to the joiner — their device key signs TWPRESENCE(nonce, code_hash, your device pubkey). Paste the signature below, then Approve.',
        ],
      })
    } catch (e) {
      patchEntry(entry.code_hash, { busy: false, error: errText(e) })
    }
  }

  const doApprove = async (entry: EnrollPendingEntry) => {
    const state = entries[entry.code_hash] || defaultEntryState(selfPubkey)
    if (!state.nonce) {
      patchEntry(entry.code_hash, {
        error: 'Mint a presence challenge first — the node requires a presence proof with every approval.',
      })
      return
    }
    const presenceSignature = state.presenceSignature.trim().toLowerCase()
    if (!/^[0-9a-f]{128}$/.test(presenceSignature)) {
      patchEntry(entry.code_hash, {
        error: 'Paste the joiner’s presence signature (128 hex chars, 64 bytes) before approving.',
      })
      return
    }
    if (state.role === 'fledgling' && !state.sponsor) {
      patchEntry(entry.code_hash, { error: 'Choose a sponsor for the fledgling role.' })
      return
    }
    patchEntry(entry.code_hash, { busy: true, error: '', note: '' })
    try {
      const result = await submitEnrollmentApproval({
        pending: entry,
        role: state.role,
        sponsorMemberPubkey: state.sponsor || undefined,
        presenceNonce: state.nonce,
        presenceSignature,
      })
      patchEntry(entry.code_hash, {
        busy: false,
        steps: [
          ...state.steps,
          `approve: ${result.status} member=${result.member_pubkey} device=${result.device_pubkey} approver=${result.approver}`,
        ],
        note: `Approved — ${entry.display_name} is now enrolled as ${state.role}.`,
      })
      await loadPending()
    } catch (e) {
      patchEntry(entry.code_hash, { busy: false, error: errText(e) })
    }
  }

  return (
    <div className="card">
      <h2>Approve a joiner (admin)</h2>
      <p className="status-line">
        The approver side of the pairing flow. Mint a presence challenge, the joiner signs it
        with their device key (TWPRESENCE), then approve — your device key signs the role and
        sponsor into the enrollment (TWENROLLAPPROVE2, approval_version 2). Founder is never
        offered. Only household admins may mint or approve, and only the founder may grant
        super user — the node’s answers are shown verbatim.
      </p>
      <div className="row">
        <button onClick={() => void loadPending()} disabled={listBusy}>
          {listBusy ? 'Working…' : 'Refresh pending list'}
        </button>
        {selfPubkey && (
          <span className="status-line">
            Signed in as{' '}
            <span className="mono" title={selfPubkey}>
              {shortHex(selfPubkey)}
            </span>
          </span>
        )}
      </div>
      {listError && <p className="status-line status-bad">{listError}</p>}
      {!listError && pending.length === 0 && (
        <p className="status-line">No pending enrollments.</p>
      )}
      {pending.map((entry) => {
        const state = entries[entry.code_hash] || defaultEntryState(selfPubkey)
        const expired = entry.expires_at <= Math.floor(Date.now() / 1000)
        return (
          <div key={entry.code_hash} style={{ borderTop: '1px solid #ddd', paddingTop: 10, marginTop: 10 }}>
            <p className="status-line">
              <strong>{entry.display_name}</strong> ({entry.device_label}){' · '}Member:{' '}
              <span className="mono" title={entry.member_pubkey}>
                {shortHex(entry.member_pubkey)}
              </span>
              {' · '}Device:{' '}
              <span className="mono" title={entry.device_pubkey}>
                {shortHex(entry.device_pubkey)}
              </span>
            </p>
            <p className="status-line">
              Code hash:{' '}
              <span className="mono" title={entry.code_hash}>
                {shortHex(entry.code_hash)}
              </span>
              {' · '}
              {expired
                ? 'Expired'
                : `Expires ${new Date(entry.expires_at * 1000).toLocaleString()}`}
              {entry.is_fledgling ? ' · joiner asked for fledgling' : ''}
            </p>
            <label className="field">Role</label>
            <div className="row">
              <select
                value={state.role}
                onChange={(e) =>
                  patchEntry(entry.code_hash, { role: e.target.value as EnrollApprovalRole })
                }
              >
                <option value="super_user">super user</option>
                <option value="user">user</option>
                <option value="fledgling">fledgling</option>
              </select>
            </div>
            <label className="field">Sponsor (used only for fledgling)</label>
            <div className="row">
              <select
                value={state.sponsor}
                onChange={(e) => patchEntry(entry.code_hash, { sponsor: e.target.value })}
                style={{ maxWidth: 420 }}
              >
                <option value="">— choose sponsor —</option>
                {sponsorOptions.map((pk) => (
                  <option key={pk} value={pk.toLowerCase()}>
                    {pk.toLowerCase() === selfPubkey ? `${shortHex(pk)} (you)` : shortHex(pk)}
                  </option>
                ))}
              </select>
            </div>
            <div className="row" style={{ marginTop: 8 }}>
              <button
                className="secondary"
                onClick={() => void doMintChallenge(entry)}
                disabled={state.busy}
              >
                {state.busy ? 'Working…' : 'Mint presence challenge'}
              </button>
              <button onClick={() => void doApprove(entry)} disabled={state.busy || !state.nonce}>
                {state.busy ? 'Working…' : 'Approve'}
              </button>
            </div>
            {state.nonce && (
              <div>
                <p className="status-line">
                  Presence nonce (show to the joiner; expires{' '}
                  {state.nonceExpiresAt
                    ? new Date(state.nonceExpiresAt * 1000).toLocaleTimeString()
                    : ''}
                  ):
                </p>
                <div className="pairing-code" style={{ fontSize: 13, wordBreak: 'break-all' }}>
                  {state.nonce}
                </div>
                <label className="field">Joiner’s presence signature (hex, from their device key)</label>
                <div className="row">
                  <input
                    type="text"
                    value={state.presenceSignature}
                    onChange={(e) =>
                      patchEntry(entry.code_hash, { presenceSignature: e.target.value })
                    }
                    style={{ width: 420 }}
                    placeholder="128 hex chars"
                  />
                </div>
              </div>
            )}
            {state.steps.map((s, i) => (
              <p key={i} className="status-line">
                {s}
              </p>
            ))}
            {state.error && <p className="status-line status-bad">{state.error}</p>}
            {state.note && <p className="status-line status-ok">{state.note}</p>}
          </div>
        )
      })}
    </div>
  )
}

/**
 * The Enroll view — the real pairing flow against the live node
 * (Phase B5). Create an identity, get a pairing code, a parent
 * approves it from their device, and this browser lands enrolled
 * with the member key as its active identity. Every failure shows
 * its reason here; nothing fails silently.
 */
export default function Enroll({ onIdentityChanged }: Props) {
  const [meta, setMeta] = useState<EnrollmentMeta | null>(() => getEnrollmentMeta())
  const [name, setName] = useState('Web Tester')
  const [label, setLabel] = useState('browser')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000))

  const refresh = () => setMeta(getEnrollmentMeta())
  const pending = meta?.phase === 'pending' && !!meta.code
  const remaining = meta?.expiresAt ? meta.expiresAt - nowSec : 0

  // Tick once a second while a code is on screen so the countdown is live.
  useEffect(() => {
    if (!pending) return
    const t = window.setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 1000)
    return () => window.clearInterval(t)
  }, [pending])

  // Poll the node while a pairing is pending. Every outcome is
  // surfaced: approval activates the enrolled identity, expiry and
  // unknown codes say so plainly with a way to retry, and a failed
  // check shows its error (polling continues; the next successful
  // check clears it).
  useEffect(() => {
    if (!pending) return
    let cancelled = false
    const tick = async () => {
      try {
        const res = await checkEnrollment()
        if (cancelled) return
        if (res.state === 'approved') {
          setError('')
          setNote('Approved — enrollment complete. This browser now signs as the enrolled member.')
          onIdentityChanged()
          refresh()
        } else if (res.state === 'expired') {
          setError('The pairing code expired before it was approved. Begin again to get a fresh code.')
          refresh()
        } else if (res.state === 'unknown') {
          setError('The node no longer knows this pairing code. Begin again to get a fresh code.')
          refresh()
        } else {
          setError('')
        }
      } catch (e) {
        if (!cancelled) setError(`Status check failed: ${errText(e)}`)
      }
    }
    void tick()
    const t = window.setInterval(tick, 3000)
    return () => {
      cancelled = true
      window.clearInterval(t)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pending, meta?.code])

  const doCreateAndBegin = async () => {
    setBusy(true)
    setError('')
    setNote('')
    try {
      await createEnrollmentIdentity(name.trim() || 'Member', label.trim() || 'device')
      const res = await beginEnrollment()
      setNote(
        `Pairing opened — the code below is live until ${new Date(res.expires_at * 1000).toLocaleTimeString()}.`,
      )
      refresh()
    } catch (e) {
      console.error('Create/begin enrollment failed:', e)
      setError(`Could not start enrollment: ${errText(e)}`)
      refresh()
    } finally {
      setBusy(false)
    }
  }

  const doBeginAgain = async () => {
    setBusy(true)
    setError('')
    setNote('')
    try {
      const res = await beginEnrollment()
      setNote(
        `New pairing opened — the code below is live until ${new Date(res.expires_at * 1000).toLocaleTimeString()}.`,
      )
      refresh()
    } catch (e) {
      console.error('Begin enrollment failed:', e)
      setError(`Could not begin enrollment: ${errText(e)}`)
      refresh()
    } finally {
      setBusy(false)
    }
  }

  const doReset = async () => {
    if (
      !window.confirm(
        'Forget this enrollment identity (the member + device keys kept for joining)? The active identity and the node-side enrollment are not changed.',
      )
    )
      return
    setBusy(true)
    setError('')
    setNote('')
    try {
      await resetEnrollment()
      setNote('Enrollment identity forgotten. You can create a fresh one.')
      refresh()
    } catch (e) {
      console.error('Reset enrollment failed:', e)
      setError(`Reset failed: ${errText(e)}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <div className="card">
        <h2>Join this household</h2>
        <p className="status-line">
          The real enrollment flow — no database inserts. This browser makes a member key and a
          device key, the member key signs a certificate for the device, and the node issues a
          one-time pairing code. A parent approves the code from their own device; the moment
          they do, this browser is enrolled and signs as the member — chat, location, everything.
        </p>

        {!meta && (
          <div>
            <label className="field">Display name (how the family sees this member)</label>
            <div className="row">
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                style={{ width: 260 }}
                placeholder="e.g. Web Tester"
              />
            </div>
            <label className="field">Device label (names this browser in the member's device list)</label>
            <div className="row">
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                style={{ width: 260 }}
                placeholder="e.g. browser"
              />
              <button onClick={doCreateAndBegin} disabled={busy}>
                {busy ? 'Working…' : 'Create identity & begin enrollment'}
              </button>
            </div>
          </div>
        )}

        {meta && (
          <div>
            <p className="status-line">
              Member:{' '}
              <span className="mono" title={meta.memberPubkey}>
                {shortHex(meta.memberPubkey)}
              </span>
              {' · '}Device ({meta.deviceLabel}):{' '}
              <span className="mono" title={meta.devicePubkey}>
                {shortHex(meta.devicePubkey)}
              </span>
              {' · '}Name: {meta.displayName}
            </p>

            {meta.phase === 'keys' && (
              <div>
                <p className="status-line">
                  Identity created and stored in this browser. Begin enrollment to get a pairing
                  code.
                </p>
                <button onClick={doBeginAgain} disabled={busy}>
                  {busy ? 'Working…' : 'Begin enrollment'}
                </button>
              </div>
            )}

            {meta.phase === 'pending' && meta.code && (
              <div>
                <p className="status-line">
                  Show this code to a parent — they approve it from their own device:
                </p>
                <div className="pairing-code">{groupCode(meta.code)}</div>
                <p className="status-line" style={{ textAlign: 'center' }}>
                  {remaining > 0 ? (
                    <>
                      Expires in <strong>{formatCountdown(remaining)}</strong> · waiting for
                      approval — this page checks every few seconds…
                    </>
                  ) : (
                    <>Code expired — checking with the node…</>
                  )}
                </p>
              </div>
            )}

            {meta.phase === 'enrolled' && (
              <div>
                <p className="status-line status-ok">
                  Enrolled as {meta.displayName}
                  {meta.enrolledAt
                    ? ` since ${new Date(meta.enrolledAt * 1000).toLocaleString()}`
                    : ''}
                  .
                </p>
                <p className="status-line">
                  This browser's active identity is now the member key above, so Messages and
                  Location sign as this member. To test another join, reset below and start over.
                </p>
              </div>
            )}

            <div className="row" style={{ marginTop: 10 }}>
              <button className="secondary" onClick={doReset} disabled={busy}>
                Reset enrollment identity
              </button>
            </div>
          </div>
        )}

        {error && <p className="status-line status-bad">{error}</p>}
        {note && <p className="status-line">{note}</p>}
      </div>
      <ApproverPanel />
    </div>
  )
}
