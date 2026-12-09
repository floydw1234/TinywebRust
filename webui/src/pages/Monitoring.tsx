import { useEffect, useState } from 'react'
import {
  getBoxCapabilitiesRaw,
  getFamilyMonitoringRaw,
  getMonitoringConversationsRaw,
  getMonitoringFlagsRaw,
  getMonitoringMessagesRaw,
  getMonitoringThreadRaw,
  getUsers,
  getVisibilityForRaw,
  getVisibilityListRaw,
  putVisibilityRaw,
  type ApiResult,
  type NodeUser,
  type VisibilityLevel,
} from '../api'
import { shortHex } from '../utils/hex'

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
        {!result.ok && result.json?.error ? ` — ${String(result.json.error)}` : ''}
      </p>
      <pre className="raw">{body}</pre>
    </div>
  )
}

interface ConversationRow {
  group_id: string
  kind?: string
  counterparties?: string[]
  last_activity?: number
  message_count?: number
}

export default function Monitoring({ identity }: Props) {
  const [users, setUsers] = useState<NodeUser[]>([])
  const [usersErr, setUsersErr] = useState('')

  const [boxResult, setBoxResult] = useState<ApiResult | null>(null)
  const [familyResult, setFamilyResult] = useState<ApiResult | null>(null)
  const [boxError, setBoxError] = useState('')
  const [boxBusy, setBoxBusy] = useState(false)

  const [visMember, setVisMember] = useState('')
  const [visResult, setVisResult] = useState<ApiResult | null>(null)
  const [visListResult, setVisListResult] = useState<ApiResult | null>(null)
  const [level, setLevel] = useState<VisibilityLevel>('none')
  const [monitored, setMonitored] = useState(false)

  const [parentMember, setParentMember] = useState('')
  const [parentResult, setParentResult] = useState<ApiResult | null>(null)
  const [conversations, setConversations] = useState<ConversationRow[] | null>(null)

  useEffect(() => {
    if (!identity) return
    let cancelled = false
    getUsers()
      .then((u) => {
        if (cancelled) return
        setUsers(u)
        if (u.length > 0) {
          setVisMember((prev) => prev || u[0].pubkey)
          setParentMember((prev) => prev || u[0].pubkey)
        }
      })
      .catch((e) => {
        if (!cancelled) setUsersErr(errText(e))
      })
    return () => {
      cancelled = true
    }
  }, [identity])

  const memberPicker = (value: string, onChange: (v: string) => void) => (
    <select value={value} onChange={(e) => onChange(e.target.value)} style={{ minWidth: 320 }}>
      <option value="">— select member —</option>
      {users.map((u) => (
        <option key={u.pubkey} value={u.pubkey}>
          {u.username} ({shortHex(u.pubkey)})
        </option>
      ))}
    </select>
  )

  const doBox = async () => {
    setBoxBusy(true)
    setBoxError('')
    try {
      const [caps, fam] = await Promise.all([getBoxCapabilitiesRaw(), getFamilyMonitoringRaw()])
      setBoxResult(caps)
      setFamilyResult(fam)
    } catch (e) {
      setBoxError(errText(e))
    } finally {
      setBoxBusy(false)
    }
  }

  const doLoadVisibility = async () => {
    if (!visMember) return
    try {
      const r = await getVisibilityForRaw(visMember)
      setVisResult(r)
      if (r.ok && r.json) {
        if (typeof r.json.level === 'string') setLevel(r.json.level as VisibilityLevel)
        if (typeof r.json.monitored === 'boolean') setMonitored(r.json.monitored)
      }
    } catch (e) {
      setVisResult(null)
      setUsersErr(errText(e))
    }
  }

  const doSaveVisibility = async () => {
    if (!visMember) return
    try {
      const r = await putVisibilityRaw(visMember, level, monitored)
      setVisResult(r)
    } catch (e) {
      setUsersErr(errText(e))
    }
  }

  const doListVisibility = async () => {
    try {
      setVisListResult(await getVisibilityListRaw())
    } catch (e) {
      setUsersErr(errText(e))
    }
  }

  const runParent = async (fn: () => Promise<ApiResult>, isConversations = false) => {
    if (!parentMember) return
    try {
      const r = await fn()
      setParentResult(r)
      if (isConversations && r.ok && Array.isArray(r.json?.conversations)) {
        setConversations(r.json.conversations as ConversationRow[])
      } else if (isConversations) {
        setConversations(null)
      }
    } catch (e) {
      setParentResult(null)
      setUsersErr(errText(e))
    }
  }

  const capsMap =
    boxResult?.ok && boxResult.json && typeof boxResult.json === 'object'
      ? (boxResult.json as Record<string, { key_holder?: boolean; reader_pubkey?: string }>)
      : null

  return (
    <div>
      {usersErr && <p className="status-line status-bad">{usersErr}</p>}

      <div className="card">
        <h2>Box capabilities</h2>
        <div className="row">
          <button onClick={doBox} disabled={!identity || boxBusy}>
            {boxBusy ? 'Working…' : 'Fetch box capabilities & monitoring switch'}
          </button>
        </div>
        {boxError && <p className="status-line status-bad">{boxError}</p>}
        {familyResult?.ok && familyResult.json && (
          <p className="status-line">
            Household monitoring:{' '}
            <strong>{familyResult.json.enabled ? 'enabled' : 'disabled'}</strong>
            {familyResult.json.set_by ? (
              <>
                {' '}· set by <span className="mono">{shortHex(String(familyResult.json.set_by))}</span>
              </>
            ) : null}
            {familyResult.json.updated_at ? ` · updated ${new Date(Number(familyResult.json.updated_at) * 1000).toLocaleString()}` : ''}
          </p>
        )}
        {capsMap && (
          <table className="simple">
            <thead>
              <tr>
                <th>Node pubkey</th>
                <th>Key holder</th>
                <th>Reader pubkey</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(capsMap).map(([node, cap]) => (
                <tr key={node}>
                  <td className="mono" title={node}>{shortHex(node)}</td>
                  <td>{cap.key_holder ? 'yes' : 'no'}</td>
                  <td className="mono" title={cap.reader_pubkey || ''}>
                    {cap.reader_pubkey ? shortHex(cap.reader_pubkey) : ''}
                  </td>
                </tr>
              ))}
              {Object.keys(capsMap).length === 0 && (
                <tr>
                  <td colSpan={3}>No nodes returned.</td>
                </tr>
              )}
            </tbody>
          </table>
        )}
        <ResultBlock result={boxResult} />
        <ResultBlock result={familyResult} />
      </div>

      <div className="card">
        <h2>Visibility &amp; Monitored switch</h2>
        <label className="field">Member</label>
        <div className="row">
          {memberPicker(visMember, setVisMember)}
          <input
            type="text"
            value={visMember}
            onChange={(e) => setVisMember(e.target.value)}
            style={{ width: 340 }}
            placeholder="member pubkey hex"
          />
          <button onClick={doLoadVisibility} disabled={!visMember}>Load</button>
        </div>
        <label className="field">Level</label>
        <div className="row">
          <select value={level} onChange={(e) => setLevel(e.target.value as VisibilityLevel)}>
            <option value="none">none</option>
            <option value="recipients_and_times">recipients_and_times</option>
            <option value="full">full</option>
          </select>
          <label>
            <input
              type="checkbox"
              checked={monitored}
              onChange={(e) => setMonitored(e.target.checked)}
            />{' '}
            Monitored
          </label>
          <button onClick={doSaveVisibility} disabled={!visMember}>Save</button>
          <button className="secondary" onClick={doListVisibility}>List all (admin only)</button>
        </div>
        <ResultBlock result={visResult} />
        <ResultBlock result={visListResult} />
      </div>

      <div className="card">
        <h2>Parent view (read-only)</h2>
        <label className="field">Member</label>
        <div className="row">
          {memberPicker(parentMember, setParentMember)}
          <input
            type="text"
            value={parentMember}
            onChange={(e) => setParentMember(e.target.value)}
            style={{ width: 340 }}
            placeholder="member pubkey hex"
          />
        </div>
        <div className="row" style={{ marginTop: 8 }}>
          <button
            onClick={() => void runParent(() => getMonitoringConversationsRaw(parentMember), true)}
            disabled={!parentMember}
          >
            Conversations
          </button>
          <button
            className="secondary"
            onClick={() => void runParent(() => getMonitoringFlagsRaw(parentMember))}
            disabled={!parentMember}
          >
            Flags
          </button>
          <button
            className="secondary"
            onClick={() => void runParent(() => getMonitoringMessagesRaw(parentMember))}
            disabled={!parentMember}
          >
            Recent messages
          </button>
        </div>
        {conversations && conversations.length > 0 && (
          <div>
            {conversations.map((c) => (
              <div
                key={c.group_id}
                className="list-item"
                onClick={() =>
                  void runParent(() => getMonitoringThreadRaw(parentMember, c.group_id))
                }
              >
                <span className="mono" title={c.group_id}>{shortHex(c.group_id)}</span>
                {c.kind ? ` · ${c.kind}` : ''}
                {typeof c.message_count === 'number' ? ` · ${c.message_count} message(s)` : ''}
                {c.last_activity ? ` · last ${new Date(c.last_activity * 1000).toLocaleString()}` : ''}
                {c.counterparties && c.counterparties.length > 0
                  ? ` · ${c.counterparties.map((p) => shortHex(p)).join(', ')}`
                  : ''}
              </div>
            ))}
          </div>
        )}
        <ResultBlock result={parentResult} />
      </div>
    </div>
  )
}
