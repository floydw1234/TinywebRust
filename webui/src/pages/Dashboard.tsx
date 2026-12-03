import { useEffect, useState } from 'react'
import keyStore from '../utils/keystore'
import {
  getBaseUrl,
  setBaseUrl,
  getHealth,
  getPeers,
  getUsers,
  getHouseholdOverview,
  getSyncStatus,
  getHouseholdConfig,
  postHouseholdConfig,
  revokeDeviceAsFounder,
  HOUSEHOLD_APP_IDS,
  login,
  type NodeUser,
  type HouseholdMember,
  type SyncStatus,
  type RawCall,
} from '../api'
import { shortHex } from '../utils/hex'
import { getEnrollmentMeta, type EnrollmentMeta } from '../utils/enrollment'

interface Props {
  identity: string | null
  onIdentityChanged: () => void
  rawCalls: RawCall[]
}

export default function Dashboard({ identity, onIdentityChanged, rawCalls }: Props) {
  const [baseUrl, setBaseUrlState] = useState(getBaseUrl())
  const [importHex, setImportHex] = useState('')
  const [identityMsg, setIdentityMsg] = useState('')
  const [identityErr, setIdentityErr] = useState('')
  const [loginResult, setLoginResult] = useState('')
  const [health, setHealth] = useState<unknown>(null)
  const [healthErr, setHealthErr] = useState('')
  const [peers, setPeers] = useState<unknown>(null)
  const [peersErr, setPeersErr] = useState('')
  const [users, setUsers] = useState<NodeUser[] | null>(null)
  const [usersErr, setUsersErr] = useState('')
  const [household, setHousehold] = useState<HouseholdMember[] | null>(null)
  const [householdErr, setHouseholdErr] = useState('')
  const [revokeTarget, setRevokeTarget] = useState<{
    member: string
    device: string
    label: string
  } | null>(null)
  const [revokeMsg, setRevokeMsg] = useState('')
  const [revokeErr, setRevokeErr] = useState('')
  const [revoking, setRevoking] = useState(false)
  const [revokeReason, setRevokeReason] = useState('')
  const [founderMember, setFounderMember] = useState<string | null>(null)
  const [syncStatus, setSyncStatus] = useState<SyncStatus | null>(null)
  const [syncErr, setSyncErr] = useState('')
  const [configApps, setConfigApps] = useState<string[] | null>(null)
  const [configLoaded, setConfigLoaded] = useState(false)
  const [configChecked, setConfigChecked] = useState<string[]>([])
  const [configMsg, setConfigMsg] = useState('')
  const [configErr, setConfigErr] = useState('')
  const [configSaving, setConfigSaving] = useState(false)
  const [selectedCall, setSelectedCall] = useState<number | null>(null)
  const [enrollMeta, setEnrollMeta] = useState<EnrollmentMeta | null>(null)

  const refreshHealth = async () => {
    setHealthErr('')
    try {
      setHealth(await getHealth())
    } catch (e) {
      setHealth(null)
      setHealthErr(e instanceof Error ? e.message : String(e))
    }
  }

  const refreshPeers = async () => {
    setPeersErr('')
    try {
      setPeers(await getPeers())
    } catch (e) {
      setPeers(null)
      setPeersErr(e instanceof Error ? e.message : String(e))
    }
  }

  useEffect(() => {
    setEnrollMeta(getEnrollmentMeta())
  }, [identity])

  // The meta above is a snapshot taken when the identity last
  // changed. Enrollment can complete while this page sits open
  // (approval activated from the Enroll tab, or in another browser
  // tab), leaving the enrollment line stale. Re-read the stored
  // meta whenever the window regains focus or becomes visible,
  // and when another tab writes storage ('storage' fires only in
  // documents other than the one that wrote).
  useEffect(() => {
    const reread = () => setEnrollMeta(getEnrollmentMeta())
    const onVisible = () => {
      if (document.visibilityState === 'visible') reread()
    }
    window.addEventListener('focus', reread)
    window.addEventListener('storage', reread)
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      window.removeEventListener('focus', reread)
      window.removeEventListener('storage', reread)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [])

  useEffect(() => {
    void refreshHealth()
    void refreshPeers()
    void keyStore.init().then(() => {
      const err = keyStore.getLoadError()
      if (err) setIdentityErr(`Stored identity could not be loaded: ${err}`)
    })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const doGenerate = async () => {
    if (identity && !window.confirm('Replace the current identity with a new keypair? The old key will be overwritten in local storage.')) return
    setIdentityErr('')
    try {
      await keyStore.generateKeypair()
      await keyStore.saveKeypair('')
      setIdentityMsg('New identity generated and saved to local storage.')
      onIdentityChanged()
    } catch (e) {
      console.error('Generate identity failed:', e)
      setIdentityMsg('')
      setIdentityErr(`Generate failed: ${e instanceof Error ? e.message : String(e)}`)
    }
  }

  const doImport = async () => {
    setIdentityErr('')
    try {
      await keyStore.importKey(importHex)
      await keyStore.saveKeypair('')
      setImportHex('')
      setIdentityMsg('Identity imported and saved to local storage.')
      onIdentityChanged()
    } catch (e) {
      console.error('Import identity failed:', e)
      setIdentityMsg('')
      setIdentityErr(`Import failed: ${e instanceof Error ? e.message : String(e)}`)
    }
  }

  const doDelete = async () => {
    if (!window.confirm('Delete the stored identity from this browser?')) return
    setIdentityErr('')
    try {
      keyStore.cleanup()
      keyStore.deleteStoredKeypair()
      setIdentityMsg('Identity deleted.')
      onIdentityChanged()
    } catch (e) {
      console.error('Delete identity failed:', e)
      setIdentityErr(`Delete failed: ${e instanceof Error ? e.message : String(e)}`)
    }
  }

  const doLogin = async () => {
    setLoginResult('Calling POST /auth/login …')
    try {
      const res = await login()
      setLoginResult(`Login OK: ${JSON.stringify(res)}`)
    } catch (e) {
      setLoginResult(`Login failed: ${e instanceof Error ? e.message : String(e)}`)
    }
  }

  const doUsers = async () => {
    setUsersErr('')
    try {
      setUsers(await getUsers())
    } catch (e) {
      setUsers(null)
      setUsersErr(e instanceof Error ? e.message : String(e))
    }
  }

  const refreshHousehold = async () => {
    setHouseholdErr('')
    try {
      const overview = await getHouseholdOverview()
      setHousehold(overview.members)
      setFounderMember(overview.founder_member_pubkey?.toLowerCase() ?? null)
    } catch (e) {
      setHousehold(null)
      setFounderMember(null)
      setHouseholdErr(e instanceof Error ? e.message : String(e))
    }
  }

  const refreshSync = async () => {
    setSyncErr('')
    try {
      setSyncStatus(await getSyncStatus())
    } catch (e) {
      setSyncStatus(null)
      setSyncErr(e instanceof Error ? e.message : String(e))
    }
  }

  const refreshConfig = async () => {
    setConfigErr('')
    try {
      const cfg = await getHouseholdConfig()
      setConfigApps(cfg.enabled_apps)
      setConfigChecked(cfg.enabled_apps ?? [...HOUSEHOLD_APP_IDS])
      setConfigLoaded(true)
    } catch (e) {
      setConfigApps(null)
      setConfigLoaded(false)
      setConfigErr(e instanceof Error ? e.message : String(e))
    }
  }

  useEffect(() => {
    if (identity) {
      void refreshHousehold()
      void refreshSync()
      void refreshConfig()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [identity])

  const myMember = identity?.toLowerCase() ?? null
  const isFounder = !!myMember && !!founderMember && myMember === founderMember

  /**
   * Where may the Revoke button appear? Exactly where the node's
   * founder-only rule allows the call: the signed-in member is
   * the household founder (per the `founder_member_pubkey` the
   * node reports with the household overview) and the target
   * member is not the founder — the founder is never a valid
   * target, including their own devices. There is no
   * self-revocation and no parent mode. If a call is still
   * refused, the node's error is shown verbatim, never swallowed.
   */
  const canRevoke = (m: HouseholdMember): boolean =>
    isFounder && !!founderMember && m.member.toLowerCase() !== founderMember

  const doRevoke = async () => {
    if (!revokeTarget || !myMember) return
    setRevoking(true)
    setRevokeErr('')
    setRevokeMsg('')
    try {
      const res = await revokeDeviceAsFounder(revokeTarget.member, revokeTarget.device, revokeReason)
      setRevokeMsg(`Revoke result: ${JSON.stringify(res)}`)
      setRevokeTarget(null)
      setRevokeReason('')
      await refreshHousehold()
    } catch (e) {
      console.error('Revoke device failed:', e)
      setRevokeErr(`Revoke failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setRevoking(false)
    }
  }

  const doSaveConfig = async () => {
    setConfigSaving(true)
    setConfigErr('')
    setConfigMsg('')
    try {
      const res = await postHouseholdConfig(configChecked)
      setConfigMsg(`Config result: ${JSON.stringify(res)}`)
      await refreshConfig()
    } catch (e) {
      console.error('Save household config failed:', e)
      setConfigErr(`Save failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setConfigSaving(false)
    }
  }

  const doClearConfig = async () => {
    setConfigSaving(true)
    setConfigErr('')
    setConfigMsg('')
    try {
      const res = await postHouseholdConfig(null)
      setConfigMsg(`Config result: ${JSON.stringify(res)}`)
      await refreshConfig()
    } catch (e) {
      console.error('Clear household config failed:', e)
      setConfigErr(`Clear failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setConfigSaving(false)
    }
  }

  const saveBase = () => {
    setBaseUrl(baseUrl)
    setBaseUrlState(getBaseUrl())
  }

  const lastCall = rawCalls[0]
  const shownCall = rawCalls.find((c) => c.id === selectedCall) || lastCall

  const healthStatus =
    health && typeof health === 'object' && 'status' in (health as Record<string, unknown>)
      ? String((health as Record<string, unknown>).status)
      : null

  const enrollmentText = !enrollMeta
    ? 'not enrolled'
    : enrollMeta.phase === 'enrolled'
      ? `enrolled as ${enrollMeta.displayName} (device ${shortHex(enrollMeta.devicePubkey)})`
      : enrollMeta.phase === 'pending'
        ? 'pairing code issued, waiting for approval'
        : 'identity created, not yet enrolled' 

  return (
    <div>
      <div className="card">
        <h2>Connection</h2>
        <label className="field">Node base URL (default /api → Vite proxy → http://localhost:8000)</label>
        <div className="row">
          <input
            type="text"
            value={baseUrl}
            onChange={(e) => setBaseUrlState(e.target.value)}
            style={{ width: 340 }}
            placeholder="/api or http://localhost:8001"
          />
          <button onClick={saveBase}>Save</button>
          <button className="secondary" onClick={() => { setBaseUrlState('/api'); setBaseUrl('/api') }}>
            Reset to /api
          </button>
        </div>
        <p className="status-line">
          Requests are signed with the path the node sees (e.g. <span className="mono">/messages/recent</span>),
          regardless of the proxy prefix.
        </p>
      </div>

      <div className="card">
        <h2>Identity (Ed25519)</h2>
        {identity ? (
          <p className="mono">Public key: {identity}</p>
        ) : (
          <p className="status-line status-bad">No identity loaded. Generate or import one to sign requests.</p>
        )}
        <p className="status-line">
          Enrollment: <strong>{enrollmentText}</strong> — join this household from the Enroll tab.
        </p>
        <div className="row">
          <button onClick={doGenerate}>{identity ? 'Regenerate identity' : 'Generate identity'}</button>
          <button className="secondary" onClick={doLogin} disabled={!identity}>
            Test login (POST /auth/login)
          </button>
          <button className="danger" onClick={doDelete} disabled={!identity && !keyStore.hasStoredKeypair()}>
            Delete identity
          </button>
        </div>
        <label className="field">Import secret key (64-byte secret key hex, or 32-byte seed hex)</label>
        <div className="row">
          <input
            type="text"
            value={importHex}
            onChange={(e) => setImportHex(e.target.value)}
            style={{ width: 520 }}
            placeholder="hex…"
          />
          <button className="secondary" onClick={doImport} disabled={!importHex.trim()}>
            Import
          </button>
        </div>
        {identityErr && <p className="status-line status-bad">{identityErr}</p>}
        {identityMsg && <p className="status-line">{identityMsg}</p>}
        {loginResult && <p className="status-line">{loginResult}</p>}
        <p className="status-line">
          Keys live in this browser's local storage (<span className="mono">tinyweb_keypair</span>),
          sealed with an empty passphrase for test convenience — the same scheme as the C web-ui.
        </p>
      </div>

      <div className="card">
        <h2>Node health</h2>
        <div className="row">
          <button onClick={refreshHealth}>Refresh GET /health</button>
          {healthStatus && (
            <span className={healthStatus === 'healthy' ? 'status-ok' : 'status-bad'}>
              status: {healthStatus}
            </span>
          )}
        </div>
        {healthErr && <p className="status-line status-bad">{healthErr}</p>}
        {health != null && <pre className="raw">{JSON.stringify(health, null, 2)}</pre>}
      </div>

      <div className="card">
        <h2>Gossip peers</h2>
        <div className="row">
          <button onClick={refreshPeers}>Refresh GET /gossip/peers</button>
          {peers != null && (
            <span>
              {Array.isArray((peers as { peers?: unknown[] }).peers)
                ? `${(peers as { peers: unknown[] }).peers.length} peer(s)`
                : ''}
            </span>
          )}
        </div>
        {peersErr && <p className="status-line status-bad">{peersErr}</p>}
        {peers != null && <pre className="raw">{JSON.stringify(peers, null, 2)}</pre>}
      </div>

      <div className="card">
        <h2>Sync status (GET /sync/status)</h2>
        <div className="row">
          <button onClick={refreshSync} disabled={!identity}>
            Refresh sync status
          </button>
          {syncStatus != null && (
            <span>
              {syncStatus.own_records} record(s), {syncStatus.own_blobs} blob(s) on this box
            </span>
          )}
        </div>
        {syncErr && <p className="status-line status-bad">{syncErr}</p>}
        {syncStatus != null && syncStatus.peers.length === 0 && (
          <p className="status-line">no sync peers</p>
        )}
        {syncStatus != null && syncStatus.peers.length > 0 && (
          <table className="simple">
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Port</th>
                <th>Trusted</th>
                <th>Last round</th>
                <th>In sync</th>
                <th>Pulled</th>
              </tr>
            </thead>
            <tbody>
              {syncStatus.peers.map((p) => (
                <tr key={`${p.hostname}:${p.api_port}`}>
                  <td>{p.hostname}</td>
                  <td>{p.api_port}</td>
                  <td>{p.trusted ? 'yes' : 'no'}</td>
                  <td>
                    {p.last_round_unix != null
                      ? new Date(p.last_round_unix * 1000).toLocaleString()
                      : 'not checked yet'}
                  </td>
                  <td>{p.in_sync == null ? 'unknown' : p.in_sync ? 'yes' : 'no'}</td>
                  <td>{p.pulled ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {syncStatus?.peers.map((p) =>
          p.error ? (
            <p key={`err:${p.hostname}:${p.api_port}`} className="status-line status-bad">
              {p.hostname}: {p.error}
            </p>
          ) : null,
        )}
      </div>

      <div className="card">
        <h2>Registered users (GET /users, signed)</h2>
        <button onClick={doUsers} disabled={!identity}>
          Load users
        </button>
        {usersErr && <p className="status-line status-bad">{usersErr}</p>}
        {users && (
          <table className="simple">
            <thead>
              <tr>
                <th>Username</th>
                <th>Public key</th>
                <th>Age</th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.pubkey}>
                  <td>{u.username}</td>
                  <td className="mono" title={u.pubkey}>{shortHex(u.pubkey)}</td>
                  <td>{u.age ?? ''}</td>
                </tr>
              ))}
              {users.length === 0 && (
                <tr>
                  <td colSpan={3}>No users returned.</td>
                </tr>
              )}
            </tbody>
          </table>
        )}
      </div>

      <div className="card">
        <h2>Members & devices (GET /household/devices)</h2>
        <div className="row">
          <button onClick={refreshHousehold} disabled={!identity}>
            Refresh members & devices
          </button>
          {household != null && <span>{household.length} member(s)</span>}
        </div>
        {householdErr && <p className="status-line status-bad">{householdErr}</p>}
        {revokeErr && <p className="status-line status-bad">{revokeErr}</p>}
        {revokeMsg && <p className="status-line status-ok">{revokeMsg}</p>}
        {revokeTarget && (
          <div className="banner">
            <p className="status-line">
              Revoke device <strong>{revokeTarget.label}</strong>{' '}
              <span className="mono">{shortHex(revokeTarget.device)}</span> of member{' '}
              <span className="mono">{shortHex(revokeTarget.member)}</span>? The device stops
              being trusted and no longer receives group keys. This cannot be undone here.
            </p>
            <label className="field">Reason</label>
            <div className="row">
              <input
                type="text"
                value={revokeReason}
                onChange={(e) => setRevokeReason(e.target.value)}
                style={{ width: 340 }}
                placeholder="reason (e.g. lost phone)"
              />
            </div>
            <div className="row">
              <button className="danger" onClick={doRevoke} disabled={revoking}>
                {revoking ? 'Revoking…' : 'Confirm revoke'}
              </button>
              <button className="secondary" onClick={() => setRevokeTarget(null)} disabled={revoking}>
                Cancel
              </button>
            </div>
          </div>
        )}
        {household != null && !isFounder && (
          <p className="status-line">
            Only the household founder can revoke devices; no revoke controls are shown.
          </p>
        )}
        {household &&
          household.map((m) => {
            const showRevoke = canRevoke(m)
            return (
              <div key={m.member}>
                <p className="status-line">
                  <strong>{m.username || '(no name)'}</strong>{' '}
                  <span className="mono" title={m.member}>
                    {shortHex(m.member)}
                  </span>
                  {myMember && m.member.toLowerCase() === myMember ? ' (you)' : ''}
                  {founderMember && m.member.toLowerCase() === founderMember ? ' (founder)' : ''}
                </p>
                <table className="simple">
                  <thead>
                    <tr>
                      <th>Device</th>
                      <th>Label</th>
                      <th>Status</th>
                      <th>Issued</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {m.devices.map((d) => (
                      <tr key={d.device_pubkey}>
                        <td className="mono" title={d.device_pubkey}>
                          {shortHex(d.device_pubkey)}
                        </td>
                        <td>{d.label}</td>
                        <td>
                          {d.status === 'active' ? (
                            <span className="status-ok">active</span>
                          ) : (
                            <span className="status-bad">
                              revoked
                              {d.revoked_at
                                ? ` (${new Date(d.revoked_at * 1000).toLocaleDateString()})`
                                : ''}
                            </span>
                          )}
                        </td>
                        <td>{new Date(d.issued_at * 1000).toLocaleDateString()}</td>
                        <td>
                          {showRevoke && d.status === 'active' && (
                            <button
                              className="danger"
                              onClick={() =>
                                setRevokeTarget({
                                  member: m.member,
                                  device: d.device_pubkey,
                                  label: d.label,
                                })
                              }
                            >
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                    {m.devices.length === 0 && (
                      <tr>
                        <td colSpan={5}>No devices on record.</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            )
          })}
      </div>

      <div className="card">
        <h2>Household config (GET|POST /household/config)</h2>
        <div className="row">
          <button onClick={refreshConfig} disabled={!identity}>
            Refresh household config
          </button>
          {configLoaded && (
            <span>
              Current: {configApps == null ? 'unrestricted' : configApps.join(', ') || 'unrestricted'}
            </span>
          )}
        </div>
        {configErr && <p className="status-line status-bad">{configErr}</p>}
        {configMsg && <p className="status-line status-ok">{configMsg}</p>}
        <div className="row">
          {HOUSEHOLD_APP_IDS.map((app) => (
            <label key={app} className="field">
              <input
                type="checkbox"
                checked={configChecked.includes(app)}
                onChange={(e) =>
                  setConfigChecked((prev) =>
                    e.target.checked ? [...prev, app] : prev.filter((a) => a !== app),
                  )
                }
              />{' '}
              {app}
            </label>
          ))}
        </div>
        <div className="row">
          <button onClick={doSaveConfig} disabled={!identity || configSaving}>
            {configSaving ? 'Saving…' : 'Save'}
          </button>
          <button className="secondary" onClick={doClearConfig} disabled={!identity || configSaving}>
            Clear (unrestricted)
          </button>
        </div>
      </div>

      <div className="card">
        <h2>Raw API responses</h2>
        {rawCalls.length === 0 && <p className="status-line">No API calls yet.</p>}
        {shownCall && (
          <div>
            <p className="status-line">
              <strong>
                {shownCall.method} {shownCall.path}
              </strong>{' '}
              → {shownCall.status ?? 'no response'}
              {shownCall.error ? ` (${shownCall.error})` : ''} ·{' '}
              {new Date(shownCall.at).toLocaleTimeString()}
            </p>
            <pre className="raw">{shownCall.body || '(empty body)'}</pre>
          </div>
        )}
        {rawCalls.length > 1 && (
          <table className="simple">
            <thead>
              <tr>
                <th>Time</th>
                <th>Call</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {rawCalls.map((c) => (
                <tr
                  key={c.id}
                  onClick={() => setSelectedCall(c.id)}
                  style={{ cursor: 'pointer', background: shownCall?.id === c.id ? '#eff6ff' : undefined }}
                >
                  <td>{new Date(c.at).toLocaleTimeString()}</td>
                  <td className="mono">
                    {c.method} {c.path}
                  </td>
                  <td>{c.status ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
