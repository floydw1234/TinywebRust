import { useCallback, useEffect, useState } from 'react'
import {
  confirmChore,
  createChore,
  getAnnouncements,
  getChores,
  getHouseholdDevices,
  getUsers,
  markChoreDone,
  sendBackChore,
  submitAnnouncement,
  type Announcement,
  type Chore,
  type HouseholdMember,
  type NodeUser,
} from '../api'
import { shortHex } from '../utils/hex'
import { houseIdentityReady } from '../utils/chores'

interface Props {
  identity: string | null
}

function sameHex(a: string, b: string): boolean {
  return !!a && !!b && a.toLowerCase() === b.toLowerCase()
}

/**
 * House tab (W1): parent announcements (type 179, GET
 * /announcements) and the chore fridge (types 181/182, GET
 * /chores). Posting an announcement, creating a chore, and
 * confirming / sending back are parents-only server-side, and
 * marking done belongs to the assigned kid — the controls below
 * follow that state machine, but every server answer, refusal
 * included, is shown verbatim and nothing is hidden pre-emptively
 * beyond the role/state gating the brief specifies.
 */
export default function House({ identity }: Props) {
  const [announcements, setAnnouncements] = useState<Announcement[]>([])
  const [annLoaded, setAnnLoaded] = useState(false)
  const [annErr, setAnnErr] = useState('')
  const [postText, setPostText] = useState('')
  const [postStatus, setPostStatus] = useState('')
  const [posting, setPosting] = useState(false)

  const [chores, setChores] = useState<Chore[]>([])
  const [choresLoaded, setChoresLoaded] = useState(false)
  const [choresErr, setChoresErr] = useState('')
  const [users, setUsers] = useState<NodeUser[]>([])
  const [household, setHousehold] = useState<HouseholdMember[]>([])
  const [enrolled, setEnrolled] = useState<boolean | null>(null)
  const [busyId, setBusyId] = useState('')
  const [rowStatus, setRowStatus] = useState<Record<string, string>>({})

  const [choreTitle, setChoreTitle] = useState('')
  const [assignee, setAssignee] = useState('')
  const [createStatus, setCreateStatus] = useState('')
  const [creating, setCreating] = useState(false)

  const loadAnnouncements = useCallback(async () => {
    setAnnErr('')
    try {
      setAnnouncements(await getAnnouncements())
    } catch (e) {
      setAnnouncements([])
      setAnnErr(e instanceof Error ? e.message : String(e))
    } finally {
      setAnnLoaded(true)
    }
  }, [])

  const loadChores = useCallback(async () => {
    setChoresErr('')
    try {
      setChores(await getChores())
    } catch (e) {
      setChores([])
      setChoresErr(e instanceof Error ? e.message : String(e))
    } finally {
      setChoresLoaded(true)
    }
  }, [])

  useEffect(() => {
    if (identity) {
      void loadAnnouncements()
      void loadChores()
    }
  }, [identity, loadAnnouncements, loadChores])

  useEffect(() => {
    void houseIdentityReady().then(setEnrolled)
    getUsers()
      .then(setUsers)
      .catch(() => {
        // names are decoration; short pubkeys still show
      })
    getHouseholdDevices()
      .then(setHousehold)
      .catch(() => {
        // parent detection falls back to "I created this chore"
      })
  }, [])

  const nameOf = (pubkeyHex: string): string => {
    const user = users.find((u) => sameHex(u.pubkey, pubkeyHex))
    return user ? user.username : shortHex(pubkeyHex)
  }

  const doPost = async () => {
    if (!postText.trim()) {
      setPostStatus('Enter an announcement.')
      return
    }
    setPosting(true)
    setPostStatus('Signing and posting…')
    try {
      const res = await submitAnnouncement(postText.trim())
      setPostStatus(`Posted: ${JSON.stringify(res)}`)
      setPostText('')
    } catch (e) {
      setPostStatus(`Post failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setPosting(false)
      await loadAnnouncements()
    }
  }

  const doCreateChore = async () => {
    if (!choreTitle.trim()) {
      setCreateStatus('Enter a title.')
      return
    }
    if (!assignee) {
      setCreateStatus('Pick an assignee.')
      return
    }
    setCreating(true)
    setCreateStatus('Signing and creating…')
    try {
      const res = await createChore(choreTitle.trim(), assignee)
      setCreateStatus(`Created: ${JSON.stringify(res)}`)
      setChoreTitle('')
    } catch (e) {
      setCreateStatus(`Create failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setCreating(false)
      await loadChores()
    }
  }

  const doChoreAction = async (
    chore: Chore,
    action: 'mark_done' | 'confirm' | 'send_back',
  ) => {
    const id = chore.chore_id
    setBusyId(id)
    setRowStatus((s) => ({ ...s, [id]: 'Signing and submitting…' }))
    try {
      const res =
        action === 'mark_done'
          ? await markChoreDone(id)
          : action === 'confirm'
            ? await confirmChore(id)
            : await sendBackChore(id)
      setRowStatus((s) => ({ ...s, [id]: `OK: ${JSON.stringify(res)}` }))
    } catch (e) {
      setRowStatus((s) => ({
        ...s,
        [id]: `Failed: ${e instanceof Error ? e.message : String(e)}`,
      }))
    } finally {
      setBusyId('')
      await loadChores()
    }
  }

  if (!identity) {
    return (
      <div className="card">
        <h2>House</h2>
        <p className="status-line status-bad">
          No identity loaded. Generate or import one on the Dashboard tab first.
        </p>
      </div>
    )
  }

  const me = identity
  // A caller may confirm / send back when they stand in the
  // parent relation the node enforces: they created the chore
  // (creation is parents-only) or are a recorded parent of the
  // assignee. The node has the final say either way.
  const canConfirm = (chore: Chore): boolean => {
    if (sameHex(chore.creator_pubkey, me)) return true
    const assigneeRow = household.find((m) => sameHex(m.member, chore.kid_pubkey))
    return !!assigneeRow && assigneeRow.parents.some((p) => sameHex(p, me))
  }

  return (
    <div>
      <div className="card">
        <h2>House announcements (GET /announcements)</h2>
        <div className="row">
          <button onClick={() => void loadAnnouncements()}>Refresh</button>
          <span className="status-line">
            {!annLoaded ? 'Loading…' : `${announcements.length} announcement${announcements.length === 1 ? '' : 's'}`}
          </span>
        </div>
        {enrolled === false && (
          <p className="status-line status-bad">
            Listing works with the active identity, but posting needs the enrolled member + device
            keys from the Enroll tab.
          </p>
        )}
        {annErr && <p className="status-line status-bad">{annErr}</p>}
        {!annLoaded && !annErr && <p className="status-line">Loading…</p>}
        {announcements.map((a, i) => (
          <div className="msg" key={`${a.created_at}-${i}`}>
            <div>{a.text}</div>
            <div className="meta">
              by {nameOf(a.member_pubkey)} · {new Date(a.created_at * 1000).toLocaleString()}
            </div>
          </div>
        ))}
        {annLoaded && announcements.length === 0 && !annErr && (
          <p className="status-line">No announcements yet.</p>
        )}
        <label className="field">New announcement (posting is parents-only on the node)</label>
        <textarea
          value={postText}
          onChange={(e) => setPostText(e.target.value)}
          style={{ width: '100%', boxSizing: 'border-box' }}
          rows={3}
          placeholder="Dinner at six…"
        />
        <div className="row">
          <button onClick={() => void doPost()} disabled={posting}>
            Post
          </button>
          {postStatus && <span className="status-line">{postStatus}</span>}
        </div>
      </div>

      <div className="card">
        <h2>Chores — fridge (GET /chores)</h2>
        <div className="row">
          <button onClick={() => void loadChores()}>Refresh</button>
          <span className="status-line">
            {!choresLoaded ? 'Loading…' : `${chores.length} chore${chores.length === 1 ? '' : 's'}`}
          </span>
        </div>
        {enrolled === false && (
          <p className="status-line status-bad">
            Listing works with the active identity, but creating or updating chores needs the
            enrolled member + device keys from the Enroll tab.
          </p>
        )}
        {choresErr && <p className="status-line status-bad">{choresErr}</p>}
        {!choresLoaded && !choresErr && <p className="status-line">Loading…</p>}
        {chores.map((chore) => {
          const isAssignee = sameHex(chore.kid_pubkey, me)
          const showMarkDone = chore.state === 'open' && isAssignee
          const showConfirm = chore.state === 'awaiting_confirmation' && canConfirm(chore)
          return (
            <div className="msg" key={chore.chore_id}>
              <div>
                <strong>{chore.title}</strong> · {chore.state}
                {chore.repeat && chore.repeat !== 'none' ? ` · repeats ${chore.repeat}` : ''}
              </div>
              <div className="meta">
                assigned to {nameOf(chore.kid_pubkey)} · created by {nameOf(chore.creator_pubkey)}{' '}
                · {new Date(chore.created_at * 1000).toLocaleString()} · id {chore.chore_id}
              </div>
              {(showMarkDone || showConfirm) && (
                <div className="row">
                  {showMarkDone && (
                    <button
                      className="secondary"
                      onClick={() => void doChoreAction(chore, 'mark_done')}
                      disabled={busyId === chore.chore_id}
                    >
                      Mark done
                    </button>
                  )}
                  {showConfirm && (
                    <>
                      <button
                        className="secondary"
                        onClick={() => void doChoreAction(chore, 'confirm')}
                        disabled={busyId === chore.chore_id}
                      >
                        Confirm
                      </button>
                      <button
                        className="secondary"
                        onClick={() => void doChoreAction(chore, 'send_back')}
                        disabled={busyId === chore.chore_id}
                      >
                        Send back
                      </button>
                    </>
                  )}
                  {rowStatus[chore.chore_id] && (
                    <span className="status-line">{rowStatus[chore.chore_id]}</span>
                  )}
                </div>
              )}
              {!showMarkDone && !showConfirm && rowStatus[chore.chore_id] && (
                <div className="row">
                  <span className="status-line">{rowStatus[chore.chore_id]}</span>
                </div>
              )}
            </div>
          )
        })}
        {choresLoaded && chores.length === 0 && !choresErr && (
          <p className="status-line">No chores yet.</p>
        )}
        <label className="field">New chore (creating is parents-only on the node)</label>
        <input
          type="text"
          value={choreTitle}
          onChange={(e) => setChoreTitle(e.target.value)}
          style={{ width: '100%', boxSizing: 'border-box' }}
          placeholder="Take out the trash"
        />
        <label className="field">Assignee</label>
        <select
          value={assignee}
          onChange={(e) => setAssignee(e.target.value)}
          style={{ minWidth: 320 }}
        >
          <option value="">— select member —</option>
          {users.map((u) => (
            <option key={u.pubkey} value={u.pubkey}>
              {u.username} ({shortHex(u.pubkey)})
            </option>
          ))}
        </select>
        <div className="row">
          <button onClick={() => void doCreateChore()} disabled={creating}>
            Create chore
          </button>
          {createStatus && <span className="status-line">{createStatus}</span>}
        </div>
      </div>
    </div>
  )
}
