import { useCallback, useEffect, useState } from 'react'
import {
  confirmChore,
  createChore,
  announcementShows,
  getAnnouncementsBoard,
  getChoresBoard,
  getUsers,
  markChoreDone,
  sendBackChore,
  submitAnnouncement,
  type Announcement,
  type Chore,
  type NodeUser,
} from '../api'
import { shortHex } from '../utils/hex'
import { DEFAULT_SHOW_FOR, houseIdentityReady, type ChoreRepeat, type ShowFor } from '../utils/chores'
import { Avatar, Bones, Btn, ErrLine, Field, Pick, Sheet, Who, errText, sameHex, since, type Person } from '../ui'

interface Props {
  identity: string | null
  /** Show what only a developer wants: ids, the box's raw answers. */
  dev?: boolean
  /** Bump to load again (the room's refresh button). */
  tick?: number
}

const STATE: Record<string, string> = {
  open: 'To do',
  awaiting_confirmation: 'Waiting to be confirmed',
  done: 'Done',
}

/** Awaiting confirmation first, then to do, then done. */
const RANK: Record<string, number> = { awaiting_confirmation: 0, open: 1, done: 2 }

const REPEAT_WORD: Record<string, string> = { daily: 'every day', weekly: 'every week' }

function ChoreSheet(props: { people: Person[]; onClose: () => void; onCreate: (title: string, kid: string, repeat: ChoreRepeat) => Promise<string> }) {
  const [title, setTitle] = useState('')
  const [kid, setKid] = useState('')
  const [repeat, setRepeat] = useState<ChoreRepeat>('none')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  return (
    <Sheet title="New chore" onClose={props.onClose}>
      <form
        className="form"
        onSubmit={async (ev) => {
          ev.preventDefault()
          if (!title.trim() || !kid || busy) return
          setBusy(true)
          setErr('')
          const why = await props.onCreate(title.trim(), kid, repeat)
          setBusy(false)
          if (why) setErr(why)
          else props.onClose()
        }}
      >
        <Field label="Title">
          <input data-first value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Take out the trash" autoComplete="off" />
        </Field>
        <Who label="Who’s it for?" people={props.people} value={kid ? [kid] : []} on={setKid} />
        <Pick
          label="Repeats"
          value={repeat}
          on={setRepeat}
          opts={[
            ['none', 'Never'],
            ['daily', 'Daily'],
            ['weekly', 'Weekly'],
          ]}
        />
        {err && (
          <p className="bad" role="alert">
            {err}
          </p>
        )}
        <div className="end">
          <Btn onClick={props.onClose}>Cancel</Btn>
          <Btn kind="pri" type="submit" disabled={!title.trim() || !kid || busy}>
            {busy ? 'Creating…' : 'Create chore'}
          </Btn>
        </div>
      </form>
    </Sheet>
  )
}

/**
 * House announcements (type 179, GET /announcements) and the chore
 * fridge (types 181/182, GET /chores). Who may post, create, confirm,
 * send back and mark done is the box's answer (`capabilities` in each
 * list); the box has the final say either way, and a refusal is shown.
 */
export default function House({ identity, dev = false, tick = 0 }: Props) {
  const [announcements, setAnnouncements] = useState<Announcement[]>([])
  const [canPost, setCanPost] = useState(false)
  const [annLoaded, setAnnLoaded] = useState(false)
  const [annErr, setAnnErr] = useState('')
  const [postText, setPostText] = useState('')
  const [postStatus, setPostStatus] = useState('')
  const [posting, setPosting] = useState(false)
  const [showFor, setShowFor] = useState<ShowFor>(DEFAULT_SHOW_FOR)
  // Re-checked every minute so a message leaves when its time is up, page open or not.
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000))
  useEffect(() => {
    const t = setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 60_000)
    return () => clearInterval(t)
  }, [])

  const [chores, setChores] = useState<Chore[]>([])
  const [canManage, setCanManage] = useState(false)
  const [choresLoaded, setChoresLoaded] = useState(false)
  const [choresErr, setChoresErr] = useState('')
  const [users, setUsers] = useState<NodeUser[]>([])
  const [enrolled, setEnrolled] = useState<boolean | null>(null)
  const [busyId, setBusyId] = useState('')
  const [rowStatus, setRowStatus] = useState<Record<string, string>>({})
  const [rowErr, setRowErr] = useState<Record<string, string>>({})
  const [composing, setComposing] = useState(false)

  const loadAnnouncements = useCallback(async () => {
    setAnnErr('')
    try {
      const board = await getAnnouncementsBoard()
      setAnnouncements(board.announcements)
      setCanPost(board.canPost)
    } catch (e) {
      setAnnErr(errText(e))
    } finally {
      setAnnLoaded(true)
    }
  }, [])

  const loadChores = useCallback(async () => {
    setChoresErr('')
    try {
      const board = await getChoresBoard()
      setChores(board.chores)
      setCanManage(board.canManage)
    } catch (e) {
      setChoresErr(errText(e))
    } finally {
      setChoresLoaded(true)
    }
  }, [])

  useEffect(() => {
    if (identity) {
      void loadAnnouncements()
      void loadChores()
    }
  }, [identity, loadAnnouncements, loadChores, tick])

  useEffect(() => {
    if (dev) void houseIdentityReady().then(setEnrolled)
    getUsers()
      .then(setUsers)
      .catch(() => {
        // names are decoration
      })
  }, [dev, tick])

  const person = (pubkeyHex: string): Person => {
    const user = users.find((u) => sameHex(u.pubkey, pubkeyHex))
    return { pubkey: pubkeyHex, name: user ? user.username : dev ? shortHex(pubkeyHex) : 'Someone' }
  }

  const doPost = async () => {
    const text = postText.trim()
    if (!text) return
    setPosting(true)
    setPostStatus('')
    try {
      const res = await submitAnnouncement(text, showFor)
      setPostStatus(dev ? `Posted: ${JSON.stringify(res)}` : '')
      setPostText('')
      setShowFor(DEFAULT_SHOW_FOR)
    } catch (e) {
      setPostStatus(`It wasn’t posted: ${errText(e)}`)
    } finally {
      setPosting(false)
      await loadAnnouncements()
    }
  }

  const doCreateChore = async (title: string, kid: string, repeat: ChoreRepeat): Promise<string> => {
    try {
      const res = await createChore(title, kid, repeat)
      if (dev) setRowStatus((s) => ({ ...s, _create: `Created: ${JSON.stringify(res)}` }))
      await loadChores()
      return ''
    } catch (e) {
      return `The chore wasn’t made: ${errText(e)}`
    }
  }

  const doChoreAction = async (chore: Chore, action: 'mark_done' | 'confirm' | 'send_back') => {
    const id = chore.chore_id
    setBusyId(id)
    setRowErr((s) => ({ ...s, [id]: '' }))
    try {
      const res = action === 'mark_done' ? await markChoreDone(id) : action === 'confirm' ? await confirmChore(id) : await sendBackChore(id)
      if (dev) setRowStatus((s) => ({ ...s, [id]: `OK: ${JSON.stringify(res)}` }))
    } catch (e) {
      setRowErr((s) => ({ ...s, [id]: `That didn’t go through: ${errText(e)}` }))
    } finally {
      setBusyId('')
      await loadChores()
    }
  }

  if (!identity) {
    return (
      <section className="card">
        <h2>House</h2>
        <p className="bad">No identity loaded. Generate or import one on the Dashboard tab first.</p>
      </section>
    )
  }

  const me = identity
  const showing = announcements.filter((a) => announcementShows(a, nowSec))
  const sorted = chores.slice().sort((a, b) => (RANK[a.state] ?? 3) - (RANK[b.state] ?? 3))

  return (
    <div className="stack">
      <section className="card">
        <h2>House announcements</h2>
        {dev && enrolled === false && <p className="bad">Posting needs the enrolled member and device keys from the Enroll tab.</p>}
        <ErrLine what="Announcements" error={annErr} onRetry={() => void loadAnnouncements()} dev={dev} />
        {!annLoaded ? (
          <Bones n={2} />
        ) : showing.length ? (
          <ul className="notes">
            {showing.map((a, i) => {
              const by = person(a.member_pubkey)
              return (
                <li key={`${a.created_at}-${i}`}>
                  <Avatar who={by} />
                  <div>
                    <p>{a.text}</p>
                    <small>
                      {sameHex(a.member_pubkey, me) ? 'You' : by.name} · {since(a.created_at)}
                    </small>
                  </div>
                </li>
              )
            })}
          </ul>
        ) : (
          !annErr && <p className="none">No announcements right now.</p>
        )}
        {(canPost || dev) && (
          <>
          <form
            className="inline"
            onSubmit={(ev) => {
              ev.preventDefault()
              void doPost()
            }}
          >
            <input
              value={postText}
              onChange={(e) => setPostText(e.target.value)}
              placeholder="Tell the whole house"
              aria-label="New announcement"
              autoComplete="off"
              disabled={posting}
            />
            <Btn type="submit" disabled={!postText.trim() || posting}>
              Announce
            </Btn>
          </form>
          <Pick
            label="Shows for"
            value={String(showFor)}
            on={(v) => setShowFor(Number(v) as ShowFor)}
            disabled={posting}
            opts={[
              [String(4 * 3600), '4 hours'],
              [String(24 * 3600), '1 day'],
              [String(7 * 24 * 3600), '1 week'],
            ]}
          />
          </>
        )}
        {postStatus && <p className={dev && postStatus.startsWith('Posted') ? 'devline' : 'bad'}>{postStatus}</p>}
      </section>

      <section className="card">
        <div className="cardhead">
          <h2>Chores</h2>
          {(canManage || dev) && (
            <Btn icon="plus" onClick={() => setComposing(true)}>
              New chore
            </Btn>
          )}
        </div>
        {dev && enrolled === false && <p className="bad">Creating or updating chores needs the enrolled member and device keys from the Enroll tab.</p>}
        {dev && rowStatus._create && <p className="devline">{rowStatus._create}</p>}
        <ErrLine what="Chores" error={choresErr} onRetry={() => void loadChores()} dev={dev} />
        {!choresLoaded ? (
          <Bones n={3} />
        ) : sorted.length ? (
          <ul className="rows">
            {sorted.map((chore) => {
              const kid = person(chore.kid_pubkey)
              const mine = sameHex(chore.kid_pubkey, me)
              const canMark = chore.capabilities?.can_mark_done ?? mine
              const showMarkDone = chore.state === 'open' && canMark
              const showConfirm = chore.state === 'awaiting_confirmation' && canManage
              const busy = busyId === chore.chore_id
              return (
                <li className={`chore ${chore.state}`} key={chore.chore_id}>
                  <Avatar who={kid} />
                  <div>
                    <b>{chore.title}</b>
                    <p>
                      {mine ? 'You' : kid.name} · {STATE[chore.state] || chore.state}
                      {chore.repeat && chore.repeat !== 'none' ? ` · ${REPEAT_WORD[chore.repeat] || chore.repeat}` : ''}
                    </p>
                    {rowErr[chore.chore_id] && (
                      <p className="bad" role="alert">
                        {rowErr[chore.chore_id]}
                      </p>
                    )}
                    {dev && (
                      <p className="devline">
                        created by {person(chore.creator_pubkey).name} · {new Date(chore.created_at * 1000).toLocaleString()} · id {chore.chore_id}
                        {rowStatus[chore.chore_id] ? ` · ${rowStatus[chore.chore_id]}` : ''}
                      </p>
                    )}
                  </div>
                  {showMarkDone && (
                    <Btn kind="pri" disabled={busy} onClick={() => void doChoreAction(chore, 'mark_done')}>
                      Mark done
                    </Btn>
                  )}
                  {showConfirm && (
                    <div className="acts">
                      <Btn kind="pri" disabled={busy} onClick={() => void doChoreAction(chore, 'confirm')}>
                        Confirm
                      </Btn>
                      <Btn disabled={busy} onClick={() => void doChoreAction(chore, 'send_back')}>
                        Send back
                      </Btn>
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        ) : (
          !choresErr && <p className="none">No chores yet.</p>
        )}
      </section>
      {composing && <ChoreSheet people={users.map((u) => ({ pubkey: u.pubkey, name: u.username }))} onClose={() => setComposing(false)} onCreate={doCreateChore} />}
    </div>
  )
}
