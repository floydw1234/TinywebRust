import { useCallback, useEffect, useState } from 'react'
import {
  deleteEvent,
  getEventRsvps,
  getEvents,
  getUsers,
  submitEvent,
  submitEventRsvp,
  type EventRsvp,
  type NodeEvent,
  type NodeUser,
  type RsvpStatus,
} from '../api'
import { fromHex, shortHex } from '../utils/hex'
import { buildEventEnvelope, eventsIdentityReady, zonedTimeToUnix, type EventFields } from '../utils/events'
import type { CalendarEventData } from '../utils/protobuf'
import { Ask, Avatars, Bones, Btn, Empty, ErrLine, Field, IconBtn, Pick, Sheet, errText, names, sameHex, type Person } from '../ui'

interface Props {
  identity: string | null
  /** Show what only a developer wants: ids, deleted events, the box's raw answers. */
  dev?: boolean
  /** Bump to load again (the room's refresh button). */
  tick?: number
  /** When the room's own button opens the new-event dialog. */
  composing?: boolean
  onComposing?: (open: boolean) => void
}

const DAY = 86400

/** The CalendarEventData a tombstone/update builds on, from the list JSON. */
function existingFrom(ev: NodeEvent): CalendarEventData {
  return {
    eventId: fromHex(ev.event_id),
    title: ev.title,
    notes: ev.notes,
    location: ev.location,
    startUnix: ev.start_unix,
    endUnix: ev.end_unix,
    timezone: ev.timezone,
    allDay: ev.all_day,
    rrule: ev.rrule,
    createdBy: fromHex(ev.created_by),
    actorMemberPubkey: new Uint8Array(0),
    actorDevicePubkey: new Uint8Array(0),
    createdAt: ev.created_at,
    updatedAt: ev.updated_at,
    deleted: ev.deleted,
    signature: new Uint8Array(0),
  }
}

function fieldsFrom(ev: NodeEvent): EventFields {
  return {
    title: ev.title,
    notes: ev.notes,
    location: ev.location,
    startUnix: ev.start_unix,
    endUnix: ev.end_unix,
    timezone: ev.timezone,
    allDay: ev.all_day,
    rrule: ev.rrule,
  }
}

const LOCAL_ZONE = Intl.DateTimeFormat().resolvedOptions().timeZone || 'America/Denver'

/** Parts of a moment as the event's own time zone sees it. */
function partsIn(unix: number, zone: string) {
  const opts = (o: Intl.DateTimeFormatOptions) => {
    try {
      return new Intl.DateTimeFormat(undefined, { ...o, timeZone: zone || undefined }).format(new Date(unix * 1000))
    } catch {
      return new Intl.DateTimeFormat(undefined, o).format(new Date(unix * 1000))
    }
  }
  return {
    weekday: opts({ weekday: 'short' }),
    day: opts({ day: 'numeric' }),
    ymd: opts({ year: 'numeric', month: '2-digit', day: '2-digit' }),
    date: opts({ weekday: 'short', month: 'short', day: 'numeric' }),
    time: opts({ hour: 'numeric', minute: '2-digit' }),
  }
}

function dayWord(unix: number, zone: string): string {
  const p = partsIn(unix, zone)
  const now = Math.floor(Date.now() / 1000)
  if (p.ymd === partsIn(now, zone).ymd) return 'Today'
  if (p.ymd === partsIn(now + DAY, zone).ymd) return 'Tomorrow'
  return p.date
}

const REPEATS: Record<string, string> = { 'FREQ=DAILY': 'every day', 'FREQ=WEEKLY': 'every week', 'FREQ=MONTHLY': 'every month', 'FREQ=YEARLY': 'every year' }

function whenText(ev: NodeEvent): string {
  const zone = ev.timezone
  const start = partsIn(ev.start_unix, zone)
  let s = dayWord(ev.start_unix, zone)
  if (ev.all_day) {
    const lastDay = ev.end_unix - 1
    s += partsIn(lastDay, zone).ymd !== start.ymd ? ` to ${dayWord(lastDay, zone)}, all day` : ', all day'
  } else {
    const end = partsIn(ev.end_unix, zone)
    s += `, ${start.time} to ${end.ymd !== start.ymd ? `${dayWord(ev.end_unix, zone)} ` : ''}${end.time}`
    if (zone && zone !== LOCAL_ZONE) s += ` (${zone.replace(/_/g, ' ')} time)`
  }
  if (ev.location) s += ` · ${ev.location}`
  if (ev.recurring || ev.rrule) s += ` · ${REPEATS[ev.rrule.toUpperCase()] || 'repeats'}`
  return s
}

function todayIso(offsetDays = 0): string {
  const d = new Date(Date.now() + offsetDays * DAY * 1000)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

function addDays(iso: string, n: number): string {
  const [y, m, d] = iso.split('-').map(Number)
  const t = new Date(Date.UTC(y, m - 1, d + n))
  return t.toISOString().slice(0, 10)
}

type RepeatChoice = '' | 'FREQ=DAILY' | 'FREQ=WEEKLY' | 'other'

/** The new-event dialog. Resolves to an error sentence, or '' when the event was made. */
function EventSheet(props: { onClose: () => void; onCreate: (f: EventFields) => Promise<string> }) {
  const [title, setTitle] = useState('')
  const [day, setDay] = useState(todayIso(1))
  const [from, setFrom] = useState('18:00')
  const [to, setTo] = useState('19:00')
  const [endDay, setEndDay] = useState('')
  const [allDay, setAllDay] = useState(false)
  const [where, setWhere] = useState('')
  const [notes, setNotes] = useState('')
  const [repeat, setRepeat] = useState<RepeatChoice>('')
  const [rule, setRule] = useState('')
  const [zone, setZone] = useState(LOCAL_ZONE)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')

  const zoneName = zone.trim() || LOCAL_ZONE
  let startUnix = 0
  let endUnix = 0
  let bad = ''
  try {
    if (allDay) {
      startUnix = zonedTimeToUnix(`${day}T00:00`, zoneName)
      const last = endDay && endDay >= day ? endDay : day
      endUnix = zonedTimeToUnix(`${addDays(last, 1)}T00:00`, zoneName)
    } else {
      startUnix = zonedTimeToUnix(`${day}T${from}`, zoneName)
      endUnix = zonedTimeToUnix(`${endDay || day}T${to}`, zoneName)
      if (endUnix <= startUnix) bad = 'The end has to be after the start.'
    }
  } catch {
    bad = 'That time zone isn’t one this computer knows.'
  }
  const rrule = repeat === 'other' ? rule.trim() : repeat

  return (
    <Sheet title="New event" onClose={props.onClose}>
      <form
        className="form"
        onSubmit={async (ev) => {
          ev.preventDefault()
          if (!title.trim() || bad || busy) return
          setBusy(true)
          setErr('')
          const why = await props.onCreate({
            title: title.trim(),
            notes: notes.trim(),
            location: where.trim(),
            startUnix,
            endUnix,
            timezone: zoneName,
            allDay,
            rrule,
          })
          setBusy(false)
          if (why) setErr(why)
          else props.onClose()
        }}
      >
        <Field label="Title">
          <input data-first value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Family hike" autoComplete="off" />
        </Field>
        <div className="trio">
          <Field label="Date">
            <input type="date" value={day} onChange={(e) => setDay(e.target.value)} required />
          </Field>
          {!allDay && (
            <>
              <Field label="Starts">
                <input type="time" value={from} onChange={(e) => setFrom(e.target.value)} required />
              </Field>
              <Field label="Ends">
                <input type="time" value={to} onChange={(e) => setTo(e.target.value)} required />
              </Field>
            </>
          )}
        </div>
        <label className="tick">
          <input type="checkbox" checked={allDay} onChange={(e) => setAllDay(e.target.checked)} />
          All day
        </label>
        <details>
          <summary>{allDay ? 'Lasts more than one day' : 'Ends on another day'}</summary>
          <input type="date" aria-label={allDay ? 'Last day' : 'End date'} value={endDay} min={day} onChange={(e) => setEndDay(e.target.value)} />
        </details>
        {bad && (
          <p className="bad" role="alert">
            {bad}
          </p>
        )}
        <Field label="Location">
          <input value={where} onChange={(e) => setWhere(e.target.value)} placeholder="Optional" autoComplete="off" />
        </Field>
        <Field label="Notes">
          <input value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Optional" autoComplete="off" />
        </Field>
        <Pick
          label="Repeats"
          value={repeat}
          on={setRepeat}
          opts={[
            ['', 'Never'],
            ['FREQ=DAILY', 'Daily'],
            ['FREQ=WEEKLY', 'Weekly'],
            ['other', 'Other'],
          ]}
        />
        {repeat === 'other' && (
          <Field label="Repeat rule" hint="An iCalendar rule, such as FREQ=MONTHLY">
            <input value={rule} onChange={(e) => setRule(e.target.value)} autoComplete="off" />
          </Field>
        )}
        <details>
          <summary>Time zone: {zoneName.replace(/_/g, ' ')}</summary>
          <input aria-label="Time zone" value={zone} onChange={(e) => setZone(e.target.value)} />
        </details>
        {err && (
          <p className="bad" role="alert">
            {err}
          </p>
        )}
        <div className="end">
          <Btn onClick={props.onClose}>Cancel</Btn>
          <Btn kind="pri" type="submit" disabled={!title.trim() || !!bad || busy}>
            {busy ? 'Creating…' : 'Create event'}
          </Btn>
        </div>
      </form>
    </Sheet>
  )
}

export default function Events({ identity, dev = false, tick = 0, composing, onComposing }: Props) {
  const [events, setEvents] = useState<NodeEvent[]>([])
  const [users, setUsers] = useState<NodeUser[]>([])
  const [listErr, setListErr] = useState('')
  // False until the first list fetch settles, so the empty state isn't
  // claimed while the first answer is still on its way.
  const [loaded, setLoaded] = useState(false)
  const [showDeleted, setShowDeleted] = useState(false)
  const [enrolled, setEnrolled] = useState<boolean | null>(null)
  const [rsvpsByEvent, setRsvpsByEvent] = useState<Record<string, EventRsvp[]>>({})
  const [rsvpErrByEvent, setRsvpErrByEvent] = useState<Record<string, string>>({})
  const [busyId, setBusyId] = useState('')
  const [rowStatus, setRowStatus] = useState<Record<string, string>>({})
  const [rowErr, setRowErr] = useState<Record<string, string>>({})
  const [asking, setAsking] = useState<NodeEvent | null>(null)
  const [ownCompose, setOwnCompose] = useState(false)
  const open = composing ?? ownCompose
  const setOpen = onComposing ?? setOwnCompose

  const loadRsvps = useCallback(async (eventIdHex: string) => {
    try {
      const rsvps = await getEventRsvps(eventIdHex)
      setRsvpsByEvent((s) => ({ ...s, [eventIdHex]: rsvps }))
      setRsvpErrByEvent((s) => ({ ...s, [eventIdHex]: '' }))
    } catch (e) {
      setRsvpErrByEvent((s) => ({ ...s, [eventIdHex]: errText(e) }))
    }
  }, [])

  const load = useCallback(async () => {
    setListErr('')
    try {
      const now = Math.floor(Date.now() / 1000)
      const list = await getEvents(now - DAY, now + 30 * DAY, showDeleted)
      setEvents(list)
      await Promise.all(list.map((ev) => loadRsvps(ev.event_id)))
    } catch (e) {
      // the last good list stays on screen under the error line
      setListErr(errText(e))
    } finally {
      setLoaded(true)
    }
  }, [showDeleted, loadRsvps])

  useEffect(() => {
    if (identity) void load()
  }, [identity, load, tick])

  useEffect(() => {
    if (dev) void eventsIdentityReady().then(setEnrolled)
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

  const create = async (fields: EventFields): Promise<string> => {
    try {
      const res = await submitEvent(await buildEventEnvelope({ fields }))
      if (dev) setRowStatus((s) => ({ ...s, _create: `Created: ${JSON.stringify(res)}` }))
      await load()
      return ''
    } catch (e) {
      return `The event wasn’t made: ${errText(e)}`
    }
  }

  const doRsvp = async (ev: NodeEvent, response: RsvpStatus) => {
    setBusyId(ev.event_id)
    setRowErr((s) => ({ ...s, [ev.event_id]: '' }))
    try {
      const res = await submitEventRsvp(ev.event_id, response)
      if (dev) setRowStatus((s) => ({ ...s, [ev.event_id]: `RSVP ${response}: ${JSON.stringify(res)}` }))
      await loadRsvps(ev.event_id)
    } catch (e) {
      setRowErr((s) => ({ ...s, [ev.event_id]: `Your answer didn’t go through: ${errText(e)}` }))
    } finally {
      setBusyId('')
    }
  }

  const doDelete = async (ev: NodeEvent) => {
    setBusyId(ev.event_id)
    setRowErr((s) => ({ ...s, [ev.event_id]: '' }))
    try {
      const envelope = await buildEventEnvelope({ fields: fieldsFrom(ev), existing: existingFrom(ev), deleted: true })
      await deleteEvent(ev.event_id, envelope)
      if (dev) setRowStatus((s) => ({ ...s, [ev.event_id]: 'Deleted.' }))
      await load()
    } catch (e) {
      setRowErr((s) => ({ ...s, [ev.event_id]: `It wasn’t deleted: ${errText(e)}` }))
    } finally {
      setBusyId('')
    }
  }

  if (!identity) {
    return (
      <section className="card">
        <h2>Coming up</h2>
        <p className="bad">No identity loaded. Generate or import one on the Dashboard tab first.</p>
      </section>
    )
  }

  const row = (ev: NodeEvent) => {
    const rsvps = rsvpsByEvent[ev.event_id] || []
    const mine = rsvps.find((r) => sameHex(r.member_pubkey, identity))?.status
    const yes = rsvps.filter((r) => r.status === 'yes').map((r) => person(r.member_pubkey))
    const no = rsvps.filter((r) => r.status === 'no').map((r) => person(r.member_pubkey))
    const label = (p: Person) => (sameHex(p.pubkey, identity) ? 'you' : p.name)
    const yesText = yes.length ? `${names(yes.map(label)).replace(/^you/, 'You')} going` : 'No answers yet'
    const start = partsIn(ev.start_unix, ev.timezone)
    return (
      <li className="ev" key={ev.event_id}>
        <div className="date" aria-hidden="true">
          <span>{start.weekday}</span>
          <b>{start.day}</b>
        </div>
        <div className="what">
          <h3>
            {ev.title}
            {ev.deleted ? ' (deleted)' : ''}
          </h3>
          <p>{whenText(ev)}</p>
          {ev.notes && <p>{ev.notes}</p>}
          <p className="going">
            <Avatars people={yes} />
            {yesText}
            {no.length ? ` · ${names(no.map(label))} not going` : ''}
          </p>
          {rsvpErrByEvent[ev.event_id] && <p className="bad">Answers couldn’t load: {rsvpErrByEvent[ev.event_id]}</p>}
          {rowErr[ev.event_id] && (
            <p className="bad" role="alert">
              {rowErr[ev.event_id]}
            </p>
          )}
          {dev && (
            <p className="devline">
              by {person(ev.created_by).name} · id {shortHex(ev.event_id)} · updated {new Date(ev.updated_at * 1000).toLocaleString()}
              {ev.rrule ? ` · ${ev.rrule}` : ''}
              {rsvps.map((r) => ` · ${person(r.member_pubkey).name} ${r.status}`).join('')}
              {rowStatus[ev.event_id] ? ` · ${rowStatus[ev.event_id]}` : ''}
            </p>
          )}
        </div>
        {!ev.deleted && (
          <>
            <div className="seg" role="group" aria-label={`Your answer to ${ev.title}`}>
              <button type="button" aria-pressed={mine === 'yes'} disabled={busyId === ev.event_id} onClick={() => void doRsvp(ev, 'yes')}>
                Going
              </button>
              <button type="button" aria-pressed={mine === 'no'} disabled={busyId === ev.event_id} onClick={() => void doRsvp(ev, 'no')}>
                Not going
              </button>
            </div>
            <IconBtn icon="bin" kind="quiet" label={`Delete ${ev.title}`} disabled={busyId === ev.event_id} onClick={() => setAsking(ev)} />
          </>
        )}
      </li>
    )
  }

  return (
    <section className="card">
      <div className="cardhead">
        <h2>Coming up</h2>
        {composing === undefined && (
          <Btn icon="plus" onClick={() => setOpen(true)}>
            New event
          </Btn>
        )}
      </div>
      {dev && (
        <div className="acts">
          <label className="tick">
            <input type="checkbox" checked={showDeleted} onChange={(e) => setShowDeleted(e.target.checked)} />
            Show deleted
          </label>
          {enrolled === false && <small className="bad">Creating, deleting or answering needs the enrolled member and device keys from the Enroll tab.</small>}
          {rowStatus._create && <small className="devline">{rowStatus._create}</small>}
        </div>
      )}
      <ErrLine what="Events" error={listErr} onRetry={() => void load()} dev={dev} />
      {!loaded ? (
        <Bones />
      ) : events.length ? (
        <ul className="rows">{events.map(row)}</ul>
      ) : (
        !listErr && (
          <Empty title="Nothing in the next 30 days" text="Add an event and everyone can say whether they’re going.">
            <Btn onClick={() => setOpen(true)}>New event</Btn>
          </Empty>
        )
      )}
      {open && <EventSheet onClose={() => setOpen(false)} onCreate={create} />}
      {asking && (
        <Ask
          title={`Delete “${asking.title}”?`}
          text="It comes off the calendar for everyone."
          yes="Delete"
          onYes={() => void doDelete(asking)}
          onClose={() => setAsking(null)}
        />
      )}
    </section>
  )
}
