import {
  createContext,
  useContext,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type ReactNode,
  type RefObject,
} from 'react'
import { createPortal } from 'react-dom'

/**
 * The pieces every room is built from (house.css has their look): buttons,
 * icons, people's initials, dialogs, form fields, empty and loading states,
 * and the one chat box used by games, the couch and photos.
 */

const ICONS = {
  kitchen: 'M7 3.5h10V21H7zM7 10h10M9.5 6v1.5M9.5 12.5v3',
  games: 'M4.5 4.5h15v15h-15zM9 9h.01M15 9h.01M9 15h.01M15 15h.01M12 12h.01',
  living: 'M5 5h14v8.5H5zM3.5 14v5h17v-5M7 19v1.5M17 19v1.5',
  photos: 'M4 5h16v14H4zM4 16l5-5 4 4 2.5-2.5L20 16M15.5 8.8h.01',
  plus: 'M12 5v14M5 12h14',
  refresh: 'M19 12a7 7 0 1 1-2-4.9M19 4v4h-4',
  x: 'M6 6l12 12M18 6L6 18',
  back: 'M14.5 5.5L8 12l6.5 6.5',
  next: 'M9.5 5.5L16 12l-6.5 6.5',
  play: 'M8 5.5v13l10.5-6.5z',
  pause: 'M8.5 5.5v13M15.5 5.5v13',
  send: 'M5 12h13M12.5 6l6 6-6 6',
  full: 'M5 9.5V5h4.5M14.5 5H19v4.5M19 14.5V19h-4.5M9.5 19H5v-4.5',
  bin: 'M5 7h14M9.5 7V4.5h5V7M7 7l1 13h8l1-13',
  world: 'M12 3.5l7.5 4.2v8.6L12 20.5l-7.5-4.2V7.7zM4.5 7.7L12 12l7.5-4.3M12 12v8.5',
} as const

export type IconName = keyof typeof ICONS

export function Icon({ n, s = 24 }: { n: IconName; s?: number }) {
  return (
    <svg
      className="i"
      width={s}
      height={s}
      viewBox="0 0 24 24"
      fill={n === 'play' ? 'currentColor' : 'none'}
      stroke="currentColor"
      strokeWidth={n === 'games' ? 2.2 : 1.9}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={ICONS[n]} />
    </svg>
  )
}

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & { 'data-first'?: boolean }

export function Btn({ kind = '', icon, children, type = 'button', ...rest }: ButtonProps & { kind?: string; icon?: IconName }) {
  return (
    <button type={type} className={`btn ${kind}`} {...rest}>
      {icon && <Icon n={icon} s={20} />}
      {children}
    </button>
  )
}

export function IconBtn({ icon, label, kind = '', type = 'button', ...rest }: ButtonProps & { icon: IconName; label: string; kind?: string }) {
  return (
    <button type={type} className={`ib ${kind}`} aria-label={label} title={label} {...rest}>
      <Icon n={icon} />
    </button>
  )
}

const AVATAR_COLOURS = ['#2563C9', '#127C86', '#8A3F7C', '#94610F', '#4B5B6B', '#2F7D4F', '#B23A22', '#A83A6A']

/** A person's colour: the first byte of their member key picks one of eight. */
export function avatarColour(pubkeyHex: string): string {
  const b = parseInt(pubkeyHex.slice(0, 2), 16)
  return AVATAR_COLOURS[Number.isFinite(b) ? b % 8 : 4]
}

export interface Person {
  pubkey: string
  name: string
}

export function Avatar({ who }: { who: Person }) {
  return (
    <span className="av" style={{ ['--c' as string]: avatarColour(who.pubkey) }} aria-hidden="true">
      {(who.name.trim()[0] || '?').toUpperCase()}
    </span>
  )
}

export function Avatars({ people }: { people: Person[] }) {
  if (!people.length) return null
  return (
    <span className="avs">
      {people.map((p) => (
        <Avatar key={p.pubkey} who={p} />
      ))}
    </span>
  )
}

/** "Nora", "Nora and June", "Nora, June and Ben". */
export function names(list: string[]): string {
  if (list.length <= 1) return list[0] || ''
  return `${list.slice(0, -1).join(', ')} and ${list[list.length - 1]}`
}

/** How long ago, in words: "just now", "12 min ago", "3 h ago", "yesterday", "Mar 4". */
export function since(unixSeconds: number, now = Date.now()): string {
  const s = Math.max(0, Math.floor(now / 1000 - unixSeconds))
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`
  if (s < 2 * 86400) return 'yesterday'
  const d = new Date(unixSeconds * 1000)
  const sameYear = d.getFullYear() === new Date(now).getFullYear()
  return d.toLocaleDateString(undefined, sameYear ? { month: 'short', day: 'numeric' } : { year: 'numeric', month: 'short', day: 'numeric' })
}

export function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

export function sameHex(a: string, b: string): boolean {
  return !!a && !!b && a.toLowerCase() === b.toLowerCase()
}

// ---- the frame and the layer dialogs open on ----

/**
 * The `.app` element a room sits in. Dialogs, the player and the photo wall
 * are drawn on it, over its `.shell`, which goes inert while they are open.
 */
const LayerHost = createContext<HTMLElement | null>(null)

export function AppFrame({ embedded = false, children }: { embedded?: boolean; children: ReactNode }) {
  const [el, setEl] = useState<HTMLDivElement | null>(null)
  return (
    <div className={embedded ? 'app embedded' : 'app'} ref={setEl}>
      <LayerHost.Provider value={el}>{children}</LayerHost.Provider>
    </div>
  )
}

const inertCount = new WeakMap<Element, number>()

/** Draw `children` on the frame, over everything else in it, with the rest inert. */
export function Layer({ children }: { children: ReactNode }) {
  const host = useContext(LayerHost)
  useLayoutEffect(() => {
    const shell = host?.querySelector(':scope > .shell')
    if (!shell) return
    inertCount.set(shell, (inertCount.get(shell) || 0) + 1)
    shell.setAttribute('inert', '')
    return () => {
      const left = (inertCount.get(shell) || 1) - 1
      inertCount.set(shell, left)
      if (left === 0) shell.removeAttribute('inert')
    }
  }, [host])
  if (!host) return null
  return createPortal(children, host)
}

/** Put focus back where it was when the layer closes. */
function useReturnFocus() {
  useLayoutEffect(() => {
    const was = document.activeElement as HTMLElement | null
    // After the room behind stops being inert (its cleanup runs after this one).
    return () => {
      window.setTimeout(() => {
        if (was && was.isConnected) was.focus({ preventScroll: true })
      }, 0)
    }
  }, [])
}

/**
 * Escape closes the layer on top, wherever focus is (a button that just
 * went disabled leaves focus on the page itself).
 */
const escapes: { current: () => void }[] = []
let escapeListening = false
function useEscape(onEscape: () => void) {
  const entry = useRef(onEscape)
  entry.current = onEscape
  useEffect(() => {
    if (!escapeListening) {
      escapeListening = true
      window.addEventListener('keydown', (ev) => {
        if (ev.key !== 'Escape' || !escapes.length || document.fullscreenElement) return
        ev.preventDefault()
        ev.stopPropagation()
        escapes[escapes.length - 1].current()
      })
    }
    escapes.push(entry)
    return () => {
      const i = escapes.lastIndexOf(entry)
      if (i >= 0) escapes.splice(i, 1)
    }
  }, [])
}

/** Keep Tab inside `box`. */
function trapTab(ev: KeyboardEvent, box: HTMLElement) {
  if (ev.key !== 'Tab') return
  const all = [...box.querySelectorAll<HTMLElement>('button:not(:disabled),input:not([tabindex="-1"]),select,textarea,a[href],video[controls]')].filter(
    (x) => x.offsetParent !== null,
  )
  if (!all.length) return
  const first = all[0]
  const last = all[all.length - 1]
  const at = document.activeElement
  if (ev.shiftKey && (at === first || (at instanceof HTMLElement && at.tagName === 'H2'))) {
    ev.preventDefault()
    last.focus()
  } else if (!ev.shiftKey && at === last) {
    ev.preventDefault()
    first.focus()
  }
}

/** A dialog over the room: Escape, the backdrop and the cross all close it. */
export function Sheet(props: { title: string; onClose: () => void; children: ReactNode; cls?: string; lead?: ReactNode }) {
  const { title, onClose, children, cls = '', lead } = props
  const box = useRef<HTMLDivElement | null>(null)
  useReturnFocus()
  useEscape(onClose)
  useEffect(() => {
    const el = box.current
    if (!el) return
    const first = el.querySelector<HTMLElement>('[data-first]') || el.querySelector<HTMLElement>('h2')
    first?.focus({ preventScroll: true })
    const key = (ev: KeyboardEvent) => trapTab(ev, el)
    el.addEventListener('keydown', key)
    return () => el.removeEventListener('keydown', key)
  }, [])
  return (
    <Layer>
      <div
        className="veil"
        onMouseDown={(ev) => {
          if (ev.target === ev.currentTarget) onClose()
        }}
      >
        <div className={`sheet ${cls}`} role="dialog" aria-modal="true" aria-label={title} ref={box}>
          <header>
            <h2 tabIndex={-1}>{title}</h2>
            <IconBtn icon="x" label="Close" onClick={onClose} />
          </header>
          {lead && <p className="lead">{lead}</p>}
          {children}
        </div>
      </div>
    </Layer>
  )
}

/** A full-frame layer (player, photo wall) that holds focus and closes on Escape. */
export function useFullLayer(box: RefObject<HTMLElement | null>, onEscape: () => void) {
  useReturnFocus()
  useEscape(onEscape)
  useEffect(() => {
    const el = box.current
    if (!el) return
    el.focus({ preventScroll: true })
    const key = (ev: KeyboardEvent) => trapTab(ev, el)
    el.addEventListener('keydown', key)
    return () => el.removeEventListener('keydown', key)
  }, [box])
}

/** "Are you sure?" with the safe answer focused first. */
export function Ask(props: { title: string; text: string; yes: string; onYes: () => void; onClose: () => void }) {
  return (
    <Sheet title={props.title} cls="small" onClose={props.onClose} lead={props.text}>
      <div className="end">
        <Btn data-first onClick={props.onClose}>
          Keep it
        </Btn>
        <Btn
          kind="danger"
          onClick={() => {
            props.onClose()
            props.onYes()
          }}
        >
          {props.yes}
        </Btn>
      </div>
    </Sheet>
  )
}

// ---- forms ----

export function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  )
}

export function Pick<T extends string>(props: { label: string; value: T; opts: [T, string][]; on: (v: T) => void; disabled?: boolean }) {
  return (
    <fieldset className="pick" disabled={props.disabled}>
      <legend>{props.label}</legend>
      <div>
        {props.opts.map(([v, t]) => (
          <button type="button" key={v} aria-pressed={v === props.value} onClick={() => props.on(v)}>
            {t}
          </button>
        ))}
      </div>
    </fieldset>
  )
}

/** Choose people: one (Pick-like) or several. */
export function Who(props: { label: string; people: Person[]; value: string[]; on: (pubkey: string) => void; none?: string }) {
  return (
    <fieldset className="who">
      <legend>{props.label}</legend>
      <div>
        {props.people.length === 0 && <p className="none">{props.none || 'Nobody else is in the family yet.'}</p>}
        {props.people.map((p) => (
          <button type="button" key={p.pubkey} aria-pressed={props.value.some((v) => sameHex(v, p.pubkey))} onClick={() => props.on(p.pubkey)}>
            <Avatar who={p} />
            {p.name}
          </button>
        ))}
      </div>
    </fieldset>
  )
}

// ---- states ----

export function Empty({ title, text, children }: { title: string; text: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <h3>{title}</h3>
      <p>{text}</p>
      {children && <div className="acts">{children}</div>}
    </div>
  )
}

export function Bones({ n = 3, tall = false }: { n?: number; tall?: boolean }) {
  return (
    <div className={`bones ${tall ? 'tall' : ''}`} role="status" aria-label="Loading">
      {Array.from({ length: n }, (_, i) => (
        <i key={i} />
      ))}
    </div>
  )
}

/**
 * A load that failed. The rows from the last good load stay on screen;
 * this line says they may be out of date.
 */
export function ErrLine({ what, error, onRetry, dev = false }: { what: string; error: string; onRetry?: () => void; dev?: boolean }) {
  if (!error) return null
  return (
    <p className="errline" role="alert">
      {what} couldn’t load just now.{dev ? ` (${error})` : ''}{' '}
      {onRetry && (
        <button type="button" className="link" onClick={onRetry}>
          Try again
        </button>
      )}
    </p>
  )
}

/** The top of a room: its name, one refresh, its main buttons. */
export function RoomHead({ title, onRefresh, children }: { title: string; onRefresh?: () => void; children?: ReactNode }) {
  return (
    <header className="head">
      <h1>{title}</h1>
      {onRefresh && <IconBtn icon="refresh" kind="quiet" label="Refresh" onClick={onRefresh} />}
      {children && <div className="acts">{children}</div>}
    </header>
  )
}

// ---- talk ----

export interface TalkLine {
  key: string
  who: Person
  mine: boolean
  at: number // unix seconds
  text: string
  note?: string
}

/**
 * Chat under a game, on the couch, under a photo. `onSay` resolves true
 * when the line went through; the draft stays when it did not.
 */
export function Talk(props: { id: string; lines: TalkLine[]; onSay: (text: string) => Promise<boolean>; hint: string; none: string; error?: string }) {
  const { id, lines, onSay, hint, none, error } = props
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const list = useRef<HTMLOListElement | null>(null)
  const field = useRef<HTMLInputElement | null>(null)
  useEffect(() => {
    if (list.current) list.current.scrollTop = list.current.scrollHeight
  }, [lines.length])
  const say = async () => {
    const t = text.trim()
    if (!t || busy) return
    setBusy(true)
    const ok = await onSay(t)
    setBusy(false)
    if (ok) setText('')
    field.current?.focus({ preventScroll: true })
  }
  return (
    <div className="talk">
      <ol ref={list} aria-live="polite">
        {lines.length ? (
          lines.map((m) => (
            <li key={m.key} className={m.mine ? 'mine' : ''}>
              <Avatar who={m.who} />
              <div>
                <b>{m.mine ? 'You' : m.who.name}</b> <time dateTime={new Date(m.at * 1000).toISOString()}>{since(m.at)}</time>
                {m.note && <small> · {m.note}</small>}
                <p>{m.text}</p>
              </div>
            </li>
          ))
        ) : (
          <li className="none">{none}</li>
        )}
      </ol>
      {error && (
        <p className="bad" role="alert">
          {error}
        </p>
      )}
      <form
        onSubmit={(ev) => {
          ev.preventDefault()
          void say()
        }}
      >
        <input
          ref={field}
          id={`talk-${id}`}
          value={text}
          onChange={(ev) => setText(ev.target.value)}
          placeholder={hint}
          aria-label={hint}
          maxLength={500}
          autoComplete="off"
        />
        <button type="submit" className="ib go" aria-label="Send" disabled={!text.trim() || busy}>
          <Icon n="send" />
        </button>
      </form>
    </div>
  )
}

// ---- people ----

/** A directory of names by member key, with "You" for the signed-in person. */
export function personOf(users: { pubkey: string; username: string }[], pubkeyHex: string, fallback = 'Someone'): Person {
  const u = users.find((x) => sameHex(x.pubkey, pubkeyHex))
  return { pubkey: pubkeyHex, name: u?.username || fallback }
}
