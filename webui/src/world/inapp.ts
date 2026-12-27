/**
 * Block Builder inside the TinyWeb iPhone app. The app opens this box's
 * front page in a web view and offers a message handler named
 * `blockBuilderTicket`. The page then skips the browser sign-in and shows
 * only the game: the app signs `POST /world/ticket` with the member's own
 * key and hands back the box's answer, so the key never reaches the page.
 *
 * The app's side of it:
 * - `window.webkit.messageHandlers.blockBuilderTicket.postMessage({})` is
 *   sent at every join and rejoin. The app answers with the box's JSON
 *   (`{"ticket", "name", "expires_in"}`, as text or as an object), either
 *   as the handler's reply (WKScriptMessageHandlerWithReply) or by calling
 *   `window.blockBuilderTicketReply(json)`. On failure it may answer
 *   `{"error": "...", "status": 401}`.
 * - An optional `blockBuilderClose` handler: when present, the game shows
 *   a Close button that posts `{}` to it. Without it the app's own way
 *   out is the only one.
 *
 * - Whether a box has the game, before showing its tile: a signed
 *   `GET /world/ticket` answers 405 on a box with Block Builder and 404 on
 *   one without. (`GET /world` answers 200 with
 *   `{"game":"block-builder","protocol":1,...}` there too, also 404 where
 *   the game is missing.) Unsigned, every box answers 401: sign it.
 * - The page asks for a new ticket at every join and rejoin (tickets work
 *   once, for 30 s); the app should fetch a fresh one each time it is asked.
 *
 * Any browser without the handler works as before.
 */

interface Handler {
  postMessage(message: unknown): unknown
}

interface Webkit {
  messageHandlers?: Record<string, Handler | undefined>
}

type Reply = (json: unknown) => void

function handlers(): Record<string, Handler | undefined> | undefined {
  return (window as unknown as { webkit?: Webkit }).webkit?.messageHandlers
}

/** Whether the page is inside the app (its ticket handler is there). */
export function inApp(): boolean {
  return !!handlers()?.blockBuilderTicket
}

/** Whether the app offers a way to close the game from the page. */
export function appCanClose(): boolean {
  return !!handlers()?.blockBuilderClose
}

/** Asks the app to close the game. */
export function closeInApp() {
  handlers()?.blockBuilderClose?.postMessage({})
}

const REPLY_MS = 15000

/** A fresh ticket from the app, or an error whose text says why (401/403 included when refused). */
export async function ticketFromApp(): Promise<{ ticket: string; name: string }> {
  const h = handlers()?.blockBuilderTicket
  if (!h) throw new Error('Not in the app')
  const answer = await new Promise<unknown>((resolve, reject) => {
    const w = window as unknown as { blockBuilderTicketReply?: Reply }
    const timer = window.setTimeout(() => {
      delete w.blockBuilderTicketReply
      reject(new Error('The app did not answer'))
    }, REPLY_MS)
    const done = (json: unknown) => {
      window.clearTimeout(timer)
      delete w.blockBuilderTicketReply
      resolve(json)
    }
    w.blockBuilderTicketReply = done
    try {
      const r = h.postMessage({})
      // A reply handler answers with a promise; a plain one answers through blockBuilderTicketReply.
      if (r && typeof (r as Promise<unknown>).then === 'function') {
        ;(r as Promise<unknown>).then((v) => {
          if (v !== undefined && v !== null) done(v)
        }, (e: unknown) => {
          window.clearTimeout(timer)
          delete w.blockBuilderTicketReply
          reject(e instanceof Error ? e : new Error(String(e)))
        })
      }
    } catch (e) {
      window.clearTimeout(timer)
      delete w.blockBuilderTicketReply
      reject(e instanceof Error ? e : new Error(String(e)))
    }
  })
  return parseTicket(answer)
}

/** The app's answer, as text or an object, checked. */
export function parseTicket(answer: unknown): { ticket: string; name: string } {
  let v: unknown = answer
  if (typeof v === 'string') {
    try {
      v = JSON.parse(v)
    } catch {
      throw new Error('The app sent something that is not a ticket')
    }
  }
  const o = (v ?? {}) as { ticket?: unknown; name?: unknown; error?: unknown; status?: unknown }
  if (typeof o.ticket === 'string' && /^[0-9a-f]{16,64}$/.test(o.ticket)) {
    return { ticket: o.ticket, name: typeof o.name === 'string' ? o.name : '' }
  }
  const status = typeof o.status === 'number' ? `${o.status} ` : ''
  const why = typeof o.error === 'string' ? o.error : 'no ticket'
  throw new Error(`${status}${why}`.trim())
}
