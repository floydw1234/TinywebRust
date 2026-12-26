import type { BrowserKey } from './webSignin'

/**
 * This tab, signed in with the member's phone (utils/webSignin.ts): the
 * browser's own key and who the phone let it in as. While one is set,
 * every request the pages make is signed with that key under X-Web-Pass
 * (requestAuth.signRequest) and every record they make is signed with it
 * (utils/signer.ts). The box decides what it may do from the pass alone.
 *
 * Held only in memory: the key itself stays in the browser's key store,
 * where page code cannot read its private half.
 */
export interface WebSession {
  key: BrowserKey
  memberPubkeyHex: string
  username: string
  /** The pass's scope: 'household' or 'living-room-uploads'. */
  scope: string
  expiresAt: number
}

let current: WebSession | null = null

export function setWebSession(session: WebSession | null): void {
  current = session
}

export function getWebSession(): WebSession | null {
  return current
}
