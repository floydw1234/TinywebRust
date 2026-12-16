import { submitLobbyPresence } from '../api'
import { LOBBY_HEARTBEAT_INTERVAL_SECONDS, LOBBY_ROOM } from './lobby'

/**
 * Shared game-room lobby session (bench). Presence-only here — no
 * WebRTC mesh. Tracks whether this browser has joined so the Calls
 * tab can auto-leave (177) before placing or answering a 1:1 call.
 */

let joined = false
let heartbeatTimer: ReturnType<typeof setInterval> | null = null
const listeners = new Set<() => void>()

function notify(): void {
  for (const fn of listeners) fn()
}

export function isLobbyJoined(): boolean {
  return joined
}

/** Sync React state when join/leave happens from another tab page. */
export function subscribeLobbyJoined(fn: () => void): () => void {
  listeners.add(fn)
  return () => listeners.delete(fn)
}

function stopHeartbeat(): void {
  if (heartbeatTimer !== null) {
    clearInterval(heartbeatTimer)
    heartbeatTimer = null
  }
}

/** Called after a successful join submit; starts the 20 s heartbeat loop. */
export function onLobbyJoined(onHeartbeatError: (msg: string) => void): void {
  joined = true
  notify()
  stopHeartbeat()
  heartbeatTimer = setInterval(() => {
    void submitLobbyPresence('heartbeat', LOBBY_ROOM).catch((e) => {
      onHeartbeatError(e instanceof Error ? e.message : String(e))
    })
  }, LOBBY_HEARTBEAT_INTERVAL_SECONDS * 1000)
}

/** Manual leave from the Game Room tab. */
export async function leaveLobby(): Promise<void> {
  stopHeartbeat()
  try {
    await submitLobbyPresence('leave', LOBBY_ROOM)
  } catch (e) {
    console.error('lobby: leave record failed:', e)
    throw e
  } finally {
    joined = false
    notify()
  }
}

/**
 * Auto-leave for a 1:1 call (DECIDED Dec 10, 2026): submit 177 leave
 * before the Calls tab sends 168 invite/accept. A failed leave is
 * logged and never blocks the call.
 */
export async function leaveLobbyForCall(callLabel: 'outgoing' | 'incoming'): Promise<void> {
  if (!joined) return
  stopHeartbeat()
  try {
    await submitLobbyPresence('leave', LOBBY_ROOM)
    console.info(`lobby: auto-left game-room lobby for ${callLabel} call`)
  } catch (e) {
    console.error(`lobby: auto-leave for ${callLabel} call failed, proceeding with call:`, e)
  } finally {
    joined = false
    notify()
  }
}

/** Vitest-only: clear module state between cases. */
export function _resetLobbySessionForTest(): void {
  stopHeartbeat()
  joined = false
  listeners.clear()
}