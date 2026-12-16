import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('../api', () => ({
  submitLobbyPresence: vi.fn(),
}))

import { submitLobbyPresence } from '../api'
import {
  _resetLobbySessionForTest,
  isLobbyJoined,
  leaveLobbyForCall,
  onLobbyJoined,
} from './lobbySession'

const here = dirname(fileURLToPath(import.meta.url))

function pageSource(name: string): string {
  return readFileSync(join(here, '..', 'pages', name), 'utf8')
}

describe('call-while-in-lobby auto-leave (bench)', () => {
  beforeEach(() => {
    _resetLobbySessionForTest()
    vi.mocked(submitLobbyPresence).mockReset()
    vi.mocked(submitLobbyPresence).mockResolvedValue({ ok: true })
  })

  it('submits 177 leave when joined, then clears joined even if leave fails', async () => {
    onLobbyJoined(() => {})
    expect(isLobbyJoined()).toBe(true)

    vi.mocked(submitLobbyPresence).mockRejectedValueOnce(new Error('network'))
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    await leaveLobbyForCall('outgoing')
    expect(submitLobbyPresence).toHaveBeenCalledWith('leave', 'game-room')
    expect(isLobbyJoined()).toBe(false)
    errSpy.mockRestore()
  })

  it('does nothing when not in the lobby', async () => {
    await leaveLobbyForCall('incoming')
    expect(submitLobbyPresence).not.toHaveBeenCalled()
  })

  it('outgoing call sends 177 leave before 168 invite', () => {
    const src = pageSource('Calls.tsx')
    const leaveAt = src.indexOf("leaveLobbyForCall('outgoing')")
    const inviteAt = src.indexOf("sendSignal('invite'")
    expect(leaveAt).toBeGreaterThanOrEqual(0)
    expect(inviteAt).toBeGreaterThan(leaveAt)
  })

  it('accepting a call sends 177 leave before 168 accept', () => {
    const src = pageSource('Calls.tsx')
    const acceptFn = src.slice(src.indexOf('const acceptCall'))
    const leaveAt = acceptFn.indexOf("leaveLobbyForCall('incoming')")
    const acceptAt = acceptFn.indexOf("sendSignal('accept'")
    expect(leaveAt).toBeGreaterThanOrEqual(0)
    expect(acceptAt).toBeGreaterThan(leaveAt)
  })

  it('decline path does not auto-leave the lobby', () => {
    const src = pageSource('Calls.tsx')
    const declineFn = src.slice(src.indexOf('const declineCall'))
    expect(declineFn).not.toContain('leaveLobbyForCall')
  })
})