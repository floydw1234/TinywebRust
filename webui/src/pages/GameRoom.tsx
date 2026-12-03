import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  getGameChat,
  getGames,
  getHouseholdDevices,
  getLobbyPresence,
  getLobbySignals,
  getUsers,
  submitGameChat,
  submitGameRecord,
  submitLobbyPresence,
  submitLobbySignal,
  type GameChatLine,
  type HouseholdMember,
  type LobbyPresenceEntry,
  type LobbySignalEntry,
  type NodeUser,
} from '../api'
import { shortHex, toHex } from '../utils/hex'
import {
  CONNECT_FOUR_GAME_KIND,
  encodeConnectFourMove,
  foldGames,
  gamesForMember,
  isPlayersTurn,
  legalColumns,
  type ConnectFourState,
} from '../utils/games'
import {
  LOBBY_HEARTBEAT_INTERVAL_SECONDS,
  LOBBY_ROOM,
  lobbyIdentityReady,
  type LobbySignalKind,
} from '../utils/lobby'

interface Props {
  identity: string | null
}

function sameHex(a: string, b: string): boolean {
  return !!a && !!b && a.toLowerCase() === b.toLowerCase()
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

function randomGameIdHex(): string {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return toHex(bytes)
}

/**
 * Game Room tab (W7): the voice lobby (types 177/178,
 * presence + signals — no audio in the bench) and games
 * (types 174/175) with a Connect Four board folded from the
 * record chain and match chat under the board. Every server
 * answer, refusal included, is shown verbatim.
 */
export default function GameRoom({ identity }: Props) {
  const [users, setUsers] = useState<NodeUser[]>([])
  const [household, setHousehold] = useState<HouseholdMember[]>([])
  const [enrolled, setEnrolled] = useState<boolean | null>(null)

  // Lobby
  const [joined, setJoined] = useState(false)
  const [presence, setPresence] = useState<LobbyPresenceEntry[]>([])
  const [presenceErr, setPresenceErr] = useState('')
  const [lobbyStatus, setLobbyStatus] = useState('')
  const [signals, setSignals] = useState<LobbySignalEntry[]>([])
  const [signalsErr, setSignalsErr] = useState('')
  const [signalTarget, setSignalTarget] = useState('')
  const [signalKind, setSignalKind] = useState<LobbySignalKind>('offer')
  const [signalData, setSignalData] = useState('bench-signal')
  const [signalStatus, setSignalStatus] = useState('')
  const heartbeatRef = useRef<number | null>(null)

  // Games
  const [games, setGames] = useState<ConnectFourState[]>([])
  const [gamesErr, setGamesErr] = useState('')
  const [opponent, setOpponent] = useState('')
  const [createStatus, setCreateStatus] = useState('')
  const [selectedGameId, setSelectedGameId] = useState('')
  const [moveStatus, setMoveStatus] = useState('')
  const [chat, setChat] = useState<GameChatLine[]>([])
  const [chatErr, setChatErr] = useState('')
  const [chatDraft, setChatDraft] = useState('')
  const [chatStatus, setChatStatus] = useState('')

  const nameOf = useCallback(
    (pubkeyHex: string): string => {
      const user = users.find((u) => sameHex(u.pubkey, pubkeyHex))
      return user ? user.username : shortHex(pubkeyHex)
    },
    [users],
  )

  const loadPresence = useCallback(async () => {
    try {
      const rows = await getLobbyPresence(LOBBY_ROOM)
      setPresence(rows)
      setPresenceErr('')
    } catch (e) {
      setPresenceErr(errText(e))
    }
  }, [])

  const loadSignals = useCallback(async () => {
    try {
      const rows = await getLobbySignals(0)
      setSignals(rows)
      setSignalsErr('')
    } catch (e) {
      setSignalsErr(errText(e))
    }
  }, [])

  const loadGames = useCallback(async () => {
    try {
      const records = await getGames()
      setGames(identity ? gamesForMember(records, identity) : foldGames(records))
      setGamesErr('')
    } catch (e) {
      setGamesErr(errText(e))
    }
  }, [identity])

  const loadChat = useCallback(async (gameId: string) => {
    if (!gameId) {
      setChat([])
      return
    }
    try {
      setChat(await getGameChat(gameId))
      setChatErr('')
    } catch (e) {
      setChatErr(errText(e))
    }
  }, [])

  useEffect(() => {
    void lobbyIdentityReady().then(setEnrolled)
    getUsers()
      .then(setUsers)
      .catch(() => {
        // names are decoration; short pubkeys still show
      })
    getHouseholdDevices()
      .then(setHousehold)
      .catch(() => {
        // device lookup falls back to presence rows
      })
  }, [])

  useEffect(() => {
    if (!identity) return
    void loadPresence()
    void loadSignals()
    void loadGames()
  }, [identity, loadPresence, loadSignals, loadGames])

  useEffect(() => {
    if (selectedGameId) void loadChat(selectedGameId)
  }, [selectedGameId, loadChat])

  // Poll presence + signals while joined (iPhone poll is 3 s).
  useEffect(() => {
    if (!joined) return
    const id = window.setInterval(() => {
      void loadPresence()
      void loadSignals()
    }, 3000)
    return () => window.clearInterval(id)
  }, [joined, loadPresence, loadSignals])

  useEffect(() => {
    return () => {
      if (heartbeatRef.current !== null) window.clearInterval(heartbeatRef.current)
    }
  }, [])

  const selectedGame = useMemo(
    () => games.find((g) => sameHex(g.gameId, selectedGameId)) || null,
    [games, selectedGameId],
  )

  const opponents = useMemo(
    () => users.filter((u) => !identity || !sameHex(u.pubkey, identity)),
    [users, identity],
  )

  const doJoin = async () => {
    setLobbyStatus('Joining…')
    try {
      const res = await submitLobbyPresence('join', LOBBY_ROOM)
      setLobbyStatus(`Joined: ${JSON.stringify(res)}`)
      setJoined(true)
      if (heartbeatRef.current !== null) window.clearInterval(heartbeatRef.current)
      heartbeatRef.current = window.setInterval(() => {
        void submitLobbyPresence('heartbeat', LOBBY_ROOM).catch((e) => {
          setLobbyStatus(`Heartbeat failed: ${errText(e)}`)
        })
      }, LOBBY_HEARTBEAT_INTERVAL_SECONDS * 1000)
    } catch (e) {
      setLobbyStatus(`Join failed: ${errText(e)}`)
    } finally {
      await loadPresence()
    }
  }

  const doLeave = async () => {
    setLobbyStatus('Leaving…')
    if (heartbeatRef.current !== null) {
      window.clearInterval(heartbeatRef.current)
      heartbeatRef.current = null
    }
    try {
      const res = await submitLobbyPresence('leave', LOBBY_ROOM)
      setLobbyStatus(`Left: ${JSON.stringify(res)}`)
    } catch (e) {
      setLobbyStatus(`Leave failed: ${errText(e)}`)
    } finally {
      setJoined(false)
      await loadPresence()
    }
  }

  const deviceForMember = (memberHex: string): string => {
    const present = presence.find((p) => sameHex(p.member_pubkey, memberHex))
    if (present) return present.device_pubkey
    const member = household.find((m) => sameHex(m.member, memberHex))
    const active = member?.devices.find((d) => d.status === 'active') || member?.devices[0]
    return active?.device_pubkey || ''
  }

  const doSendSignal = async () => {
    const target = signalTarget || presence.find((p) => !sameHex(p.member_pubkey, identity || ''))?.member_pubkey || ''
    if (!target) {
      setSignalStatus('Pick a member to signal first.')
      return
    }
    const toDevice = deviceForMember(target)
    if (!toDevice) {
      setSignalStatus(`No device known for ${shortHex(target)} — they must join the lobby or have an enrolled device.`)
      return
    }
    setSignalStatus('Sending signal…')
    try {
      const res = await submitLobbySignal({
        toMemberHex: target,
        toDeviceHex: toDevice,
        kind: signalKind,
        data: signalData,
        room: LOBBY_ROOM,
      })
      setSignalStatus(`Signal sent: ${JSON.stringify(res)}`)
    } catch (e) {
      setSignalStatus(`Signal failed: ${errText(e)}`)
    } finally {
      await loadSignals()
    }
  }

  const doCreateGame = async () => {
    if (!identity) {
      setCreateStatus('No identity loaded.')
      return
    }
    const foe = opponent || opponents[0]?.pubkey || ''
    if (!foe) {
      setCreateStatus('Pick an opponent first.')
      return
    }
    const gameId = randomGameIdHex()
    setCreateStatus(`Creating game ${gameId}…`)
    try {
      const res = await submitGameRecord({
        gameIdHex: gameId,
        seq: 0,
        kind: 'setout',
        gameKind: CONNECT_FOUR_GAME_KIND,
        playersHex: [identity, foe],
      })
      setCreateStatus(`Created: ${JSON.stringify(res)}`)
      setSelectedGameId(gameId)
    } catch (e) {
      setCreateStatus(`Create failed: ${errText(e)}`)
    } finally {
      await loadGames()
    }
  }

  const doMove = async (column: number) => {
    if (!selectedGame || !identity) return
    setMoveStatus(`Dropping in column ${column + 1}…`)
    try {
      const res = await submitGameRecord({
        gameIdHex: selectedGame.gameId,
        seq: selectedGame.nextSeq,
        kind: 'move',
        payload: encodeConnectFourMove(column),
      })
      setMoveStatus(`Move: ${JSON.stringify(res)}`)
    } catch (e) {
      setMoveStatus(`Move failed: ${errText(e)}`)
    } finally {
      await loadGames()
    }
  }

  const doChat = async () => {
    if (!selectedGame) return
    const text = chatDraft.trim()
    if (!text) {
      setChatStatus('Enter a chat line first.')
      return
    }
    setChatStatus('Posting…')
    try {
      const res = await submitGameChat(selectedGame.gameId, text)
      setChatStatus(`Posted: ${JSON.stringify(res)}`)
      setChatDraft('')
    } catch (e) {
      setChatStatus(`Post failed: ${errText(e)}`)
    } finally {
      await loadChat(selectedGame.gameId)
    }
  }

  if (!identity) {
    return (
      <div className="card">
        <h2>Game Room</h2>
        <p className="status-line status-bad">
          No identity loaded. Generate or import one on the Dashboard tab first.
        </p>
      </div>
    )
  }

  const myTurn = selectedGame ? isPlayersTurn(selectedGame, identity) : false
  const legal = selectedGame ? legalColumns(selectedGame.board) : []

  return (
    <div>
      <div className="card">
        <h2>Voice lobby — presence + signals — no audio in the bench</h2>
        {enrolled === false && (
          <p className="status-line status-bad">
            Posting needs the enrolled member + device keys from the Enroll tab.
          </p>
        )}
        <p className="status-line">
          Room <span className="mono">{LOBBY_ROOM}</span> · presence Type 177, signals Type 178 ·
          heartbeat every {LOBBY_HEARTBEAT_INTERVAL_SECONDS}s while joined · fresh = join/heartbeat
          younger than 60s
        </p>
        <div className="row">
          <button onClick={() => void doJoin()} disabled={joined}>
            {joined ? 'Joined' : 'Join'}
          </button>
          <button className="secondary" onClick={() => void doLeave()} disabled={!joined}>
            Leave
          </button>
          <button
            className="secondary"
            onClick={() => {
              void loadPresence()
              void loadSignals()
            }}
          >
            Refresh
          </button>
          <span className="status-line">{joined ? 'in the lobby' : 'not joined'}</span>
        </div>
        {lobbyStatus && <p className="status-line">{lobbyStatus}</p>}
        <h3>Who&apos;s in ({presence.length})</h3>
        {presenceErr && <p className="status-line status-bad">{presenceErr}</p>}
        {presence.length === 0 && !presenceErr && (
          <p className="status-line">Nobody is in the lobby right now.</p>
        )}
        {presence.map((p) => (
          <div className="msg" key={p.device_pubkey}>
            <div>
              {nameOf(p.member_pubkey)}
              {sameHex(p.member_pubkey, identity) ? ' (you)' : ''} · {p.action}
            </div>
            <div className="meta">
              member <span className="mono">{shortHex(p.member_pubkey)}</span> · device{' '}
              <span className="mono">{shortHex(p.device_pubkey)}</span> · last seen{' '}
              {new Date(p.ts * 1000).toLocaleTimeString()}
            </div>
          </div>
        ))}
        <h3>Send a signal</h3>
        <label className="field">Member</label>
        <select value={signalTarget} onChange={(e) => setSignalTarget(e.target.value)}>
          <option value="">(first other occupant)</option>
          {presence
            .filter((p) => !sameHex(p.member_pubkey, identity))
            .map((p) => (
              <option key={p.device_pubkey} value={p.member_pubkey}>
                {nameOf(p.member_pubkey)} ({shortHex(p.member_pubkey)})
              </option>
            ))}
          {users
            .filter((u) => !sameHex(u.pubkey, identity))
            .map((u) => (
              <option key={u.pubkey} value={u.pubkey}>
                {u.username} ({shortHex(u.pubkey)})
              </option>
            ))}
        </select>
        <label className="field">Kind</label>
        <select value={signalKind} onChange={(e) => setSignalKind(e.target.value as LobbySignalKind)}>
          <option value="offer">offer</option>
          <option value="answer">answer</option>
          <option value="ice">ice</option>
        </select>
        <label className="field">Payload</label>
        <input
          type="text"
          value={signalData}
          onChange={(e) => setSignalData(e.target.value)}
          style={{ width: '100%', boxSizing: 'border-box' }}
        />
        <div className="row" style={{ marginTop: 8 }}>
          <button onClick={() => void doSendSignal()}>Send signal</button>
        </div>
        {signalStatus && <p className="status-line">{signalStatus}</p>}
        <h3>Received signals ({signals.length})</h3>
        {signalsErr && <p className="status-line status-bad">{signalsErr}</p>}
        {signals.length === 0 && !signalsErr && <p className="status-line">No signals yet.</p>}
        {signals.map((s, i) => (
          <div className="msg" key={`${s.from_device_pubkey}-${s.ts}-${i}`}>
            <div>
              {s.kind}: {s.data}
            </div>
            <div className="meta">
              from {nameOf(s.from_member_pubkey)} · {new Date(s.ts * 1000).toLocaleTimeString()} ·
              room {s.room}
            </div>
          </div>
        ))}
      </div>

      <div className="card">
        <h2>Games — Connect Four (types 174/175)</h2>
        <label className="field">Opponent</label>
        <select value={opponent} onChange={(e) => setOpponent(e.target.value)}>
          <option value="">(first other member)</option>
          {opponents.map((u) => (
            <option key={u.pubkey} value={u.pubkey}>
              {u.username} ({shortHex(u.pubkey)})
            </option>
          ))}
        </select>
        <div className="row" style={{ marginTop: 8 }}>
          <button onClick={() => void doCreateGame()}>Create Connect Four game</button>
          <button className="secondary" onClick={() => void loadGames()}>
            Refresh games
          </button>
        </div>
        {createStatus && <p className="status-line">{createStatus}</p>}
        <h3>Your games ({games.length})</h3>
        {gamesErr && <p className="status-line status-bad">{gamesErr}</p>}
        {games.length === 0 && !gamesErr && <p className="status-line">No games yet.</p>}
        {games.map((g) => (
          <div
            className={`list-item${sameHex(g.gameId, selectedGameId) ? ' selected' : ''}`}
            key={g.gameId}
            onClick={() => setSelectedGameId(g.gameId)}
          >
            <div>
              <span className="mono">{shortHex(g.gameId)}</span> · {g.gameKind || 'game'} ·{' '}
              {g.status} · {g.moveCount} move{g.moveCount === 1 ? '' : 's'}
            </div>
            <div className="meta" style={{ color: '#71717a', fontSize: 12 }}>
              {g.players.map((p) => nameOf(p)).join(' vs ')}
              {g.winnerPlayer ? ` · winner ${nameOf(g.winnerPlayer)}` : ''}
              {g.nextPlayer && g.status === 'playing' ? ` · next ${nameOf(g.nextPlayer)}` : ''}
            </div>
          </div>
        ))}

        {selectedGame && (
          <div>
            <h3>
              Board — {selectedGame.gameKind} · {selectedGame.status}
              {selectedGame.winnerPlayer
                ? ` · winner ${nameOf(selectedGame.winnerPlayer)}`
                : selectedGame.nextPlayer
                  ? ` · next ${nameOf(selectedGame.nextPlayer)}${myTurn ? ' (you)' : ''}`
                  : ''}
            </h3>
            <p className="status-line">
              ● seat 0 {nameOf(selectedGame.players[0] || '')} · ● seat 1{' '}
              {nameOf(selectedGame.players[1] || '')}
              {myTurn ? ' · your turn — click a column' : ''}
            </p>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(7, 40px)', gap: 4 }}>
              {Array.from({ length: 7 }, (_, col) => (
                <button
                  key={`drop-${col}`}
                  className="secondary"
                  disabled={!myTurn || selectedGame.status !== 'playing' || !legal.includes(col)}
                  onClick={() => void doMove(col)}
                >
                  ↓
                </button>
              ))}
              {Array.from({ length: 6 }, (_, displayRow) => {
                const row = 5 - displayRow
                return Array.from({ length: 7 }, (_, col) => {
                  const piece = selectedGame.board[row * 7 + col]
                  return (
                    <div
                      key={`${row}-${col}`}
                      style={{
                        width: 40,
                        height: 40,
                        borderRadius: '50%',
                        border: '1px solid #a1a1aa',
                        background: piece === 1 ? '#dc2626' : piece === 2 ? '#f59e0b' : '#fff',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        fontSize: 12,
                      }}
                    >
                      {piece === 0 ? '' : piece - 1}
                    </div>
                  )
                })
              })}
            </div>
            {moveStatus && <p className="status-line">{moveStatus}</p>}

            <h3>Game chat</h3>
            {chatErr && <p className="status-line status-bad">{chatErr}</p>}
            {chat.length === 0 && !chatErr && <p className="status-line">No chat yet.</p>}
            {chat.map((line) => (
              <div className="msg" key={line.chat_id}>
                <div>{line.text}</div>
                <div className="meta">
                  by {nameOf(line.member_pubkey)} ·{' '}
                  {new Date(line.created_at * 1000).toLocaleString()}
                </div>
              </div>
            ))}
            <label className="field">Say something</label>
            <input
              type="text"
              value={chatDraft}
              onChange={(e) => setChatDraft(e.target.value)}
              style={{ width: '100%', boxSizing: 'border-box' }}
              placeholder="bench chat…"
            />
            <div className="row" style={{ marginTop: 8 }}>
              <button onClick={() => void doChat()}>Send chat</button>
              <button className="secondary" onClick={() => void loadChat(selectedGame.gameId)}>
                Refresh chat
              </button>
            </div>
            {chatStatus && <p className="status-line">{chatStatus}</p>}
          </div>
        )}
      </div>
    </div>
  )
}
