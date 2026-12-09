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
  YAHTZEE_CATEGORY_NAMES,
  YAHTZEE_GAME_KIND,
  encodeConnectFourMove,
  encodeYahtzeeRoll,
  encodeYahtzeeScore,
  foldGames,
  foldYahtzeeGames,
  gamesForMember,
  isPlayersTurn,
  isYahtzeePlayersTurn,
  legalColumns,
  scoreCategory,
  violatesJokerRule,
  yahtzeeGamesForMember,
  type ConnectFourState,
  type YahtzeeState,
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
  const [yahtzeeGames, setYahtzeeGames] = useState<YahtzeeState[]>([])
  const [gameKindChoice, setGameKindChoice] = useState<string>(CONNECT_FOUR_GAME_KIND)
  const [yahtzeeOpponents, setYahtzeeOpponents] = useState<string[]>([])
  const [holds, setHolds] = useState<boolean[]>([false, false, false, false, false])
  const [holdsTurnKey, setHoldsTurnKey] = useState('')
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
      const cf = identity ? gamesForMember(records, identity) : foldGames(records)
      setGames(cf.filter((g) => g.gameKind !== YAHTZEE_GAME_KIND))
      setYahtzeeGames(identity ? yahtzeeGamesForMember(records, identity) : foldYahtzeeGames(records))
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

  const selectedYahtzee = useMemo(
    () => yahtzeeGames.find((g) => sameHex(g.gameId, selectedGameId)) || null,
    [yahtzeeGames, selectedGameId],
  )

  // Holds are a per-turn local choice; cleared below when the turn changes.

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
    const isYahtzee = gameKindChoice === YAHTZEE_GAME_KIND
    const playersHex = isYahtzee
      ? [identity, ...yahtzeeOpponents.filter((p) => !sameHex(p, identity))]
      : [identity, opponent || opponents[0]?.pubkey || '']
    if (!isYahtzee && !playersHex[1]) {
      setCreateStatus('Pick an opponent first.')
      return
    }
    if (isYahtzee && (playersHex.length < 2 || playersHex.length > 6)) {
      setCreateStatus('Yahtzee seats 2–6 players: tick 1–5 other members.')
      return
    }
    const gameId = randomGameIdHex()
    setCreateStatus(`Creating game ${gameId}…`)
    try {
      const res = await submitGameRecord({
        gameIdHex: gameId,
        seq: 0,
        kind: 'setout',
        gameKind: isYahtzee ? YAHTZEE_GAME_KIND : CONNECT_FOUR_GAME_KIND,
        playersHex,
      })
      setCreateStatus(`Created: ${JSON.stringify(res)}`)
      setSelectedGameId(gameId)
    } catch (e) {
      setCreateStatus(`Create failed: ${errText(e)}`)
    } finally {
      await loadGames()
    }
  }

  const doYahtzeeRoll = async () => {
    if (!selectedYahtzee || !identity) return
    const firstRoll = selectedYahtzee.rollsUsed === 0 || selectedYahtzee.currentDice === null
    let holdMask = 0
    const dice = Array.from({ length: 5 }, (_, i) => {
      if (!firstRoll && holds[i] && selectedYahtzee.currentDice) {
        holdMask |= 1 << i
        return selectedYahtzee.currentDice[i]
      }
      return 1 + Math.floor(Math.random() * 6)
    })
    setMoveStatus(firstRoll ? 'Rolling…' : 'Re-rolling…')
    try {
      const res = await submitGameRecord({
        gameIdHex: selectedYahtzee.gameId,
        seq: selectedYahtzee.nextSeq,
        kind: 'move',
        payload: encodeYahtzeeRoll(dice, firstRoll ? 0 : holdMask),
      })
      setMoveStatus(`Roll: ${JSON.stringify(res)}`)
    } catch (e) {
      setMoveStatus(`Roll failed: ${errText(e)}`)
    } finally {
      await loadGames()
    }
  }

  const doYahtzeeScore = async (category: number) => {
    if (!selectedYahtzee || !identity) return
    setMoveStatus(`Scoring ${YAHTZEE_CATEGORY_NAMES[category]}…`)
    try {
      const res = await submitGameRecord({
        gameIdHex: selectedYahtzee.gameId,
        seq: selectedYahtzee.nextSeq,
        kind: 'move',
        payload: encodeYahtzeeScore(category),
      })
      setMoveStatus(`Score: ${JSON.stringify(res)}`)
      setHolds([false, false, false, false, false])
    } catch (e) {
      setMoveStatus(`Score failed: ${errText(e)}`)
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
    const chatGameId = selectedGame?.gameId || selectedYahtzee?.gameId || ''
    if (!chatGameId) return
    const text = chatDraft.trim()
    if (!text) {
      setChatStatus('Enter a chat line first.')
      return
    }
    setChatStatus('Posting…')
    try {
      const res = await submitGameChat(chatGameId, text)
      setChatStatus(`Posted: ${JSON.stringify(res)}`)
      setChatDraft('')
    } catch (e) {
      setChatStatus(`Post failed: ${errText(e)}`)
    } finally {
      await loadChat(chatGameId)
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
  const yahtzeeTurnKey = selectedYahtzee
    ? `${selectedYahtzee.gameId}:${selectedYahtzee.scoresCompleted}:${selectedYahtzee.currentSeat}`
    : ''
  if (yahtzeeTurnKey !== holdsTurnKey) {
    // New Yahtzee turn (or a different game): holds from the last turn lapse.
    setHoldsTurnKey(yahtzeeTurnKey)
    setHolds([false, false, false, false, false])
  }
  const myYahtzeeTurn = selectedYahtzee ? isYahtzeePlayersTurn(selectedYahtzee, identity) : false
  const diceFaces = ['⚀', '⚁', '⚂', '⚃', '⚄', '⚅']
  const chatGameId = selectedGame?.gameId || selectedYahtzee?.gameId || ''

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
        <h2>Games — Connect Four + Yahtzee (types 174/175)</h2>
        <label className="field">Game</label>
        <select value={gameKindChoice} onChange={(e) => setGameKindChoice(e.target.value)}>
          <option value={CONNECT_FOUR_GAME_KIND}>Connect Four (2 players)</option>
          <option value={YAHTZEE_GAME_KIND}>Yahtzee (2–6 players)</option>
        </select>
        {gameKindChoice === YAHTZEE_GAME_KIND ? (
          <div>
            <label className="field">Seat other members (you are seat 0; tick 1–5)</label>
            {opponents.length === 0 && <p className="status-line">No other members known yet.</p>}
            {opponents.map((u) => (
              <label key={u.pubkey} className="row" style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                <input
                  type="checkbox"
                  checked={yahtzeeOpponents.includes(u.pubkey)}
                  onChange={(e) =>
                    setYahtzeeOpponents((prev) =>
                      e.target.checked ? [...prev, u.pubkey] : prev.filter((p) => p !== u.pubkey),
                    )
                  }
                />
                {u.username} ({shortHex(u.pubkey)})
              </label>
            ))}
          </div>
        ) : (
          <div>
            <label className="field">Opponent</label>
            <select value={opponent} onChange={(e) => setOpponent(e.target.value)}>
              <option value="">(first other member)</option>
              {opponents.map((u) => (
                <option key={u.pubkey} value={u.pubkey}>
                  {u.username} ({shortHex(u.pubkey)})
                </option>
              ))}
            </select>
          </div>
        )}
        <div className="row" style={{ marginTop: 8 }}>
          <button onClick={() => void doCreateGame()}>
            Create {gameKindChoice === YAHTZEE_GAME_KIND ? 'Yahtzee' : 'Connect Four'} game
          </button>
          <button className="secondary" onClick={() => void loadGames()}>
            Refresh games
          </button>
        </div>
        {createStatus && <p className="status-line">{createStatus}</p>}
        <h3>Your games ({games.length + yahtzeeGames.length})</h3>
        {gamesErr && <p className="status-line status-bad">{gamesErr}</p>}
        {games.length + yahtzeeGames.length === 0 && !gamesErr && (
          <p className="status-line">No games yet.</p>
        )}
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
        {yahtzeeGames.map((g) => (
          <div
            className={`list-item${sameHex(g.gameId, selectedGameId) ? ' selected' : ''}`}
            key={g.gameId}
            onClick={() => setSelectedGameId(g.gameId)}
          >
            <div>
              <span className="mono">{shortHex(g.gameId)}</span> · yahtzee · {g.status} ·{' '}
              {g.scoresCompleted}/13 rounds scored
            </div>
            <div className="meta" style={{ color: '#71717a', fontSize: 12 }}>
              {g.players.map((p) => nameOf(p)).join(' vs ')}
              {g.winnerPlayers.length > 0
                ? ` · winner ${g.winnerPlayers.map((p) => nameOf(p)).join(', ')}`
                : ''}
              {g.currentPlayer && g.status === 'playing' ? ` · next ${nameOf(g.currentPlayer)}` : ''}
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
          </div>
        )}

        {selectedYahtzee && (
          <div>
            <h3>
              Yahtzee — {selectedYahtzee.status}
              {selectedYahtzee.currentPlayer
                ? ` · turn: ${nameOf(selectedYahtzee.currentPlayer)}${myYahtzeeTurn ? ' (you)' : ''}`
                : ''}
              {selectedYahtzee.status === 'finished' && selectedYahtzee.winnerPlayers.length > 0
                ? ` · winner: ${selectedYahtzee.winnerPlayers.map((p) => nameOf(p)).join(', ')}`
                : ''}
            </h3>
            <p className="status-line">
              Round {Math.min(13, Math.floor(selectedYahtzee.scoresCompleted / Math.max(1, selectedYahtzee.players.length)) + 1)}/13
              · rolls used {selectedYahtzee.rollsUsed}/3 · rolls remaining{' '}
              {3 - selectedYahtzee.rollsUsed}
              {myYahtzeeTurn ? ' · your turn — roll, tap dice to hold, then tap a score cell' : ''}
            </p>
            <div className="row" style={{ gap: 6, alignItems: 'center' }}>
              {(selectedYahtzee.currentDice ?? [0, 0, 0, 0, 0]).map((d, i) => (
                <button
                  key={i}
                  className={holds[i] ? '' : 'secondary'}
                  disabled={
                    !myYahtzeeTurn ||
                    selectedYahtzee.rollsUsed === 0 ||
                    selectedYahtzee.rollsUsed >= 3 ||
                    d === 0
                  }
                  onClick={() =>
                    setHolds((prev) => prev.map((h, j) => (j === i ? !h : h)))
                  }
                  style={{ fontSize: 28, width: 48, height: 48, lineHeight: 1 }}
                  title={d === 0 ? 'not rolled yet' : holds[i] ? `holding ${d}` : `tap to hold ${d}`}
                >
                  {d === 0 ? '·' : diceFaces[d - 1]}
                </button>
              ))}
              <button
                onClick={() => void doYahtzeeRoll()}
                disabled={!myYahtzeeTurn || selectedYahtzee.status !== 'playing' || selectedYahtzee.rollsUsed >= 3}
              >
                Roll ({3 - selectedYahtzee.rollsUsed} left)
              </button>
            </div>
            <p className="status-line">
              Held: {holds.map((h, i) => (h ? (selectedYahtzee.currentDice?.[i] ?? '·') : '–')).join(' ')}
              {' '}· held dice stay, the rest re-roll
            </p>
            <table style={{ borderCollapse: 'collapse', fontSize: 13 }}>
              <thead>
                <tr>
                  <th style={{ textAlign: 'left', padding: '2px 6px' }}>Category</th>
                  {selectedYahtzee.players.map((p, seat) => (
                    <th key={p} style={{ padding: '2px 6px' }}>
                      {nameOf(p)}{sameHex(p, identity) ? ' (you)' : ''} · seat {seat}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {YAHTZEE_CATEGORY_NAMES.map((name, cat) => (
                  <tr key={name}>
                    <td style={{ padding: '2px 6px' }}>{name}</td>
                    {selectedYahtzee.players.map((p, seat) => {
                      const card = selectedYahtzee.scorecards[seat]
                      const scored = card[cat]
                      const isMine = sameHex(p, identity)
                      const open = scored === null
                      const blocked =
                        !selectedYahtzee.currentDice ||
                        violatesJokerRule(selectedYahtzee.currentDice, cat, card)
                      const preview =
                        isMine && myYahtzeeTurn && open && selectedYahtzee.currentDice && !blocked
                          ? scoreCategory(selectedYahtzee.currentDice, cat, card)
                          : null
                      return (
                        <td key={p} style={{ padding: '2px 6px', textAlign: 'center' }}>
                          {scored !== null ? (
                            scored
                          ) : preview !== null ? (
                            <button className="secondary" onClick={() => void doYahtzeeScore(cat)}>
                              {preview}
                            </button>
                          ) : (
                            <span style={{ color: '#71717a' }}>{open && blocked && isMine && myYahtzeeTurn && selectedYahtzee.currentDice ? 'joker ✕' : '—'}</span>
                          )}
                        </td>
                      )
                    })}
                  </tr>
                ))}
                {(
                  [
                    ['Upper subtotal', (t: YahtzeeState['totals'][number]) => t.upper],
                    ['Upper bonus (+35 at 63)', (t: YahtzeeState['totals'][number]) => t.upperBonus],
                    ['Lower subtotal', (t: YahtzeeState['totals'][number]) => t.lower],
                    ['Yahtzee bonus chips', (t: YahtzeeState['totals'][number]) => `${t.bonusChips} × 100`],
                    ['Grand total', (t: YahtzeeState['totals'][number]) => t.grand],
                  ] as const
                ).map(([label, get]) => (
                  <tr key={label} style={{ fontWeight: label === 'Grand total' ? 700 : 400 }}>
                    <td style={{ padding: '2px 6px' }}>{label}</td>
                    {selectedYahtzee.totals.map((t, seat) => (
                      <td key={seat} style={{ padding: '2px 6px', textAlign: 'center' }}>
                        {get(t)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
            {selectedYahtzee.status === 'finished' && (
              <p className="status-line">
                Final standings:{' '}
                {selectedYahtzee.players
                  .map((p, seat) => ({ p, seat, grand: selectedYahtzee.totals[seat].grand }))
                  .sort((a, b) => b.grand - a.grand)
                  .map(({ p, seat, grand }) => `${nameOf(p)} (seat ${seat}) ${grand}`)
                  .join(' · ')}
                {selectedYahtzee.winnerSeats.length > 1 ? ' · tied win' : ''}
              </p>
            )}
            {selectedYahtzee.invalidReasons.length > 0 && (
              <p className="status-line status-bad">
                Rejected actions: {selectedYahtzee.invalidReasons.join('; ')}
              </p>
            )}
            {moveStatus && <p className="status-line">{moveStatus}</p>}
          </div>
        )}

        {chatGameId && (
          <div>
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
              <button className="secondary" onClick={() => void loadChat(chatGameId)}>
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
