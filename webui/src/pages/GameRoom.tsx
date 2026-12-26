import { useCallback, useEffect, useMemo, useState } from 'react'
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
import { Avatar, Bones, Btn, Empty, ErrLine, IconBtn, Pick, RoomHead, Sheet, Talk, Who, names, type Person } from '../ui'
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
import {
  isLobbyJoined,
  leaveLobby,
  onLobbyJoined,
  subscribeLobbyJoined,
} from '../utils/lobbySession'

interface Props {
  identity: string | null
  /** Show what only a developer wants: game ids, the box's raw answers. */
  dev?: boolean
  /**
   * Whether to show the voice lobby. A tab signed in with a phone has no
   * device for calls, and the box refuses it the lobby, so it shows the
   * games alone.
   */
  voice?: boolean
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
export default function GameRoom({ identity, voice = true, dev = false }: Props) {
  const [users, setUsers] = useState<NodeUser[]>([])
  const [household, setHousehold] = useState<HouseholdMember[]>([])
  const [enrolled, setEnrolled] = useState<boolean | null>(null)

  // Lobby (shared with Calls tab for call-while-in-lobby auto-leave)
  const [joined, setJoined] = useState(() => isLobbyJoined())
  useEffect(() => subscribeLobbyJoined(() => setJoined(isLobbyJoined())), [])
  const [presence, setPresence] = useState<LobbyPresenceEntry[]>([])
  const [presenceErr, setPresenceErr] = useState('')
  const [lobbyStatus, setLobbyStatus] = useState('')
  const [signals, setSignals] = useState<LobbySignalEntry[]>([])
  const [signalsErr, setSignalsErr] = useState('')
  const [signalTarget, setSignalTarget] = useState('')
  const [signalKind, setSignalKind] = useState<LobbySignalKind>('offer')
  const [signalData, setSignalData] = useState('bench-signal')
  const [signalStatus, setSignalStatus] = useState('')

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
  const [composing, setComposing] = useState(false)
  const [gamesLoaded, setGamesLoaded] = useState(false)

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
    } finally {
      setGamesLoaded(true)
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
    getUsers()
      .then(setUsers)
      .catch(() => {
        // names are decoration; short pubkeys still show
      })
    if (!voice) return
    void lobbyIdentityReady().then(setEnrolled)
    getHouseholdDevices()
      .then(setHousehold)
      .catch(() => {
        // device lookup falls back to presence rows
      })
  }, [voice])

  useEffect(() => {
    if (!identity) return
    if (voice) {
      void loadPresence()
      void loadSignals()
    }
    void loadGames()
  }, [identity, voice, loadPresence, loadSignals, loadGames])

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
      onLobbyJoined((msg) => setLobbyStatus(`Heartbeat failed: ${msg}`))
    } catch (e) {
      setLobbyStatus(`Join failed: ${errText(e)}`)
    } finally {
      await loadPresence()
    }
  }

  const doLeave = async () => {
    setLobbyStatus('Leaving…')
    try {
      await leaveLobby()
      setLobbyStatus('Left')
    } catch (e) {
      setLobbyStatus(`Leave failed: ${errText(e)}`)
    } finally {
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
      setCreateStatus(dev ? `Created: ${JSON.stringify(res)}` : '')
      setSelectedGameId(gameId)
      setComposing(false)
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

  const sayInGame = async (gameId: string, text: string): Promise<boolean> => {
    setChatErr('')
    try {
      await submitGameChat(gameId, text)
      await loadChat(gameId)
      return true
    } catch (e) {
      setChatErr(`Your message didn’t go through: ${errText(e)}`)
      return false
    }
  }

  if (!identity) {
    return (
      <section className="card">
        <h2>Game Room</h2>
        <p className="bad">No identity loaded. Generate or import one on the Dashboard tab first.</p>
      </section>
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
  const chatGameId = selectedGame?.gameId || selectedYahtzee?.gameId || ''

  const person = (pubkeyHex: string): Person => ({ pubkey: pubkeyHex, name: nameOf(pubkeyHex) })
  const label = (pubkeyHex: string) => (sameHex(pubkeyHex, identity) ? 'You' : nameOf(pubkeyHex))
  const others = (players: string[]) => names(players.filter((p) => !sameHex(p, identity)).map(nameOf))
  /** A move's result, for people: only a failure is worth a line. */
  const said = (status: string) => (dev ? status : status.includes(' failed: ') ? `That didn’t go through: ${status.split(' failed: ')[1]}` : '')

  const c4Line = (g: ConnectFourState) =>
    g.status === 'won' && g.winnerPlayer
      ? sameHex(g.winnerPlayer, identity)
        ? 'You won'
        : `${nameOf(g.winnerPlayer)} won`
      : g.status === 'draw'
        ? 'A draw'
        : g.status === 'resigned'
          ? `${g.resignedBy ? label(g.resignedBy) : 'Someone'} resigned`
          : g.status === 'playing' && g.nextPlayer
            ? sameHex(g.nextPlayer, identity)
              ? 'Your turn'
              : `${nameOf(g.nextPlayer)}’s turn`
            : 'Over'
  const yzLine = (g: YahtzeeState) =>
    g.status === 'finished'
      ? g.winnerPlayers.length > 1
        ? `${names(g.winnerPlayers.map(label))} tied`
        : g.winnerPlayers[0]
          ? `${label(g.winnerPlayers[0])} won`
          : 'Over'
      : g.status === 'resigned'
        ? `${g.resignedBy ? label(g.resignedBy) : 'Someone'} resigned`
        : g.currentPlayer
          ? sameHex(g.currentPlayer, identity)
            ? 'Your turn'
            : `${nameOf(g.currentPlayer)}’s turn`
          : 'Waiting'
  const openGame = (id: string) => {
    setSelectedGameId(id)
    setMoveStatus('')
    setChatErr('')
  }
  const back = () => {
    setSelectedGameId('')
    setMoveStatus('')
  }

  const lobbyCard = (
    <>
      {voice && (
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
      )}
    </>
  )

  const sheet = composing && (
    <Sheet title="New game" onClose={() => setComposing(false)}>
      <form
        className="form"
        onSubmit={(ev) => {
          ev.preventDefault()
          void doCreateGame()
        }}
      >
        <Pick
          label="Game"
          value={gameKindChoice}
          on={(v) => {
            setGameKindChoice(v)
            setCreateStatus('')
          }}
          opts={[
            [CONNECT_FOUR_GAME_KIND, 'Connect Four, 2 players'],
            [YAHTZEE_GAME_KIND, 'Yahtzee, 2 to 6 players'],
          ]}
        />
        {gameKindChoice === YAHTZEE_GAME_KIND ? (
          <Who
            label="Who else is playing?"
            people={opponents.map((u) => ({ pubkey: u.pubkey, name: u.username }))}
            value={yahtzeeOpponents}
            on={(pk) =>
              setYahtzeeOpponents((prev) => (prev.includes(pk) ? prev.filter((p) => p !== pk) : prev.length >= 5 ? prev : [...prev, pk]))
            }
          />
        ) : (
          <Who
            label="Who are you playing?"
            people={opponents.map((u) => ({ pubkey: u.pubkey, name: u.username }))}
            value={opponent ? [opponent] : []}
            on={setOpponent}
          />
        )}
        {createStatus && <p className={createStatus.startsWith('Created') ? 'devline' : 'bad'}>{createStatus}</p>}
        <div className="end">
          <Btn onClick={() => setComposing(false)}>Cancel</Btn>
          <Btn
            kind="pri"
            type="submit"
            disabled={gameKindChoice === YAHTZEE_GAME_KIND ? yahtzeeOpponents.length === 0 : !opponent}
          >
            Start game
          </Btn>
        </div>
      </form>
    </Sheet>
  )

  const players = (seats: string[], on: number | null, score?: (seat: number) => number, discs = false) => (
    <section className="card">
      <h2>Players</h2>
      <ul className="seats">
        {seats.map((p, seat) => (
          <li key={p} className={seat === on ? 'on' : ''}>
            <Avatar who={person(p)} />
            <b>{label(p)}</b>
            {discs ? <i className={`disc d${seat + 1}`} aria-label={seat === 0 ? 'red' : 'yellow'} /> : <span>{score ? score(seat) : ''}</span>}
          </li>
        ))}
      </ul>
    </section>
  )

  const chatCard = chatGameId && (
    <section className="card">
      <h2>Game chat</h2>
      <Talk
        key={chatGameId}
        id={`game-${chatGameId.slice(0, 8)}`}
        hint="Message"
        none="Nothing yet. Say good game."
        error={chatErr}
        lines={chat.map((line) => ({
          key: line.chat_id,
          who: person(line.member_pubkey),
          mine: sameHex(line.member_pubkey, identity),
          at: line.created_at,
          text: line.text,
        }))}
        onSay={(t) => sayInGame(chatGameId, t)}
      />
    </section>
  )

  const devLine = (id: string, extra: string) =>
    dev && (
      <p className="devline">
        game {shortHex(id)} · {extra}
      </p>
    )

  if (selectedGame) {
    const g = selectedGame
    const live = myTurn && g.status === 'playing'
    return (
      <>
        <header className="head">
          <IconBtn icon="back" label="Back to the Game Room" onClick={back} />
          <h1>Connect Four</h1>
          <p className={live ? 'badge' : 'state'} role="status">
            {c4Line(g)}
          </p>
        </header>
        <div className="match">
          <section className="card play">
            <Board4 board={g.board} turnSeat={g.nextSeat ?? 0} live={live} legal={legal} winnerSeat={g.winnerSeat} seatName={(seat) => label(g.players[seat] || '')} onDrop={(c) => void doMove(c)} />
            <p className="hintline">
              {g.status !== 'playing' ? (
                <Btn kind="pri" onClick={() => setComposing(true)}>
                  New game
                </Btn>
              ) : live ? (
                'Pick a column to drop your disc.'
              ) : (
                `Waiting for ${g.nextPlayer ? nameOf(g.nextPlayer) : 'the other player'}.`
              )}
            </p>
            {said(moveStatus) && <p className={dev ? 'devline' : 'bad'}>{said(moveStatus)}</p>}
            {devLine(g.gameId, `${g.status} · ${g.moveCount} moves`)}
          </section>
          <aside className="stack">
            {players(g.players, g.status === 'playing' ? g.nextSeat : null, undefined, true)}
            {chatCard}
          </aside>
        </div>
        {sheet}
      </>
    )
  }

  if (selectedYahtzee) {
    const g = selectedYahtzee
    const mySeat = g.players.findIndex((p) => sameHex(p, identity))
    const myCard = mySeat >= 0 ? g.scorecards[mySeat] : null
    const live = myYahtzeeTurn && g.status === 'playing'
    const dice = g.currentDice
    const canHold = live && g.rollsUsed > 0 && g.rollsUsed < 3 && !!dice
    const options = live && dice && myCard
      ? YAHTZEE_CATEGORY_NAMES.map((_, cat) => (myCard[cat] === null && !violatesJokerRule(dice, cat, myCard) ? scoreCategory(dice, cat, myCard) : null))
      : []
    const best = Math.max(0, ...options.map((o) => o ?? 0))
    return (
      <>
        <header className="head">
          <IconBtn icon="back" label="Back to the Game Room" onClick={back} />
          <h1>Yahtzee</h1>
          <p className={live ? 'badge' : 'state'} role="status">
            {yzLine(g)}
          </p>
        </header>
        <div className="match">
          <section className="card play">
            <div className="cup">
              {(dice ?? [0, 0, 0, 0, 0]).map((d, i) => (
                <Die
                  key={i}
                  value={g.rollsUsed > 0 ? d : 0}
                  held={g.rollsUsed > 0 && holds[i]}
                  disabled={!canHold || d === 0}
                  onClick={() => setHolds((prev) => prev.map((h, j) => (j === i ? !h : h)))}
                />
              ))}
            </div>
            <div className="rollrow">
              {g.status !== 'playing' ? (
                <p>
                  {g.status === 'finished'
                    ? `${yzLine(g)} with ${Math.max(...g.totals.map((t) => t.grand))}.`
                    : yzLine(g)}
                </p>
              ) : live ? (
                <>
                  <Btn kind="pri" disabled={g.rollsUsed >= 3} onClick={() => void doYahtzeeRoll()}>
                    {g.rollsUsed === 0 ? 'Roll the dice' : g.rollsUsed < 3 ? 'Roll the rest' : 'No rolls left'}
                  </Btn>
                  <p>
                    {g.rollsUsed === 0
                      ? 'Three rolls this turn.'
                      : g.rollsUsed < 3
                        ? `${3 - g.rollsUsed} roll${g.rollsUsed === 2 ? '' : 's'} left. Pick a die to keep it.`
                        : 'Pick a row to score.'}
                  </p>
                </>
              ) : (
                <p>{g.currentPlayer ? `${nameOf(g.currentPlayer)} is rolling.` : ''}</p>
              )}
            </div>
            <table className="card13">
              <thead>
                <tr>
                  <th scope="col">Score</th>
                  {g.players.map((p) => (
                    <th scope="col" key={p}>
                      <Avatar who={person(p)} />
                      <span>{label(p)}</span>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {YAHTZEE_CATEGORY_NAMES.map((name, cat) => (
                  <tr key={name} className={cat === 6 ? 'half' : ''}>
                    <th scope="row">
                      {name}
                      <small>{HOW[cat]}</small>
                    </th>
                    {g.players.map((p, seat) => {
                      const scored = g.scorecards[seat][cat]
                      const option = seat === mySeat ? options[cat] : null
                      return (
                        <td key={p}>
                          {scored !== null ? (
                            scored
                          ) : option !== null && option !== undefined ? (
                            <button
                              type="button"
                              className={option === best && best > 0 ? 'best' : option ? '' : 'zero'}
                              aria-label={`Score ${option} in ${name}`}
                              onClick={() => void doYahtzeeScore(cat)}
                            >
                              {option}
                            </button>
                          ) : (
                            <span className="blank" title={seat === mySeat && live && dice ? 'Not allowed with this Yahtzee' : undefined} />
                          )}
                        </td>
                      )
                    })}
                  </tr>
                ))}
                <tr className="sum">
                  <th scope="row">
                    Top bonus<small>35 when the top six reach 63</small>
                  </th>
                  {g.totals.map((t, seat) => (
                    <td key={seat}>{t.upperBonus ? t.upperBonus : <small>{t.upper} of 63</small>}</td>
                  ))}
                </tr>
                {g.totals.some((t) => t.bonusChips > 0) && (
                  <tr className="sum">
                    <th scope="row">
                      Yahtzee bonus<small>100 for each extra Yahtzee</small>
                    </th>
                    {g.totals.map((t, seat) => (
                      <td key={seat}>{t.bonusPoints}</td>
                    ))}
                  </tr>
                )}
                <tr className="sum tot">
                  <th scope="row">Total</th>
                  {g.totals.map((t, seat) => (
                    <td key={seat}>{t.grand}</td>
                  ))}
                </tr>
              </tbody>
            </table>
            {said(moveStatus) && <p className={dev ? 'devline' : 'bad'}>{said(moveStatus)}</p>}
            {dev && g.invalidReasons.length > 0 && <p className="bad">Rejected actions: {g.invalidReasons.join('; ')}</p>}
            {devLine(g.gameId, `${g.status} · ${g.scoresCompleted}/${13 * g.players.length} scored · rolls ${g.rollsUsed}/3`)}
          </section>
          <aside className="stack">
            {players(g.players, g.status === 'playing' ? g.currentSeat : null, (seat) => g.totals[seat].grand)}
            {chatCard}
          </aside>
        </div>
        {sheet}
      </>
    )
  }

  const all = [
    ...games.map((g) => ({ id: g.gameId, kind: 'four' as const, c4: g, yz: null, mine: isPlayersTurn(g, identity) && g.status === 'playing' })),
    ...yahtzeeGames.map((g) => ({ id: g.gameId, kind: 'yahtzee' as const, c4: null, yz: g, mine: isYahtzeePlayersTurn(g, identity) && g.status === 'playing' })),
  ]
  // Games waiting on you first, then the rest as they were.
  all.sort((a, b) => Number(b.mine) - Number(a.mine))

  return (
    <>
      {voice && lobbyCard}
      <RoomHead title="Game Room" onRefresh={() => void loadGames()}>
        <Btn kind="pri" icon="plus" onClick={() => setComposing(true)}>
          New game
        </Btn>
      </RoomHead>
      <ErrLine what="Games" error={gamesErr} onRetry={() => void loadGames()} dev={dev} />
      {!gamesLoaded ? (
        <Bones n={2} tall />
      ) : all.length ? (
        <ul className="tables">
          {all.map((x) => (
            <li key={x.id}>
              <button type="button" className="card" onClick={() => openGame(x.id)}>
                <div className="felt">
                  {x.c4 ? (
                    <Board4 board={x.c4.board} small />
                  ) : (
                    <div className="tray">
                      {(x.yz?.currentDice ?? [1, 2, 3, 4, 5]).map((v, i) => (
                        <span className="die flat" key={i}>
                          <Pips value={v || 1} />
                        </span>
                      ))}
                    </div>
                  )}
                </div>
                <h2>{x.c4 ? 'Connect Four' : 'Yahtzee'}</h2>
                <p>With {others((x.c4 || x.yz)!.players) || 'nobody yet'}</p>
                <p className={x.mine ? 'badge' : ''}>{x.c4 ? c4Line(x.c4) : yzLine(x.yz!)}</p>
                {dev && <p className="devline">game {shortHex(x.id)}</p>}
              </button>
            </li>
          ))}
        </ul>
      ) : (
        !gamesErr && (
          <section className="card">
            <Empty title="No games yet" text="Start one and it waits here for each turn.">
              <Btn onClick={() => setComposing(true)}>New game</Btn>
            </Empty>
          </section>
        )
      )}
      {dev && createStatus && <p className="devline">{createStatus}</p>}
      {sheet}
    </>
  )
}

const HOW = [
  'Add the ones',
  'Add the twos',
  'Add the threes',
  'Add the fours',
  'Add the fives',
  'Add the sixes',
  'Three the same, add all',
  'Four the same, add all',
  'Three and two, 25',
  'Four in a row, 30',
  'Five in a row, 40',
  'Five the same, 50',
  'Add everything',
]

const PIPS: Record<number, [number, number][]> = {
  1: [[30, 30]],
  2: [[17, 17], [43, 43]],
  3: [[16, 16], [30, 30], [44, 44]],
  4: [[17, 17], [43, 17], [17, 43], [43, 43]],
  5: [[16, 16], [44, 16], [30, 30], [16, 44], [44, 44]],
  6: [[17, 15], [43, 15], [17, 30], [43, 30], [17, 45], [43, 45]],
}

function Pips({ value }: { value: number }) {
  return (
    <svg viewBox="0 0 60 60" aria-hidden="true">
      {(PIPS[value] || []).map(([x, y], i) => (
        <circle key={i} cx={x} cy={y} r={5.6} fill="#1B1A17" />
      ))}
    </svg>
  )
}

function Die({ value, held, ...rest }: { value: number; held: boolean } & React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button type="button" className={`die ${held ? 'held' : ''}`} aria-pressed={held} aria-label={value ? `${value}${held ? ', kept' : ''}` : 'Not rolled yet'} {...rest}>
      {value ? <Pips value={value} /> : null}
    </button>
  )
}

/** The four in a row that won, for drawing it; the winner itself comes from utils/games.ts. */
function winningCells(board: number[], piece: number): number[] {
  const at = (r: number, c: number) => (r >= 0 && r < 6 && c >= 0 && c < 7 ? board[r * 7 + c] : -1)
  for (let r = 0; r < 6; r++)
    for (let c = 0; c < 7; c++)
      for (const [dr, dc] of [
        [0, 1],
        [1, 0],
        [1, 1],
        [1, -1],
      ]) {
        const cells = [0, 1, 2, 3].map((k) => [r + dr * k, c + dc * k])
        if (cells.every(([a, b]) => at(a, b) === piece)) return cells.map(([a, b]) => a * 7 + b)
      }
  return []
}

/**
 * The Connect Four board. Each column is a button (arrow keys move between
 * them); yellow discs carry a dot so the two colours differ without colour.
 */
function Board4(props: {
  board: number[]
  small?: boolean
  live?: boolean
  legal?: number[]
  turnSeat?: number
  winnerSeat?: number | null
  seatName?: (seat: number) => string
  onDrop?: (column: number) => void
}) {
  const { board, small = false, live = false, legal = [], turnSeat = 0, winnerSeat = null, seatName = () => '', onDrop } = props
  const [hover, setHover] = useState(-1)
  const [fresh, setFresh] = useState(-1)
  const [seen, setSeen] = useState(board)
  if (seen !== board) {
    // The cell that just filled falls in.
    const k = board.findIndex((v, i) => v !== 0 && seen[i] === 0)
    setSeen(board)
    setFresh(seen.length === board.length && board.filter(Boolean).length === seen.filter(Boolean).length + 1 ? k : -1)
  }
  const win = winnerSeat !== null ? winningCells(board, winnerSeat + 1) : []
  const count = (c: number) => [0, 1, 2, 3, 4, 5].filter((r) => board[r * 7 + c]).length
  return (
    <div className={`b4 ${small ? 'small' : ''}`} onMouseLeave={() => setHover(-1)}>
      {!small && (
        <div className="hover" aria-hidden="true">
          {live && hover >= 0 && legal.includes(hover) && <i className={`disc d${turnSeat + 1}`} style={{ ['--c' as string]: hover }} />}
        </div>
      )}
      <div className="grid" aria-hidden="true">
        {Array.from({ length: 42 }, (_, i) => {
          const k = (5 - Math.floor(i / 7)) * 7 + (i % 7)
          const v = board[k]
          return (
            <span key={k} className={win.includes(k) ? 'win' : ''}>
              {v ? <i className={`disc d${v} ${k === fresh ? 'fall' : ''}`} style={{ ['--r' as string]: 6 - Math.floor(k / 7) }} /> : null}
            </span>
          )
        })}
      </div>
      {!small && (
        <div className="shoots">
          {Array.from({ length: 7 }, (_, c) => {
            const n = count(c)
            const top = n ? board[(n - 1) * 7 + c] : 0
            return (
              <button
                type="button"
                key={c}
                disabled={!live || !legal.includes(c)}
                aria-label={`Column ${c + 1}, ${n ? `${n} disc${n > 1 ? 's' : ''}, top one ${seatName(top - 1)}’s` : 'empty'}`}
                onMouseEnter={() => setHover(c)}
                onFocus={() => setHover(c)}
                onKeyDown={(ev) => {
                  const d = ev.key === 'ArrowRight' ? 1 : ev.key === 'ArrowLeft' ? -1 : 0
                  if (!d) return
                  ev.preventDefault()
                  const row = ev.currentTarget.parentElement?.children
                  if (!row) return
                  for (let step = 1; step <= 7; step++) {
                    const next = row[(c + d * step + 7) % 7] as HTMLButtonElement
                    if (!next.disabled) {
                      next.focus()
                      break
                    }
                  }
                }}
                onClick={() => onDrop?.(c)}
              />
            )
          })}
        </div>
      )}
    </div>
  )
}
