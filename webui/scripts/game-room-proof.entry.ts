import keyStore from '../src/utils/keystore'
import {
  getGameChat,
  getGames,
  getHouseholdDevices,
  getLobbyPresence,
  getLobbySignals,
  submitGameChatRaw,
  submitGameRecordRaw,
  submitLobbyPresenceRaw,
  submitLobbySignalRaw,
  type ApiResult,
} from '../src/api'
import { toHex } from '../src/utils/hex'
import {
  CONNECT_FOUR_GAME_KIND,
  encodeConnectFourMove,
  foldConnectFour,
} from '../src/utils/games'
import { LOBBY_ROOM } from '../src/utils/lobby'

function record(step: string, r: ApiResult, extra: Record<string, unknown> = {}) {
  return { step, status: r.status, body: r.json ?? r.text, ...extra }
}

function recordError(step: string, e: unknown, extra: Record<string, unknown> = {}) {
  return {
    step,
    status: null,
    body: { error: e instanceof Error ? e.message : String(e) },
    ...extra,
  }
}

export interface GameRoomProofOptions {
  step?: string
  peer?: string
  gameId?: string
  column?: string
}

function sameHex(a: string, b: string): boolean {
  return !!a && !!b && a.toLowerCase() === b.toLowerCase()
}

function parseColumn(raw: string | undefined): number {
  if (raw === undefined || raw === '') return 3
  const n = Number(raw)
  if (!Number.isInteger(n) || n < 0 || n > 6) throw new Error(`Invalid TW_COLUMN: ${raw}`)
  return n
}

async function deviceForPeer(peer: string): Promise<string> {
  const presence = await getLobbyPresence(LOBBY_ROOM).catch(() => [])
  const present = presence.find((p) => sameHex(p.member_pubkey, peer))
  if (present) return present.device_pubkey
  const household = await getHouseholdDevices()
  const member = household.find((m) => sameHex(m.member, peer))
  const active = member?.devices.find((d) => d.status === 'active') || member?.devices[0]
  if (active) return active.device_pubkey
  throw new Error(`No enrolled device found for peer ${peer}`)
}

async function foldFor(gameId: string) {
  const records = await getGames()
  return foldConnectFour(records.filter((r) => sameHex(r.game_id, gameId)))
}

export async function runGameRoomProof(opts: GameRoomProofOptions = {}) {
  await keyStore.init()
  if (!keyStore.isKeypairLoaded()) throw new Error('No identity loaded from proof state')
  const self = keyStore.getPublicKeyHex()
  const steps: unknown[] = []
  const want = (name: string) => !opts.step || opts.step === name
  const peer = (opts.peer || '').trim().toLowerCase()
  const gameIdEnv = (opts.gameId || '').trim().toLowerCase()

  if (want('lobby-join')) {
    try {
      const r = await submitLobbyPresenceRaw('join', LOBBY_ROOM)
      steps.push(record('lobby-join-submit', r, { self }))
      const members = await getLobbyPresence(LOBBY_ROOM)
      steps.push({
        step: 'lobby-join',
        self,
        present: members.some((m) => sameHex(m.member_pubkey, self)),
        members,
        count: members.length,
      })
    } catch (e) {
      steps.push(recordError('lobby-join', e, { self, present: false }))
    }
  }

  if (want('lobby-signal')) {
    if (!peer) {
      steps.push(recordError('lobby-signal', new Error('TW_PEER (peer member pubkey) not set'), { peer: null }))
    } else {
      try {
        const toDevice = await deviceForPeer(peer)
        const payload = `bench-signal ${Math.floor(Date.now() / 1000)}`
        const r = await submitLobbySignalRaw({
          toMemberHex: peer,
          toDeviceHex: toDevice,
          kind: 'offer',
          data: payload,
          room: LOBBY_ROOM,
        })
        steps.push(record('lobby-signal', r, { peer, to_device: toDevice, payload }))
      } catch (e) {
        steps.push(recordError('lobby-signal', e, { peer }))
      }
    }
  }

  if (want('lobby-read-signals')) {
    try {
      const signals = await getLobbySignals(0)
      steps.push({
        step: 'lobby-read-signals',
        self,
        count: signals.length,
        payloads: signals.map((s) => s.data),
        signals,
      })
    } catch (e) {
      steps.push(recordError('lobby-read-signals', e, { self, count: null, payloads: [] }))
    }
  }

  if (want('game-create')) {
    if (!peer) {
      steps.push(recordError('game-create', new Error('TW_PEER (peer member pubkey) not set'), { peer: null, game_id: null }))
    } else {
      try {
        const bytes = new Uint8Array(16)
        crypto.getRandomValues(bytes)
        const gameId = toHex(bytes)
        const r = await submitGameRecordRaw({
          gameIdHex: gameId,
          seq: 0,
          kind: 'setout',
          gameKind: CONNECT_FOUR_GAME_KIND,
          playersHex: [self, peer],
        })
        steps.push(record('game-create', r, { game_id: gameId, peer, players: [self, peer] }))
      } catch (e) {
        steps.push(recordError('game-create', e, { peer, game_id: null }))
      }
    }
  }

  if (want('game-move')) {
    if (!gameIdEnv) {
      steps.push(recordError('game-move', new Error('TW_GAME_ID not set'), { game_id: null }))
    } else {
      try {
        const column = parseColumn(opts.column)
        const before = await foldFor(gameIdEnv)
        const r = await submitGameRecordRaw({
          gameIdHex: gameIdEnv,
          seq: before.nextSeq,
          kind: 'move',
          payload: encodeConnectFourMove(column),
        })
        steps.push(record('game-move-submit', r, { game_id: gameIdEnv, column, seq: before.nextSeq }))
        const after = await foldFor(gameIdEnv)
        steps.push({
          step: 'game-move',
          game_id: gameIdEnv,
          column,
          board: after.board,
          move_count: after.moveCount,
          status: after.status,
          next_player: after.nextPlayer,
          winner_player: after.winnerPlayer,
        })
      } catch (e) {
        steps.push(recordError('game-move', e, { game_id: gameIdEnv }))
      }
    }
  }

  if (want('game-read')) {
    if (!gameIdEnv) {
      steps.push(recordError('game-read', new Error('TW_GAME_ID not set'), { game_id: null }))
    } else {
      try {
        const folded = await foldFor(gameIdEnv)
        steps.push({
          step: 'game-read',
          game_id: gameIdEnv,
          board: folded.board,
          move_count: folded.moveCount,
          chain_length: folded.chainLength,
          status: folded.status,
          game_kind: folded.gameKind,
          players: folded.players,
          next_player: folded.nextPlayer,
          winner_player: folded.winnerPlayer,
        })
      } catch (e) {
        steps.push(recordError('game-read', e, { game_id: gameIdEnv }))
      }
    }
  }

  if (want('chat')) {
    if (!gameIdEnv) {
      steps.push(recordError('chat', new Error('TW_GAME_ID not set'), { game_id: null, appears: false }))
    } else {
      try {
        const text = `bench chat ${Math.floor(Date.now() / 1000)}`
        const r = await submitGameChatRaw(gameIdEnv, text)
        steps.push(record('chat-submit', r, { game_id: gameIdEnv, text }))
        const lines = await getGameChat(gameIdEnv)
        steps.push({
          step: 'chat',
          game_id: gameIdEnv,
          text,
          appears: lines.some((l) => l.text === text),
          count: lines.length,
          lines,
        })
      } catch (e) {
        steps.push(recordError('chat', e, { game_id: gameIdEnv, appears: false }))
      }
    }
  }

  const known = ['lobby-join', 'lobby-signal', 'lobby-read-signals', 'game-create', 'game-move', 'game-read', 'chat']
  if (opts.step && !known.includes(opts.step)) {
    steps.push(recordError(opts.step, new Error(`Unknown TW_STEP: ${opts.step}`)))
  }

  return { steps }
}
