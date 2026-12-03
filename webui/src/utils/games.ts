import sodium from 'libsodium-wrappers'
import { sha256 } from '@noble/hashes/sha2.js'
import {
  getDeviceStore,
  getEnrollmentMeta,
  getMemberStore,
  initEnrollmentStores,
} from './enrollment'
import { computeEnvelopeDigest } from './envelope'
import { fromHex, toHex } from './hex'
import {
  CONTENT_GAME_CHAT,
  CONTENT_GAME_RECORD,
  serializeGameChat,
  serializeGameRecord,
  serializeRawEnvelope,
  type GameChatData,
  type GameRecordData,
} from './protobuf'

/**
 * Games (174/175) — the client half of rust/src/games.rs and
 * iPhone TinyWeb/Wire/Games.swift + Protocol/GameEnvelopes.swift
 * + Protocol/ConnectFour.swift.
 *
 * A game is a chain of signed GameRecords carried by
 * CONTENT_GAME_RECORD (174) envelopes: a "setout" record
 * (seq 0) names the game kind and 2–6 players in seat order,
 * then "move" records chain on one sequence number at a time,
 * and a "resign" or "finish" record closes it. Match chat is a
 * GameChat stream scoped to the game id (CONTENT_GAME_CHAT,
 * 175). Both are protobuf, signed NOT encrypted, carried in the
 * clear: header version 1, schema version 1, timestamp =
 * created_at, sender = the acting member's DEVICE pubkey, no
 * recipients, no group, a 24-byte zero payload nonce, ephemeral
 * pubkey = the device pubkey, no key wraps, and an Ed25519
 * device-key signature over the envelope signing digest
 * (utils/envelope.ts). Submission is POST /content/submit; the
 * node requires the record actor to equal the TWREQUEST
 * requester and enforces the chain rule server-side (one
 * setout per game, seq is the next chain position, players
 * only). Non-setout records are canonicalized before signing:
 * players and game_kind live on the setout only.
 *
 * GameRecord protobuf (Games.swift `GameRecord.encoded`):
 *   1 game_id bytes(16), 2 seq varint, 3 kind string,
 *   4 game_kind string, 5 actor_member bytes(32),
 *   6 actor_device bytes(32), 7 players repeated bytes(32),
 *   8 payload bytes, 9 created_at varint, 10 signature bytes(64)
 * Record signature: Ed25519 by the actor DEVICE key over
 *   SHA256("TWGAME\0" || game_id raw || seq u64 LE ||
 *          lp(kind) || lp(game_kind) || actor_member raw 32 ||
 *          actor_device raw 32 || player count u32 LE ||
 *          each player raw 32 || lp(payload) ||
 *          created_at u64 LE)
 * fields 1–9 in order, signature (10) excluded
 * (`game_record_digest` in games.rs).
 *
 * GameChat protobuf (Games.swift `GameChat.encoded`):
 *   1 game_id bytes(16), 2 chat_id bytes(16),
 *   3 actor_member bytes(32), 4 actor_device bytes(32),
 *   5 created_at varint, 6 text string, 7 signature bytes(64)
 * Record signature: Ed25519 by the actor DEVICE key over
 *   SHA256("TWGCHAT\0" || game_id raw || chat_id raw ||
 *          actor_member raw 32 || actor_device raw 32 ||
 *          created_at u64 LE || lp(text))
 * fields 1–6 in order, signature (7) excluded
 * (`game_chat_digest` in games.rs).
 *
 * Neither Rust nor the staged Swift pins a game_kind string
 * for Connect Four (ConnectFour.swift names no kind; games.rs
 * tests use "checkers"), so this bench sets out Connect Four
 * games with game_kind "connect_four" — any non-empty kind is
 * accepted server-side.
 */

export { CONTENT_GAME_CHAT, CONTENT_GAME_RECORD }

export const GAME_ID_SIZE = 16
export const CHAT_ID_SIZE = 16
export const MAX_PLAYERS = 6
export const MAX_GAME_PAYLOAD_BYTES = 262_144
export const MAX_GAME_CHAT_BYTES = 4_096
export const GAME_RECORD_KINDS = ['setout', 'move', 'resign', 'finish'] as const
export type GameRecordKind = (typeof GAME_RECORD_KINDS)[number]
export const CONNECT_FOUR_GAME_KIND = 'connect_four'

function u32le(v: number): Uint8Array {
  const b = new Uint8Array(4)
  new DataView(b.buffer).setUint32(0, v, true)
  return b
}

function u64le(v: number): Uint8Array {
  const b = new Uint8Array(8)
  const view = new DataView(b.buffer)
  view.setUint32(0, v & 0xffffffff, true)
  view.setUint32(4, Math.floor(v / 0x100000000), true)
  return b
}

function digestOf(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0)
  const combined = new Uint8Array(total)
  let offset = 0
  for (const p of parts) {
    combined.set(p, offset)
    offset += p.length
  }
  return sha256(combined)
}

function requireBytes(name: string, bytes: Uint8Array, len: number): void {
  if (bytes.length !== len) throw new Error(`${name} is not ${len} bytes`)
}

function hexBytes(name: string, hex: string, len: number): Uint8Array {
  let bytes: Uint8Array
  try {
    bytes = fromHex(hex.trim().toLowerCase())
  } catch {
    throw new Error(`${name} is not ${len} bytes of hex`)
  }
  if (bytes.length !== len) throw new Error(`${name} is not ${len} bytes of hex`)
  return bytes
}

function utf8ByteLength(s: string): number {
  return new TextEncoder().encode(s).length
}

// ---- Digests (pure) ----

/** TWGAME digest (rust/src/games.rs `game_record_digest`; signature excluded). */
export function gameRecordDigest(record: GameRecordData): Uint8Array {
  requireBytes('game_id', record.gameId, GAME_ID_SIZE)
  requireBytes('actor_member_pubkey', record.actorMemberPubkey, 32)
  requireBytes('actor_device_pubkey', record.actorDevicePubkey, 32)
  for (const p of record.players) requireBytes('player pubkey', p, 32)
  const enc = new TextEncoder()
  const parts: Uint8Array[] = [enc.encode('TWGAME\0')]
  const lp = (bytes: Uint8Array) => {
    parts.push(u32le(bytes.length))
    parts.push(bytes)
  }
  parts.push(record.gameId)
  parts.push(u64le(record.seq))
  lp(enc.encode(record.kind))
  lp(enc.encode(record.gameKind))
  parts.push(record.actorMemberPubkey)
  parts.push(record.actorDevicePubkey)
  parts.push(u32le(record.players.length))
  for (const p of record.players) parts.push(p)
  lp(record.payload)
  parts.push(u64le(record.createdAt))
  return digestOf(parts)
}

/** TWGCHAT digest (rust/src/games.rs `game_chat_digest`; signature excluded). */
export function gameChatDigest(chat: GameChatData): Uint8Array {
  requireBytes('game_id', chat.gameId, GAME_ID_SIZE)
  requireBytes('chat_id', chat.chatId, CHAT_ID_SIZE)
  requireBytes('actor_member_pubkey', chat.actorMemberPubkey, 32)
  requireBytes('actor_device_pubkey', chat.actorDevicePubkey, 32)
  const enc = new TextEncoder()
  const textBytes = enc.encode(chat.text)
  return digestOf([
    enc.encode('TWGCHAT\0'),
    chat.gameId,
    chat.chatId,
    chat.actorMemberPubkey,
    chat.actorDevicePubkey,
    u64le(chat.createdAt),
    u32le(textBytes.length),
    textBytes,
  ])
}

// ---- Envelope construction ----

export interface GameKeys {
  memberPubkey: Uint8Array
  devicePubkey: Uint8Array
  deviceSecret: Uint8Array
}

function buildEnvelope(
  payload: Uint8Array,
  contentType: number,
  createdAt: number,
  keys: GameKeys,
): Uint8Array {
  const header = {
    version: 1,
    contentType,
    schemaVersion: 1,
    timestamp: createdAt,
    senderPubkey: keys.devicePubkey,
    recipientsPubkey: [] as Uint8Array[],
    groupId: null,
  }
  const envelopeDigest = computeEnvelopeDigest(header, payload)
  const signature = sodium.crypto_sign_detached(envelopeDigest, keys.deviceSecret)
  return serializeRawEnvelope({
    header,
    payloadNonce: new Uint8Array(24),
    ephemeralPubkey: keys.devicePubkey,
    payloadCiphertext: payload,
    keywraps: [],
    signature,
  })
}

export interface GameRecordFields {
  gameId: Uint8Array // 16 bytes
  seq: number
  kind: GameRecordKind
  gameKind: string // setout only
  players: Uint8Array[] // seat order; setout only
  payload: Uint8Array
  createdAt: number // unix seconds
}

/** Build one signed type-174 game-record envelope with explicit keys. */
export async function buildGameRecordEnvelopeWithKeys(
  fields: GameRecordFields,
  keys: GameKeys,
): Promise<Uint8Array> {
  await sodium.ready
  requireBytes('game_id', fields.gameId, GAME_ID_SIZE)
  if (!GAME_RECORD_KINDS.includes(fields.kind)) {
    throw new Error(`unknown game record kind ${JSON.stringify(fields.kind)}`)
  }
  if (fields.payload.length > MAX_GAME_PAYLOAD_BYTES) {
    throw new Error('game record payload is too large')
  }
  const record: GameRecordData = {
    gameId: fields.gameId,
    seq: fields.seq,
    kind: fields.kind,
    gameKind: fields.kind === 'setout' ? fields.gameKind : '',
    actorMemberPubkey: keys.memberPubkey,
    actorDevicePubkey: keys.devicePubkey,
    players: fields.kind === 'setout' ? fields.players : [],
    payload: fields.payload,
    createdAt: fields.createdAt,
    signature: new Uint8Array(64),
  }
  if (record.kind === 'setout') {
    if (record.seq !== 0) throw new Error('setout record must have seq 0')
    if (!record.gameKind) throw new Error('setout record must name the game kind')
    if (record.players.length < 2 || record.players.length > MAX_PLAYERS) {
      throw new Error('setout must seat 2..=6 players')
    }
    if (!record.players.some((p) => toHex(p) === toHex(keys.memberPubkey))) {
      throw new Error('the member setting out a game must be one of its players')
    }
  } else if (record.seq === 0) {
    throw new Error('only the setout record has seq 0')
  }
  record.signature = sodium.crypto_sign_detached(gameRecordDigest(record), keys.deviceSecret)
  const payload = serializeGameRecord(record)
  return buildEnvelope(payload, CONTENT_GAME_RECORD, record.createdAt, keys)
}

export interface GameChatFields {
  gameId: Uint8Array // 16 bytes
  chatId: Uint8Array // 16 bytes
  text: string
  createdAt: number // unix seconds
}

/** Build one signed type-175 game-chat envelope with explicit keys. */
export async function buildGameChatEnvelopeWithKeys(
  fields: GameChatFields,
  keys: GameKeys,
): Promise<Uint8Array> {
  await sodium.ready
  requireBytes('game_id', fields.gameId, GAME_ID_SIZE)
  requireBytes('chat_id', fields.chatId, CHAT_ID_SIZE)
  if (!fields.text || utf8ByteLength(fields.text) > MAX_GAME_CHAT_BYTES) {
    throw new Error('chat text is empty or too long')
  }
  const chat: GameChatData = {
    gameId: fields.gameId,
    chatId: fields.chatId,
    actorMemberPubkey: keys.memberPubkey,
    actorDevicePubkey: keys.devicePubkey,
    createdAt: fields.createdAt,
    text: fields.text,
    signature: new Uint8Array(64),
  }
  chat.signature = sodium.crypto_sign_detached(gameChatDigest(chat), keys.deviceSecret)
  const payload = serializeGameChat(chat)
  return buildEnvelope(payload, CONTENT_GAME_CHAT, chat.createdAt, keys)
}

// ---- Enrolled-identity wrappers ----

async function enrolledKeys(): Promise<GameKeys> {
  await initEnrollmentStores()
  const meta = getEnrollmentMeta()
  if (!meta) {
    throw new Error('Games need the enrolled identity from the Enroll tab (member + device keys).')
  }
  const memberStore = getMemberStore()
  const deviceStore = getDeviceStore()
  if (!memberStore.isKeypairLoaded() || !deviceStore.isKeypairLoaded()) {
    throw new Error(
      'Enrollment keys are not loaded in this browser (storage was cleared?). Reset and re-enroll from the Enroll tab.',
    )
  }
  return {
    memberPubkey: memberStore.getPublicKey(),
    devicePubkey: deviceStore.getPublicKey(),
    deviceSecret: deviceStore._getPrivateKey(),
  }
}

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000)
}

export interface GameRecordInput {
  gameIdHex: string
  seq: number
  kind: GameRecordKind
  gameKind?: string // setout only
  playersHex?: string[] // seat order; setout only
  payload?: Uint8Array
  createdAt?: number
}

/** Build a signed type-174 game-record envelope as the enrolled identity. */
export async function buildGameRecordEnvelope(input: GameRecordInput): Promise<Uint8Array> {
  const keys = await enrolledKeys()
  return buildGameRecordEnvelopeWithKeys(
    {
      gameId: hexBytes('game_id', input.gameIdHex, GAME_ID_SIZE),
      seq: input.seq,
      kind: input.kind,
      gameKind: input.gameKind ?? '',
      players: (input.playersHex ?? []).map((p) => hexBytes('player pubkey', p, 32)),
      payload: input.payload ?? new Uint8Array(0),
      createdAt: input.createdAt ?? nowSeconds(),
    },
    keys,
  )
}

/** Build a signed type-175 game-chat envelope as the enrolled identity. */
export async function buildGameChatEnvelope(
  gameIdHex: string,
  text: string,
  createdAt: number = nowSeconds(),
  chatId: Uint8Array = sodium.randombytes_buf(CHAT_ID_SIZE),
): Promise<Uint8Array> {
  await sodium.ready
  const keys = await enrolledKeys()
  return buildGameChatEnvelopeWithKeys(
    { gameId: hexBytes('game_id', gameIdHex, GAME_ID_SIZE), chatId, text, createdAt },
    keys,
  )
}

// ---- Connect Four (mirror of iPhone ConnectFour.swift) ----

export const CONNECT_FOUR_COLS = 7
export const CONNECT_FOUR_ROWS = 6
export const CONNECT_FOUR_EMPTY = 0

/** Piece for a seat: seat 0 → 1, seat 1 → 2. */
export function connectFourPiece(seat: number): number {
  return seat + 1
}

export function initialBoard(): number[] {
  return new Array(CONNECT_FOUR_COLS * CONNECT_FOUR_ROWS).fill(CONNECT_FOUR_EMPTY)
}

/** Columns that still have room, in order (top row is row 5). */
export function legalColumns(board: number[]): number[] {
  const out: number[] = []
  for (let col = 0; col < CONNECT_FOUR_COLS; col++) {
    if (board[(CONNECT_FOUR_ROWS - 1) * CONNECT_FOUR_COLS + col] === CONNECT_FOUR_EMPTY) {
      out.push(col)
    }
  }
  return out
}

/** Board after `seat` drops in `column` (assumed legal); row 0 is the bottom. */
export function applyConnectFourMove(board: number[], column: number, seat: number): number[] {
  const b = [...board]
  for (let row = 0; row < CONNECT_FOUR_ROWS; row++) {
    const idx = row * CONNECT_FOUR_COLS + column
    if (b[idx] === CONNECT_FOUR_EMPTY) {
      b[idx] = connectFourPiece(seat)
      break
    }
  }
  return b
}

/** The seat with four in a row, if any. */
export function connectFourWinner(board: number[]): number | null {
  const dirs: Array<[number, number]> = [
    [1, 0],
    [0, 1],
    [1, 1],
    [1, -1],
  ]
  for (const [dc, dr] of dirs) {
    for (let col = 0; col < CONNECT_FOUR_COLS; col++) {
      for (let row = 0; row < CONNECT_FOUR_ROWS; row++) {
        const p = board[row * CONNECT_FOUR_COLS + col]
        if (p === CONNECT_FOUR_EMPTY) continue
        const endCol = col + 3 * dc
        const endRow = row + 3 * dr
        if (endCol < 0 || endCol >= CONNECT_FOUR_COLS || endRow < 0 || endRow >= CONNECT_FOUR_ROWS) {
          continue
        }
        let all = true
        for (let k = 1; k < 4; k++) {
          if (board[(row + k * dr) * CONNECT_FOUR_COLS + (col + k * dc)] !== p) {
            all = false
            break
          }
        }
        if (all) return p - 1
      }
    }
  }
  return null
}

export function isBoardFull(board: number[]): boolean {
  return legalColumns(board).length === 0
}

/** Move encoding (record payload): one byte, the column. */
export function encodeConnectFourMove(column: number): Uint8Array {
  if (!Number.isInteger(column) || column < 0 || column >= CONNECT_FOUR_COLS) {
    throw new Error(`invalid Connect Four column ${column}`)
  }
  return new Uint8Array([column])
}

export function decodeConnectFourMove(bytes: Uint8Array): number | null {
  if (bytes.length !== 1) return null
  const col = bytes[0]
  return col < CONNECT_FOUR_COLS ? col : null
}

// ---- Fold: derive board / turn / win state from a game's records ----

/** One game record as GET /games returns it (api.rs `game_record_json`). */
export interface GameRecordEntryLike {
  game_id: string // hex, 16 bytes
  seq: number
  kind: string
  game_kind: string
  actor_member_pubkey: string // hex
  actor_device_pubkey: string // hex
  players: string[] // hex, seat order; setout only
  payload: string // hex; '' when empty
  created_at: number
}

export type ConnectFourStatus =
  | 'no-setout'
  | 'playing'
  | 'won'
  | 'draw'
  | 'resigned'
  | 'finished'

export interface ConnectFourState {
  gameId: string // hex
  gameKind: string
  players: string[] // hex member pubkeys, seat order
  records: GameRecordEntryLike[] // sorted by seq
  board: number[] // 42 cells, index row*7+col, row 0 = bottom; 0 empty, seat+1 otherwise
  moveCount: number // applied move records
  chainLength: number // all records in the chain
  nextSeq: number // seq the next record must carry (server chain rule)
  nextSeat: number | null // seat to move; null when the game is over
  nextPlayer: string | null // hex member pubkey to move
  winnerSeat: number | null
  winnerPlayer: string | null // hex member pubkey
  isFull: boolean
  status: ConnectFourStatus
  resignedBy: string | null // hex member pubkey
}

function payloadBytes(hex: string): Uint8Array {
  if (!hex) return new Uint8Array(0)
  try {
    return fromHex(hex)
  } catch {
    return new Uint8Array(0)
  }
}

function sameHex(a: string, b: string): boolean {
  return !!a && !!b && a.toLowerCase() === b.toLowerCase()
}

/**
 * Replay one game's records (any order; sorted by seq here) into
 * the Connect Four state. Moves are applied by the acting
 * member's seat (players index on the setout) with gravity to
 * the lowest empty row; illegal columns, full columns, moves by
 * non-players, and moves after a terminal record are not
 * applied. The next seat follows the last mover, wrapping in
 * seat order, so the first move belongs to seat 0.
 */
export function foldConnectFour(records: GameRecordEntryLike[]): ConnectFourState {
  const sorted = [...records].sort((a, b) => a.seq - b.seq)
  const gameId = sorted[0]?.game_id ?? ''
  const setout = sorted.find((r) => r.kind === 'setout' && r.seq === 0)
  const players = setout ? setout.players.map((p) => p.toLowerCase()) : []
  let board = initialBoard()
  let moveCount = 0
  let lastMoveSeat: number | null = null
  let winnerSeat = connectFourWinner(board)
  let resignedBy: string | null = null
  let finished = false

  for (const r of sorted) {
    if (r === setout) continue
    if (resignedBy || finished || winnerSeat !== null) break
    if (r.kind === 'move') {
      const seat = players.findIndex((p) => sameHex(p, r.actor_member_pubkey))
      if (seat < 0) continue
      const col = decodeConnectFourMove(payloadBytes(r.payload))
      if (col === null) continue
      if (!legalColumns(board).includes(col)) continue
      board = applyConnectFourMove(board, col, seat)
      moveCount++
      lastMoveSeat = seat
      winnerSeat = connectFourWinner(board)
    } else if (r.kind === 'resign') {
      resignedBy = r.actor_member_pubkey.toLowerCase()
      const seat = players.findIndex((p) => sameHex(p, r.actor_member_pubkey))
      if (players.length === 2 && seat >= 0) winnerSeat = 1 - seat
    } else if (r.kind === 'finish') {
      finished = true
      if (winnerSeat === null) {
        const bytes = payloadBytes(r.payload)
        if (bytes.length === 32) {
          const seat = players.findIndex((p) => sameHex(p, toHex(bytes)))
          if (seat >= 0) winnerSeat = seat
        }
      }
    }
  }

  const full = isBoardFull(board)
  let status: ConnectFourStatus
  if (!setout) status = 'no-setout'
  else if (resignedBy) status = 'resigned'
  else if (winnerSeat !== null) status = 'won'
  else if (finished) status = full ? 'draw' : 'finished'
  else if (full) status = 'draw'
  else status = 'playing'

  const over = status !== 'playing' && status !== 'no-setout'
  const nextSeat =
    over || players.length === 0
      ? null
      : lastMoveSeat === null
        ? 0
        : (lastMoveSeat + 1) % players.length

  return {
    gameId,
    gameKind: setout?.game_kind ?? '',
    players,
    records: sorted,
    board,
    moveCount,
    chainLength: sorted.length,
    nextSeq: sorted.length,
    nextSeat,
    nextPlayer: nextSeat === null ? null : players[nextSeat],
    winnerSeat,
    winnerPlayer: winnerSeat === null ? null : (players[winnerSeat] ?? null),
    isFull: full,
    status,
    resignedBy,
  }
}

/** Group GET /games records by game and fold each (in first-seen game order). */
export function foldGames(records: GameRecordEntryLike[]): ConnectFourState[] {
  const byGame = new Map<string, GameRecordEntryLike[]>()
  for (const r of records) {
    const key = r.game_id.toLowerCase()
    const list = byGame.get(key)
    if (list) list.push(r)
    else byGame.set(key, [r])
  }
  return [...byGame.values()].map((list) => foldConnectFour(list))
}

/** Folded games that seat `memberHex` as a player. */
export function gamesForMember(
  records: GameRecordEntryLike[],
  memberHex: string,
): ConnectFourState[] {
  return foldGames(records).filter((g) =>
    g.players.some((p) => sameHex(p, memberHex)),
  )
}

/** Whether it is `memberHex`'s turn in a folded game. */
export function isPlayersTurn(state: ConnectFourState, memberHex: string): boolean {
  return state.nextPlayer !== null && sameHex(state.nextPlayer, memberHex)
}
