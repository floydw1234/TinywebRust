import { describe, expect, it } from 'vitest'
import sodium from 'libsodium-wrappers'
import { computeEnvelopeDigest } from './envelope'
import { fromHex, toHex } from './hex'
import {
  deserializeGameChat,
  deserializeGameRecord,
  deserializeRawEnvelope,
  type GameChatData,
  type GameRecordData,
} from './protobuf'
import {
  applyConnectFourMove,
  buildGameChatEnvelopeWithKeys,
  buildGameRecordEnvelopeWithKeys,
  connectFourWinner,
  decodeConnectFourMove,
  encodeConnectFourMove,
  foldConnectFour,
  gameChatDigest,
  gameRecordDigest,
  initialBoard,
  isBoardFull,
  legalColumns,
  CONTENT_GAME_CHAT,
  CONTENT_GAME_RECORD,
  type GameRecordEntryLike,
} from './games'

function seq(start: number, len = 32): Uint8Array {
  const b = new Uint8Array(len)
  for (let i = 0; i < len; i++) b[i] = (start + i) & 0xff
  return b
}

function fill(byte: number, len: number): Uint8Array {
  return new Uint8Array(len).fill(byte)
}

describe('game record/chat digests (rust/src/games.rs)', () => {
  it('pins content types 174 and 175', () => {
    expect(CONTENT_GAME_RECORD).toBe(174)
    expect(CONTENT_GAME_CHAT).toBe(175)
  })

  it('matches the Rust digest known-answer vectors byte-for-byte', () => {
    // rust/src/games.rs `digest_known_answers`.
    const setout: GameRecordData = {
      gameId: seq(0, 16),
      seq: 0,
      kind: 'setout',
      gameKind: 'checkers',
      actorMemberPubkey: fill(0x11, 32),
      actorDevicePubkey: fill(0x22, 32),
      players: [fill(0x11, 32), fill(0x33, 32)],
      payload: new Uint8Array(0),
      createdAt: 1_700_000_000,
      signature: fill(0, 64),
    }
    expect(toHex(gameRecordDigest(setout))).toBe(
      '9c0548391fa367875aea68959d26718de431224abfb85823297ffa81d2260e1e',
    )
    const mv: GameRecordData = {
      gameId: seq(0, 16),
      seq: 3,
      kind: 'move',
      gameKind: '',
      actorMemberPubkey: fill(0x33, 32),
      actorDevicePubkey: fill(0x44, 32),
      players: [],
      payload: new Uint8Array([11, 15]),
      createdAt: 1_700_000_060,
      signature: fill(0, 64),
    }
    expect(toHex(gameRecordDigest(mv))).toBe(
      'cdafa3cb46b158fc3b841ff0ca89030612cee8fedf777cc009116160410943ac',
    )
    // Signature field is excluded from the digest.
    expect(toHex(gameRecordDigest({ ...setout, signature: fill(0xff, 64) }))).toBe(
      toHex(gameRecordDigest(setout)),
    )
    const chat: GameChatData = {
      gameId: seq(0, 16),
      chatId: seq(16, 16),
      actorMemberPubkey: fill(0x11, 32),
      actorDevicePubkey: fill(0x22, 32),
      createdAt: 1_700_000_000,
      text: 'good game',
      signature: fill(0, 64),
    }
    expect(toHex(gameChatDigest(chat))).toBe(
      'f8e5806040de11f45b533cfa1b43822ff7242ba83a9c1d3ec25ab4c4f9a71625',
    )
  })

  it('builds verifiable 174/175 envelopes and canonicalizes non-setout records', async () => {
    await sodium.ready
    const deviceKp = sodium.crypto_sign_seed_keypair(seq(7))
    const memberKp = sodium.crypto_sign_seed_keypair(seq(77))
    const keys = {
      memberPubkey: memberKp.publicKey,
      devicePubkey: deviceKp.publicKey,
      deviceSecret: deviceKp.privateKey,
    }
    const gameId = seq(0, 16)
    const createdAt = 1_700_000_100
    const bytes = await buildGameRecordEnvelopeWithKeys(
      {
        gameId,
        seq: 0,
        kind: 'setout',
        gameKind: 'connect_four',
        players: [memberKp.publicKey, seq(99)],
        payload: new Uint8Array(0),
        createdAt,
      },
      keys,
    )
    const env = deserializeRawEnvelope(bytes)
    expect(env.header.contentType).toBe(174)
    expect(env.header.timestamp).toBe(createdAt)
    expect(toHex(env.header.senderPubkey)).toBe(toHex(deviceKp.publicKey))
    expect(env.header.recipientsPubkey).toEqual([])
    expect(env.payloadNonce).toEqual(new Uint8Array(24))
    const digest = computeEnvelopeDigest(env.header, env.payloadCiphertext)
    expect(sodium.crypto_sign_verify_detached(env.signature, digest, deviceKp.publicKey)).toBe(true)
    const record = deserializeGameRecord(env.payloadCiphertext)
    expect(record.kind).toBe('setout')
    expect(record.players).toHaveLength(2)
    expect(
      sodium.crypto_sign_verify_detached(record.signature, gameRecordDigest(record), deviceKp.publicKey),
    ).toBe(true)

    const moveBytes = await buildGameRecordEnvelopeWithKeys(
      {
        gameId,
        seq: 1,
        kind: 'move',
        gameKind: 'chess',
        players: [seq(1)],
        payload: encodeConnectFourMove(3),
        createdAt: createdAt + 1,
      },
      keys,
    )
    const move = deserializeGameRecord(deserializeRawEnvelope(moveBytes).payloadCiphertext)
    expect(move.players).toEqual([])
    expect(move.gameKind).toBe('')
    expect(move.payload).toEqual(encodeConnectFourMove(3))

    const chatBytes = await buildGameChatEnvelopeWithKeys(
      { gameId, chatId: seq(16, 16), text: 'nice move', createdAt },
      keys,
    )
    const chatEnv = deserializeRawEnvelope(chatBytes)
    expect(chatEnv.header.contentType).toBe(175)
    const chat = deserializeGameChat(chatEnv.payloadCiphertext)
    expect(chat.text).toBe('nice move')
    expect(
      sodium.crypto_sign_verify_detached(chat.signature, gameChatDigest(chat), deviceKp.publicKey),
    ).toBe(true)
  })
})

const ALICE = toHex(fill(0x11, 32))
const BOB = toHex(fill(0x33, 32))
const GAME_ID = toHex(seq(0, 16))

function rec(
  seqNo: number,
  kind: string,
  actor: string,
  payload: Uint8Array = new Uint8Array(0),
): GameRecordEntryLike {
  return {
    game_id: GAME_ID,
    seq: seqNo,
    kind,
    game_kind: kind === 'setout' ? 'connect_four' : '',
    actor_member_pubkey: actor,
    actor_device_pubkey: toHex(fill(0x22, 32)),
    players: kind === 'setout' ? [ALICE, BOB] : [],
    payload: toHex(payload),
    created_at: 1_700_000_000 + seqNo,
  }
}

function move(seqNo: number, actor: string, column: number): GameRecordEntryLike {
  return rec(seqNo, 'move', actor, encodeConnectFourMove(column))
}

describe('Connect Four fold (ConnectFour.swift semantics)', () => {
  it('encodes and decodes a move as a single column byte', () => {
    expect(encodeConnectFourMove(3)).toEqual(new Uint8Array([3]))
    expect(decodeConnectFourMove(new Uint8Array([3]))).toBe(3)
    expect(decodeConnectFourMove(new Uint8Array([7]))).toBeNull()
    expect(decodeConnectFourMove(new Uint8Array([1, 2]))).toBeNull()
  })

  it('applies gravity: a piece lands on the lowest empty row', () => {
    const state = foldConnectFour([rec(0, 'setout', ALICE), move(1, ALICE, 3), move(2, BOB, 3)])
    // Row 0 is the bottom: index row*7+col.
    expect(state.board[0 * 7 + 3]).toBe(1)
    expect(state.board[1 * 7 + 3]).toBe(2)
    expect(state.board[2 * 7 + 3]).toBe(0)
    expect(state.moveCount).toBe(2)
    // Direct helper mirrors Swift applyMove.
    expect(applyConnectFourMove(initialBoard(), 0, 1)[0]).toBe(2)
  })

  it('derives turn order from the last mover, starting at seat 0', () => {
    const setoutOnly = foldConnectFour([rec(0, 'setout', ALICE)])
    expect(setoutOnly.nextSeat).toBe(0)
    expect(setoutOnly.nextPlayer).toBe(ALICE)
    expect(setoutOnly.status).toBe('playing')

    const afterOne = foldConnectFour([rec(0, 'setout', ALICE), move(1, ALICE, 3)])
    expect(afterOne.nextSeat).toBe(1)
    expect(afterOne.nextPlayer).toBe(BOB)
    expect(afterOne.nextSeq).toBe(2)
    expect(afterOne.chainLength).toBe(2)

    const afterTwo = foldConnectFour([
      rec(0, 'setout', ALICE),
      move(1, ALICE, 3),
      move(2, BOB, 4),
    ])
    expect(afterTwo.nextSeat).toBe(0)
    expect(afterTwo.nextPlayer).toBe(ALICE)
  })

  it('detects a known vertical win and ends the game', () => {
    const records = [
      rec(0, 'setout', ALICE),
      move(1, ALICE, 0),
      move(2, BOB, 1),
      move(3, ALICE, 0),
      move(4, BOB, 1),
      move(5, ALICE, 0),
      move(6, BOB, 1),
      move(7, ALICE, 0),
    ]
    const state = foldConnectFour(records)
    expect(state.moveCount).toBe(7)
    expect(state.winnerSeat).toBe(0)
    expect(state.winnerPlayer).toBe(ALICE)
    expect(state.status).toBe('won')
    expect(state.nextSeat).toBeNull()
    expect(state.nextPlayer).toBeNull()
    expect(connectFourWinner(state.board)).toBe(0)
  })

  it('detects a horizontal win', () => {
    const records = [
      rec(0, 'setout', ALICE),
      move(1, ALICE, 0),
      move(2, BOB, 0),
      move(3, ALICE, 1),
      move(4, BOB, 1),
      move(5, ALICE, 2),
      move(6, BOB, 2),
      move(7, ALICE, 3),
    ]
    const state = foldConnectFour(records)
    expect(state.winnerSeat).toBe(0)
    expect(state.status).toBe('won')
  })

  it('does not apply moves in a full column or by non-players', () => {
    const records = [rec(0, 'setout', ALICE)]
    for (let i = 0; i < 6; i++) records.push(move(i + 1, i % 2 === 0 ? ALICE : BOB, 2))
    records.push(move(7, ALICE, 2)) // column full
    records.push(move(8, toHex(fill(0x55, 32)), 4)) // not a player
    const state = foldConnectFour(records)
    expect(state.moveCount).toBe(6)
    expect(legalColumns(state.board)).not.toContain(2)
    expect(isBoardFull(state.board)).toBe(false)
  })

  it('sorts records by seq and reports an empty chain', () => {
    const state = foldConnectFour([move(2, BOB, 4), rec(0, 'setout', ALICE), move(1, ALICE, 3)])
    expect(state.moveCount).toBe(2)
    expect(state.board[3]).toBe(1)
    expect(state.board[4]).toBe(2)
    const empty = foldConnectFour([])
    expect(empty.status).toBe('no-setout')
    expect(empty.board).toEqual(initialBoard())
    expect(fromHex(empty.gameId)).toHaveLength(0)
  })
})
