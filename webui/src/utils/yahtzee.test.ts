import { describe, expect, it } from 'vitest'
import { toHex } from './hex'
import {
  decodeYahtzeeMove,
  emptyYahtzeeScorecard,
  encodeYahtzeeRoll,
  encodeYahtzeeScore,
  foldYahtzee,
  jokerAllowedCategories,
  scoreCategory,
  upperBonus,
  violatesJokerRule,
  yahtzeeTotals,
  YAHTZEE_CATEGORY as C,
  type GameRecordEntryLike,
  type YahtzeeScorecard,
} from './games'

function fill(byte: number, len: number): Uint8Array {
  return new Uint8Array(len).fill(byte)
}
const ALICE = toHex(fill(0x11, 32))
const BOB = toHex(fill(0x33, 32))
const GAME_ID = toHex(fill(0xaa, 16))

function rec(seqNo: number, kind: string, actor: string, payload: Uint8Array = new Uint8Array(0), players: string[] = [ALICE, BOB]): GameRecordEntryLike {
  return {
    game_id: GAME_ID,
    seq: seqNo,
    kind,
    game_kind: kind === 'setout' ? 'yahtzee' : '',
    actor_member_pubkey: actor,
    actor_device_pubkey: toHex(fill(0x22, 32)),
    players: kind === 'setout' ? players : [],
    payload: toHex(payload),
    created_at: 1_700_000_000 + seqNo,
  }
}
function roll(seqNo: number, actor: string, dice: number[], holdMask = 0): GameRecordEntryLike {
  return rec(seqNo, 'move', actor, encodeYahtzeeRoll(dice, holdMask))
}
function score(seqNo: number, actor: string, category: number): GameRecordEntryLike {
  return rec(seqNo, 'move', actor, encodeYahtzeeScore(category))
}
function cardWith(entries: Partial<Record<number, number>>): YahtzeeScorecard {
  const card = emptyYahtzeeScorecard()
  for (const [k, v] of Object.entries(entries)) card[Number(k)] = v as number
  return card
}

describe('Yahtzee wire encoding v1', () => {
  it('encodes roll as 8 bytes and score as 3 bytes, both << 262144', () => {
    expect(encodeYahtzeeRoll([1, 2, 3, 4, 5], 0b00101)).toEqual(new Uint8Array([1, 1, 0b00101, 1, 2, 3, 4, 5]))
    expect(encodeYahtzeeRoll([1, 2, 3, 4, 5]).length).toBe(8)
    expect(encodeYahtzeeScore(12)).toEqual(new Uint8Array([1, 2, 12]))
    expect(encodeYahtzeeScore(12).length).toBe(3)
    expect(decodeYahtzeeMove(encodeYahtzeeRoll([6, 6, 6, 6, 6], 31))).toEqual({ action: 'roll', dice: [6, 6, 6, 6, 6], holdMask: 31 })
    expect(decodeYahtzeeMove(encodeYahtzeeScore(0))).toEqual({ action: 'score', category: 0 })
    expect(decodeYahtzeeMove(new Uint8Array([2, 1, 0, 1, 1, 1, 1, 1]))).toBeNull()
    expect(decodeYahtzeeMove(new Uint8Array([1, 1, 0, 1, 1, 1, 1, 7]))).toBeNull()
    expect(decodeYahtzeeMove(new Uint8Array([1, 2, 13]))).toBeNull()
    expect(() => encodeYahtzeeRoll([0, 1, 1, 1, 1])).toThrow()
  })
})

describe('Yahtzee category scoring', () => {
  it('upper section sums matching faces, zero when absent', () => {
    expect(scoreCategory([1, 1, 3, 4, 6], C.Ones)).toBe(2)
    expect(scoreCategory([2, 2, 2, 4, 6], C.Twos)).toBe(6)
    expect(scoreCategory([3, 3, 3, 3, 6], C.Threes)).toBe(12)
    expect(scoreCategory([4, 4, 1, 2, 6], C.Fours)).toBe(8)
    expect(scoreCategory([5, 5, 5, 5, 5], C.Fives)).toBe(25)
    expect(scoreCategory([6, 6, 1, 2, 3], C.Sixes)).toBe(12)
    expect(scoreCategory([2, 3, 4, 5, 6], C.Ones)).toBe(0)
    expect(scoreCategory([1, 1, 1, 1, 1], C.Sixes)).toBe(0)
  })
  it('three/four of a kind sum all dice or zero', () => {
    expect(scoreCategory([3, 3, 3, 1, 5], C.ThreeOfAKind)).toBe(15)
    expect(scoreCategory([3, 3, 1, 1, 5], C.ThreeOfAKind)).toBe(0)
    expect(scoreCategory([4, 4, 4, 4, 5], C.FourOfAKind)).toBe(21)
    expect(scoreCategory([4, 4, 4, 1, 5], C.FourOfAKind)).toBe(0)
    // four of a kind also satisfies three of a kind
    expect(scoreCategory([4, 4, 4, 4, 5], C.ThreeOfAKind)).toBe(21)
  })
  it('full house, straights, yahtzee, chance', () => {
    expect(scoreCategory([2, 2, 3, 3, 3], C.FullHouse)).toBe(25)
    expect(scoreCategory([2, 2, 2, 3, 4], C.FullHouse)).toBe(0)
    expect(scoreCategory([5, 5, 5, 5, 5], C.FullHouse)).toBe(0) // no joker: 5-kind is not FH
    expect(scoreCategory([1, 2, 3, 4, 6], C.SmallStraight)).toBe(30)
    expect(scoreCategory([1, 2, 3, 4, 6], C.LargeStraight)).toBe(0)
    expect(scoreCategory([2, 3, 4, 5, 5], C.SmallStraight)).toBe(30)
    expect(scoreCategory([1, 2, 3, 5, 6], C.SmallStraight)).toBe(0)
    expect(scoreCategory([3, 4, 5, 6, 6], C.SmallStraight)).toBe(30)
    expect(scoreCategory([1, 2, 3, 4, 5], C.LargeStraight)).toBe(40)
    expect(scoreCategory([2, 3, 4, 5, 6], C.LargeStraight)).toBe(40)
    expect(scoreCategory([1, 2, 3, 4, 5], C.SmallStraight)).toBe(30)
    expect(scoreCategory([6, 6, 6, 6, 6], C.Yahtzee)).toBe(50)
    expect(scoreCategory([6, 6, 6, 6, 5], C.Yahtzee)).toBe(0)
    expect(scoreCategory([1, 2, 3, 4, 5], C.Chance)).toBe(15)
    expect(scoreCategory([6, 6, 6, 6, 6], C.Chance)).toBe(30)
  })
  it('upper bonus at exactly 63, not at 62, only when upper is full', () => {
    const at63 = cardWith({ 0: 3, 1: 6, 2: 9, 3: 12, 4: 15, 5: 18 }) // sum 63
    expect(upperBonus(at63)).toBe(35)
    const at62 = cardWith({ 0: 2, 1: 6, 2: 9, 3: 12, 4: 15, 5: 18 }) // sum 62
    expect(upperBonus(at62)).toBe(0)
    const partial = cardWith({ 0: 3, 1: 6, 2: 9, 3: 12, 4: 15 }) // 45, one open
    expect(upperBonus(partial)).toBe(0)
    expect(yahtzeeTotals(at63, 0).grand).toBe(63 + 35)
  })
})

describe('Yahtzee joker / bonus rules', () => {
  const yahtzeeScored = { [C.Yahtzee]: 50 }
  it('second Yahtzee is forced into matching upper when open', () => {
    const card = cardWith(yahtzeeScored)
    expect(jokerAllowedCategories([4, 4, 4, 4, 4], card)).toEqual([C.Fours])
    expect(violatesJokerRule([4, 4, 4, 4, 4], C.FullHouse, card)).toBe(true)
    expect(violatesJokerRule([4, 4, 4, 4, 4], C.Fours, card)).toBe(false)
    expect(scoreCategory([4, 4, 4, 4, 4], C.Fours, card)).toBe(20)
  })
  it('joker full house / straights take full value when upper is closed', () => {
    const card = cardWith({ ...yahtzeeScored, [C.Fours]: 20 })
    expect(scoreCategory([4, 4, 4, 4, 4], C.FullHouse, card)).toBe(25)
    expect(scoreCategory([4, 4, 4, 4, 4], C.SmallStraight, card)).toBe(30)
    expect(scoreCategory([4, 4, 4, 4, 4], C.LargeStraight, card)).toBe(40)
    expect(scoreCategory([4, 4, 4, 4, 4], C.ThreeOfAKind, card)).toBe(20)
    expect(scoreCategory([4, 4, 4, 4, 4], C.Chance, card)).toBe(20)
    // scoring a non-matching upper while a lower box is open violates the rule
    expect(violatesJokerRule([4, 4, 4, 4, 4], C.Ones, card)).toBe(true)
  })
  it('joker scratches 0 in an upper box when matching upper and all lower are closed', () => {
    const card = cardWith({ [C.Yahtzee]: 50, [C.Fours]: 20, [C.ThreeOfAKind]: 20, [C.FourOfAKind]: 20, [C.FullHouse]: 25, [C.SmallStraight]: 30, [C.LargeStraight]: 40, [C.Chance]: 20, [C.Ones]: 0 })
    // [4x5]: matching upper (Fours) closed, lower all closed -> only upper boxes remain
    expect(jokerAllowedCategories([4, 4, 4, 4, 4], card)).toEqual([C.Twos, C.Threes, C.Fives, C.Sixes])
    expect(scoreCategory([4, 4, 4, 4, 4], C.Twos, card)).toBe(0)
  })
  it('zeroed (scratched) Yahtzee gives no joker and no chip', () => {
    const card = cardWith({ [C.Yahtzee]: 0 })
    expect(jokerAllowedCategories([4, 4, 4, 4, 4], card)).toBeNull()
    expect(violatesJokerRule([4, 4, 4, 4, 4], C.FullHouse, card)).toBe(false)
    expect(scoreCategory([4, 4, 4, 4, 4], C.FullHouse, card)).toBe(0) // normal rules only
    expect(scoreCategory([4, 4, 4, 4, 4], C.Fours, card)).toBe(20)
  })
  it('bonus chips count 100 each in the grand total', () => {
    const card = cardWith({ [C.Yahtzee]: 50, [C.Sixes]: 30 })
    const totals = yahtzeeTotals(card, 2)
    expect(totals.bonusPoints).toBe(200)
    expect(totals.grand).toBe(30 + 50 + 200)
  })
})

describe('Yahtzee chain validation (fold rejects illegal actions)', () => {
  const setout = () => rec(0, 'setout', ALICE)
  it('rejects a roll after 3 rolls are used', () => {
    const s = foldYahtzee([setout(), roll(1, ALICE, [1, 2, 3, 4, 5]), roll(2, ALICE, [1, 2, 3, 4, 6], 0b01111), roll(3, ALICE, [1, 2, 3, 4, 5], 0b01111), roll(4, ALICE, [1, 2, 3, 4, 5], 0b01111)])
    expect(s.rollsUsed).toBe(3)
    expect(s.invalidReasons.join(' ')).toMatch(/already used 3 rolls/)
    expect(s.currentDice).toEqual([1, 2, 3, 4, 5])
  })
  it('rejects a reroll whose held dice differ from the previous roll', () => {
    const s = foldYahtzee([setout(), roll(1, ALICE, [1, 2, 3, 4, 5]), roll(2, ALICE, [6, 2, 3, 4, 5], 0b00001)])
    expect(s.rollsUsed).toBe(1)
    expect(s.invalidReasons.join(' ')).toMatch(/held dice differ/)
    // a legal reroll keeps held dice and may change the rest
    const ok = foldYahtzee([setout(), roll(1, ALICE, [1, 2, 3, 4, 5]), roll(2, ALICE, [1, 6, 6, 6, 6], 0b00001)])
    expect(ok.rollsUsed).toBe(2)
    expect(ok.invalidReasons).toEqual([])
  })
  it('rejects a first roll carrying a hold mask, and any roll by the wrong seat', () => {
    const s = foldYahtzee([setout(), roll(1, ALICE, [1, 1, 1, 1, 1], 1)])
    expect(s.rollsUsed).toBe(0)
    expect(s.invalidReasons.join(' ')).toMatch(/hold mask 0/)
    const outOfTurn = foldYahtzee([setout(), roll(1, BOB, [1, 1, 1, 1, 1])])
    expect(outOfTurn.rollsUsed).toBe(0)
    expect(outOfTurn.invalidReasons.join(' ')).toMatch(/out of turn/)
  })
  it('rejects score before any roll and score into a used category', () => {
    const early = foldYahtzee([setout(), score(1, ALICE, C.Chance)])
    expect(early.scoresCompleted).toBe(0)
    expect(early.invalidReasons.join(' ')).toMatch(/score before any roll/)
    const used = foldYahtzee([setout(), roll(1, ALICE, [1, 2, 3, 4, 5]), score(2, ALICE, C.Chance), roll(3, BOB, [1, 2, 3, 4, 5]), score(4, BOB, C.Chance), roll(5, ALICE, [6, 6, 6, 6, 6]), score(6, ALICE, C.Chance)])
    expect(used.scoresCompleted).toBe(2)
    expect(used.invalidReasons.join(' ')).toMatch(/used category/)
  })
  it('rejects a score that violates the joker MUST-score-upper rule', () => {
    // Alice scores Yahtzee=50 first, Bob takes a turn, then Alice rolls
    // another Yahtzee and tries Full House while Fours (matching) is open.
    const s = foldYahtzee([
      setout(),
      roll(1, ALICE, [4, 4, 4, 4, 4]), score(2, ALICE, C.Yahtzee),
      roll(3, BOB, [1, 2, 3, 4, 5]), score(4, BOB, C.Chance),
      roll(5, ALICE, [4, 4, 4, 4, 4]), score(6, ALICE, C.FullHouse),
    ])
    expect(s.scoresCompleted).toBe(2)
    expect(s.invalidReasons.join(' ')).toMatch(/joker MUST-score-upper/)
    expect(s.scorecards[0][C.FullHouse]).toBeNull()
    // the forced-upper score itself is accepted and earns a chip
    const ok = foldYahtzee([
      setout(),
      roll(1, ALICE, [4, 4, 4, 4, 4]), score(2, ALICE, C.Yahtzee),
      roll(3, BOB, [1, 2, 3, 4, 5]), score(4, BOB, C.Chance),
      roll(5, ALICE, [4, 4, 4, 4, 4]), score(6, ALICE, C.Fours),
    ])
    expect(ok.scorecards[0][C.Fours]).toBe(20)
    expect(ok.bonusChips[0]).toBe(1)
    expect(ok.totals[0].grand).toBe(50 + 20 + 100)
  })
  it('rejects any action after the game is finished', () => {
    const records: GameRecordEntryLike[] = [setout()]
    let seq = 1
    // Both players fill categories 0..12 in order with all-ones (Alice)
    // and all-sixes (Bob), one roll per turn.
    for (let cat = 0; cat < 13; cat++) {
      records.push(roll(seq++, ALICE, [1, 1, 1, 1, 1]), score(seq++, ALICE, cat))
      records.push(roll(seq++, BOB, [6, 6, 6, 6, 6]), score(seq++, BOB, cat))
    }
    const done = foldYahtzee(records)
    expect(done.status).toBe('finished')
    const extra = foldYahtzee([...records, roll(seq, ALICE, [1, 1, 1, 1, 1])])
    expect(extra.invalidReasons.join(' ')).toMatch(/after the game is finished/)
    expect(extra.scoresCompleted).toBe(26)
  })
})

describe('Yahtzee full scripted 2-player game', () => {
  it('replays records to a finished result with known totals', () => {
    const records: GameRecordEntryLike[] = [rec(0, 'setout', ALICE)]
    let seq = 1
    for (let cat = 0; cat < 13; cat++) {
      records.push(roll(seq++, ALICE, [1, 1, 1, 1, 1]), score(seq++, ALICE, cat))
      records.push(roll(seq++, BOB, [6, 6, 6, 6, 6]), score(seq++, BOB, cat))
    }
    const s = foldYahtzee(records)
    expect(s.status).toBe('finished')
    expect(s.scoresCompleted).toBe(26)
    expect(s.currentSeat).toBeNull()
    expect(s.currentPlayer).toBeNull()
    // Alice (all 1s): upper 5, lower 5+5+0+0+0+50+5=65, 1 bonus chip (Chance turn)
    expect(s.totals[0]).toMatchObject({ upper: 5, upperBonus: 0, lower: 65, bonusChips: 1, grand: 170 })
    // Bob (all 6s): upper 30, lower 30+30+0+0+0+50+30=140, 1 bonus chip
    expect(s.totals[1]).toMatchObject({ upper: 30, upperBonus: 0, lower: 140, bonusChips: 1, grand: 270 })
    expect(s.bonusChips).toEqual([1, 1])
    expect(s.winnerSeats).toEqual([1])
    expect(s.winnerPlayers).toEqual([BOB])
    expect(s.invalidReasons).toEqual([])
    expect(s.nextSeq).toBe(53)
  })
  it('reports all tied seats on a tie', () => {
    const records: GameRecordEntryLike[] = [rec(0, 'setout', ALICE)]
    let seq = 1
    for (let cat = 0; cat < 13; cat++) {
      records.push(roll(seq++, ALICE, [1, 1, 1, 1, 1]), score(seq++, ALICE, cat))
      records.push(roll(seq++, BOB, [1, 1, 1, 1, 1]), score(seq++, BOB, cat))
    }
    const s = foldYahtzee(records)
    expect(s.winnerSeats).toEqual([0, 1])
  })
  it('derives turn, rolls and dice mid-game purely from the chain', () => {
    const s = foldYahtzee([rec(0, 'setout', ALICE), roll(1, ALICE, [1, 2, 3, 4, 5]), roll(2, ALICE, [1, 2, 3, 4, 6], 0b01111)])
    expect(s.currentSeat).toBe(0)
    expect(s.currentPlayer).toBe(ALICE)
    expect(s.rollsUsed).toBe(2)
    expect(s.currentDice).toEqual([1, 2, 3, 4, 6])
    expect(s.status).toBe('playing')
  })
})
