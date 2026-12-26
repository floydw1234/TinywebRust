import { describe, expect, it } from 'vitest'
import { PIECE_BYTES, uploadInPieces, type PieceAnswer, type SendPiece } from './pieceUpload'

/** A box that keeps pieces the way rust/src/blobs/routes.rs `put_piece` does. */
function fakeBox(size: number) {
  const held: number[] = []
  let stored = false
  const calls: Array<{ offset: number; len: number }> = []
  const answer = (status: number, json: PieceAnswer['json']): PieceAnswer => ({ status, json, text: JSON.stringify(json) })
  const take = (offset: number, piece: Uint8Array): PieceAnswer => {
    calls.push({ offset, len: piece.length })
    if (stored) return answer(200, { status: 'stored', received: size })
    if (offset !== held.length) return answer(409, { error: 'Upload continues from another offset', received: held.length })
    if (offset + piece.length > size) return answer(400, { error: 'Blob size does not match announcement' })
    held.push(...piece)
    if (held.length === size) {
      stored = true
      return answer(200, { status: 'stored', received: size })
    }
    return answer(200, { status: 'partial', received: held.length })
  }
  return { held, calls, take, isStored: () => stored }
}

const bytesOf = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 31) % 251)
const noWait = { sleep: async () => {}, pieceBytes: 1000 }

describe('uploading in pieces', () => {
  it('stays under Cloudflare\'s 100 MB request cap', () => {
    expect(PIECE_BYTES).toBeLessThan(100_000_000)
    expect(PIECE_BYTES).toBeGreaterThanOrEqual(32 * 1024 * 1024)
  })

  it('sends the file in order and finishes when the box has it whole', async () => {
    const data = bytesOf(3500)
    const box = fakeBox(data.length)
    const progress: number[] = []
    const send: SendPiece = async (offset, piece, onSent) => {
      onSent(piece.length)
      return box.take(offset, piece)
    }
    await uploadInPieces(data, send, (p) => progress.push(p), noWait)
    expect(box.isStored()).toBe(true)
    expect(Uint8Array.from(box.held)).toEqual(data)
    expect(box.calls.map((c) => c.offset)).toEqual([0, 1000, 2000, 3000])
    expect(progress.at(-1)).toBe(100)
    expect([...progress].sort((a, b) => a - b)).toEqual(progress)
  })

  it('carries on where the box stopped after the connection drops', async () => {
    const data = bytesOf(4200)
    const box = fakeBox(data.length)
    let drops = 0
    const send: SendPiece = async (offset, piece) => {
      // The second piece reaches the box but its answer is lost, twice over.
      if (offset === 1000 && drops < 2) {
        drops += 1
        if (drops === 1) box.take(offset, piece)
        throw new Error('network error')
      }
      return box.take(offset, piece)
    }
    await uploadInPieces(data, send, () => {}, noWait)
    expect(Uint8Array.from(box.held)).toEqual(data)
    // Re-sent at 1000, told 2000 by the box, carried on from there.
    expect(box.calls.map((c) => c.offset)).toEqual([0, 1000, 1000, 2000, 3000, 4000])
  })

  it('picks up an upload an earlier visit left half done', async () => {
    const data = bytesOf(2500)
    const box = fakeBox(data.length)
    box.take(0, data.subarray(0, 1000))
    box.take(1000, data.subarray(1000, 2000))
    box.calls.length = 0
    await uploadInPieces(data, async (o, p) => box.take(o, p), () => {}, noWait)
    expect(Uint8Array.from(box.held)).toEqual(data)
    expect(box.calls.map((c) => c.offset)).toEqual([0, 2000])
    expect(box.calls[0].len).toBe(1000)
  })

  it('gives up after repeated failures in a row, saying why', async () => {
    const waits: number[] = []
    const send: SendPiece = async () => ({ status: 502, json: null, text: 'Bad gateway' })
    await expect(
      uploadInPieces(bytesOf(10), send, () => {}, { ...noWait, attempts: 3, sleep: async (ms) => void waits.push(ms) }),
    ).rejects.toThrow('the box answered 502')
    expect(waits).toEqual([1000, 2000])
  })

  it('stops on a refusal with the box\'s reason', async () => {
    const send: SendPiece = async () => ({ status: 400, json: { error: 'Blob hash does not match id' }, text: '' })
    await expect(uploadInPieces(bytesOf(10), send, () => {}, noWait)).rejects.toThrow('Blob hash does not match id')
  })

  it('works with a box that takes the file whole', async () => {
    // An older box ignores ?offset and answers without `received`.
    const data = bytesOf(800)
    const send: SendPiece = async (_o, piece) => ({
      status: piece.length === 800 ? 200 : 400,
      json: { status: 'stored' },
      text: '',
    })
    await uploadInPieces(data, send, () => {}, noWait)
  })
})
