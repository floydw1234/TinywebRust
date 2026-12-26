/**
 * Big files go up in pieces. A request through Cloudflare carries at most
 * 100 MB, so the page sends `PUT /blobs/:id?offset=N` pieces of 48 MiB, in
 * order. The box appends each one and only counts the blob once the whole
 * file hashes to its id (rust/src/blobs/routes.rs `put_piece`). A piece that
 * does not start where the box's copy stands is answered 409 with `received`,
 * which is how a dropped upload carries on where it stopped instead of
 * starting over.
 */

/** Bytes per piece: well under Cloudflare's 100 MB request cap. */
export const PIECE_BYTES = 48 * 1024 * 1024

/** What the box said about one piece. `status` 0 means it never got there. */
export interface PieceAnswer {
  status: number
  json: { status?: string; received?: number; error?: string } | null
  text: string
}

/** Send one piece; `onSent` reports bytes of this piece sent so far. */
export type SendPiece = (offset: number, piece: Uint8Array, onSent: (bytes: number) => void) => Promise<PieceAnswer>

export interface PieceOptions {
  pieceBytes?: number
  /** Tries in a row for one piece before giving up (network drops, 5xx). */
  attempts?: number
  /** Wait before try `n` (1-based) after a failed one. */
  backoffMs?: (n: number) => number
  sleep?: (ms: number) => Promise<void>
}

const defaultSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms))

/**
 * Upload `bytes` in pieces through `send`. Resolves once the box answers
 * `stored`; rejects with the box's reason on a refusal, or after `attempts`
 * failed tries in a row at one place.
 */
export async function uploadInPieces(
  bytes: Uint8Array,
  send: SendPiece,
  onProgress: (percent: number) => void,
  opts: PieceOptions = {},
): Promise<void> {
  const pieceBytes = opts.pieceBytes ?? PIECE_BYTES
  const attempts = opts.attempts ?? 6
  const backoffMs = opts.backoffMs ?? ((n: number) => Math.min(30_000, 1000 * 2 ** (n - 1)))
  const sleep = opts.sleep ?? defaultSleep
  const size = bytes.length
  const report = (done: number) => onProgress(size === 0 ? 100 : Math.min(100, Math.floor((done / size) * 100)))
  let offset = 0
  let failures = 0
  let lastProblem = ''
  for (;;) {
    const piece = bytes.subarray(offset, Math.min(size, offset + pieceBytes))
    let answer: PieceAnswer
    try {
      answer = await send(offset, piece, (sent) => report(offset + sent))
    } catch (e) {
      answer = { status: 0, json: null, text: (e as Error).message }
    }
    const received = typeof answer.json?.received === 'number' ? answer.json.received : null
    if (answer.status >= 200 && answer.status < 300) {
      failures = 0
      if (answer.json?.status === 'stored' || received === null) {
        // `received === null`: a box without pieces took it whole.
        report(size)
        return
      }
      offset = received
      report(offset)
      continue
    }
    if (answer.status === 409 && received !== null) {
      // The box holds a different amount than we thought: carry on there.
      failures = 0
      offset = received
      report(offset)
      continue
    }
    if (answer.status === 0 || answer.status >= 500 || answer.status === 408 || answer.status === 429) {
      failures += 1
      lastProblem = answer.status === 0 ? 'the upload could not reach the box' : `the box answered ${answer.status}`
      if (failures >= attempts) throw new Error(`Upload stopped: ${lastProblem}.`)
      await sleep(backoffMs(failures))
      continue
    }
    throw new Error(answer.json?.error || answer.text || `The box answered ${answer.status}`)
  }
}

/**
 * A `SendPiece` over XMLHttpRequest (fetch cannot report upload progress).
 * `headersFor` signs the path the box sees with the piece's query and body.
 */
export function xhrPieceSender(
  url: string,
  headersFor: (query: string, piece: Uint8Array) => Promise<Record<string, string>>,
): SendPiece {
  return async (offset, piece, onSent) => {
    const query = `offset=${offset}`
    const headers = await headersFor(query, piece)
    return new Promise<PieceAnswer>((resolve) => {
      const xhr = new XMLHttpRequest()
      xhr.open('PUT', `${url}?${query}`)
      for (const [k, v] of Object.entries(headers)) xhr.setRequestHeader(k, v)
      xhr.setRequestHeader('Content-Type', 'application/octet-stream')
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable) onSent(e.loaded)
      }
      xhr.onload = () => {
        let json: PieceAnswer['json'] = null
        try {
          json = JSON.parse(xhr.responseText)
        } catch {
          /* not JSON */
        }
        resolve({ status: xhr.status, json, text: xhr.responseText })
      }
      xhr.onerror = () => resolve({ status: 0, json: null, text: 'network error' })
      xhr.ontimeout = () => resolve({ status: 0, json: null, text: 'timed out' })
      // A copy: the piece is a view into the whole file.
      xhr.send(piece.slice().buffer as ArrayBuffer)
    })
  }
}
