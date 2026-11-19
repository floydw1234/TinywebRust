// Entry point for the headless Watch poster proof
// (scripts/watch-poster-proof.mjs). Re-exports the page's real
// modules so the runner exercises exactly what the browser runs —
// only localStorage and XMLHttpRequest are shimmed.
export { getEnrollmentMeta } from '../src/utils/enrollment'
export {
  buildLibraryBlobEnvelope,
  buildWatchItemEnvelope,
  capturePosterFrame,
  posterCanvasSize,
  posterSeekSeconds,
  sha256Bytes,
  sha256File,
} from '../src/utils/watch'
export { fetchBlobBytes, getWatchItems, submitContent, uploadBlob } from '../src/api'
export { fromHex, toHex } from '../src/utils/hex'
