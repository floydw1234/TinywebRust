# Block Builder: where everything comes from

## Made here, in our own code

- **Block colours:** `protocol.ts`, chosen by hand.
- **Block patterns** (bark, boards, specks, glass frame): drawn in code in `textures.ts`. There are no image files.
- **The other players' figures** (rounded body, two eyes): built from simple shapes in `engine.ts`.
- **Sounds** (place, break, footsteps, landing): made in code with the browser's Web Audio in `sounds.ts`. There are no sound files.
- **The name "Block Builder"** and all words on screen.

## Taken from outside

No images, sounds, fonts or models were taken from anywhere for Block Builder.

If an outside file is ever added, it must be marked CC0 or public domain on its own source page. List it here with its file name, source page and licence.

| File | Source page | Licence |
|------|-------------|---------|
| none | | |

## Libraries

| Library | Used for | Licence |
|---------|----------|---------|
| three.js 0.188 (`three`, with `@types/three` for type checks) | drawing in the browser | MIT |
| tungstenite 0.30 (Rust, handshake feature only) | the live connection on the server | MIT OR Apache-2.0 |

The crates tungstenite brings in are all MIT OR Apache-2.0: rand, rand_core, chacha20, sha1, digest, block-buffer, crypto-common, hybrid-array, const-oid and cpufeatures.
