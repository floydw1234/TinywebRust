# Bookworm-class tinyweb artifact (aarch64-debian-12)

Update (Dec 22, 2026, briefs/BRIEF-onnxbookworm.md): bookworm now
builds **with ONNX**. The scripts below no longer use
`--no-default-features` on bookworm: they build ONNX Runtime
1.20.1 from source with bookworm's GCC 12 (plus CMake 3.28 from
PyPI inside the build container, the pinned Eigen archive, and a
standalone RE2/Abseil build from ORT's fetched sources), merge
its static archives into one `libonnxruntime.a`, and link tinyweb
against it via `ORT_LIB_LOCATION`. The artifact is a single
binary, requires at most GLIBC_2.34 / GLIBCXX_3.4.29, and its
scanner reports `classifier=onnx-minilm` in a clean bookworm
container. The wordlist classifier remains the fallback only
where ONNX genuinely cannot run (`--no-default-features`, or
ONNX initialisation failure at runtime). The Dec 15 feature-flag
history below is kept as the record of how bookworm first shipped.

Verdict: **ACHIEVED** via the feature-flag route (Dec 15, superseded above). Reproduce with:

```bash
scripts/build-bookworm.sh            # build + smoke verify
scripts/build-bookworm.sh --skip-verify
```

Output: `artifacts/tinyweb-aarch64-debian-12` (gitignored; built,
never committed). All builds run in `debian:bookworm` docker
containers; nothing is installed on the host.

## The blocker

The documented build (`cd rust && cargo build --release`) cannot
link on Debian 12 (bookworm, glibc 2.36, GCC 12): the `ort`
crate's prebuilt ONNX Runtime (`download-binaries`) requires
GCC 13 libstdc++ symbols and glibc 2.38. Reproduced Dec 15, 2026
in a stock `debian:bookworm` container (rustc 1.100.1, gcc
12.2.0): the final link fails with 19 undefined references to
`std::__cxx11::basic_string<...>::_M_replace_cold(...)` and 17 to
`__cxa_call_terminate`, `collect2: error: ld returned 1 exit
status`, cargo exit 101, no binary produced. (The earlier Dec 15
proof additionally hit `__isoc23_strto*` `GLIBC_2.38` references
from the same prebuilt.)

## Routes tried

| Route | Outcome |
| --- | --- |
| Documented build (`cargo build --release`) | Fails at final link (above) |
| Older `ort` pin `=2.0.0-rc.10` | Fails at version resolution: that release has no `tls-native` feature |
| Older `ort` pin `=2.0.0-rc.14` | Resolves and compiles, then fails with the same `_M_replace_cold` link errors (exit 101) |
| ONNX Runtime from source | Not attempted: multi-hour C++ build; obviated once the feature route worked (see decision below) |
| musl static (default features) | Fails immediately: `cc-rs: failed to find tool "aarch64-linux-musl-g++"`; the `ort` prebuilt has no musl target in any case |
| **Feature-flag build (`--no-default-features`)** | **Works — see below** |

## The winning route

`rust/Cargo.toml` now declares an `onnx` feature, **on by
default**, gating the previously unconditional `ort` and
`tokenizers` dependencies. In `rust/src/scanner.rs` the
`OnnxClassifier`, its embedded model/tokenizer bytes, and the
ONNX-first `default_classifier()` are `#[cfg(feature = "onnx")]`;
without the feature, `default_classifier()` returns the
Rust-native `WordlistClassifier` — the exact classifier the
default build already falls back to when ONNX cannot
initialise, behind the same `TextClassifier` interface. The
default build is unchanged.

Bookworm build (exact commands, also in
`scripts/build-bookworm.sh`): in `debian:bookworm`, install
`curl build-essential pkg-config protobuf-compiler libssl-dev
git ca-certificates`, install rustup stable, then
`cargo build --release --no-default-features`.

## Evidence (Dec 15, 2026, this host, aarch64)

- Build: `BUILD_EXIT=0`; binary 8.8M (vs 130M with ONNX);
  `ldd` shows only `libc.so.6`, `libm.so.6`, `libgcc_s.so.1`;
  highest required symbol version `GLIBC_2.34` — no `GLIBCXX_`
  requirement at all (bookworm host glibc is 2.36).
- Smoke, fresh stock `debian:bookworm` container (only `curl`
  added, as the HTTP probe): `bootstrap-founder` succeeds, node
  starts, `GET /health` → 200
  `{"status":"healthy","service":"tinyweb","api_port":18000,...}`,
  `GET /datasets` → 200 (`primary` home + `hood` neighborhood,
  both `full`), `GET /setup/status` → 200, `member_count: 1`.
- Tests on bookworm, `--no-default-features`:
  `cargo test --release --no-default-features` — **566 lib tests
  passed, 0 failed (2 ignored), 9 relay tests passed**.
- Default-build regression, `debian:trixie` container:
  `cargo build --release` exit 0 (130M binary) and
  `cargo test --release --lib scanner::` — **12 passed, 0
  failed**, including `onnx_classifier_fixtures` (real ONNX
  inference) and `wordlist_classifier_fixtures`.

## The tradeoff, stated plainly

A bookworm-class box runs the **wordlist classifier**, not the
ONNX MiniLM embedding classifier. Everything else is identical:
same wire shapes, same flag records, same gates; a monitored
kid's messages are still scanned and flagged, by the fallback
classifier the product already ships for boxes where ONNX cannot
initialise. Classification quality on bookworm boxes is the
wordlist quality, and the ONNX classifier path remains
never-run on glibc 2.36 — now by construction rather than by
accident.

Decision this leaves open (deliberately not taken here): accept
wordlist-only classification for the bookworm class (the
recommendation — it is the shipped fallback, and bookworm boxes
unblock today), or fund an ONNX Runtime build against a
bookworm sysroot for classifier parity on that class. Nothing
else in box-install-easy waits on that decision.

Scope note: this proves `aarch64-debian-12`. `x86_64-debian-12`
shares the glibc 2.36 class and the same build script shape,
but was not built or run here (this host is aarch64) — it stays
never-live-proven until run on x86_64.
