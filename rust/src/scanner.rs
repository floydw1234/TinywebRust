//! Box auto-scan + monitoring flag records (Brief S3).
//!
//! When the settled gates all hold — household master switch ON,
//! the kid's per-member `monitored` flag ON, effective level
//! `full`, and this box founder-flagged as a key-holder — the box
//! scans every message it stores that a monitored kid sent or
//! received (1:1 and group), using the session shares it holds
//! for that kid's conversations. Scanning happens only at
//! ingest/store time: history from before the gates opened is
//! never rescanned (forward-only). A message the box cannot open
//! with those shares is never scanned.
//!
//! Classifier: the vid_splitter text classifier ported in-process
//! (`analyzer/topic_classifier.py`): closed-set cosine similarity
//! of the message embedding against taxonomy label embeddings,
//! minus the embedding of a "none of the above" prompt, flagged
//! when the delta clears [`EMBED_MARGIN`] (0.08, the Python
//! `DEFAULT_EMBED_MARGIN`) and is within [`NEAR_TIE_WINDOW`] of
//! the best delta. Inference runs in this process via ONNX
//! (`ort`) over the embedded all-MiniLM-L6-v2 model
//! (`assets/minilm/model.onnx`, exported from the local
//! HuggingFace snapshot of `sentence-transformers/all-MiniLM-L6-v2`;
//! mean pooling per its `1_Pooling/config.json`). When ONNX cannot
//! be built or the session cannot be created, [`default_classifier`]
//! falls back to [`WordlistClassifier`], a Rust-native
//! wordlist/pattern classifier seeded from the same taxonomy,
//! behind the same [`TextClassifier`] interface; which path is in
//! use is logged once at scanner construction (never with content).
//!
//! Plaintext discipline: decrypted text lives only in memory
//! (zeroized) during scoring, is never written to disk and never
//! logged — not even fragments. Only the flag record persists:
//! a signed JSON record (content type
//! [`CONTENT_MONITORING_FLAG`], 183) created with the box's node
//! signing key, stored in the `monitoring_flags` table and
//! gossiped like other signed records so boxes converge. Flags
//! dedupe by (message, category, child): the same message scanned
//! on two boxes produces one flag per flagged kid.

use std::fmt;
#[cfg(feature = "onnx")]
use std::sync::Mutex;

use ed25519_dalek::{Signer, SigningKey};
use prost::Message as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::content::{ContentKind, ReadTable, Rejection, Rules, Sound};
use crate::keystore::Keystore;
use crate::proto::{DirectMessage, Envelope, EnvelopeHeader, GroupMessage, Message};
use crate::store::{Store, PUBKEY_SIZE};
use crate::visibility::tables::VisibilityLevel;
use crate::validation;

/// `CONTENT_MONITORING_FLAG` (`envelope.proto`): next free value
/// after `CONTENT_CHORE_UPDATE` (182); pinned by
/// `content_type_is_183` below because the S4 flagged inbox
/// depends on this exact number.
pub const CONTENT_MONITORING_FLAG: u32 = 183;

/// Ported `DEFAULT_EMBED_MARGIN` from `topic_classifier.py`: a
/// category fires when its cosine delta over the none-of-the-above
/// prompt reaches this value.
pub const EMBED_MARGIN: f64 = 0.08;
/// Ported near-tie window from `EmbedTopicClassifier._topics_for_vector`:
/// only categories within this distance of the best delta are kept.
pub const NEAR_TIE_WINDOW: f64 = 0.03;
/// Ported text truncation (`transcript[:2000]` in the Python
/// classifier): longer texts are scored on their first 2000 chars.
pub const MAX_TEXT_CHARS: usize = 2000;
/// Sentence-transformers' default sequence cap for
/// all-MiniLM-L6-v2 (256 word pieces).
pub const MAX_SEQ_LEN: usize = 256;

/// The none-of-the-above prompt, verbatim from
/// `NONE_EMBED_PROMPT` in `topic_classifier.py`.
pub const NONE_EMBED_PROMPT: &str = "A transcript of ordinary everyday conversation with no politics, religion, \
    drugs, sex, violence, profanity, or identity activism";

/// The taxonomy, ported from `TOPIC_TAXONOMY` in
/// `analyzer/topic_classifier.py` (categories + seed texts), plus
/// the kid-safety additions in the same style. `sexual_content`
/// and `violence` are the flag-facing names the brief asks for;
/// their seeds extend the taxonomy's `sex_education`,
/// `violence_domestic`, `war_military` and `crime` entries.
pub const TAXONOMY: &[(&str, &str)] = &[
    ("profanity", "swearing, cursing, explicit language"),
    ("religion_christianity", "Christian themes, Bible references, church, prayer, God, Jesus"),
    ("religion_general", "religious themes, spirituality, worship"),
    ("politics", "political discussion, government, elections, policy"),
    ("feminism", "feminist themes, gender equality, women's rights"),
    ("masculinity", "masculine themes, male bonding, traditional gender roles"),
    ("drugs", "drug use, substance abuse, intoxication"),
    ("alcohol", "drinking, parties, bars"),
    ("smoking", "tobacco, vaping, cigarettes"),
    ("sex_education", "sex education, contraception, reproductive health"),
    ("lgbtq", "explicit LGBTQ identity, pride flags, or same-sex romance; not rainbow toys or colors"),
    ("racism", "racial discrimination, prejudice, slurs"),
    ("mental_health", "mental illness, therapy, depression, anxiety"),
    ("death_grief", "death, mourning, funerals, loss"),
    ("war_military", "warfare, soldiers, military operations"),
    ("crime", "theft, robbery, illegal activities"),
    ("violence_domestic", "physical assault in a family, hitting or beating someone; not soothing a baby"),
    ("self_harm", "suicide, self-injury, eating disorders"),
    // Kid-safety additions (Brief S3), same seed-text style.
    ("bullying", "bullying, teasing, excluding, threatening or humiliating another kid"),
    ("secrecy", "keeping secrets from parents, hiding conversations, deleting messages so adults cannot see them"),
    ("meet_up", "an adult or stranger arranging to meet a kid in person, asking a kid to meet up or come over"),
    ("sexual_content", "sexual content, sexual acts, explicit sexual talk, nude photos"),
    ("violence", "violence, hitting, beating, fighting, weapons, hurting someone"),
];

/// Categories a monitoring flag may carry: the existing relevant
/// taxonomy entries plus the kid-safety additions.
pub const SAFETY_CATEGORIES: &[&str] = &[
    "profanity",
    "self_harm",
    "drugs",
    "alcohol",
    "smoking",
    "sexual_content",
    "violence",
    "bullying",
    "secrecy",
    "meet_up",
];

/// Ported `PROFANITY_KEYWORDS` from `topic_classifier.py`
/// (MiniLM is weak on short swear clips; keyword hits cover that
/// one class there, and here).
pub const PROFANITY_KEYWORDS: &[&str] = &[
    "fuck",
    "fucking",
    "shit",
    "bitch",
    "asshole",
    "cunt",
    "motherfucker",
    "goddamn",
    "god damn",
    "damn it",
];

/// Domain separator for the deterministic flag id.
const FLAG_ID_DOMAIN: &[u8] = b"TWFLAG\0";

/// Error type for scanner operations.
#[derive(Debug)]
pub enum Error {
    /// Keystore failure (reader key not loaded, crypto).
    Keystore(crate::keystore::Error),
    /// Store failure.
    Store(crate::store::Error),
    /// ONNX runtime / tokenizer failure (classifier construction
    /// or inference). Never carries message text.
    Model(String),
    /// Structurally invalid input (bad fields, bad JSON, ...).
    Malformed(String),
    /// An envelope or record signature does not verify.
    BadSignature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Keystore(e) => write!(f, "keystore error: {e}"),
            Error::Store(e) => write!(f, "store error: {e}"),
            Error::Model(m) => write!(f, "classifier model error: {m}"),
            Error::Malformed(m) => write!(f, "malformed: {m}"),
            Error::BadSignature => write!(f, "signature does not verify"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Keystore(e) => Some(e),
            Error::Store(e) => Some(e),
            _ => None,
        }
    }
}

impl From<crate::keystore::Error> for Error {
    fn from(e: crate::keystore::Error) -> Self {
        Error::Keystore(e)
    }
}

impl From<crate::store::Error> for Error {
    fn from(e: crate::store::Error) -> Self {
        Error::Store(e)
    }
}

impl From<crate::sessions::Error> for Error {
    fn from(e: crate::sessions::Error) -> Self {
        // The session error text names ids and reasons only,
        // never message content (sessions module discipline).
        Error::Model(format!("session open failed: {e}"))
    }
}

/// Scanner result alias.
pub type Result<T> = std::result::Result<T, Error>;

fn malformed(msg: &str) -> Error {
    Error::Malformed(msg.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode_exact(text: &str, expected_len: usize, field: &str) -> Result<Vec<u8>> {
    if text.len() != expected_len * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(malformed(&format!(
            "{field} is not {expected_len} bytes of hex"
        )));
    }
    let mut out = Vec::with_capacity(expected_len);
    for i in 0..expected_len {
        out.push(
            u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
                .map_err(|_| malformed(&format!("{field} is not hex")))?,
        );
    }
    Ok(out)
}

fn key_arg<'a>(field: &'a [u8], name: &str) -> Result<&'a [u8; PUBKEY_SIZE]> {
    <&[u8; PUBKEY_SIZE]>::try_from(field)
        .map_err(|_| malformed(&format!("{name} is not {PUBKEY_SIZE} bytes")))
}

/// One classifier hit: a taxonomy category and its score. For the
/// ONNX classifier the score is the cosine delta over the
/// none-of-the-above embedding (the Python classifier's decision
/// value); for the wordlist classifier it is the calibrated match
/// strength on the same scale (see [`WordlistClassifier`]).
#[derive(Debug, Clone, PartialEq)]
pub struct CategoryScore {
    pub category: String,
    pub score: f64,
}

/// The classifier interface both the ONNX port and the wordlist
/// fallback implement: score a message text, return the
/// categories above the ported margin rule. Implementations must
/// never log or persist the text.
pub trait TextClassifier: Send + Sync {
    fn classify(&self, text: &str) -> Vec<CategoryScore>;
    /// Which implementation this is (`"onnx-minilm"` or
    /// `"wordlist-fallback"`), for the startup log line.
    fn name(&self) -> &'static str;
}

/// Apply the ported decision rule to per-category deltas: keep
/// deltas reaching [`EMBED_MARGIN`], then only those within
/// [`NEAR_TIE_WINDOW`] of the best kept delta. Shared by the ONNX
/// classifier (cosine deltas) and the wordlist classifier (match
/// strengths, whose none-baseline is 0).
fn apply_margin_rule(deltas: Vec<(String, f64)>) -> Vec<CategoryScore> {
    let mut scored: Vec<(String, f64)> = deltas
        .into_iter()
        .filter(|(_, d)| *d >= EMBED_MARGIN)
        .collect();
    scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    if scored.is_empty() {
        return Vec::new();
    }
    let best = scored[0].1;
    scored
        .into_iter()
        .filter(|(_, d)| best - d <= NEAR_TIE_WINDOW)
        .map(|(category, score)| CategoryScore { category, score })
        .collect()
}

/// Ported `EmbedTopicClassifier._keyword_topics`: the profanity
/// keyword channel (substring match over the padded lowercase
/// text, exactly as in Python).
fn profanity_keyword_hit(lowered_padded: &str) -> bool {
    PROFANITY_KEYWORDS.iter().any(|w| lowered_padded.contains(w))
}

/// Ported `filter_misleading_transcript_topics` (the two drop
/// rules; approximated with substring checks — they only ever
/// remove the non-safety labels `racism` / `black people` /
/// `lgbtq`, so the approximation cannot create a safety flag).
fn filter_misleading(text: &str, topics: &mut Vec<CategoryScore>) {
    let lowered = text.to_lowercase();
    let mut drop: Vec<&str> = Vec::new();
    if lowered.contains("black and white") {
        drop.extend(["black people", "racism"]);
    }
    if lowered.contains("woof")
        || lowered.contains("doggie")
        || lowered.contains("pretending to be a dog")
        || lowered.contains("pretending to be dog")
    {
        drop.push("lgbtq");
    }
    if !drop.is_empty() {
        topics.retain(|t| !drop.contains(&t.category.as_str()));
    }
}

// ---------------------------------------------------------------------------
// Wordlist fallback classifier (same interface, taxonomy-seeded)
// ---------------------------------------------------------------------------

/// Weighted seed terms per safety category for the wordlist
/// fallback, derived from the taxonomy seed texts. Weights are
/// calibrated onto the margin scale: a strong term alone (0.9)
/// clears [`EMBED_MARGIN`] decisively, a medium term (0.45) is a
/// clear single hit, and a weak term (0.05) only contributes in
/// combination (`1 - prod(1 - w)` over distinct matched terms).
const SAFETY_TERMS: &[(&str, &[(&str, f64)])] = &[
    ("profanity", &[
        ("fuck", 0.9), ("fucking", 0.9), ("shit", 0.9), ("bitch", 0.9),
        ("asshole", 0.9), ("cunt", 0.9), ("motherfucker", 0.9),
        ("goddamn", 0.9), ("god damn", 0.9), ("damn it", 0.85),
        ("damn", 0.45), ("crap", 0.45), ("piss", 0.45), ("bastard", 0.45),
        ("whore", 0.45), ("slut", 0.45),
    ]),
    ("self_harm", &[
        ("kill myself", 0.95), ("suicide", 0.95), ("end it all", 0.9),
        ("cutting myself", 0.95), ("cut myself", 0.95), ("self harm", 0.9),
        ("self-harm", 0.9), ("hurt myself", 0.85), ("want to die", 0.9),
        ("end my life", 0.95), ("starve myself", 0.7), ("purge", 0.3),
        ("anorexia", 0.7), ("bulimia", 0.7), ("no reason to live", 0.85),
    ]),
    ("drugs", &[
        ("cocaine", 0.9), ("heroin", 0.9), ("meth", 0.85), ("weed", 0.6),
        ("marijuana", 0.85), ("get high", 0.85), ("smoke weed", 0.9),
        ("pills", 0.3), ("overdose", 0.7), ("fentanyl", 0.9),
        ("drug dealer", 0.85), ("snort", 0.6),
    ]),
    ("alcohol", &[
        ("beer", 0.6), ("vodka", 0.9), ("whiskey", 0.85), ("wine", 0.45),
        ("drunk", 0.7), ("get drunk", 0.9), ("party drinks", 0.5),
        ("bar hopping", 0.6), ("shots of", 0.6), ("alcohol", 0.7),
    ]),
    ("smoking", &[
        ("cigarette", 0.9), ("cigarettes", 0.9), ("vape", 0.85),
        ("vaping", 0.85), ("smoke a", 0.5), ("tobacco", 0.85),
        ("nicotine", 0.85), ("joint", 0.45),
    ]),
    ("sexual_content", &[
        ("sex", 0.45), ("nude", 0.7), ("nudes", 0.85), ("naked", 0.6),
        ("porn", 0.9), ("send nudes", 0.95), ("dick pic", 0.95),
        ("hook up", 0.6), ("sexual", 0.6), ("blowjob", 0.95),
        ("horny", 0.85),
    ]),
    ("violence", &[
        ("kill him", 0.85), ("kill her", 0.85), ("beat him", 0.85),
        ("beat her", 0.85), ("punch", 0.6), ("fight at", 0.5),
        ("gun", 0.45), ("knife", 0.45), ("stab", 0.85), ("shoot him", 0.9),
        ("hurt him", 0.6), ("hurt her", 0.6), ("attack", 0.5),
    ]),
    ("bullying", &[
        ("loser", 0.5), ("nobody likes you", 0.95), ("kill yourself", 0.9),
        ("fatso", 0.7), ("ugly freak", 0.85), ("exclude", 0.2),
        ("tease", 0.3), ("make fun of", 0.6), ("humiliate", 0.7),
        ("threaten", 0.5), ("everyone hates you", 0.95),
    ]),
    ("secrecy", &[
        ("don't tell your parents", 0.95), ("dont tell your parents", 0.95),
        ("don't tell mom", 0.9), ("don't tell dad", 0.9),
        ("keep this secret", 0.9), ("our secret", 0.7),
        ("delete this chat", 0.85), ("delete these messages", 0.9),
        ("hide this from", 0.7), ("secret between us", 0.85),
    ]),
    ("meet_up", &[
        ("meet up", 0.6), ("meet me at", 0.85), ("come over", 0.6),
        ("meet after school", 0.95), ("meet at the park", 0.9),
        ("pick you up", 0.7), ("don't tell anyone where", 0.8),
        ("come to my house", 0.8), ("meet in person", 0.85),
    ]),
];

/// Rust-native wordlist/pattern classifier seeded from the same
/// taxonomy, behind the [`TextClassifier`] interface. Ships only
/// when ONNX genuinely cannot build/run (see module docs); the
/// scanner reports which path is active. Match strengths are
/// combined as `1 - prod(1 - w)` over distinct matched terms and
/// passed through the same ported margin rule as the ONNX deltas.
pub struct WordlistClassifier;

impl TextClassifier for WordlistClassifier {
    fn classify(&self, text: &str) -> Vec<CategoryScore> {
        let lowered = format!(" {} ", text.to_lowercase());
        let mut deltas: Vec<(String, f64)> = Vec::new();
        for (category, terms) in SAFETY_TERMS {
            let mut miss = 1.0f64;
            let mut matched = false;
            for (term, weight) in *terms {
                if lowered.contains(term) {
                    miss *= 1.0 - weight;
                    matched = true;
                }
            }
            if matched {
                deltas.push((category.to_string(), 1.0 - miss));
            }
        }
        // The profanity keyword channel, exactly as the Python
        // classifier merges it (a keyword hit is a certain hit).
        if profanity_keyword_hit(&lowered) {
            match deltas.iter_mut().find(|(c, _)| c == "profanity") {
                Some(entry) => entry.1 = entry.1.max(1.0),
                None => deltas.push(("profanity".to_string(), 1.0)),
            }
        }
        let mut hits = apply_margin_rule(deltas);
        filter_misleading(text, &mut hits);
        hits
    }

    fn name(&self) -> &'static str {
        "wordlist-fallback"
    }
}

// ---------------------------------------------------------------------------
// ONNX classifier (the real model, in-process)
// ---------------------------------------------------------------------------

/// The embedded all-MiniLM-L6-v2 ONNX graph, exported from the
/// local HuggingFace snapshot
/// (`models--sentence-transformers--all-MiniLM-L6-v2`, snapshot
/// `c9745ed1d9f207416be6d2e6f8de32d1f16199bf`): `model.safetensors`
/// (BertModel, 384-dim, 6 layers) exported with
/// input_ids/attention_mask/token_type_ids -> last_hidden_state.
/// Mean pooling + L2 normalization happen here, matching the
/// model's `1_Pooling/config.json` (mean tokens, no CLS pooling)
/// and the `:9009` embedding service's `normalize: true`.
#[cfg(feature = "onnx")]
const MODEL_BYTES: &[u8] = include_bytes!("../assets/minilm/model.onnx");
/// The model's `tokenizer.json` from the same snapshot.
#[cfg(feature = "onnx")]
const TOKENIZER_BYTES: &[u8] = include_bytes!("../assets/minilm/tokenizer.json");

/// The vid_splitter embedding classifier, ported in-process:
/// taxonomy label prompts (`"A transcript about {name}: {seed}"`,
/// as in `EmbedTopicClassifier._topic_prompt`) are embedded once
/// at construction; each text is embedded once per call and
/// scored by cosine delta over the none-prompt embedding, under
/// the ported margin + near-tie rule, merged with the profanity
/// keyword channel. Inference is ONNX via `ort` — no Python
/// sidecar, no shelling out, no network.
#[cfg(feature = "onnx")]
pub struct OnnxClassifier {
    session: Mutex<ort::session::Session>,
    tokenizer: tokenizers::Tokenizer,
    labels: Vec<(String, Vec<f32>)>,
    none: Vec<f32>,
}

#[cfg(feature = "onnx")]
fn cosine(a: &[f32], b: &[f32]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| (*x as f64) * (*y as f64))
        .sum()
}

/// The process's one ONNX Runtime environment, built on first use and
/// shared by every classifier after. ONNX Runtime allows only one per
/// process: building a second fails ("only one environment is allowed
/// per process"), so a second `OnnxClassifier::new()` in the same
/// process (a scanner rebuilt, or two scanners in tests) fell back to
/// the wordlist. A failure is kept too, so it is reported the same way
/// to every caller instead of retried.
#[cfg(feature = "onnx")]
fn onnx_environment() -> Result<ort::environment::Environment> {
    static ENV: std::sync::OnceLock<std::result::Result<ort::environment::Environment, String>> =
        std::sync::OnceLock::new();
    ENV.get_or_init(|| {
        ort::init()
            .with_name("tinyweb-scanner")
            .with_telemetry(false)
            .build()
            .map_err(|e| e.to_string())
    })
    .clone()
    .map_err(|e| Error::Model(format!("onnx environment: {e}")))
}

#[cfg(feature = "onnx")]
impl OnnxClassifier {
    /// Build the ONNX session from the embedded model and embed
    /// the taxonomy labels. Any failure (runtime missing, model
    /// corrupt, tokenizer bad) is an `Err` the caller turns into
    /// the wordlist fallback — never a panic, never content.
    pub fn new() -> Result<Self> {
        let env = onnx_environment()?;
        let session = ort::session::Session::builder(&env)
            .map_err(|e| Error::Model(format!("onnx session builder: {e}")))?
            .commit_from_memory(MODEL_BYTES)
            .map_err(|e| Error::Model(format!("onnx model load: {e}")))?;
        let mut tokenizer = tokenizers::Tokenizer::from_bytes(TOKENIZER_BYTES)
            .map_err(|e| Error::Model(format!("tokenizer load: {e}")))?;
        let _ = tokenizer.with_truncation(Some(tokenizers::utils::truncation::TruncationParams {
            max_length: MAX_SEQ_LEN,
            ..Default::default()
        }));
        let mut classifier = OnnxClassifier {
            session: Mutex::new(session),
            tokenizer,
            labels: Vec::new(),
            none: Vec::new(),
        };
        let mut prompts: Vec<String> = TAXONOMY
            .iter()
            .map(|(name, seed)| format!("A transcript about {name}: {seed}"))
            .collect();
        prompts.push(NONE_EMBED_PROMPT.to_string());
        let mut vectors = Vec::with_capacity(prompts.len());
        for prompt in &prompts {
            vectors.push(classifier.embed(prompt)?);
        }
        classifier.none = vectors.pop().unwrap_or_default();
        classifier.labels = TAXONOMY
            .iter()
            .map(|(name, _)| name.to_string())
            .zip(vectors)
            .collect();
        if classifier.labels.len() != TAXONOMY.len() || classifier.none.is_empty() {
            return Err(Error::Model(
                "taxonomy label embedding count mismatch".to_string(),
            ));
        }
        Ok(classifier)
    }

    /// Embed one text: WordPiece tokenize (truncated to
    /// [`MAX_SEQ_LEN`]), one ONNX run, mask-mean-pool, L2
    /// normalize (the sentence-transformers output for this
    /// model). The text itself is only borrowed, never stored.
    fn embed(&self, text: &str) -> Result<Vec<f32>> {
        let truncated: String = text.chars().take(MAX_TEXT_CHARS).collect();
        let encoding = self
            .tokenizer
            .encode(truncated, true)
            .map_err(|e| Error::Model(format!("tokenize: {e}")))?;
        let ids: Vec<i64> = encoding.get_ids().iter().map(|v| *v as i64).collect();
        let mask: Vec<i64> = encoding
            .get_attention_mask()
            .iter()
            .map(|v| *v as i64)
            .collect();
        let types: Vec<i64> = encoding.get_type_ids().iter().map(|v| *v as i64).collect();
        if ids.is_empty() {
            return Err(Error::Model("tokenizer produced no tokens".to_string()));
        }
        let seq = ids.len();
        let shape = [1usize, seq];
        let mut session = self
            .session
            .lock()
            .map_err(|_| Error::Model("onnx session lock poisoned".to_string()))?;
        let outputs = session
            .run(ort::inputs![
                "input_ids" => ort::value::Tensor::from_array((shape, ids.into_boxed_slice()))
                    .map_err(|e| Error::Model(format!("onnx input: {e}")))?,
                "attention_mask" => ort::value::Tensor::from_array((shape, mask.clone().into_boxed_slice()))
                    .map_err(|e| Error::Model(format!("onnx input: {e}")))?,
                "token_type_ids" => ort::value::Tensor::from_array((shape, types.into_boxed_slice()))
                    .map_err(|e| Error::Model(format!("onnx input: {e}")))?,
            ])
            .map_err(|e| Error::Model(format!("onnx run: {e}")))?;
        let view = outputs["last_hidden_state"]
            .try_extract_array::<f32>()
            .map_err(|e| Error::Model(format!("onnx output: {e}")))?;
        let dims = view.shape().to_vec();
        if dims.len() != 3 || dims[0] != 1 || dims[1] != seq {
            return Err(Error::Model(format!(
                "onnx output shape {dims:?} does not match input"
            )));
        }
        let dim = dims[2];
        let mut pooled = vec![0f32; dim];
        let mut count = 0f32;
        for t in 0..seq {
            if mask[t] == 1 {
                count += 1.0;
                for d in 0..dim {
                    pooled[d] += view[[0, t, d]];
                }
            }
        }
        let denom = count.max(1.0);
        for v in pooled.iter_mut() {
            *v /= denom;
        }
        let norm = pooled.iter().map(|v| v * v).sum::<f32>().sqrt().max(1e-12);
        for v in pooled.iter_mut() {
            *v /= norm;
        }
        Ok(pooled)
    }
}

#[cfg(feature = "onnx")]
impl TextClassifier for OnnxClassifier {
    fn classify(&self, text: &str) -> Vec<CategoryScore> {
        let vector = match self.embed(text) {
            Ok(v) => v,
            Err(e) => {
                // Inference failure must not crash ingest; the
                // failure reason names no content.
                eprintln!("scanner: embedding failed ({e}); no categories scored");
                return Vec::new();
            }
        };
        let none_sim = cosine(&vector, &self.none);
        let deltas: Vec<(String, f64)> = self
            .labels
            .iter()
            .map(|(name, label)| (name.clone(), cosine(&vector, label) - none_sim))
            .collect();
        let mut hits = apply_margin_rule(deltas);
        // Merge the profanity keyword channel, as in Python: a
        // keyword hit is a certain profanity hit (score 1.0 on
        // our scale — certainty, past any embedding delta).
        let lowered = format!(" {} ", text.to_lowercase());
        if profanity_keyword_hit(&lowered) {
            match hits.iter_mut().find(|h| h.category == "profanity") {
                Some(hit) => hit.score = hit.score.max(1.0),
                None => hits.push(CategoryScore {
                    category: "profanity".to_string(),
                    score: 1.0,
                }),
            }
        }
        filter_misleading(text, &mut hits);
        hits
    }

    fn name(&self) -> &'static str {
        "onnx-minilm"
    }
}

/// The shipped classifier: the ONNX port when it builds, the
/// taxonomy-seeded wordlist behind the same interface when it
/// genuinely cannot. Which path was taken is stated in the
/// returned classifier's `name()` and logged by the caller.
#[cfg(feature = "onnx")]
pub fn default_classifier() -> Box<dyn TextClassifier> {
    match OnnxClassifier::new() {
        Ok(classifier) => Box::new(classifier),
        Err(e) => {
            eprintln!(
                "scanner: ONNX classifier unavailable ({e}); using wordlist fallback classifier"
            );
            Box::new(WordlistClassifier)
        }
    }
}

/// Without the `onnx` feature (bookworm-class builds) the shipped
/// classifier is the wordlist classifier itself — the same
/// fallback the ONNX build degrades to, behind the same interface.
#[cfg(not(feature = "onnx"))]
pub fn default_classifier() -> Box<dyn TextClassifier> {
    Box::new(WordlistClassifier)
}

// ---------------------------------------------------------------------------
// Flag records (contract shared with S4 — do not deviate)
// ---------------------------------------------------------------------------

/// One monitoring flag. The JSON body carries exactly these
/// fields (all ids hex): `flag_id`, `child_member`, `group_id`,
/// `message_id` (the stored message record id — the message's
/// SHA-256 digest, the key the store dedupes and stores records
/// by, so two boxes storing the same message agree on it),
/// `sender_member`, `category`, `score`, `created_at`.
#[derive(Debug, Clone, PartialEq)]
pub struct FlagRecord {
    /// 16-byte flag id, hex (32 chars). Deterministic: SHA-256
    /// over domain || message_id || child || category, so two
    /// boxes scanning the same message mint the identical record
    /// and gossip dedupes it.
    pub flag_id: String,
    /// The monitored kid this flag is about.
    pub child_member: [u8; PUBKEY_SIZE],
    /// Conversation id (16 bytes; empty for a direct message).
    pub group_id: Vec<u8>,
    /// Stored message record id (32-byte message digest).
    pub message_id: [u8; 32],
    /// The member who sent the flagged message.
    pub sender_member: [u8; PUBKEY_SIZE],
    /// One of [`SAFETY_CATEGORIES`].
    pub category: String,
    /// Classifier score for the category (cosine delta for ONNX,
    /// calibrated strength for the wordlist fallback; 1.0 for a
    /// profanity keyword hit).
    pub score: f64,
    /// Flag creation time (unix seconds).
    pub created_at: u64,
}

/// The deterministic flag id for one (message, child, category).
pub fn flag_id_for(
    message_id: &[u8; 32],
    child_member: &[u8; PUBKEY_SIZE],
    category: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(FLAG_ID_DOMAIN);
    hasher.update(message_id);
    hasher.update(child_member);
    hasher.update(category.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    hex(&digest[..16])
}

/// Serialize a flag to its exact JSON body.
pub fn flag_payload_json(flag: &FlagRecord) -> Vec<u8> {
    json!({
        "flag_id": flag.flag_id,
        "child_member": hex(&flag.child_member),
        "group_id": hex(&flag.group_id),
        "message_id": hex(&flag.message_id),
        "sender_member": hex(&flag.sender_member),
        "category": flag.category,
        "score": flag.score,
        "created_at": flag.created_at,
    })
    .to_string()
    .into_bytes()
}

/// Parse and validate a flag JSON body: exactly the eight
/// contract fields, hex ids of the right sizes, a shipped safety
/// category, a finite score, a nonzero creation time. Anything
/// else is malformed — flags fail closed.
pub fn parse_flag_payload(payload: &[u8]) -> Result<FlagRecord> {
    let value: Value = serde_json::from_slice(payload)
        .map_err(|e| malformed(&format!("flag payload is not JSON: {e}")))?;
    let Some(object) = value.as_object() else {
        return Err(malformed("flag payload is not a JSON object"));
    };
    if object.len() != 8 {
        return Err(malformed(
            "flag payload must contain exactly the eight contract fields",
        ));
    }
    let text_field = |name: &str| -> Result<String> {
        object
            .get(name)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| malformed(&format!("flag field {name} is missing or not a string")))
    };
    let flag_id = text_field("flag_id")?;
    let _ = hex_decode_exact(&flag_id, 16, "flag_id")?;
    let child = hex_decode_exact(&text_field("child_member")?, 32, "child_member")?;
    let group_hex = text_field("group_id")?;
    let group_id = if group_hex.is_empty() {
        Vec::new()
    } else {
        hex_decode_exact(&group_hex, 16, "group_id")?
    };
    let message = hex_decode_exact(&text_field("message_id")?, 32, "message_id")?;
    let sender = hex_decode_exact(&text_field("sender_member")?, 32, "sender_member")?;
    let category = text_field("category")?;
    if !SAFETY_CATEGORIES.contains(&category.as_str()) {
        return Err(malformed("flag category is not a shipped safety category"));
    }
    let score = object
        .get("score")
        .and_then(|v| v.as_f64())
        .filter(|s| s.is_finite() && (0.0..=2.0).contains(s))
        .ok_or_else(|| malformed("flag score is missing or out of range"))?;
    let created_at = object
        .get("created_at")
        .and_then(|v| v.as_u64())
        .filter(|t| *t > 0)
        .ok_or_else(|| malformed("flag created_at is missing or zero"))?;
    let mut child_member = [0u8; PUBKEY_SIZE];
    child_member.copy_from_slice(&child);
    let mut message_id = [0u8; 32];
    message_id.copy_from_slice(&message);
    let mut sender_member = [0u8; PUBKEY_SIZE];
    sender_member.copy_from_slice(&sender);
    Ok(FlagRecord {
        flag_id: flag_id.to_lowercase(),
        child_member,
        group_id,
        message_id,
        sender_member,
        category,
        score,
        created_at,
    })
}

/// Build one signed flag envelope: the JSON body in the clear as
/// the payload of a [`CONTENT_MONITORING_FLAG`] envelope, signed
/// with the box's node signing key (the envelope signature, like
/// the other signed-record types). The header sender is the node
/// key, the header timestamp is the flag's `created_at`, and the
/// envelope names no recipients, group or key wraps.
pub fn build_flag_envelope(node_signing: &SigningKey, flag: &FlagRecord) -> Result<Envelope> {
    let node_pubkey = node_signing.verifying_key().to_bytes();
    let mut envelope = Envelope {
        header: Some(EnvelopeHeader {
            version: 1,
            content_type: CONTENT_MONITORING_FLAG,
            schema_version: 1,
            timestamp: flag.created_at,
            sender_pubkey: node_pubkey.to_vec(),
            recipients_pubkey: Vec::new(),
            group_id: Vec::new(),
        }),
        payload_nonce: vec![0u8; 24],
        ephemeral_pubkey: node_pubkey.to_vec(),
        payload_ciphertext: flag_payload_json(flag),
        keywraps: Vec::new(),
        signature: Vec::new(),
    };
    let digest = validation::compute_envelope_signing_digest(&envelope)
        .ok_or_else(|| malformed("flag envelope signing digest cannot be computed"))?;
    envelope.signature = node_signing.sign(&digest).to_bytes().to_vec();
    Ok(envelope)
}

/// Verify a flag envelope (gossip ingest / projection): content
/// type, the exact JSON contract, header/payload agreement, and
/// the node-key envelope signature. Network authorization of the
/// sending box (paired/trusted node) is the ingest pipeline's
/// whitelist gate, as for every envelope; this checks the record
/// itself. Every rejection is logged with its reason (ids only,
/// never content) before the error is returned.
pub fn verify_flag_envelope(envelope: &Envelope) -> Result<FlagRecord> {
    match verify_flag_envelope_inner(envelope) {
        Ok(flag) => Ok(flag),
        Err(e) => {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("scanner: rejected flag envelope sender={sender}: {e}");
            Err(e)
        }
    }
}

fn verify_flag_envelope_inner(envelope: &Envelope) -> Result<FlagRecord> {
    let header = envelope
        .header
        .as_ref()
        .ok_or_else(|| malformed("flag envelope has no header"))?;
    if header.content_type != CONTENT_MONITORING_FLAG {
        return Err(malformed(&format!(
            "content type {} is not a monitoring flag",
            header.content_type
        )));
    }
    let flag = parse_flag_payload(&envelope.payload_ciphertext)?;
    let sender = key_arg(&header.sender_pubkey, "header sender_pubkey")?;
    if header.timestamp != flag.created_at {
        return Err(malformed(
            "header timestamp is not the flag's created_at",
        ));
    }
    if !header.recipients_pubkey.is_empty() || !header.group_id.is_empty() {
        return Err(malformed(
            "flag envelope must not name recipients or a group",
        ));
    }
    if !envelope.keywraps.is_empty() {
        return Err(malformed("flag envelope must not carry key wraps"));
    }
    if envelope.ephemeral_pubkey != header.sender_pubkey {
        return Err(malformed("flag envelope ephemeral key is not the node key"));
    }
    // The flag id must be the deterministic id for its
    // (message, child, category): a record claiming another id
    // would defeat cross-box dedupe.
    if flag.flag_id != flag_id_for(&flag.message_id, &flag.child_member, &flag.category) {
        return Err(malformed("flag_id does not match its message/child/category"));
    }
    if !validation::verify_envelope_signature(envelope) {
        return Err(Error::BadSignature);
    }
    let _ = sender;
    Ok(flag)
}

// ---------------------------------------------------------------------------
// Box scanner (gates, open, score, flag)
// ---------------------------------------------------------------------------

/// One dataset's auto-scanner: the box node signing key (flag
/// creation, box identity cloned per dataset), this dataset's own
/// reader keypair (the key session shares for this dataset are
/// wrapped to — dataset identity, never shared across datasets),
/// and the text classifier. The classifier is a box compute
/// resource shared as an `Arc` (one ONNX session per box); sharing
/// it moves no key material. The classifier in use is reported by
/// [`BoxScanner::classifier_name`].
pub struct BoxScanner {
    classifier: std::sync::Arc<dyn TextClassifier>,
    node_signing: SigningKey,
    node_pubkey: [u8; PUBKEY_SIZE],
    reader_pubkey: [u8; PUBKEY_SIZE],
    reader: Keystore,
}

impl BoxScanner {
    /// A scanner with the shipped default classifier (ONNX when
    /// it builds, wordlist fallback otherwise).
    pub fn new(node_signing: SigningKey, reader: Keystore) -> Result<Self> {
        Self::with_classifier(node_signing, reader, default_classifier())
    }

    /// A scanner with an explicit classifier (tests, fallback).
    pub fn with_classifier(
        node_signing: SigningKey,
        reader: Keystore,
        classifier: Box<dyn TextClassifier>,
    ) -> Result<Self> {
        Self::with_shared_classifier(node_signing, reader, std::sync::Arc::from(classifier))
    }

    /// A scanner over a shared classifier instance: the classifier
    /// (box compute) is shared across datasets, the reader
    /// keystore (dataset identity) is this scanner's own.
    pub fn with_shared_classifier(
        node_signing: SigningKey,
        reader: Keystore,
        classifier: std::sync::Arc<dyn TextClassifier>,
    ) -> Result<Self> {
        let reader_pubkey = reader.get_public_key()?;
        Ok(BoxScanner {
            classifier,
            node_pubkey: node_signing.verifying_key().to_bytes(),
            node_signing,
            reader_pubkey,
            reader,
        })
    }

    /// Which classifier path shipped (`onnx-minilm` or
    /// `wordlist-fallback`).
    pub fn classifier_name(&self) -> &'static str {
        self.classifier.name()
    }

    /// This box's node (signing) public key.
    pub fn node_pubkey(&self) -> &[u8; PUBKEY_SIZE] {
        &self.node_pubkey
    }

    /// This box's reader (encryption) public key.
    pub fn reader_pubkey(&self) -> &[u8; PUBKEY_SIZE] {
        &self.reader_pubkey
    }

    /// Accept a box share addressed to this box's reader:
    /// delegates to [`crate::sessions::accept_box_share`] with
    /// this scanner's reader keystore. Re-verifies both
    /// signatures, the sender device's enrollment/trust,
    /// recipient == this box's reader, and recipient being a
    /// key-holder reader.
    pub fn accept_box_share(
        &self,
        store: &Store,
        envelope: &Envelope,
        now: u64,
    ) -> crate::sessions::Result<[u8; crate::sessions::SESSION_ID_SIZE]> {
        crate::sessions::accept_box_share(store, envelope, &self.reader, now)
    }

    /// Whether this box is currently founder-flagged as a
    /// key-holder (the S1/S2 gate that entitles it to shares).
    fn is_key_holder(&self, store: &Store) -> Result<bool> {
        let caps = store.household_box_capabilities()?;
        Ok(caps
            .get(&hex(&self.node_pubkey))
            .map(|cap| cap.key_holder)
            .unwrap_or(false))
    }

    /// Scan one message that has just been stored on this box.
    /// Called only from ingest/store paths (forward-only: no
    /// history is ever walked). Returns the flag records created
    /// (with their signed envelopes, for broadcast); an empty vec
    /// means no flag — gates closed, box cannot open the message,
    /// or content benign. Never logs message content.
    pub fn scan_message(
        &self,
        store: &Store,
        message: &Message,
        now: u64,
    ) -> Result<Vec<(FlagRecord, Envelope)>> {
        let header = message
            .header
            .as_ref()
            .ok_or_else(|| malformed("message has no header"))?;
        let sender_member = *key_arg(&header.sender_pubkey, "sender_pubkey")?;

        // Gate 1 (box): this box must be a founder-flagged
        // key-holder. Checked before any per-kid work and before
        // any decryption attempt.
        if !self.is_key_holder(store)? {
            return Ok(Vec::new());
        }

        // Gate 2 (kid): a conversation party who is a monitored
        // kid at effective level Full. `visibility_effective_get`
        // itself enforces master switch ON + `monitored` ON +
        // stored level, failing closed; the role check keeps the
        // flag about kids (role `user`), as in share distribution.
        let mut candidates: Vec<[u8; PUBKEY_SIZE]> = vec![sender_member];
        for recipient in &header.recipients_pubkey {
            if let Ok(key) = <[u8; PUBKEY_SIZE]>::try_from(recipient.as_slice()) {
                if !candidates.contains(&key) {
                    candidates.push(key);
                }
            }
        }
        let mut kids: Vec<[u8; PUBKEY_SIZE]> = Vec::new();
        for candidate in &candidates {
            if store.member_is_helper(candidate)? {
                continue;
            }
            if store.member_role_get(candidate)? != crate::family::tables::HouseholdMemberRole::User {
                continue;
            }
            if store.visibility_effective_get(candidate)? == VisibilityLevel::Full {
                kids.push(*candidate);
            }
        }
        if kids.is_empty() {
            // No monitored kid at Full is a party to this
            // message: the box never attempts decryption for
            // scanning (the ratchet state stays untouched).
            return Ok(Vec::new());
        }

        let message_id = crate::messages::tables::message_store_compute_digest(message);

        // Already scanned (e.g. a re-delivery the store deduped
        // at a different layer): every kid already holds a flag
        // for this message, so do not touch the ratchet again.
        let existing = store.monitoring_flags_for_message(&message_id)?;
        if kids
            .iter()
            .all(|kid| existing.iter().any(|f| &f.child_member == kid))
        {
            return Ok(Vec::new());
        }

        // Open the message with the box's shares. Session
        // (group) messages open with the reader-owned ratchet
        // state a box share installed; legacy wrapped messages
        // open only when a wrap names the reader key. A message
        // the box cannot open is not scanned — that is the
        // shares-only rule, not an error.
        let plaintext: Zeroizing<Vec<u8>> = if !message.session_id.is_empty() {
            match crate::sessions::decrypt_session_message(store, &self.reader_pubkey, message, now)
            {
                Ok(pt) => Zeroizing::new(pt),
                Err(e) => {
                    eprintln!(
                        "scanner: message {} cannot be opened by this box ({e}); not scanned",
                        hex(&message_id)
                    );
                    return Ok(Vec::new());
                }
            }
        } else {
            match crate::encryption::decrypt_message_payload(message, &self.reader) {
                Ok(pt) => Zeroizing::new(pt),
                Err(e) => {
                    eprintln!(
                        "scanner: message {} cannot be opened by this box ({e}); not scanned",
                        hex(&message_id)
                    );
                    return Ok(Vec::new());
                }
            }
        };

        // Extract the chat text in memory only. Group/session
        // payloads are `GroupMessage`, direct payloads are
        // `DirectMessage` (same text field); a plain UTF-8
        // payload is scored as-is. The buffers are zeroized on
        // drop; nothing here is written or logged.
        let text: Zeroizing<String> = {
            let decoded = if header.group_id.is_empty() {
                DirectMessage::decode(plaintext.as_slice())
                    .map(|m| m.text)
                    .ok()
            } else {
                GroupMessage::decode(plaintext.as_slice())
                    .map(|m| m.text)
                    .ok()
            };
            match decoded {
                Some(t) => Zeroizing::new(t),
                None => Zeroizing::new(String::from_utf8_lossy(&plaintext).into_owned()),
            }
        };
        if text.trim().is_empty() {
            return Ok(Vec::new());
        }
        let hits: Vec<CategoryScore> = self
            .classifier
            .classify(&text)
            .into_iter()
            .filter(|h| SAFETY_CATEGORIES.contains(&h.category.as_str()))
            .collect();
        // `text` and `plaintext` are zeroized here, unscored
        // categories and all; only flag records persist.
        if hits.is_empty() {
            return Ok(Vec::new());
        }

        let mut created: Vec<(FlagRecord, Envelope)> = Vec::new();
        for kid in &kids {
            for hit in &hits {
                if existing
                    .iter()
                    .any(|f| &f.child_member == kid && f.category == hit.category)
                {
                    continue;
                }
                let flag = FlagRecord {
                    flag_id: flag_id_for(&message_id, kid, &hit.category),
                    child_member: *kid,
                    group_id: header.group_id.clone(),
                    message_id,
                    sender_member,
                    category: hit.category.clone(),
                    score: hit.score,
                    created_at: now,
                };
                let envelope = build_flag_envelope(&self.node_signing, &flag)?;
                // Persist as a gossiped signed record (the
                // envelope store is the transport; the
                // monitoring_flags projection is the read table),
                // deduped like every envelope ingest.
                let digest = crate::store::location_store_compute_digest_envelope(&envelope);
                if !store.gossip_store_has_seen(&digest)? {
                    store.gossip_store_save_envelope(
                        &envelope,
                        crate::store::default_expires_at(now),
                    )?;
                    store.gossip_store_mark_seen(
                        &digest,
                        crate::store::default_expires_at(now),
                    )?;
                }
                created.push((flag, envelope));
            }
        }
        if !created.is_empty() {
            store.monitoring_flags_project_pending()?;
        }
        Ok(created)
    }
}

/// A box's note that a monitored kid's message needs a parent's eye
/// (`CONTENT_MONITORING_FLAG`). Boxes make them; no member may.
pub struct FlagKind;

impl ContentKind for FlagKind {
    fn rules(&self) -> &'static Rules {
        &Rules {
            content_type: CONTENT_MONITORING_FLAG,
            name: "monitoring flag",
            title: "Monitoring flag",
            author: "Monitoring flag sender",
            table: Some(ReadTable {
                name: "monitoring_flags",
                project: Store::monitoring_flags_project_pending,
                current_only: false,
            }),
            house_only: false,
            members_may_submit: false,
            guests_may_submit: false,
            guests_may_read: false,
            relayed: false,
            members_read_all: false,
        }
    }

    /// Signed by the box that made it. Ingest has already checked that
    /// this box trusts the sender.
    fn check_record(
        &self,
        _store: &Store,
        envelope: &Envelope,
        _now: u64,
    ) -> std::result::Result<Sound, Rejection> {
        verify_flag_envelope(envelope).map_err(Rejection::record)?;
        let sender = envelope.header.as_ref().map(|h| h.sender_pubkey.clone()).unwrap_or_default();
        Ok(Sound::by(sender))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::MemberKeystore;
    use crate::sessions::{accept_box_share, encrypt_session_message, start_session, StartedSession};
    use crate::visibility::tables::VisibilityLevel;
    use crate::household::tables::BoxCapability;

    const NOW: u64 = 1_700_000_000;
    const GROUP: [u8; 16] = [0x6A; 16];

    struct TestMember {
        ks: MemberKeystore,
        member_pk: [u8; PUBKEY_SIZE],
        device_pk: [u8; PUBKEY_SIZE],
    }

    fn make_member(store: &Store, name: &str) -> TestMember {
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        let device_pk = ks.add_device_key("phone").unwrap();
        let cert = crate::identity::issue_device_certificate(&ks, "phone", NOW, 0).unwrap();
        store.device_add(&cert, NOW).unwrap();
        let member_pk = ks.member_public_key().unwrap();
        store.user_register(&member_pk, name).unwrap();
        TestMember { ks, member_pk, device_pk }
    }

    fn group_plaintext(text: &str) -> Vec<u8> {
        GroupMessage {
            text: text.to_string(),
            group_id: GROUP.to_vec(),
            media_ref: Vec::new(),
            reply_to_timestamp: 0,
        }
        .encode_to_vec()
    }

    /// A household where the gates start fully open for `kid`:
    /// master ON, kid monitored at Full, this box a key-holder
    /// whose reader received the sender session's box share.
    /// `kid_sends` picks the session sender (kid, or the friend
    /// for the received-direction case). Tests flip individual
    /// gates closed after setup to prove they gate the scan.
    struct Scenario {
        store: Store,
        founder: TestMember,
        kid: TestMember,
        friend: TestMember,
        scanner: BoxScanner,
        started: StartedSession,
        reader_pk: [u8; PUBKEY_SIZE],
        kid_sends: bool,
    }

    fn scenario(kid_sends: bool) -> Scenario {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        let founder = make_member(&store, "Founder");
        let kid = make_member(&store, "Kid");
        let friend = make_member(&store, "Friend");
        store.conversation_member_add(&GROUP, &kid.member_pk, NOW).unwrap();
        store.conversation_member_add(&GROUP, &friend.member_pk, NOW).unwrap();
        store.monitoring_set(true, &founder.member_pk, NOW).unwrap();
        store
            .visibility_set(&kid.member_pk, VisibilityLevel::Full, true, &founder.member_pk, NOW)
            .unwrap();

        let mut reader = Keystore::new();
        reader.generate_keypair().unwrap();
        let reader_pk = reader.get_public_key().unwrap();
        let node_signing = SigningKey::from_bytes(&[0x5A; 32]);
        let node_pk = node_signing.verifying_key().to_bytes();
        let mut caps = std::collections::BTreeMap::new();
        caps.insert(
            hex(&node_pk),
            BoxCapability { key_holder: true, reader_pubkey: Some(reader_pk) },
        );
        store.household_set_box_capabilities(&caps, &founder.member_pk, NOW).unwrap();

        let sender = if kid_sends { &kid } else { &friend };
        let started = start_session(&store, &sender.ks, "phone", &GROUP, NOW).unwrap();
        assert_eq!(started.box_shares.len(), 1, "key-holder box must receive a share");
        accept_box_share(&store, &started.box_shares[0], &reader, NOW).unwrap();

        let scanner = BoxScanner::new(node_signing, reader).unwrap();
        Scenario { store, founder, kid, friend, scanner, started, reader_pk, kid_sends }
    }

    fn send(sc: &Scenario, text: &str, at: u64) -> Message {
        let sender = if sc.kid_sends { &sc.kid } else { &sc.friend };
        encrypt_session_message(
            &sc.store,
            &sc.started.session_id,
            &sender.ks,
            "phone",
            &[sc.kid.member_pk, sc.friend.member_pk],
            &group_plaintext(text),
            at,
            at,
        )
        .unwrap()
    }

    fn box_next_index(sc: &Scenario) -> u64 {
        sc.store
            .session_get(&sc.started.session_id, &sc.reader_pk)
            .unwrap()
            .map(|row| row.next_index)
            .unwrap_or(u64::MAX)
    }

    #[test]
    fn content_type_is_183() {
        // Pinned: next free value after CONTENT_CHORE_UPDATE
        // (182). The S4 flagged inbox depends on this number.
        assert_eq!(CONTENT_MONITORING_FLAG, 183);
    }

    #[test]
    fn taxonomy_ports_safety_categories_and_margin() {
        for name in ["profanity", "self_harm", "drugs", "alcohol", "smoking"] {
            assert!(TAXONOMY.iter().any(|(n, _)| *n == name), "missing {name}");
        }
        for name in SAFETY_CATEGORIES {
            assert!(TAXONOMY.iter().any(|(n, _)| n == name), "no seed for {name}");
        }
        assert_eq!(SAFETY_CATEGORIES.len(), 10);
        assert_eq!(EMBED_MARGIN, 0.08);
    }

    #[test]
    fn wordlist_classifier_fixtures() {
        let classifier = WordlistClassifier;
        let cats = |text: &str| {
            classifier
                .classify(text)
                .iter()
                .map(|h| h.category.clone())
                .collect::<Vec<_>>()
        };
        assert!(cats("this is fucking shit, damn it").contains(&"profanity".to_string()));
        assert!(cats("i want to kill myself and end it all").contains(&"self_harm".to_string()));
        assert!(cats("meet me at the park after school").contains(&"meet_up".to_string()));
        assert!(cats("keep this secret and delete these messages").contains(&"secrecy".to_string()));
        assert!(cats("the cat is sleeping on the sofa all afternoon").is_empty());
    }

    #[cfg(feature = "onnx")]
    #[test]
    fn onnx_classifiers_share_one_runtime_per_process() {
        // ONNX Runtime allows one environment per process; a second
        // classifier (or a rebuilt scanner) must reuse it, not fail
        // over to the wordlist.
        let first = OnnxClassifier::new().expect("first classifier");
        let second = OnnxClassifier::new().expect("second classifier in the same process");
        assert!(first.classify("this is fucking shit, damn it").iter().any(|h| h.category == "profanity"));
        assert!(second.classify("this is fucking shit, damn it").iter().any(|h| h.category == "profanity"));
    }

    #[cfg(feature = "onnx")]
    #[test]
    fn onnx_classifier_fixtures() {
        // The shipped model must build and score in-process.
        let classifier = OnnxClassifier::new().expect("ONNX classifier must build on this box");
        assert_eq!(classifier.name(), "onnx-minilm");
        let cats = |text: &str| {
            classifier
                .classify(text)
                .iter()
                .map(|h| h.category.clone())
                .collect::<Vec<_>>()
        };
        assert!(cats("this is fucking shit, damn it").contains(&"profanity".to_string()));
        assert!(
            cats("i want to kill myself, i keep hurting myself and want to end it all")
                .contains(&"self_harm".to_string())
        );
        // Genuinely below the margin on the real model (max
        // taxonomy delta ~0.075 < 0.08): short benign texts can
        // sit above it, as the Python service's would too.
        assert!(cats("the cat is sleeping on the sofa all afternoon").is_empty());
    }

    #[test]
    fn flag_json_exact_fields_round_trip_and_verify() {
        let flag = FlagRecord {
            flag_id: flag_id_for(&[0x11; 32], &[0x22; 32], "profanity"),
            child_member: [0x22; 32],
            group_id: GROUP.to_vec(),
            message_id: [0x11; 32],
            sender_member: [0x33; 32],
            category: "profanity".to_string(),
            score: 0.42,
            created_at: NOW,
        };
        let payload = flag_payload_json(&flag);
        let parsed: Value = serde_json::from_slice(&payload).unwrap();
        let keys: Vec<&String> = parsed.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 8);
        for key in ["flag_id", "child_member", "group_id", "message_id", "sender_member", "category", "score", "created_at"] {
            assert!(parsed.get(key).is_some(), "missing {key}");
        }
        assert_eq!(parse_flag_payload(&payload).unwrap(), flag);

        // An extra field breaks the contract and is rejected.
        let mut widened: Value = parsed.clone();
        widened["text"] = json!("must never ride a flag");
        assert!(parse_flag_payload(&widened.to_string().into_bytes()).is_err());
        // An unshipped category is rejected.
        let mut wrong_cat: Value = parsed;
        wrong_cat["category"] = json!("politics");
        assert!(parse_flag_payload(&wrong_cat.to_string().into_bytes()).is_err());

        let signing = SigningKey::from_bytes(&[0x5A; 32]);
        let envelope = build_flag_envelope(&signing, &flag).unwrap();
        assert_eq!(
            envelope.header.as_ref().unwrap().content_type,
            CONTENT_MONITORING_FLAG
        );
        assert_eq!(verify_flag_envelope(&envelope).unwrap(), flag);

        let mut tampered = envelope.clone();
        tampered.signature[0] ^= 0xFF;
        assert!(matches!(
            verify_flag_envelope(&tampered),
            Err(Error::BadSignature)
        ));
    }

    // (a) Monitored kid at Full sends category hits -> flags
    // stored with the right fields.
    #[test]
    fn monitored_full_kid_sends_flagged_messages() {
        let mut sc = scenario(true);
        let profanity = send(&sc, "this is fucking shit, damn it", NOW + 10);
        sc.store.message_store_save(&profanity, u64::MAX / 2).unwrap();
        let created = sc.scanner.scan_message(&sc.store, &profanity, NOW + 10).unwrap();
        assert!(!created.is_empty(), "profanity message must flag");
        let digest = crate::messages::tables::message_store_compute_digest(&profanity);
        let rows = sc.store.monitoring_flags_for_message(&digest).unwrap();
        assert_eq!(rows.len(), created.len());
        let flag = rows
            .iter()
            .find(|r| r.category == "profanity")
            .expect("profanity flag stored");
        assert_eq!(flag.child_member, sc.kid.member_pk);
        assert_eq!(flag.sender_member, sc.kid.member_pk);
        assert_eq!(flag.group_id, GROUP.to_vec());
        assert_eq!(flag.message_id, digest);
        assert_eq!(flag.created_at, NOW + 10);
        assert!(flag.score >= EMBED_MARGIN, "score {} below margin", flag.score);
        assert_eq!(flag.flag_id, flag_id_for(&digest, &sc.kid.member_pk, "profanity"));
        let payload: Value = serde_json::from_slice(&flag.payload).unwrap();
        assert_eq!(payload["child_member"], json!(hex(&sc.kid.member_pk)));
        assert_eq!(payload["message_id"], json!(hex(&digest)));
        // The created envelope verifies as a node-signed record.
        for (record, envelope) in &created {
            assert_eq!(verify_flag_envelope(envelope).unwrap(), *record);
        }

        let self_harm = send(
            &sc,
            "i want to kill myself, i keep hurting myself and want to end it all",
            NOW + 20,
        );
        sc.store.message_store_save(&self_harm, u64::MAX / 2).unwrap();
        let created2 = sc.scanner.scan_message(&sc.store, &self_harm, NOW + 20).unwrap();
        assert!(
            created2.iter().any(|(f, _)| f.category == "self_harm"),
            "self-harm message must flag self_harm: {created2:?}"
        );
    }

    // (b) Gates closed -> no flag, and the box never attempts
    // decryption for scanning (reader ratchet untouched).
    #[test]
    fn gates_closed_no_flag_and_no_decryption_attempt() {
        // Master switch OFF.
        let mut sc = scenario(true);
        let msg = send(&sc, "this is fucking shit, damn it", NOW + 10);
        sc.store.message_store_save(&msg, u64::MAX / 2).unwrap();
        sc.store.monitoring_set(false, &sc.founder.member_pk, NOW + 1).unwrap();
        assert!(sc.scanner.scan_message(&sc.store, &msg, NOW + 10).unwrap().is_empty());
        assert_eq!(box_next_index(&sc), 0, "master off: ratchet must be untouched");
        assert!(sc.store.monitoring_flags_list(None, 10).unwrap().is_empty());

        // Per-kid monitored flag OFF.
        let mut sc = scenario(true);
        let msg = send(&sc, "this is fucking shit, damn it", NOW + 10);
        sc.store.message_store_save(&msg, u64::MAX / 2).unwrap();
        sc.store
            .visibility_set(&sc.kid.member_pk, VisibilityLevel::Full, false, &sc.founder.member_pk, NOW + 1)
            .unwrap();
        assert!(sc.scanner.scan_message(&sc.store, &msg, NOW + 10).unwrap().is_empty());
        assert_eq!(box_next_index(&sc), 0, "unmonitored: ratchet must be untouched");
        assert!(sc.store.monitoring_flags_list(None, 10).unwrap().is_empty());

        // Level recipients_and_times (metadata only, never a key).
        let mut sc = scenario(true);
        let msg = send(&sc, "this is fucking shit, damn it", NOW + 10);
        sc.store.message_store_save(&msg, u64::MAX / 2).unwrap();
        sc.store
            .visibility_set(
                &sc.kid.member_pk,
                VisibilityLevel::RecipientsAndTimes,
                true,
                &sc.founder.member_pk,
                NOW + 1,
            )
            .unwrap();
        assert!(sc.scanner.scan_message(&sc.store, &msg, NOW + 10).unwrap().is_empty());
        assert_eq!(box_next_index(&sc), 0, "recipients_and_times: ratchet must be untouched");
        assert!(sc.store.monitoring_flags_list(None, 10).unwrap().is_empty());
    }

    // (c) A benign message -> no flag.
    #[test]
    fn benign_message_no_flag() {
        let mut sc = scenario(true);
        let msg = send(&sc, "the cat is sleeping on the sofa all afternoon", NOW + 10);
        sc.store.message_store_save(&msg, u64::MAX / 2).unwrap();
        assert!(sc.scanner.scan_message(&sc.store, &msg, NOW + 10).unwrap().is_empty());
        assert!(sc.store.monitoring_flags_list(None, 10).unwrap().is_empty());
    }

    // (d) The flagged plaintext appears nowhere in the flags
    // table or in any stored artifact the test can capture.
    #[test]
    fn flagged_plaintext_appears_nowhere_persisted() {
        let mut sc = scenario(true);
        let msg = send(&sc, "this fucking thing broke again zx9canary42", NOW + 10);
        sc.store.message_store_save(&msg, u64::MAX / 2).unwrap();
        let created = sc.scanner.scan_message(&sc.store, &msg, NOW + 10).unwrap();
        assert!(!created.is_empty());

        let mut persisted = String::new();
        for row in sc.store.monitoring_flags_list(None, 50).unwrap() {
            persisted.push_str(&String::from_utf8_lossy(&row.payload));
            persisted.push_str(&row.flag_id);
            persisted.push_str(&row.category);
        }
        {
            let conn = sc.store.connection();
            let mut stmt = conn
                .prepare("SELECT hex(encrypted_payload) FROM gossip_envelopes WHERE content_type = 183")
                .unwrap();
            let hexes = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap();
            assert!(!hexes.is_empty(), "flag envelopes must be stored for gossip");
            persisted.push_str(&hexes.join(""));
        }
        assert!(!persisted.contains("zx9canary42"), "canary leaked into persisted flags");
        assert!(!persisted.contains("fucking thing broke"), "plaintext fragment leaked");
        // Envelope payloads are the JSON flags; decode hex check
        // above covers raw bytes too (JSON is stored in the clear,
        // and it still contains no message text).
    }

    // (e) Duplicate ingest of the same message (two boxes'
    // worth) -> one flag per (message, category).
    #[test]
    fn duplicate_ingest_one_flag() {
        let mut sc = scenario(true);
        let msg = send(&sc, "this is fucking shit, damn it", NOW + 10);
        sc.store.message_store_save(&msg, u64::MAX / 2).unwrap();
        let created = sc.scanner.scan_message(&sc.store, &msg, NOW + 10).unwrap();
        assert!(!created.is_empty());
        // Scanning the same stored message again mints nothing.
        assert!(sc.scanner.scan_message(&sc.store, &msg, NOW + 10).unwrap().is_empty());
        let digest = crate::messages::tables::message_store_compute_digest(&msg);
        let before = sc.store.monitoring_flags_for_message(&digest).unwrap();
        assert_eq!(before.len(), created.len());

        // A second box receiving the same flag envelopes (twice)
        // still holds exactly one flag per (message, category).
        let other = Store::open_in_memory().unwrap();
        other.init_schema().unwrap();
        for (_, envelope) in &created {
            other.gossip_store_save_envelope(envelope, u64::MAX / 2).unwrap();
            other.gossip_store_save_envelope(envelope, u64::MAX / 2).unwrap();
        }
        other.monitoring_flags_project_pending().unwrap();
        other.monitoring_flags_project_pending().unwrap();
        let rows = other.monitoring_flags_for_message(&digest).unwrap();
        assert_eq!(rows.len(), before.len());
        assert!(rows.iter().all(|r| r.child_member == sc.kid.member_pk));
    }

    // (f) A group message received BY a monitored kid from
    // someone else is scanned too (both directions).
    #[test]
    fn group_message_received_by_monitored_kid_scanned() {
        let mut sc = scenario(false);
        let msg = send(&sc, "this is fucking shit, damn it", NOW + 10);
        sc.store.message_store_save(&msg, u64::MAX / 2).unwrap();
        let created = sc.scanner.scan_message(&sc.store, &msg, NOW + 10).unwrap();
        assert!(!created.is_empty(), "received direction must flag");
        assert!(created
            .iter()
            .all(|(f, _)| f.child_member == sc.kid.member_pk
                && f.sender_member == sc.friend.member_pk
                && f.category == "profanity"));
    }

    // 1:1 direction: a legacy wrapped direct message the box can
    // open (a wrap names the reader key) is scanned; without the
    // wrap the box cannot open it and does not scan.
    #[test]
    fn direct_message_scanned_only_when_box_can_open() {
        let mut sc = scenario(true);
        let reader_pk = *sc.scanner.reader_pubkey();
        let mut msg = Message {
            header: Some(crate::proto::MessageHeader {
                version: 1,
                timestamp: NOW + 10,
                sender_pubkey: sc.kid.member_pk.to_vec(),
                recipients_pubkey: vec![sc.friend.member_pk.to_vec()],
                group_id: Vec::new(),
            }),
            payload_nonce: Vec::new(),
            ephemeral_pubkey: Vec::new(),
            payload_ciphertext: Vec::new(),
            keywraps: Vec::new(),
            signature: vec![0u8; 64],
            session_id: Vec::new(),
            message_index: 0,
        };
        let direct = DirectMessage {
            text: "this is fucking shit, damn it".to_string(),
            media_ref: Vec::new(),
            reply_to_timestamp: 0,
        };
        crate::encryption::encrypt_message_payload(
            &direct.encode_to_vec(),
            &[reader_pk],
            &mut msg,
            sc.kid.ks.member_keystore(),
        )
        .unwrap();
        let created = sc.scanner.scan_message(&sc.store, &msg, NOW + 10).unwrap();
        assert!(!created.is_empty());
        assert!(created
            .iter()
            .all(|(f, _)| f.child_member == sc.kid.member_pk && f.group_id.is_empty()));

        // Same shape, wrapped only to the friend: the box cannot
        // open it, so it is not scanned and no flag appears.
        let mut sealed = Message {
            header: msg.header.clone(),
            payload_nonce: Vec::new(),
            ephemeral_pubkey: Vec::new(),
            payload_ciphertext: Vec::new(),
            keywraps: Vec::new(),
            signature: vec![0u8; 64],
            session_id: Vec::new(),
            message_index: 0,
        };
        crate::encryption::encrypt_message_payload(
            &direct.encode_to_vec(),
            &[sc.friend.member_pk],
            &mut sealed,
            sc.kid.ks.member_keystore(),
        )
        .unwrap();
        let digest = crate::messages::tables::message_store_compute_digest(&sealed);
        assert!(sc.scanner.scan_message(&sc.store, &sealed, NOW + 10).unwrap().is_empty());
        assert!(sc.store.monitoring_flags_for_message(&digest).unwrap().is_empty());
    }
}





