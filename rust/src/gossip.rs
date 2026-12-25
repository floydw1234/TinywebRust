//! Envelope ingest and dispatch.
//!
//! * [`IngestPipeline`] verifies and stores records that arrive
//!   from another box (box-to-box sync pulls, the cloud relay):
//!   validate, sender authorization, record check, dedup via the
//!   store seen set, store, fold into read tables, then the
//!   content dispatcher.
//! * [`EnvelopeDispatcher`] is the content-type handler registry
//!   (ported from the C `envelope_dispatcher.c`).
//!
//! DESIGN.md 4.2: `gossip_envelopes` is the ONLY content store;
//! the legacy `gossip_messages` table is never written here.
//! Payload decryption is an injectable hook ([`EnvelopeDecryptor`]);
//! with none installed, handlers run with no plaintext.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message as _;

use crate::proto::{EmergencyAlert, Envelope};
use crate::store::{self, Store};
use crate::validation::{
    self, GossipValidationConfig, GossipValidationError, MessageValidationError,
};

/// `CONTENT_GROUP_KEY_SHARE` (`envelope.proto`, Phase B4).
pub const CONTENT_GROUP_KEY_SHARE: u32 = 25;
/// `CONTENT_EMERGENCY_ALERT` (`content.proto`).
pub const CONTENT_EMERGENCY_ALERT: u32 = 34;
/// `CONTENT_NODE_REGISTRATION` (`content.proto`).
pub const CONTENT_NODE_REGISTRATION: u32 = 40;

/// Maximum registered content handlers (`MAX_HANDLERS`).
pub const MAX_HANDLERS: usize = 256;

/// Errors returned by the ingest pipeline and dispatcher.
#[derive(Debug)]
pub enum Error {
    /// Caller supplied an invalid argument.
    InvalidArgument(String),
    /// Envelope/message validation failed (ingest rejection).
    Validation(String),
    /// Sender public key is not in the `node_trust` whitelist.
    Unauthorized,
    /// Persistence failure from the store layer.
    Store(store::Error),
    /// No handler registered for a content type (dispatcher).
    NoHandler(u32),
    /// A content handler reported failure.
    Handler(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Error::Validation(m) => write!(f, "validation failed: {m}"),
            Error::Unauthorized => {
                write!(f, "sender is not a known household member or trusted paired node")
            }
            Error::Store(e) => write!(f, "store error: {e}"),
            Error::NoHandler(ct) => write!(f, "no handler for content type {ct}"),
            Error::Handler(m) => write!(f, "content handler failed: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Store(e) => Some(e),
            _ => None,
        }
    }
}

impl From<store::Error> for Error {
    fn from(e: store::Error) -> Self {
        Error::Store(e)
    }
}

impl From<GossipValidationError> for Error {
    fn from(e: GossipValidationError) -> Self {
        Error::Validation(e.to_string())
    }
}

impl From<MessageValidationError> for Error {
    fn from(e: MessageValidationError) -> Self {
        Error::Validation(e.to_string())
    }
}

/// Gossip result alias.
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Lowercase hex of a key, for ingest log lines.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Best-effort record id for ingest dispatch log lines.
fn gossip_ingest_record_id_hint(envelope: &Envelope) -> String {
    let Some(header) = envelope.header.as_ref() else {
        return "none".into();
    };
    match crate::content::kind(header.content_type) {
        Some(kind) => kind.record_id(envelope),
        None => hex(&validation::compute_envelope_signing_digest(envelope).unwrap_or([0u8; 32])),
    }
}

/// Step-7 legacy-dispatch decision: the error to log, if any.
/// `Error::NoHandler` for a type already folded by
/// `gossip_ingest_fold_projections` is expected (the legacy
/// registry serves only its two default types) and is suppressed;
/// every other error — a registered handler failing, or
/// `NoHandler` for a type neither folded nor handled — is kept so
/// it is logged, never silent.
fn legacy_dispatch_error_to_log(dispatch_result: Result<()>, was_folded: bool) -> Option<Error> {
    match dispatch_result {
        Ok(()) => None,
        Err(Error::NoHandler(_)) if was_folded => None,
        Err(e) => Some(e),
    }
}

/// Payload decryption hook standing in for C
/// `decrypt_envelope_payload` until the encryption module is
/// ported: `Some(plaintext)` on success, `None` when this node
/// cannot decrypt (not a recipient / no key), exactly the C
/// success/failure split the dispatcher branches on.
pub type EnvelopeDecryptor =
    Arc<dyn Fn(&Envelope) -> Option<Vec<u8>> + Send + Sync>;

// ---------------------------------------------------------------------------
// Envelope dispatcher (`envelope_dispatcher.c`)
// ---------------------------------------------------------------------------

/// Content handler signature (C `EnvelopeContentHandler`):
/// the envelope, the decrypted payload when this node could
/// decrypt it (`None` otherwise, 0 length in C), and success /
/// failure in place of the C `0` / `-1` return.
pub type EnvelopeContentHandler =
    Arc<dyn Fn(&Envelope, Option<&[u8]>) -> Result<()> + Send + Sync>;

/// Human-readable content-type name (C
/// `envelope_content_type_name`); `"Unknown"` for unlisted types.
pub fn envelope_content_type_name(content_type: u32) -> &'static str {
    match content_type {
        1 => "UserRegistration",
        2 => "RoleAssignment",
        20 => "GroupCreate",
        21 => "GroupUpdate",
        22 => "GroupMemberAdd",
        23 => "GroupMemberRemove",
        24 => "GroupMemberLeave",
        25 => "GroupKeyShare",
        30 => "PermissionEdit",
        31 => "ParentalControl",
        32 => "ContentFilter",
        33 => "LocationUpdate",
        34 => "EmergencyAlert",
        35 => "ConversationMetadata",
        40 => "NodeRegistration",
        41 => "SystemConfig",
        50 => "AccessRequest",
        60 => "VoiceCallRequest",
        61 => "MediaDownload",
        62 => "ContentAccessUpdate",
        63 => "CreationUpload",
        64 => "CreationShareRequest",
        100 => "EducationalResourceAdd",
        101 => "ChallengeComplete",
        102 => "BookAddToLibrary",
        103 => "ChoreAssign",
        104 => "ChoreComplete",
        105 => "RewardDistribute",
        150 => "GeofenceCreate",
        151 => "GeofenceConfigUpdate",
        152 => "UsagePolicyUpdate",
        153 => "GameSessionStart",
        154 => "GamePermissionUpdate",
        155 => "EventCreate",
        156 => "EventInvite",
        157 => "EventRSVP",
        158 => "CommunityPostCreate",
        159 => "SharedAlbumCreate",
        160 => "MediaAddToAlbumRequest",
        162 => "CalendarEvent",
        180 => "EventRsvp",
        163 => "MessageReaction",
        164 => "MemberLocation",
        165 => "BlobAnnouncement",
        166 => "WatchLibraryItem",
        167 => "WatchProgress",
        168 => "CallSignal",
        161 => "CollaborativeProjectCreate",
        181 => "ChoreDefinition",
        182 => "ChoreUpdate",
        183 => "MonitoringFlag",
        _ => "Unknown",
    }
}

/// The content-type handler registry (C's global `g_handlers`
/// table plus `envelope_dispatcher_init` / `_cleanup`). An
/// instance replaces the C global; [`EnvelopeDispatcher::new`]
/// registers the two default handlers like
/// `envelope_dispatcher_init` does.
pub struct EnvelopeDispatcher {
    handlers: RwLock<HashMap<u32, EnvelopeContentHandler>>,
    decryptor: Option<EnvelopeDecryptor>,
}

impl EnvelopeDispatcher {
    /// Dispatcher with the C default handler registered
    /// (`envelope_dispatcher_init`): emergency alerts.
    /// `decryptor` is the `decrypt_envelope_payload` hook.
    pub fn new(decryptor: Option<EnvelopeDecryptor>) -> Self {
        let dispatcher = EnvelopeDispatcher {
            handlers: RwLock::new(HashMap::new()),
            decryptor,
        };
        dispatcher.register_default_handlers();
        dispatcher
    }

    /// Dispatcher with no handlers at all (the state after C
    /// `envelope_dispatcher_cleanup`).
    pub fn empty() -> Self {
        EnvelopeDispatcher {
            handlers: RwLock::new(HashMap::new()),
            decryptor: None,
        }
    }

    fn register_default_handlers(&self) {
        let _ = self.register_handler(
            CONTENT_EMERGENCY_ALERT,
            Arc::new(|envelope, payload| handle_emergency_alert(envelope, payload)),
        );
    }

    /// Register (or replace) the handler for `content_type`
    /// (C `envelope_register_handler`); fails past
    /// [`MAX_HANDLERS`] distinct types, as in C.
    pub fn register_handler(
        &self,
        content_type: u32,
        handler: EnvelopeContentHandler,
    ) -> Result<()> {
        let mut handlers = self.handlers.write().unwrap();
        if !handlers.contains_key(&content_type) && handlers.len() >= MAX_HANDLERS {
            return Err(Error::InvalidArgument(format!(
                "handler table full ({MAX_HANDLERS} handlers)"
            )));
        }
        handlers.insert(content_type, handler);
        Ok(())
    }

    /// Remove the handler for `content_type`, if any
    /// (C `envelope_unregister_handler`).
    pub fn unregister_handler(&self, content_type: u32) {
        self.handlers.write().unwrap().remove(&content_type);
    }

    /// Number of registered content types.
    pub fn handler_count(&self) -> usize {
        self.handlers.read().unwrap().len()
    }

    /// Route an envelope to its content handler (C
    /// `envelope_dispatch`): look the handler up by header
    /// content type, attempt decryption, then call the handler
    /// with the plaintext or `None`. Decryption failure is not
    /// an error (we may not be a recipient), matching C.
    pub fn dispatch(&self, envelope: &Envelope) -> Result<()> {
        let header = envelope
            .header
            .as_ref()
            .ok_or_else(|| Error::InvalidArgument("invalid envelope".into()))?;
        let content_type = header.content_type;
        let handler = {
            let handlers = self.handlers.read().unwrap();
            handlers.get(&content_type).cloned()
        };
        let handler = handler.ok_or(Error::NoHandler(content_type))?;
        let decrypted = self
            .decryptor
            .as_ref()
            .and_then(|decrypt| decrypt(envelope));
        handler(envelope, decrypted.as_deref())
    }
}

/// Default `CONTENT_EMERGENCY_ALERT` handler (C
/// `handle_emergency_alert`): parse and report the alert. With
/// no decrypted payload we are (probably) not a recipient,
/// which C treats as success.
fn handle_emergency_alert(envelope: &Envelope, payload: Option<&[u8]>) -> Result<()> {
    let Some(payload) = payload else {
        return Ok(());
    };
    let _ = envelope;
    let alert = EmergencyAlert::decode(payload)
        .map_err(|e| Error::Handler(format!("failed to parse EmergencyAlert: {e}")))?;
    eprintln!(
        "EMERGENCY ALERT (type {}): {}",
        alert.alert_type, alert.message
    );
    Ok(())
}


// ---------------------------------------------------------------------------
// Ingest pipeline
// ---------------------------------------------------------------------------

/// The ingest pipeline for records arriving from another box,
/// bound to a store and a validation config. Drive it via
/// [`IngestPipeline::ingest_envelope`].
pub struct IngestPipeline {
    store: Arc<Mutex<Store>>,
    config: GossipValidationConfig,
    dispatcher: Arc<EnvelopeDispatcher>,
    /// Validator opt-out for this pipeline's dataset: ingest
    /// refuses before validation or storage while true.
    validator_off: Mutex<bool>,
}

impl IngestPipeline {
    /// A pipeline over `store` (trust, dedup, persistence),
    /// `config` (validation limits) and the optional payload
    /// decryption hook.
    pub fn new(
        store: Arc<Mutex<Store>>,
        config: GossipValidationConfig,
        decryptor: Option<EnvelopeDecryptor>,
    ) -> Arc<Self> {
        let dispatcher = Arc::new(EnvelopeDispatcher::new(decryptor));
        Arc::new(IngestPipeline {
            store,
            config,
            dispatcher,
            validator_off: Mutex::new(false),
        })
    }

    /// Set the validator opt-out for this pipeline's dataset.
    pub fn set_validator_off(&self, off: bool) {
        *self.validator_off.lock().unwrap() = off;
    }

    /// Whether this pipeline's dataset is validator-OFF.
    pub fn validator_off(&self) -> bool {
        *self.validator_off.lock().unwrap()
    }

    /// The dispatcher this pipeline routes stored envelopes to.
    pub fn dispatcher(&self) -> &Arc<EnvelopeDispatcher> {
        &self.dispatcher
    }

    /// Sender authorization shared by both ingest handlers: the
    /// sender must be a known household member, an active enrolled
    /// device, a roster sender-trust key, or a paired peer box —
    /// the same roster / trust machinery box sync consults before
    /// ingesting device-keyed records (not a bare `node_trust` row
    /// left over from gossip peer migration).
    fn check_whitelisted(&self, sender_pubkey: &[u8]) -> Result<()> {
        let Ok(key) = <[u8; 32]>::try_from(sender_pubkey) else {
            return Err(Error::Unauthorized);
        };
        let store = crate::store::lock_store(&self.store);
        match store.gossip_ingest_sender_is_authorized(&key)? {
            true => Ok(()),
            false => Err(Error::Unauthorized),
        }
    }

    /// Ingest one envelope, in order: validate, trust, dedup
    /// (seen digest of the serialized envelope), store envelope +
    /// recipients into `gossip_envelopes` (DESIGN.md 4.2: never
    /// `gossip_messages`), mark seen, fold into read tables,
    /// content dispatch (failure is logged, not fatal). A
    /// duplicate returns `Ok` without re-storing. Every rejection
    /// — and every duplicate drop — is logged with its reason
    /// (DESIGN.md §10); nothing is dropped silently.
    pub fn ingest_envelope(&self, envelope: &Envelope) -> Result<()> {
        let result = self.ingest_envelope_inner(envelope);
        if let Err(e) = &result {
            let sender = envelope
                .header
                .as_ref()
                .map(|h| hex(&h.sender_pubkey))
                .unwrap_or_else(|| "none".to_string());
            eprintln!("gossip ingest: rejected envelope sender={sender}: {e}");
        }
        result
    }

    fn ingest_envelope_inner(&self, envelope: &Envelope) -> Result<()> {
        // 0. Validator opt-out: refuse before any validation,
        // storage, or forwarding for this dataset.
        if self.validator_off() {
            return Err(Error::Validation(
                "validator opted out for this dataset on this box".to_string(),
            ));
        }
        // 1. Validate envelope.
        validation::gossip_validate_envelope(envelope, &self.config, now_epoch())?;

        // 2. Authorization: sender must be trusted.
        let header = envelope
            .header
            .as_ref()
            .ok_or_else(|| Error::Unauthorized)?;
        self.check_whitelisted(&header.sender_pubkey)?;

        // 2b. The record itself must stand up before anything is
        // stored or forwarded: signed, by a device trusted here, and
        // allowed. (Records name a device key as sender, so step 2
        // still gates which *nodes* may relay them.)
        // The check also says how long its type is kept, the same
        // answer the submit path uses; unknown types keep the usual time.
        let keep = match crate::content::kind(header.content_type) {
            Some(kind) => {
                let store = crate::store::lock_store(&self.store);
                kind.check_record(&store, envelope, now_epoch())
                    .map_err(|e| {
                        Error::Validation(format!("{} rejected: {e}", kind.rules().name))
                    })?
                    .keep
            }
            None => crate::content::Keep::Usual,
        };

        // 3. Deduplication: SHA-256 of the serialized envelope.
        let digest = store::location_store_compute_digest_envelope(envelope);
        let usual = validation::gossip_validation_expiration(envelope, &self.config);
        let expires_at = keep.expires_at(usual);
        {
            let store = crate::store::lock_store(&self.store);
            if store.gossip_store_has_seen(&digest)? {
                eprintln!(
                    "gossip ingest: dropped duplicate envelope sender={} (already seen)",
                    hex(&header.sender_pubkey)
                );
                return Ok(());
            }
            // Already past its type's keep time (an old call signal
            // passed on late): not stored, shown or forwarded. It is
            // marked seen for the usual time so repeats stay quiet.
            if expires_at <= now_epoch() {
                eprintln!(
                    "gossip ingest: dropped expired envelope sender={} content_type={} (kept until {expires_at})",
                    hex(&header.sender_pubkey),
                    header.content_type
                );
                store.gossip_store_mark_seen(&digest, usual.max(now_epoch().saturating_add(1)))?;
                return Ok(());
            }
            // 4. Store envelope + recipients, then mark seen.
            store.gossip_store_save_envelope(envelope, expires_at)?;
            store.gossip_store_mark_seen(&digest, expires_at)?;
        }

        // 5. Fold into read-table projections (the API submit
        // path does the same after storage) and run the C
        // content dispatcher; failures are logged, never silent.
        let was_folded = {
            let store = crate::store::lock_store(&self.store);
            match store.gossip_ingest_fold_projections_reporting(header.content_type) {
                Ok(folded) => folded,
                Err(e) => {
                    // Only a folded type can fail here (unfolded
                    // types make no projection call), so the legacy
                    // NoHandler below is still expected noise.
                    eprintln!(
                        "gossip ingest: projection dispatch failed content_type={} ({}) record_id={}: {e}",
                        header.content_type,
                        envelope_content_type_name(header.content_type),
                        gossip_ingest_record_id_hint(envelope),
                    );
                    true
                }
            }
        };
        if let Some(e) =
            legacy_dispatch_error_to_log(self.dispatcher.dispatch(envelope), was_folded)
        {
            eprintln!(
                "gossip ingest: handler dispatch failed content_type={} ({}) record_id={}: {e}",
                header.content_type,
                envelope_content_type_name(header.content_type),
                gossip_ingest_record_id_hint(envelope),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{EnvelopeHeader, RecipientKeyWrap};
    use ed25519_dalek::{Signer, SigningKey};

    fn test_config() -> GossipValidationConfig {
        GossipValidationConfig {
            max_clock_skew_seconds: 300,
            message_ttl_seconds: 7 * 24 * 60 * 60,
            max_payload_bytes: 1024 * 1024,
        }
    }

    fn test_store() -> Arc<Mutex<Store>> {
        let store = Store::open_in_memory().unwrap();
        store.init_schema().unwrap();
        Arc::new(Mutex::new(store))
    }

    /// A structurally valid, correctly signed envelope from the
    /// key derived from `seed`, as a trusted peer would send.
    fn signed_envelope(seed: u8, content_type: u32) -> (Envelope, [u8; 32]) {
        let signing = SigningKey::from_bytes(&[seed; 32]);
        let pubkey = signing.verifying_key().to_bytes();
        let mut envelope = Envelope {
            header: Some(EnvelopeHeader {
                version: 1,
                content_type,
                schema_version: 1,
                timestamp: now_epoch(),
                sender_pubkey: pubkey.to_vec(),
                recipients_pubkey: vec![pubkey.to_vec()],
                group_id: Vec::new(),
            }),
            payload_nonce: vec![7u8; 24],
            ephemeral_pubkey: pubkey.to_vec(),
            payload_ciphertext: b"ciphertext".to_vec(),
            keywraps: vec![RecipientKeyWrap {
                recipient_pubkey: pubkey.to_vec(),
                key_nonce: vec![3u8; 24],
                wrapped_key: vec![9u8; 48],
            }],
            signature: Vec::new(),
        };
        let digest = validation::compute_envelope_signing_digest(&envelope).unwrap();
        envelope.signature = signing.sign(&digest).to_bytes().to_vec();
        (envelope, pubkey)
    }

    /// Stand-in for a paired peer box whose node key signs gossip.
    fn trust_sender(store: &Arc<Mutex<Store>>, pubkey: &[u8; 32]) {
        let guard = store.lock().unwrap();
        guard
            .gossip_peers_add_or_update("sender-node", 9000, 8003, None)
            .unwrap();
        guard
            .node_trust_add(pubkey, Some("sender-node"), "seed")
            .unwrap();
    }

    fn enrolled_member_envelope(
        store: &Arc<Mutex<Store>>,
        name: &str,
        content_type: u32,
    ) -> Envelope {
        use crate::keystore::MemberKeystore;
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        ks.add_device_key("phone").unwrap();
        let device_pk = ks.device_public_key("phone").unwrap();
        let member_pk = ks.member_public_key().unwrap();
        let now = now_epoch();
        let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
        {
            let guard = store.lock().unwrap();
            guard.user_register(&member_pk, name).unwrap();
            guard.device_add(&cert, now).unwrap();
        }
        let secret = ks
            .device_keystore("phone")
            .unwrap()
            .get_private_key()
            .unwrap();
        let signing = SigningKey::from_keypair_bytes(&secret).unwrap();
        assert_eq!(signing.verifying_key().to_bytes(), device_pk);
        let mut envelope = Envelope {
            header: Some(EnvelopeHeader {
                version: 1,
                content_type,
                schema_version: 1,
                timestamp: now,
                sender_pubkey: device_pk.to_vec(),
                recipients_pubkey: vec![device_pk.to_vec()],
                group_id: Vec::new(),
            }),
            payload_nonce: vec![7u8; 24],
            ephemeral_pubkey: device_pk.to_vec(),
            payload_ciphertext: b"ciphertext".to_vec(),
            keywraps: vec![RecipientKeyWrap {
                recipient_pubkey: device_pk.to_vec(),
                key_nonce: vec![3u8; 24],
                wrapped_key: vec![9u8; 48],
            }],
            signature: Vec::new(),
        };
        let digest = validation::compute_envelope_signing_digest(&envelope).unwrap();
        envelope.signature = signing.sign(&digest).to_bytes().to_vec();
        envelope
    }

    fn member_location_envelope(
        store: &Arc<Mutex<Store>>,
        name: &str,
    ) -> (Envelope, [u8; 32]) {
        use crate::keystore::MemberKeystore;
        let mut ks = MemberKeystore::new();
        ks.generate_member_key().unwrap();
        ks.add_device_key("phone").unwrap();
        let member_pk = ks.member_public_key().unwrap();
        let now = now_epoch();
        let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
        {
            let guard = store.lock().unwrap();
            guard.user_register(&member_pk, name).unwrap();
            guard.device_add(&cert, now).unwrap();
        }
        let location = crate::proto::MemberLocation {
            latitude: 39.7392,
            longitude: -104.9903,
            accuracy: 12.5,
            updated_at: now,
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            signature: Vec::new(),
            sharing_off: false,
        };
        let envelope =
            crate::locations::build_location_envelope(&ks, "phone", &location).unwrap();
        (envelope, member_pk)
    }

    fn stored_envelope_count(store: &Arc<Mutex<Store>>) -> usize {
        store
            .lock()
            .unwrap()
            .gossip_store_fetch_recent_envelopes(100)
            .unwrap()
            .len()
    }

    #[test]
    fn envelope_encode_decode_round_trip() {
        let (envelope, _) = signed_envelope(42, 999);
        let bytes = envelope.encode_to_vec();
        assert!(!bytes.is_empty());
        let decoded = Envelope::decode(bytes.as_slice()).unwrap();
        assert_eq!(decoded, envelope);
        // Re-encoding the decoded value is byte-identical, which
        // is what keeps the wire format protobuf-c compatible.
        assert_eq!(decoded.encode_to_vec(), bytes);
    }

    #[test]
    fn dispatcher_routes_by_content_type_and_names_types() {
        assert_eq!(envelope_content_type_name(33), "LocationUpdate");
        assert_eq!(envelope_content_type_name(34), "EmergencyAlert");
        assert_eq!(envelope_content_type_name(40), "NodeRegistration");
        assert_eq!(envelope_content_type_name(9999), "Unknown");

        let dispatcher = EnvelopeDispatcher::empty();
        let (envelope, _) = signed_envelope(7, 1234);
        assert!(matches!(
            dispatcher.dispatch(&envelope),
            Err(Error::NoHandler(1234))
        ));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        dispatcher
            .register_handler(
                1234,
                Arc::new(move |env, payload| {
                    seen2
                        .lock()
                        .unwrap()
                        .push((env.header.as_ref().unwrap().content_type, payload.is_none()));
                    Ok(())
                }),
            )
            .unwrap();
        dispatcher.dispatch(&envelope).unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![(1234, true)]);
        dispatcher.unregister_handler(1234);
        assert_eq!(dispatcher.handler_count(), 0);
    }

    #[test]
    fn legacy_dispatch_error_to_log_decision() {
        // Folded type + NoHandler: suppressed (expected noise).
        assert!(
            legacy_dispatch_error_to_log(
                Err(Error::NoHandler(crate::locations::CONTENT_MEMBER_LOCATION)),
                true
            )
            .is_none()
        );
        // Neither folded nor handled: still logged, never silent.
        assert!(matches!(
            legacy_dispatch_error_to_log(Err(Error::NoHandler(999)), false),
            Some(Error::NoHandler(999))
        ));
        // A registered handler's real error: still logged, even
        // for a folded type.
        assert!(matches!(
            legacy_dispatch_error_to_log(Err(Error::Handler("boom".into())), true),
            Some(Error::Handler(_))
        ));
        assert!(legacy_dispatch_error_to_log(Ok(()), false).is_none());
    }

    /// Brief (gossip log noise): a type-164 envelope is stored and
    /// folded, and the legacy dispatcher's `NoHandler` for it is
    /// not surfaced as a handler-dispatch failure.
    #[test]
    fn ingest_member_location_is_stored_folded_without_nohandler_failure() {
        let store = test_store();
        let (envelope, member_pk) = member_location_envelope(&store, "Alice");
        assert_eq!(
            envelope.header.as_ref().unwrap().content_type,
            crate::locations::CONTENT_MEMBER_LOCATION
        );
        assert_eq!(crate::locations::CONTENT_MEMBER_LOCATION, 164);

        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        pipeline.ingest_envelope(&envelope).unwrap();

        // Stored.
        assert_eq!(stored_envelope_count(&store), 1);
        // Folded into the locations projection.
        let guard = store.lock().unwrap();
        assert!(guard
            .gossip_ingest_fold_projections_reporting(
                crate::locations::CONTENT_MEMBER_LOCATION
            )
            .unwrap());
        let locations = guard.locations_list().unwrap();
        assert_eq!(locations.len(), 1);
        assert_eq!(locations[0].actor_member_pubkey, member_pk);
        assert_eq!(locations[0].latitude, 39.7392);
        drop(guard);

        // The legacy dispatcher indeed has no handler for 164, but
        // step 5 must not log it as a failure for this folded type.
        assert!(matches!(
            pipeline.dispatcher().dispatch(&envelope),
            Err(Error::NoHandler(164))
        ));
        assert!(
            legacy_dispatch_error_to_log(Err(Error::NoHandler(164)), true).is_none()
        );
    }

    #[test]
    fn validator_off_pipeline_refuses_ingest_then_resumes() {
        let store = test_store();
        let (envelope, _member_pk) = member_location_envelope(&store, "Alice");
        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        // OFF: refused before validation or storage.
        pipeline.set_validator_off(true);
        assert!(pipeline.validator_off());
        let err = pipeline.ingest_envelope(&envelope).unwrap_err();
        assert!(format!("{err}").contains("validator opted out"), "err: {err}");
        assert_eq!(stored_envelope_count(&store), 0);
        // Back ON: the same envelope ingests and stores.
        pipeline.set_validator_off(false);
        pipeline.ingest_envelope(&envelope).unwrap();
        assert_eq!(stored_envelope_count(&store), 1);
    }

    /// Brief (gossip log noise): a registered handler that errors
    /// is still invoked at ingest and its error is still kept for
    /// logging (ingest itself stays `Ok`, as before).
    #[test]
    fn ingest_registered_handler_error_is_still_logged() {
        let store = test_store();
        let (envelope, pubkey) = signed_envelope(31, 999);
        trust_sender(&store, &pubkey);

        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);

        let calls = Arc::new(Mutex::new(0usize));
        let calls2 = calls.clone();
        pipeline
            .dispatcher()
            .register_handler(
                999,
                Arc::new(move |_env, _payload| {
                    *calls2.lock().unwrap() += 1;
                    Err(Error::Handler("boom".into()))
                }),
            )
            .unwrap();
        pipeline.ingest_envelope(&envelope).unwrap();
        assert_eq!(stored_envelope_count(&store), 1);
        assert_eq!(*calls.lock().unwrap(), 1);
        // The error the handler produced is exactly the kind step 5
        // keeps for its "handler dispatch failed" log line.
        assert!(matches!(
            legacy_dispatch_error_to_log(Err(Error::Handler("boom".into())), false),
            Some(Error::Handler(_))
        ));
        // Type 999 is neither folded nor (without this test's
        // registration) handled, so its NoHandler would also log.
        let guard = store.lock().unwrap();
        assert!(!guard.gossip_ingest_fold_projections_reporting(999).unwrap());
        drop(guard);
        assert!(matches!(
            legacy_dispatch_error_to_log(Err(Error::NoHandler(999)), false),
            Some(Error::NoHandler(999))
        ));
    }

    #[test]
    fn second_ingest_does_not_restore() {
        let store = test_store();
        let (envelope, pubkey) = signed_envelope(9, 999);
        trust_sender(&store, &pubkey);

        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        pipeline.ingest_envelope(&envelope).unwrap();
        assert_eq!(stored_envelope_count(&store), 1);

        // Second ingest of the same envelope: accepted (Ok) but
        // not re-stored.
        pipeline.ingest_envelope(&envelope).unwrap();
        assert_eq!(stored_envelope_count(&store), 1);
    }

    /// DESIGN.md §10: an envelope whose sender is not trusted
    /// is rejected with `Unauthorized` and nothing is stored.
    /// (The rejection is also logged by `ingest_envelope`.)
    #[test]
    fn ingest_from_untrusted_sender_is_rejected() {
        let store = test_store();
        let (envelope, _pubkey) = signed_envelope(21, 999);
        // No trust granted for the sender.
        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        let err = pipeline
            .ingest_envelope(&envelope)
            .unwrap_err();
        assert!(
            matches!(err, Error::Unauthorized),
            "expected Unauthorized, got {err}"
        );
        assert_eq!(stored_envelope_count(&store), 0);
    }

    /// A legacy migrated `gossip_peers` pubkey lands in
    /// `node_trust` but must not authorize gossip ingest without
    /// pairing or household enrollment.
    #[test]
    fn ingest_refuses_migrated_discovery_peer_pubkey() {
        let store = test_store();
        let (envelope, pubkey) = signed_envelope(0x71, 999);
        {
            let guard = store.lock().unwrap();
            guard
                .connection()
                .execute(
                    "INSERT INTO gossip_peers (hostname, gossip_port, api_port, node_pubkey, first_seen, last_seen, tags) VALUES ('discovered', 9000, 0, ?1, 100, 100, NULL)",
                    rusqlite::params![&pubkey[..]],
                )
                .unwrap();
            guard.upgrade_from_start();
            assert!(guard.node_trust_is_trusted(&pubkey).unwrap());
            assert!(!guard.gossip_ingest_sender_is_authorized(&pubkey).unwrap());
        }
        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        let err = pipeline
            .ingest_envelope(&envelope)
            .unwrap_err();
        assert!(matches!(err, Error::Unauthorized));
        assert_eq!(stored_envelope_count(&store), 0);
    }

    /// A legacy paired box (pinned TLS on `gossip_peers`) migrates as
    /// `pairing` and may ingest gossip like an explicitly trusted peer.
    #[test]
    fn ingest_accepts_pinned_legacy_migrated_peer_pubkey() {
        const PIN: &str =
            "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd";
        let store = test_store();
        let (envelope, pubkey) = signed_envelope(0x73, 999);
        {
            let guard = store.lock().unwrap();
            guard
                .connection()
                .execute(
                    "INSERT INTO gossip_peers (hostname, gossip_port, api_port, node_pubkey, first_seen, last_seen, tags, tls_cert_sha256) VALUES ('paired', 9000, 8000, ?1, 100, 100, NULL, ?2)",
                    rusqlite::params![&pubkey[..], PIN],
                )
                .unwrap();
            guard.upgrade_from_start();
            assert!(guard.node_trust_is_trusted(&pubkey).unwrap());
            assert_eq!(
                guard.node_trust_get(&pubkey).unwrap().unwrap().source,
                "pairing"
            );
            assert!(guard.gossip_ingest_sender_is_authorized(&pubkey).unwrap());
        }
        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        pipeline.ingest_envelope(&envelope).unwrap();
        assert_eq!(stored_envelope_count(&store), 1);
    }

    #[test]
    fn ingest_accepts_enrolled_household_device_without_explicit_trust_row() {
        let store = test_store();
        let envelope = enrolled_member_envelope(&store, "Alice", 999);
        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        pipeline.ingest_envelope(&envelope).unwrap();
        assert_eq!(stored_envelope_count(&store), 1);
    }

    #[test]
    fn ingest_accepts_trusted_paired_peer_node_key() {
        let store = test_store();
        let (envelope, node_pk) = signed_envelope(0x72, 999);
        trust_sender(&store, &node_pk);
        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        pipeline.ingest_envelope(&envelope).unwrap();
        assert_eq!(stored_envelope_count(&store), 1);
    }

    /// A trusted sender whose envelope fails validation is
    /// rejected with a `Validation` error — a reason distinct
    /// from the trust rejection, so the log line can tell the
    /// two apart.
    #[test]
    fn ingest_with_bad_signature_is_rejected_as_validation() {
        let store = test_store();
        let (mut envelope, pubkey) = signed_envelope(22, 999);
        trust_sender(&store, &pubkey);
        // Tamper with the ciphertext: the signing digest covers
        // its hash, so the signature no longer verifies.
        envelope.payload_ciphertext.push(0xFF);
        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        let err = pipeline
            .ingest_envelope(&envelope)
            .unwrap_err();
        assert!(
            matches!(err, Error::Validation(_)),
            "expected Validation, got {err}"
        );
        assert_eq!(stored_envelope_count(&store), 0);
    }

    /// Phase B4 (DESIGN.md §9): a valid group key share from
    /// an enrolled device to an enrolled device passes ingest
    /// and is stored; the same share with a stripped share
    /// signature (envelope re-signed, so only the share
    /// signature is wrong) is rejected as a validation failure
    /// and nothing more is stored.
    #[test]
    fn group_key_share_ingest_verifies_share_signature_and_enrollment() {
        use crate::keystore::MemberKeystore;
        use crate::proto::GroupKeyShare;
        use prost::Message as _;

        let store = test_store();
        let now = now_epoch();
        let group_id: [u8; 16] = [0x6B; 16];

        // Two enrolled members with devices, in one conversation.
        let make_member = |store: &Store| {
            let mut ks = MemberKeystore::new();
            ks.generate_member_key().unwrap();
            let device_pk = ks.add_device_key("phone").unwrap();
            let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
            let member_pk = ks.member_public_key().unwrap();
            store.user_register(&member_pk, "Member").unwrap();
            store.device_add(&cert, now).unwrap();
            store.conversation_member_add(&group_id, &member_pk, now).unwrap();
            (ks, member_pk, device_pk)
        };
        let (a_ks, _a_member, a_device) = {
            let guard = store.lock().unwrap();
            make_member(&guard)
        };
        let (_b_ks, _b_member, b_device) = {
            let guard = store.lock().unwrap();
            make_member(&guard)
        };

        // A starts a session; the share for B is the test input.
        let share_envelope = {
            let guard = store.lock().unwrap();
            let started =
                crate::sessions::start_session(&guard, &a_ks, "phone", &group_id, now).unwrap();
            assert_eq!(started.shares.len(), 1);
            started.shares.into_iter().next().unwrap()
        };
        assert_eq!(
            share_envelope.header.as_ref().unwrap().recipients_pubkey,
            vec![b_device.to_vec()]
        );

        // The gossip trust check keys on the envelope sender —
        // the sender device.
        trust_sender(&store, &a_device);
        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);

        pipeline.ingest_envelope(&share_envelope).unwrap();
        assert_eq!(stored_envelope_count(&store), 1);

        // Strip the share signature and re-sign the envelope
        // with the sender device key: the envelope is valid,
        // the share is not, and ingest must refuse it.
        let mut share =
            GroupKeyShare::decode(share_envelope.payload_ciphertext.as_slice()).unwrap();
        share.signature = vec![0u8; 64];
        let mut tampered = share_envelope.clone();
        tampered.payload_ciphertext = share.encode_to_vec();
        let digest = validation::compute_envelope_signing_digest(&tampered).unwrap();
        let secret = a_ks
            .device_keystore("phone")
            .unwrap()
            .get_private_key()
            .unwrap();
        let signing = SigningKey::from_keypair_bytes(&secret).unwrap();
        tampered.signature = signing.sign(&digest).to_bytes().to_vec();

        let err = pipeline
            .ingest_envelope(&tampered)
            .unwrap_err();
        assert!(
            matches!(err, Error::Validation(_)),
            "expected Validation, got {err}"
        );
        assert_eq!(stored_envelope_count(&store), 1);
    }

    /// Sync ingest (source `None`) must fold signed household
    /// records into the same read tables the API submit path
    /// updates — not only store them in `gossip_envelopes`.
    /// A member with one phone, whose device key the box trusts as
    /// a sender, as when a paired box passes its records on.
    fn passing_member(
        store: &Arc<Mutex<Store>>,
        name: &str,
    ) -> crate::keystore::MemberKeystore {
        let mut ks = crate::keystore::MemberKeystore::new();
        ks.generate_member_key().unwrap();
        let device_pk = ks.add_device_key("phone").unwrap();
        let member_pk = ks.member_public_key().unwrap();
        let now = now_epoch().saturating_sub(10_000);
        let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
        {
            let guard = store.lock().unwrap();
            guard.user_register(&member_pk, name).unwrap();
            guard.device_add(&cert, now).unwrap();
            guard.node_trust_add(&device_pk, None, "seed").unwrap();
        }
        ks
    }

    fn passed_on_call_signal(
        store: &Arc<Mutex<Store>>,
        created_at: u64,
    ) -> Envelope {
        let alice = passing_member(store, "Alice");
        let bob = passing_member(store, "Bob");
        let signal = crate::proto::CallSignal {
            call_id: vec![7u8; 16],
            kind: "end".to_string(),
            from_member_pubkey: Vec::new(),
            from_device_pubkey: Vec::new(),
            to_member_pubkey: bob.member_public_key().unwrap().to_vec(),
            to_device_pubkey: bob.device_public_key("phone").unwrap().to_vec(),
            media_fingerprint: "AA:BB:CC".to_string(),
            payload: String::new(),
            created_at,
            signature: Vec::new(),
        };
        crate::calls::build_call_signal_envelope(&alice, "phone", &signal).unwrap()
    }

    fn stored_expiry(store: &Arc<Mutex<Store>>, content_type: u32) -> Vec<u64> {
        store
            .lock()
            .unwrap()
            .gossip_store_fetch_recent_envelopes_by_type(content_type, 10)
            .unwrap()
            .iter()
            .map(|e| e.expires_at)
            .collect()
    }

    /// A call signal passed on by another box is kept an hour from
    /// when it was made, as on the box it was submitted to, not the
    /// usual message time.
    #[test]
    fn passed_on_call_signal_keeps_its_hour() {
        let store = test_store();
        let created_at = now_epoch().saturating_sub(60);
        let env = passed_on_call_signal(&store, created_at);
        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        pipeline.ingest_envelope(&env).unwrap();
        assert_eq!(
            stored_expiry(&store, crate::calls::CONTENT_CALL_SIGNAL),
            vec![created_at + crate::calls::CALL_SIGNAL_RETENTION_SECONDS]
        );
    }

    /// One that arrives already past its hour is not stored, and a
    /// second delivery of it is a quiet duplicate.
    #[test]
    fn passed_on_call_signal_past_its_hour_is_not_stored() {
        let store = test_store();
        let created_at = now_epoch().saturating_sub(2 * 3_600);
        let env = passed_on_call_signal(&store, created_at);
        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        pipeline.ingest_envelope(&env).unwrap();
        assert!(stored_expiry(&store, crate::calls::CONTENT_CALL_SIGNAL).is_empty());
        assert!(store
            .lock()
            .unwrap()
            .gossip_store_has_seen(&store::location_store_compute_digest_envelope(&env))
            .unwrap());
        pipeline.ingest_envelope(&env).unwrap();
        assert!(stored_expiry(&store, crate::calls::CONTENT_CALL_SIGNAL).is_empty());
    }

    /// An event passed on by another box is kept at least until a
    /// while after it ends, even when that is past the usual time.
    #[test]
    fn passed_on_event_keeps_until_after_it_ends() {
        use crate::events::{build_event_envelope, EVENT_ID_SIZE};
        let store = test_store();
        let alice = passing_member(&store, "Alice");
        let now = now_epoch();
        let end = now + 60 * 86_400;
        let event = crate::proto::CalendarEvent {
            event_id: vec![0xE6; EVENT_ID_SIZE],
            title: "Far picnic".to_string(),
            notes: String::new(),
            location: String::new(),
            start_unix: (end - 3_600) as i64,
            end_unix: end as i64,
            timezone: "America/Denver".to_string(),
            all_day: false,
            rrule: String::new(),
            created_by: Vec::new(),
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            created_at: now,
            updated_at: now,
            deleted: false,
            signature: Vec::new(),
        };
        let env = build_event_envelope(&alice, "phone", &event).unwrap();
        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        pipeline.ingest_envelope(&env).unwrap();
        let kept = stored_expiry(&store, crate::events::CONTENT_CALENDAR_EVENT);
        assert_eq!(kept.len(), 1);
        let usual = now + test_config().message_ttl_seconds;
        assert!(kept[0] > end && kept[0] > usual, "kept until {}", kept[0]);
    }

    /// Types without their own keep time still get the usual time.
    #[test]
    fn passed_on_message_keeps_the_usual_time() {
        let store = test_store();
        let (env, sender) = signed_envelope(0x73, 999);
        trust_sender(&store, &sender);
        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);
        pipeline.ingest_envelope(&env).unwrap();
        let ts = env.header.as_ref().unwrap().timestamp;
        assert_eq!(
            stored_expiry(&store, 999),
            vec![ts + test_config().message_ttl_seconds]
        );
    }

    #[test]
    fn sync_ingest_folds_event_game_and_chat_into_read_tables() {
        use crate::events::{build_event_envelope, EVENT_ID_SIZE};
        use crate::games::{build_game_chat_envelope, build_game_record_envelope};
        use crate::keystore::MemberKeystore;
        use crate::proto::{CalendarEvent, GameChat, GameRecord};

        fn make_member(store: &Store, name: &str) -> MemberKeystore {
            let mut ks = MemberKeystore::new();
            ks.generate_member_key().unwrap();
            let device_pk = ks.add_device_key("phone").unwrap();
            let member_pk = ks.member_public_key().unwrap();
            let now = 1_700_000_000;
            let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
            store.user_register(&member_pk, name).unwrap();
            store.device_add(&cert, now).unwrap();
            let _ = device_pk;
            ks
        }

        let store = test_store();
        let (alice, alice_device) = {
            let guard = store.lock().unwrap();
            let mut ks = MemberKeystore::new();
            ks.generate_member_key().unwrap();
            let device_pk = ks.add_device_key("phone").unwrap();
            let member_pk = ks.member_public_key().unwrap();
            let now = now_epoch();
            let cert = crate::identity::issue_device_certificate(&ks, "phone", now, 0).unwrap();
            guard.user_register(&member_pk, "Alice").unwrap();
            guard.device_add(&cert, now).unwrap();
            (ks, device_pk)
        };
        let bob = {
            let guard = store.lock().unwrap();
            make_member(&guard, "Bob")
        };
        trust_sender(&store, &alice_device);

        let now = now_epoch();
        let event = CalendarEvent {
            event_id: vec![0xE5; EVENT_ID_SIZE],
            title: "Synced picnic".to_string(),
            notes: String::new(),
            location: String::new(),
            start_unix: now.saturating_add(3_600) as i64,
            end_unix: now.saturating_add(7_200) as i64,
            timezone: "America/Denver".to_string(),
            all_day: false,
            rrule: String::new(),
            created_by: Vec::new(),
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            created_at: now,
            updated_at: now,
            deleted: false,
            signature: Vec::new(),
        };
        let event_env = build_event_envelope(&alice, "phone", &event).unwrap();

        let setout = GameRecord {
            game_id: vec![7u8; 16],
            seq: 0,
            kind: "setout".to_string(),
            game_kind: "checkers".to_string(),
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            players: vec![
                alice.member_public_key().unwrap().to_vec(),
                bob.member_public_key().unwrap().to_vec(),
            ],
            payload: Vec::new(),
            created_at: now.saturating_add(1),
            signature: Vec::new(),
        };
        let game_env = build_game_record_envelope(&alice, "phone", &setout).unwrap();

        let chat = GameChat {
            game_id: vec![7u8; 16],
            chat_id: vec![3u8; 16],
            actor_member_pubkey: Vec::new(),
            actor_device_pubkey: Vec::new(),
            created_at: now.saturating_add(2),
            text: "synced line".to_string(),
            signature: Vec::new(),
        };
        let chat_env = build_game_chat_envelope(&alice, "phone", &chat).unwrap();

        let pipeline = IngestPipeline::new(store.clone(), test_config(), None);

        pipeline.ingest_envelope(&event_env).unwrap();
        pipeline.ingest_envelope(&game_env).unwrap();
        pipeline.ingest_envelope(&chat_env).unwrap();

        let guard = store.lock().unwrap();
        let from = now as i64;
        let to = now.saturating_add(86_400) as i64;
        let events = guard.events_list_range(from, to, false).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].title, "Synced picnic");
        assert_eq!(guard.game_records_all().unwrap().len(), 1);
        assert_eq!(guard.game_setout(&[7u8; 16]).unwrap().unwrap().game_kind, "checkers");
        let chats = guard.game_chats_for_game(&[7u8; 16], 0).unwrap();
        assert_eq!(chats.len(), 1);
        assert_eq!(chats[0].text, "synced line");
    }

}
