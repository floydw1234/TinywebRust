//! Every table of a dataset, and how an older database gets them.
//!
//! [`STEPS`] is the one place tables are made or changed. A database
//! remembers how many steps it has taken (SQLite's `user_version`), and
//! [`upgrade`] takes the rest. To change the schema, add a step at the
//! end, and never edit one that has shipped. `schema.sql` is the result.

use rusqlite::{params, Connection};

use super::{Error, Result, PUBKEY_SIZE};

type Step = fn(&Connection) -> Result<()>;

/// Step `n` brings a database from version `n - 1` to version `n`.
static STEPS: &[Step] = &[
    everything_before_versions,
    notification_tables,
    box_pair_household_founder_column,
    neighborhood_acceptances,
    family_neighborhoods,
    neighborhood_boxes,
    notice_neighborhood_column,
    invite_neighborhood_id,
    family_ids,
    invites_box_to_box,
    web_passes,
    message_oversight,
    phone_proofs,
    chats_for_good,
];

/// Step 2: the push module's notification tables (Wave 6):
/// one control record per (member, dataset) — the dataset is
/// the store itself, so the member key alone is the row key —
/// and the digest queue holding events whose decision was
/// Digest until the push module's digest flush drains them.
fn notification_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS notification_controls ( member_pubkey BLOB PRIMARY KEY, categories TEXT NOT NULL DEFAULT '{}', muted_senders TEXT NOT NULL DEFAULT '[]', quiet_start INTEGER, quiet_end INTEGER, content_preview INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, updated_by BLOB);
         CREATE TABLE IF NOT EXISTS notification_digest_queue ( id INTEGER PRIMARY KEY AUTOINCREMENT, member_pubkey BLOB NOT NULL, category TEXT NOT NULL, actor_pubkey BLOB, created_at INTEGER NOT NULL DEFAULT 0, delivered INTEGER NOT NULL DEFAULT 0);",
    )?;
    Ok(())
}

/// Step 3: `household_founder_pubkey` on `box_pair_requests`. It was
/// appended to `ADDED_COLUMNS` after step 1 had shipped, so databases
/// that had already taken step 1 never received it. Fresh databases
/// get it from step 1, so this no-ops for them.
fn box_pair_household_founder_column(conn: &Connection) -> Result<()> {
    add_column(conn, "box_pair_requests", "household_founder_pubkey", "BLOB")
}

/// Step 4: acceptances waiting for the neighborhood founder's admission.
fn neighborhood_acceptances(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS neighborhood_acceptances ( household_founder_pubkey BLOB PRIMARY KEY, household_name TEXT NOT NULL, neighborhood_founder_pubkey BLOB NOT NULL, accepted_at INTEGER NOT NULL, accept_signature BLOB NOT NULL, details TEXT NOT NULL DEFAULT '{}');",
    )?;
    Ok(())
}

/// Step 5: a family's references to the neighborhoods it is in.
fn family_neighborhoods(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS family_neighborhoods ( neighborhood_founder_pubkey BLOB NOT NULL, neighborhood_id BLOB NOT NULL, neighborhood_name TEXT NOT NULL, joined_at INTEGER NOT NULL, PRIMARY KEY (neighborhood_founder_pubkey, neighborhood_id));",
    )?;
    Ok(())
}

/// Step 6: which box each family lives on, and where each box is. The
/// families are asked what they are called and who lives in them, so
/// neither is kept.
fn neighborhood_boxes(conn: &Connection) -> Result<()> {
    add_column(conn, "neighborhood_members", "box_node_pubkey", "BLOB")?;
    add_column(conn, "neighborhood_acceptances", "box_node_pubkey", "BLOB")?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS neighborhood_boxes ( node_pubkey BLOB PRIMARY KEY, address TEXT NOT NULL, api_port INTEGER NOT NULL, gossip_port INTEGER NOT NULL, tls_cert_sha256 TEXT, updated_at INTEGER NOT NULL, signature BLOB NOT NULL);
         DROP TABLE IF EXISTS neighborhood_family_rosters;",
    )?;
    drop_column(conn, "neighborhood_members", "household_name")?;
    drop_column(conn, "neighborhood_acceptances", "household_name")
}

/// Step 7: which neighborhood a notice came from, by name. Empty for home.
fn notice_neighborhood_column(conn: &Connection) -> Result<()> {
    add_column(conn, "notification_digest_queue", "neighborhood", "TEXT NOT NULL DEFAULT ''")
}

/// Step 8: a neighborhood has an id, and an invite names it by that. One
/// that does not can no longer be answered.
fn invite_neighborhood_id(conn: &Connection) -> Result<()> {
    add_column(conn, "frontdoor_invites", "neighborhood_id", "BLOB NOT NULL DEFAULT X''")?;
    drop_column(conn, "frontdoor_invites", "neighborhood_household_id")?;
    conn.execute("DELETE FROM frontdoor_invites WHERE length(neighborhood_id) != 32", [])?;
    Ok(())
}

/// Step 9: every approval names the family by its own id, and a box
/// says where it is without a gossip port. Rows signed the old way can
/// never be proven again, so they go; invites remember the id of the
/// family they reached.
fn family_ids(conn: &Connection) -> Result<()> {
    add_column(conn, "neighborhood_members", "family_id", "BLOB NOT NULL DEFAULT X''")?;
    add_column(conn, "neighborhood_acceptances", "family_id", "BLOB NOT NULL DEFAULT X''")?;
    conn.execute_batch(
        "DELETE FROM neighborhood_members WHERE length(family_id) != 32;
         DELETE FROM neighborhood_acceptances WHERE length(family_id) != 32;
         DELETE FROM neighborhood_boxes;",
    )?;
    drop_column(conn, "neighborhood_boxes", "gossip_port")?;
    add_column(conn, "frontdoor_invites", "invited_family_id", "BLOB")
}

/// Step 10: an invitation into a neighborhood only goes from box to box:
/// no link, no words. One still open was signed the old way and can no
/// longer be answered, so it goes.
fn invites_box_to_box(conn: &Connection) -> Result<()> {
    conn.execute(
        "DELETE FROM frontdoor_invites WHERE status IN ('pending', 'delivered', 'awaiting_founder', 'burned')",
        [],
    )?;
    for column in ["transport", "verifier_hash", "sealed_payload", "failed_attempts"] {
        drop_column(conn, "frontdoor_invites", column)?;
    }
    Ok(())
}

/// Step 11: browsers a member let in from their phone (`webpass`): the
/// requests a browser made, waiting for a phone, and the passes phones
/// signed. A pass is not a device: it is kept apart from `devices`.
fn web_passes(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS web_signin_requests ( request_id BLOB PRIMARY KEY, browser_pubkey BLOB NOT NULL, label TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, approved_at INTEGER);
         CREATE TABLE IF NOT EXISTS web_passes ( browser_pubkey BLOB PRIMARY KEY, member_pubkey BLOB NOT NULL, scope TEXT NOT NULL, label TEXT NOT NULL, issued_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, signature BLOB NOT NULL, revoked_at INTEGER);",
    )?;
    Ok(())
}

/// Step 12: a one-on-one message's key, sealed for the parents (and
/// key-holder boxes) that a kid's monitoring setting lets read it.
fn message_oversight(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS message_oversight ( message_id INTEGER NOT NULL, reader_pubkey BLOB NOT NULL, key_nonce BLOB NOT NULL, wrapped_key BLOB NOT NULL, PRIMARY KEY (message_id, reader_pubkey), FOREIGN KEY (message_id) REFERENCES user_messages(id) ON DELETE CASCADE);",
    )?;
    Ok(())
}

/// Step 13: which phones have shown their own key on a request
/// (`devices::proof`), and since when this box asks for it. A phone taken
/// off before then does not lock out a person whose app is too old to
/// show one; a phone taken off after does.
fn phone_proofs(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS phone_proofs ( member_pubkey BLOB NOT NULL, device_pubkey BLOB NOT NULL, first_proven_at INTEGER NOT NULL, PRIMARY KEY (member_pubkey, device_pubkey));
         INSERT OR IGNORE INTO household_settings (key, value, set_by, updated_at) VALUES ('phone_proof_since', CAST(strftime('%s','now') AS TEXT), NULL, CAST(strftime('%s','now') AS INTEGER));",
    )?;
    Ok(())
}

/// Step 14: messages stay for good. What keeps years of them quick to
/// read, each one's digest for boxes to compare, and the group keys each
/// person saved for their next phone.
///
/// The trigger did the same for a box that could not be updated yet: it
/// took the end date off each new message.
fn chats_for_good(conn: &Connection) -> Result<()> {
    conn.execute_batch("DROP TRIGGER IF EXISTS keep_messages_forever;")?;
    add_column(conn, "user_messages", "digest", "BLOB")?;
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_user_messages_digest ON user_messages(digest);
         CREATE INDEX IF NOT EXISTS idx_user_messages_month ON user_messages(timestamp, digest);
         CREATE INDEX IF NOT EXISTS idx_user_messages_received ON user_messages(recipient_pubkey, sender_pubkey, timestamp DESC);
         CREATE INDEX IF NOT EXISTS idx_message_recipients_for ON message_recipients(recipient_pubkey, message_id);
         DROP INDEX IF EXISTS idx_message_recipients_recipient;
         CREATE INDEX IF NOT EXISTS idx_message_session_recipients_message ON message_session_recipients(message_id, recipient_pubkey);
         CREATE INDEX IF NOT EXISTS idx_message_session_recipients_for ON message_session_recipients(recipient_pubkey, message_id);
         CREATE INDEX IF NOT EXISTS idx_group_key_shares_device ON group_key_shares(recipient_device_pubkey, session_id);
         CREATE INDEX IF NOT EXISTS idx_group_key_shares_session ON group_key_shares(session_id);
         CREATE INDEX IF NOT EXISTS idx_reactions_changed ON reactions(context, updated_at);
         CREATE TABLE IF NOT EXISTS saved_group_keys ( member_pubkey BLOB NOT NULL, session_id BLOB NOT NULL, group_id BLOB NOT NULL, start_index INTEGER NOT NULL, envelope_digest BLOB NOT NULL, envelope BLOB NOT NULL, PRIMARY KEY (member_pubkey, session_id));
         CREATE TABLE IF NOT EXISTS saved_group_keys_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);",
    )?;
    Ok(())
}

/// Take the steps this database has not taken. Each is all or nothing.
pub(super) fn upgrade(conn: &Connection) -> Result<()> {
    take(conn, STEPS)
}

fn take(conn: &Connection, steps: &[Step]) -> Result<()> {
    let taken = version(conn)?;
    let todo = steps
        .get(taken..)
        .ok_or(Error::DatabaseTooNew { version: taken, known: steps.len() })?;
    for (step, version) in todo.iter().zip(taken + 1..) {
        let transaction = rusqlite::Transaction::new_unchecked(
            conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        step(&transaction)?;
        transaction.pragma_update(None, "user_version", version as i64)?;
        transaction.commit()?;
    }
    Ok(())
}

fn version(conn: &Connection) -> Result<usize> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    usize::try_from(version).map_err(|_| super::invalid("negative schema version"))
}

/// Step 1. Databases from before versions were counted may have any
/// mix of these tables and columns, so add whatever is missing.
fn everything_before_versions(conn: &Connection) -> Result<()> {
    conn.execute_batch(TABLES)?;
    for (table, column, declaration) in ADDED_COLUMNS {
        add_column(conn, table, column, declaration)?;
    }
    conn.execute_batch(INDEXES)?;
    conn.execute_batch(RECIPIENT_ORDER)?;
    trust_paired_boxes(conn)?;
    // It said 2 whatever the tables were.
    conn.execute_batch("DROP TABLE IF EXISTS schema_version;")?;
    Ok(())
}

fn add_column(conn: &Connection, table: &str, column: &str, declaration: &str) -> Result<()> {
    if !has_column(conn, table, column)? {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {declaration};"))?;
    }
    Ok(())
}

fn drop_column(conn: &Connection, table: &str, column: &str) -> Result<()> {
    if has_column(conn, table, column)? {
        conn.execute_batch(&format!("ALTER TABLE {table} DROP COLUMN {column};"))?;
    }
    Ok(())
}

fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM pragma_table_info(?) WHERE name = ?)",
        params![table, column],
        |row| row.get(0),
    )?)
}

/// Box keys used to be kept in `gossip_peers.node_pubkey`; trust now
/// lives in `node_trust` (DESIGN.md §10). Copy them over once. A peer
/// with a pinned certificate was paired; one without was only
/// discovered, and is marked `migrated`.
fn trust_paired_boxes(conn: &Connection) -> Result<()> {
    let pinned = "COALESCE(tls_cert_sha256, '') != ''";
    let keyed = format!("node_pubkey IS NOT NULL AND length(node_pubkey) = {PUBKEY_SIZE}");
    conn.execute_batch(&format!(
        "INSERT OR IGNORE INTO node_trust (node_pubkey, hostname, trusted_at, source) SELECT node_pubkey, hostname, first_seen, 'pairing' FROM gossip_peers WHERE {keyed} AND {pinned};
         INSERT OR IGNORE INTO node_trust (node_pubkey, hostname, trusted_at, source) SELECT node_pubkey, hostname, first_seen, 'migrated' FROM gossip_peers WHERE {keyed} AND NOT {pinned};
         UPDATE node_trust SET source = 'pairing' WHERE source = 'migrated' AND node_pubkey IN (SELECT node_pubkey FROM gossip_peers WHERE {keyed} AND {pinned});"
    ))?;
    Ok(())
}

const TABLES: &str = "
CREATE TABLE IF NOT EXISTS gossip_envelopes (id INTEGER PRIMARY KEY AUTOINCREMENT,version INTEGER NOT NULL,content_type INTEGER NOT NULL,schema_version INTEGER NOT NULL,timestamp INTEGER NOT NULL,sender BLOB NOT NULL,group_id BLOB,payload_nonce BLOB NOT NULL,ephemeral_pubkey BLOB NOT NULL,encrypted_payload BLOB NOT NULL,signature BLOB NOT NULL,expires_at INTEGER NOT NULL,created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));
CREATE TABLE IF NOT EXISTS gossip_envelope_recipients (envelope_id INTEGER NOT NULL,recipient_pubkey BLOB NOT NULL,key_nonce BLOB NOT NULL,wrapped_key BLOB NOT NULL,PRIMARY KEY (envelope_id, recipient_pubkey),FOREIGN KEY (envelope_id) REFERENCES gossip_envelopes(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS users (    id INTEGER PRIMARY KEY AUTOINCREMENT,    pubkey TEXT NOT NULL UNIQUE,    username TEXT NOT NULL,    age INTEGER,    registration_transaction_id INTEGER,    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),    updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),    is_active INTEGER DEFAULT 1,    is_fledgling INTEGER NOT NULL DEFAULT 0,    fledgling_sponsor_pubkey TEXT,    role TEXT NOT NULL DEFAULT 'user',    removed_at INTEGER,    removed_by TEXT);
CREATE TABLE IF NOT EXISTS gossip_seen (    digest BLOB PRIMARY KEY,    expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS user_messages (id INTEGER PRIMARY KEY AUTOINCREMENT,version INTEGER NOT NULL,timestamp INTEGER NOT NULL,sender_pubkey BLOB NOT NULL,recipient_pubkey BLOB NOT NULL,group_id BLOB,payload_nonce BLOB NOT NULL,ephemeral_pubkey BLOB NOT NULL,encrypted_payload BLOB NOT NULL,signature BLOB NOT NULL,expires_at INTEGER NOT NULL,created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));
CREATE TABLE IF NOT EXISTS message_recipients (message_id INTEGER NOT NULL,recipient_pubkey BLOB NOT NULL,key_nonce BLOB NOT NULL,wrapped_key BLOB NOT NULL,ord INTEGER,PRIMARY KEY (message_id, recipient_pubkey),FOREIGN KEY (message_id) REFERENCES user_messages(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS gossip_peers ( hostname TEXT PRIMARY KEY, gossip_port INTEGER NOT NULL, api_port INTEGER NOT NULL, node_pubkey BLOB, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, tags TEXT);
CREATE TABLE IF NOT EXISTS node_trust ( node_pubkey BLOB PRIMARY KEY, hostname TEXT, trusted_at INTEGER NOT NULL, source TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS devices ( member_pubkey BLOB NOT NULL, device_pubkey BLOB NOT NULL, label TEXT NOT NULL DEFAULT '', cert BLOB NOT NULL, cert_hash BLOB NOT NULL, status TEXT NOT NULL DEFAULT 'active', issued_at INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL DEFAULT 0, revoked_at INTEGER, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), backup_pubkey BLOB, PRIMARY KEY (member_pubkey, device_pubkey));
CREATE TABLE IF NOT EXISTS backup_keys ( member_pubkey BLOB PRIMARY KEY, backup_pubkey BLOB, set_by BLOB NOT NULL, updated_at INTEGER NOT NULL DEFAULT 0, signature BLOB NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS pairing_codes ( code_hash BLOB PRIMARY KEY, member_pubkey BLOB NOT NULL, device_pubkey BLOB NOT NULL, display_name TEXT NOT NULL DEFAULT '', cert BLOB NOT NULL, cert_hash BLOB NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER, invite_id TEXT, is_fledgling INTEGER NOT NULL DEFAULT 0, fledgling_sponsor_member_pubkey BLOB);
CREATE TABLE IF NOT EXISTS box_pair_requests ( id INTEGER PRIMARY KEY AUTOINCREMENT, node_pubkey BLOB NOT NULL UNIQUE, address TEXT NOT NULL, gossip_port INTEGER NOT NULL, api_port INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending', requested_at INTEGER NOT NULL, resolved_at INTEGER);
CREATE TABLE IF NOT EXISTS presence_challenges ( code_hash BLOB PRIMARY KEY, nonce_hash BLOB NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);
CREATE TABLE IF NOT EXISTS remote_invites ( invite_id TEXT PRIMARY KEY, joiner_member_pubkey BLOB, role TEXT NOT NULL DEFAULT 'user', sponsor BLOB NOT NULL, membership_kind TEXT NOT NULL DEFAULT 'resident', household_id TEXT NOT NULL DEFAULT '', expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, signature BLOB NOT NULL DEFAULT X'', status TEXT NOT NULL DEFAULT 'pending', used_at INTEGER, issuer BLOB, verifier_hash BLOB, sealed_payload TEXT NOT NULL DEFAULT '', failed_attempts INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS neighborhood_members ( household_founder_pubkey BLOB PRIMARY KEY, household_name TEXT NOT NULL DEFAULT '', neighborhood_founder_pubkey BLOB NOT NULL, status TEXT NOT NULL DEFAULT 'pending', admitted_at INTEGER NOT NULL DEFAULT 0, admit_signature BLOB NOT NULL DEFAULT X'', accepted_at INTEGER, accept_signature BLOB NOT NULL DEFAULT X'', removed_at INTEGER, removed_signature BLOB NOT NULL DEFAULT X'');
CREATE TABLE IF NOT EXISTS neighborhood_family_rosters ( household_founder_pubkey BLOB PRIMARY KEY, member_pubkeys BLOB NOT NULL DEFAULT X'', updated_at INTEGER NOT NULL DEFAULT 0, signature BLOB NOT NULL DEFAULT X'');
CREATE TABLE IF NOT EXISTS neighborhood_guest_visits ( visit_id TEXT PRIMARY KEY, visitor_member_pubkey BLOB NOT NULL, visitor_household_founder_pubkey BLOB NOT NULL, host_household_founder_pubkey BLOB NOT NULL, status TEXT NOT NULL DEFAULT 'pending', knocked_at INTEGER NOT NULL DEFAULT 0, admitted_at INTEGER, expires_at INTEGER, closed_at INTEGER, knock_signature BLOB NOT NULL DEFAULT X'', admit_signature BLOB, closed_by BLOB, close_reason TEXT);
CREATE TABLE IF NOT EXISTS frontdoor_invites ( invite_id TEXT PRIMARY KEY, direction TEXT NOT NULL DEFAULT 'incoming', neighborhood_name TEXT NOT NULL DEFAULT '', neighborhood_dataset TEXT NOT NULL DEFAULT '', neighborhood_founder_pubkey BLOB NOT NULL, neighborhood_household_id TEXT NOT NULL DEFAULT '', founding_box_url TEXT NOT NULL DEFAULT '', founding_tls_cert_sha256 TEXT, invited_household_founder_pubkey BLOB, invited_household_name TEXT NOT NULL DEFAULT '', member_families_json TEXT NOT NULL DEFAULT '[]', target_box_url TEXT NOT NULL DEFAULT '', transport TEXT NOT NULL DEFAULT 'words', status TEXT NOT NULL DEFAULT 'pending', verifier_hash BLOB NOT NULL, sealed_payload TEXT NOT NULL DEFAULT '', failed_attempts INTEGER NOT NULL DEFAULT 0, signature BLOB NOT NULL DEFAULT X'', created_at INTEGER NOT NULL DEFAULT 0, expires_at INTEGER NOT NULL DEFAULT 0, resolved_at INTEGER);
CREATE TABLE IF NOT EXISTS stream_tokens ( token_hash BLOB PRIMARY KEY, member_pubkey BLOB NOT NULL, blob_id BLOB NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS push_tokens ( member_pubkey BLOB NOT NULL, device_pubkey BLOB NOT NULL, platform TEXT NOT NULL, token TEXT NOT NULL, environment TEXT NOT NULL DEFAULT 'sandbox', updated_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (device_pubkey, platform));
CREATE TABLE IF NOT EXISTS call_stats ( id INTEGER PRIMARY KEY AUTOINCREMENT, call_id TEXT NOT NULL, role TEXT NOT NULL, duration_seconds REAL NOT NULL, path TEXT NOT NULL, packets_lost_pct REAL NOT NULL, jitter_ms REAL NOT NULL, rtt_ms REAL NOT NULL, ended_reason TEXT NOT NULL DEFAULT '', member_pubkey BLOB NOT NULL, device_pubkey BLOB NOT NULL, received_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS enrollments ( id INTEGER PRIMARY KEY AUTOINCREMENT, member_pubkey BLOB NOT NULL, device_pubkey BLOB NOT NULL, cert_hash BLOB NOT NULL, approver_kind TEXT NOT NULL, approver_member_pubkey BLOB, approver_device_pubkey BLOB, approval_signature BLOB NOT NULL, approval_timestamp INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS recovery_approvers ( recovery_pubkey BLOB PRIMARY KEY, label TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS message_sessions ( message_id INTEGER PRIMARY KEY, session_id BLOB NOT NULL, message_index INTEGER NOT NULL, FOREIGN KEY (message_id) REFERENCES user_messages(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS sessions ( session_id BLOB NOT NULL, owner_device_pubkey BLOB NOT NULL, group_id BLOB NOT NULL, sender_member_pubkey BLOB NOT NULL, sender_device_pubkey BLOB NOT NULL, direction TEXT NOT NULL DEFAULT 'received', chain_key BLOB NOT NULL, next_index INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), PRIMARY KEY (session_id, owner_device_pubkey));
CREATE TABLE IF NOT EXISTS session_skipped_keys ( session_id BLOB NOT NULL, owner_device_pubkey BLOB NOT NULL, message_index INTEGER NOT NULL, message_key BLOB NOT NULL, PRIMARY KEY (session_id, owner_device_pubkey, message_index));
CREATE TABLE IF NOT EXISTS group_key_shares ( id INTEGER PRIMARY KEY AUTOINCREMENT, session_id BLOB NOT NULL, group_id BLOB NOT NULL, sender_member_pubkey BLOB NOT NULL, sender_device_pubkey BLOB NOT NULL, recipient_member_pubkey BLOB NOT NULL, recipient_device_pubkey BLOB NOT NULL, envelope BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));
CREATE TABLE IF NOT EXISTS parent_links ( parent_member_pubkey BLOB NOT NULL, child_member_pubkey BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), PRIMARY KEY (parent_member_pubkey, child_member_pubkey));
CREATE TABLE IF NOT EXISTS visibility_settings ( child_member_pubkey BLOB PRIMARY KEY, level TEXT NOT NULL DEFAULT 'none', monitored INTEGER NOT NULL DEFAULT 0, set_by BLOB NOT NULL, updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now')));
CREATE TABLE IF NOT EXISTS household_settings ( key TEXT PRIMARY KEY, value TEXT NOT NULL, set_by BLOB, updated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS conversation_members ( group_id BLOB NOT NULL, member_pubkey BLOB NOT NULL, joined_at INTEGER NOT NULL DEFAULT (strftime('%s','now')), PRIMARY KEY (group_id, member_pubkey));
CREATE TABLE IF NOT EXISTS groups ( group_id BLOB PRIMARY KEY, name TEXT NOT NULL DEFAULT '', creator_pubkey BLOB NOT NULL, created_at INTEGER NOT NULL, archived_at INTEGER);
CREATE TABLE IF NOT EXISTS group_retired_sessions ( session_id BLOB PRIMARY KEY, group_id BLOB NOT NULL, retired_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS message_session_recipients ( id INTEGER PRIMARY KEY AUTOINCREMENT, message_id INTEGER NOT NULL, recipient_pubkey BLOB NOT NULL, FOREIGN KEY (message_id) REFERENCES user_messages(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS events ( event_id BLOB PRIMARY KEY, title TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '', start_unix INTEGER NOT NULL DEFAULT 0, end_unix INTEGER NOT NULL DEFAULT 0, timezone TEXT NOT NULL DEFAULT '', all_day INTEGER NOT NULL DEFAULT 0, rrule TEXT NOT NULL DEFAULT '', created_by BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS events_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reactions ( target_id TEXT NOT NULL, actor_member_pubkey BLOB NOT NULL, context TEXT NOT NULL DEFAULT '', emoji TEXT NOT NULL DEFAULT '', removed INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (target_id, actor_member_pubkey));
CREATE TABLE IF NOT EXISTS reactions_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS member_locations ( actor_member_pubkey BLOB PRIMARY KEY, latitude REAL NOT NULL DEFAULT 0, longitude REAL NOT NULL DEFAULT 0, accuracy REAL NOT NULL DEFAULT 0, sharing_off INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS member_locations_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS blobs ( blob_id BLOB PRIMARY KEY, size INTEGER NOT NULL DEFAULT 0, kind TEXT NOT NULL DEFAULT '', filename TEXT NOT NULL DEFAULT '', sender_member_pubkey BLOB NOT NULL, sender_device_pubkey BLOB NOT NULL, group_id BLOB, session_id BLOB, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS blobs_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS household_config ( key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_by BLOB, updated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS watch_items ( item_id BLOB PRIMARY KEY, title TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '', show_title TEXT NOT NULL DEFAULT '', season INTEGER NOT NULL DEFAULT 0, episode INTEGER NOT NULL DEFAULT 0, runtime_seconds INTEGER NOT NULL DEFAULT 0, media_blob_id BLOB NOT NULL, poster_blob_id BLOB, format TEXT NOT NULL DEFAULT '', added_by_member_pubkey BLOB NOT NULL, added_by_device_pubkey BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS watch_items_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS watch_progress ( actor_member_pubkey BLOB NOT NULL, item_id BLOB NOT NULL, position_seconds INTEGER NOT NULL DEFAULT 0, watched INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, actor_device_pubkey BLOB NOT NULL, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (actor_member_pubkey, item_id));
CREATE TABLE IF NOT EXISTS watch_progress_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS call_signals ( id INTEGER PRIMARY KEY AUTOINCREMENT, call_id BLOB NOT NULL, kind TEXT NOT NULL DEFAULT '', from_member_pubkey BLOB NOT NULL, from_device_pubkey BLOB NOT NULL, to_member_pubkey BLOB NOT NULL, to_device_pubkey BLOB NOT NULL, media_fingerprint TEXT NOT NULL DEFAULT '', payload TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload_bytes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS call_signals_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tv_state ( id INTEGER PRIMARY KEY CHECK (id = 1), item_id BLOB, status TEXT NOT NULL DEFAULT 'off', position_seconds INTEGER NOT NULL DEFAULT 0, playback_rate REAL NOT NULL DEFAULT 1.0, stamped_at INTEGER NOT NULL DEFAULT 0, remote_member_pubkey BLOB, remote_device_pubkey BLOB, session_id BLOB, updated_at INTEGER NOT NULL DEFAULT 0, actor_member_pubkey BLOB, actor_device_pubkey BLOB, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS tv_state_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS couch_seats ( actor_member_pubkey BLOB NOT NULL, session_id BLOB NOT NULL, seated INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL DEFAULT 0, actor_device_pubkey BLOB NOT NULL, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (actor_member_pubkey, session_id));
CREATE TABLE IF NOT EXISTS couch_seats_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS couch_chat ( id INTEGER PRIMARY KEY AUTOINCREMENT, session_id BLOB NOT NULL, message_id BLOB NOT NULL, kind TEXT NOT NULL DEFAULT '', text TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, actor_member_pubkey BLOB NOT NULL, actor_device_pubkey BLOB NOT NULL, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS couch_chat_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS missed_notes ( id INTEGER PRIMARY KEY AUTOINCREMENT, call_id BLOB NOT NULL, caller_member_pubkey BLOB NOT NULL, caller_device_pubkey BLOB NOT NULL, callee_member_pubkey BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, voice_blob_id BLOB, voice_duration_seconds INTEGER NOT NULL DEFAULT 0, voice_format TEXT NOT NULL DEFAULT '', envelope_digest BLOB NOT NULL, payload_bytes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS missed_notes_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS game_records ( id INTEGER PRIMARY KEY AUTOINCREMENT, game_id BLOB NOT NULL, seq INTEGER NOT NULL, kind TEXT NOT NULL DEFAULT '', game_kind TEXT NOT NULL DEFAULT '', actor_member_pubkey BLOB NOT NULL, actor_device_pubkey BLOB NOT NULL, players BLOB NOT NULL, payload BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload_bytes BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS game_records_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS game_chats ( id INTEGER PRIMARY KEY AUTOINCREMENT, game_id BLOB NOT NULL, chat_id BLOB NOT NULL, text TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, actor_member_pubkey BLOB NOT NULL, actor_device_pubkey BLOB NOT NULL, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS game_chats_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS photo_comments ( id INTEGER PRIMARY KEY AUTOINCREMENT, photo_blob_id BLOB NOT NULL, comment_id BLOB NOT NULL, text TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, actor_member_pubkey BLOB NOT NULL, actor_device_pubkey BLOB NOT NULL, envelope_id INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS photo_comments_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS photo_posts ( blob_id BLOB PRIMARY KEY, post_id BLOB NOT NULL, caption TEXT NOT NULL DEFAULT '', poster_member_pubkey BLOB NOT NULL, poster_device_pubkey BLOB NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, envelope_id INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS photo_posts_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS lobby_presence ( room TEXT NOT NULL, actor_member_pubkey BLOB NOT NULL, action TEXT NOT NULL DEFAULT '', ts INTEGER NOT NULL DEFAULT 0, actor_device_pubkey BLOB NOT NULL, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (room, actor_member_pubkey));
CREATE TABLE IF NOT EXISTS lobby_presence_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS lobby_signals ( id INTEGER PRIMARY KEY AUTOINCREMENT, room TEXT NOT NULL, kind TEXT NOT NULL DEFAULT '', to_device_pubkey BLOB NOT NULL, to_member_pubkey BLOB NOT NULL, from_member_pubkey BLOB NOT NULL, from_device_pubkey BLOB NOT NULL, data TEXT NOT NULL DEFAULT '', ts INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS lobby_signals_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS house_announcements ( id INTEGER PRIMARY KEY AUTOINCREMENT, text TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, actor_member_pubkey BLOB NOT NULL, actor_device_pubkey BLOB NOT NULL, envelope_id INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS house_announcements_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS monitoring_flags ( flag_id TEXT PRIMARY KEY, child_member BLOB NOT NULL, group_id BLOB NOT NULL, message_id BLOB NOT NULL, sender_member BLOB NOT NULL, category TEXT NOT NULL, score REAL NOT NULL, created_at INTEGER NOT NULL DEFAULT 0, envelope_id INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL, UNIQUE (message_id, category, child_member));
CREATE TABLE IF NOT EXISTS monitoring_flags_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS event_rsvps ( event_id BLOB NOT NULL, actor_member_pubkey BLOB NOT NULL, status TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL DEFAULT 0, actor_device_pubkey BLOB NOT NULL, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (event_id, actor_member_pubkey));
CREATE TABLE IF NOT EXISTS event_rsvps_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS chore_definitions ( chore_id INTEGER PRIMARY KEY, title TEXT NOT NULL DEFAULT '', kid_member_pubkey BLOB NOT NULL, repeat TEXT NOT NULL DEFAULT 'none', created_at INTEGER NOT NULL DEFAULT 0, creator_member_pubkey BLOB NOT NULL, creator_device_pubkey BLOB NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS chore_updates ( id INTEGER PRIMARY KEY AUTOINCREMENT, chore_id INTEGER NOT NULL, action TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL DEFAULT 0, actor_member_pubkey BLOB NOT NULL, actor_device_pubkey BLOB NOT NULL, envelope_id INTEGER NOT NULL DEFAULT 0, envelope_digest BLOB NOT NULL, payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS chores_meta ( key TEXT PRIMARY KEY, value INTEGER NOT NULL);
";

/// Columns that tables above gained later: table, column, declaration.
const ADDED_COLUMNS: &[(&str, &str, &str)] = &[
    ("users", "is_fledgling", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "fledgling_sponsor_pubkey", "TEXT"),
    ("users", "removed_at", "INTEGER"),
    ("users", "removed_by", "TEXT"),
    ("users", "role", "TEXT NOT NULL DEFAULT 'user'"),
    ("users", "membership_kind", "TEXT NOT NULL DEFAULT 'resident'"),
    ("users", "remote_added", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "remote_cleared_at", "INTEGER"),
    ("message_recipients", "ord", "INTEGER"),
    ("gossip_peers", "api_port", "INTEGER NOT NULL DEFAULT 0"),
    ("gossip_peers", "tls_cert_sha256", "TEXT"),
    ("box_pair_requests", "tls_cert_sha256", "TEXT"),
    ("devices", "backup_pubkey", "BLOB"),
    ("pairing_codes", "invite_id", "TEXT"),
    ("pairing_codes", "is_fledgling", "INTEGER NOT NULL DEFAULT 0"),
    ("pairing_codes", "fledgling_sponsor_member_pubkey", "BLOB"),
    ("remote_invites", "issuer", "BLOB"),
    ("remote_invites", "verifier_hash", "BLOB"),
    ("remote_invites", "sealed_payload", "TEXT NOT NULL DEFAULT ''"),
    ("remote_invites", "failed_attempts", "INTEGER NOT NULL DEFAULT 0"),
    ("pairing_codes", "remote_invite_id", "TEXT"),
    ("neighborhood_members", "removed_at", "INTEGER"),
    ("neighborhood_members", "removed_signature", "BLOB NOT NULL DEFAULT X''"),
    ("visibility_settings", "monitored", "INTEGER NOT NULL DEFAULT 0"),
    ("groups", "archived_at", "INTEGER"),
    ("groups", "is_bulletin", "INTEGER NOT NULL DEFAULT 0"),
    ("tv_state", "playback_rate", "REAL NOT NULL DEFAULT 1.0"),
    ("box_pair_requests", "household_founder_pubkey", "BLOB"),
];

const INDEXES: &str = "
CREATE INDEX IF NOT EXISTS idx_gossip_env_expires ON gossip_envelopes(expires_at);
CREATE INDEX IF NOT EXISTS idx_gossip_env_sender ON gossip_envelopes(sender);
CREATE INDEX IF NOT EXISTS idx_gossip_env_recipient ON gossip_envelope_recipients(recipient_pubkey);
CREATE INDEX IF NOT EXISTS idx_users_pubkey ON users(pubkey);
CREATE INDEX IF NOT EXISTS idx_gossip_seen_expires ON gossip_seen(expires_at);
CREATE INDEX IF NOT EXISTS idx_user_messages_timestamp ON user_messages(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_user_messages_sender ON user_messages(sender_pubkey, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_user_messages_recipient ON user_messages(recipient_pubkey, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_user_messages_conversation ON user_messages(sender_pubkey, recipient_pubkey, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_user_messages_group ON user_messages(group_id, timestamp DESC) WHERE group_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_user_messages_expires ON user_messages(expires_at);
CREATE INDEX IF NOT EXISTS idx_message_recipients_recipient ON message_recipients(recipient_pubkey);
CREATE INDEX IF NOT EXISTS idx_gossip_peers_last_seen ON gossip_peers(last_seen);
CREATE INDEX IF NOT EXISTS idx_gossip_peers_node_pubkey ON gossip_peers(node_pubkey);
CREATE UNIQUE INDEX IF NOT EXISTS idx_groups_one_bulletin ON groups(is_bulletin) WHERE is_bulletin = 1;
CREATE INDEX IF NOT EXISTS idx_events_start ON events(start_unix);
CREATE INDEX IF NOT EXISTS idx_reactions_context ON reactions(context, target_id);
CREATE INDEX IF NOT EXISTS idx_call_signals_to ON call_signals(to_device_pubkey, created_at);
CREATE INDEX IF NOT EXISTS idx_couch_chat_session ON couch_chat(session_id, created_at, message_id);
CREATE INDEX IF NOT EXISTS idx_missed_notes_callee ON missed_notes(callee_member_pubkey, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_game_records_game ON game_records(game_id, seq);
CREATE INDEX IF NOT EXISTS idx_game_chats_game ON game_chats(game_id, created_at, chat_id);
CREATE INDEX IF NOT EXISTS idx_photo_comments_photo ON photo_comments(photo_blob_id, envelope_id);
CREATE INDEX IF NOT EXISTS idx_lobby_signals_to ON lobby_signals(to_member_pubkey, to_device_pubkey, ts);
CREATE INDEX IF NOT EXISTS idx_house_announcements_created ON house_announcements(envelope_id);
CREATE INDEX IF NOT EXISTS idx_monitoring_flags_child ON monitoring_flags(child_member, created_at);
CREATE INDEX IF NOT EXISTS idx_event_rsvps_event ON event_rsvps(event_id, actor_member_pubkey);
CREATE INDEX IF NOT EXISTS idx_chore_updates_chore ON chore_updates(chore_id, envelope_id);
";

/// Give each message's recipients their order, if they have none.
const RECIPIENT_ORDER: &str = "UPDATE message_recipients SET ord = (SELECT COUNT(*) FROM message_recipients AS prior WHERE prior.message_id = message_recipients.message_id AND prior.rowid < message_recipients.rowid) WHERE ord IS NULL;";

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> Connection {
        Connection::open_in_memory().unwrap()
    }

    fn make_a(conn: &Connection) -> Result<()> {
        Ok(conn.execute_batch("CREATE TABLE a (x); INSERT INTO a VALUES (1);")?)
    }

    fn add_to_a(conn: &Connection) -> Result<()> {
        Ok(conn.execute_batch("INSERT INTO a VALUES (2);")?)
    }

    fn break_halfway(conn: &Connection) -> Result<()> {
        Ok(conn.execute_batch("INSERT INTO a VALUES (3); INSERT INTO missing VALUES (4);")?)
    }

    fn held(conn: &Connection) -> i64 {
        conn.query_row("SELECT SUM(x) FROM a", [], |row| row.get(0)).unwrap()
    }

    #[test]
    fn each_step_is_taken_once_and_in_order() {
        let conn = empty();
        take(&conn, &[make_a]).unwrap();
        take(&conn, &[make_a, add_to_a]).unwrap();
        take(&conn, &[make_a, add_to_a]).unwrap();
        assert_eq!((version(&conn).unwrap(), held(&conn)), (2, 3));
    }

    #[test]
    fn a_step_that_fails_leaves_nothing_behind() {
        let conn = empty();
        assert!(take(&conn, &[make_a, break_halfway]).is_err());
        assert_eq!((version(&conn).unwrap(), held(&conn)), (1, 1));
        take(&conn, &[make_a, add_to_a]).unwrap();
        assert_eq!((version(&conn).unwrap(), held(&conn)), (2, 3));
    }

    #[test]
    fn a_database_from_a_newer_build_is_refused() {
        let conn = empty();
        take(&conn, &[make_a, add_to_a]).unwrap();
        let refused = take(&conn, &[make_a]);
        assert!(matches!(refused, Err(Error::DatabaseTooNew { version: 2, known: 1 })));
        assert_eq!(held(&conn), 3);
    }
}
