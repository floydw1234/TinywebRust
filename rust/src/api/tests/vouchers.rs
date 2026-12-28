//! What the box returns so that a phone can check whose phone another one
//! is, and who is calling, without taking the box's word for it. Each check
//! here uses the answer alone, as a phone would.

use super::*;

fn bytes(value: &serde_json::Value) -> Vec<u8> {
    hex_decode(value.as_str().unwrap()).unwrap()
}

/// Who signed for this phone, going by the voucher alone.
fn signed_for(member: &[u8; 32], device: &[u8; 32], voucher: &serde_json::Value) -> &'static str {
    let cert = crate::proto::DeviceCertificate::decode(bytes(&voucher["cert"]).as_slice()).unwrap();
    assert_eq!((&cert.member_pubkey[..], &cert.device_pubkey[..]), (&member[..], &device[..]));
    let Some(blessed_by) = voucher.get("blessed_by") else {
        assert!(crate::identity::verify_device_certificate(&cert, now_epoch()).is_ok());
        return "member";
    };
    let backup: [u8; 32] = bytes(blessed_by).try_into().unwrap();
    crate::identity::verify_backup_blessing(&backup, member, device, &cert.label, cert.issued_at, &cert.signature).unwrap();
    let Some(kept) = voucher.get("backup") else {
        return "a backup no longer kept";
    };
    crate::identity::verify_backup_registration(
        member, &backup, kept["updated_at"].as_u64().unwrap(), &bytes(&kept["signature"]),
    )
    .unwrap();
    "the member's backup"
}

#[test]
fn every_phone_that_gets_a_chats_keys_comes_with_its_members_signature() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let (_, created) = create_group(&state, &a, "chat", &[&b]);
    let gid = created["group_id"].as_str().unwrap().to_string();
    let backup = SigningKey::from_bytes(&[88; 32]);
    let restored = SigningKey::from_bytes(&[89; 32]).verifying_key().to_bytes();
    assert_eq!(backup_register(&state, &b, &backup).status, 200);
    assert_eq!(backup_bless(&state, &b.member_pk, &restored, "new", &backup, now_epoch()).status, 200);

    let who_signed = || -> Vec<(Vec<u8>, &'static str)> {
        let answer = handle_request(&state, &signed_get(&a, &format!("/groups/{gid}/share-recipients"), ""));
        let answer: serde_json::Value = serde_json::from_slice(&answer.body).unwrap();
        answer["devices"].as_array().unwrap().iter()
            .filter(|d| d["member_pubkey"] == hex_encode(&b.member_pk))
            .map(|d| {
                let device: [u8; 32] = bytes(&d["device_pubkey"]).try_into().unwrap();
                (device.to_vec(), signed_for(&b.member_pk, &device, &d["voucher"]))
            })
            .collect()
    };
    let mut expected = vec![(b.device_pk.to_vec(), "member"), (restored.to_vec(), "the member's backup")];
    let mut got = who_signed();
    got.sort(); expected.sort();
    assert_eq!(got, expected);

    let cleared = handle_request(&state, &signed_json(&b, "DELETE", "/members/backup-key", json!({})));
    assert_eq!(cleared.status, 200);
    assert!(who_signed().contains(&(restored.to_vec(), "a backup no longer kept")));
}

#[test]
fn a_call_comes_with_what_the_callers_phone_signed() {
    let state = empty_state();
    let a = group_test_member(&state, "A");
    let b = group_test_member(&state, "B");
    let now = now_epoch();
    let invite = build_call_for(&a, &sample_call_signal(&b, "invite", "v=0 offer", now));
    assert_eq!(submit_content(&state, &a, &invite).status, 202);
    let (_, list) = fetch_signals(&state, &b, "since=0");
    let signal = &list["signals"][0];
    let record = crate::proto::CallSignal::decode(bytes(&signal["record"]).as_slice()).unwrap();
    assert_eq!((record.kind.as_str(), record.payload.as_str()), ("invite", "v=0 offer"));
    assert_eq!(record.to_device_pubkey, b.device_pk);
    assert_eq!(record.from_device_pubkey, a.device_pk);
    let digest = crate::calls::call_signal_digest(&record);
    ed25519_dalek::VerifyingKey::from_bytes(&a.device_pk).unwrap()
        .verify_strict(&digest, &ed25519_dalek::Signature::from_slice(&record.signature).unwrap())
        .unwrap();
    assert_eq!(signed_for(&a.member_pk, &a.device_pk, &signal["from_voucher"]), "member");
}

/// The app shows a message only when its sender's signature holds for what
/// the box returned, so everything that was signed, the order of the
/// recipients included, has to come back as it was sent.
#[test]
fn a_stored_message_still_carries_its_senders_signature() {
    let state = empty_state();
    let mut people: Vec<GroupTestMember> =
        ["A", "B", "C", "D"].iter().map(|name| group_test_member(&state, name)).collect();
    // Not the order that a table sorted by key would give.
    people.sort_by(|x, y| y.member_pk.cmp(&x.member_pk));
    let [a, b, c, d] = &people[..] else { unreachable!() };
    let genuine = |msg: &Message| {
        let sender: [u8; 32] = msg.header.as_ref().unwrap().sender_pubkey.as_slice().try_into().unwrap();
        let digest = crate::validation::compute_message_signing_digest(msg).unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&msg.signature).unwrap();
        ed25519_dalek::VerifyingKey::from_bytes(&sender).unwrap().verify_strict(&digest, &signature).is_ok()
    };

    let (_, created) = create_group(&state, a, "chat", &[b, c, d]);
    let group_id: [u8; 16] = bytes(&created["group_id"]).try_into().unwrap();
    let session = start_and_accept(&state, a, &group_id, &[b, c, d]);
    let everyone = [d, a, c, b];
    let sent = encrypt_group_msg(&state, a, &session, &group_id, &everyone, "to the group");
    assert_eq!(submit(&state, a, &sent).status, 202);

    let mut direct = relay_plain_message(a, &b.member_pk, &[], &[], "to you");
    direct.header.as_mut().unwrap().recipients_pubkey = vec![b.member_pk.to_vec(), a.member_pk.to_vec()];
    crate::encryption::encrypt_message_payload(b"to you", &[b.member_pk, a.member_pk], &mut direct, a.ks.member_keystore()).unwrap();
    let digest = crate::validation::compute_message_signing_digest(&direct).unwrap();
    direct.signature = a.signing.sign(&digest).to_bytes().to_vec();
    assert_eq!(submit(&state, a, &direct).status, 202);

    let got = fetch_recent(&state, b);
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(genuine));
    let query = format!("user={}&with={}", hex_encode(&b.member_pk), hex_encode(&a.member_pk));
    let answer = handle_request(&state, &signed_get(b, "/messages/conversation", &query));
    let thread = MessageList::decode(answer.body.as_slice()).unwrap().messages;
    assert_eq!(thread.len(), 1);
    assert!(thread.iter().all(genuine));

    let mut forged = thread[0].clone();
    forged.header.as_mut().unwrap().sender_pubkey = c.member_pk.to_vec();
    assert!(!genuine(&forged), "the check above can fail");
}
