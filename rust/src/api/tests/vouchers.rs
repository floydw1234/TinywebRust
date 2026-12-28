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
