//! What shows a phone is really its member's: signatures another phone
//! can check itself, so it need not take the box's word for whose phone a
//! chat's keys go to, or who is calling.

use serde_json::json;

use crate::hex_encode;
use crate::store::{Result, Store, PUBKEY_SIZE};

impl Store {
    /// The voucher for one phone, or null when it is not on the list.
    ///
    /// `cert` is its serialized `DeviceCertificate`, signed by the member.
    /// A phone brought back from a backup file has one signed by the
    /// backup key instead; then `backup` holds the member's own signature
    /// over that key (`backup_registration_digest`), for as long as the
    /// member keeps that backup.
    pub fn device_voucher(
        &self,
        member: &[u8; PUBKEY_SIZE],
        device: &[u8; PUBKEY_SIZE],
    ) -> Result<serde_json::Value> {
        let Some(entry) = self.device_get(member, device)? else {
            return Ok(serde_json::Value::Null);
        };
        let mut voucher = json!({ "cert": hex_encode(&entry.cert) });
        if let Some(blessed_by) = entry.backup_pubkey {
            voucher["blessed_by"] = json!(hex_encode(&blessed_by));
            if let Some(kept) = self.backup_key_get(member)?.filter(|kept| kept.backup_pubkey == Some(blessed_by)) {
                voucher["backup"] = json!({
                    "updated_at": kept.updated_at,
                    "signature": hex_encode(&kept.signature),
                });
            }
        }
        Ok(voucher)
    }
}
