//! The pending-rotation journal.
//!
//! Rotating a server key is two writes that cannot be made atomic: the database's
//! key counter (`hive_server_rotate`) and the key event that hands the new key to
//! the members. If the process dies between them the server is left with a counter
//! nobody's key matches — every post refused, and the only way back is a reset that
//! notices the database is ahead.
//!
//! This journal closes that window from our side: the sealed key event, the key and
//! the database counter are written to disk *before* the database call. If the
//! process dies, the next launch finds the entry, checks the database really moved,
//! posts the stored event and clears it. The reference app keeps the same data in
//! `localStorage`; this is the desktop equivalent.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::crypto::b64u;
use crate::{Error, Result};

/// One rotation that has been prepared but not yet confirmed posted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRotation {
    /// The server's public id (`pid`).
    pub pid: String,
    /// The key version this event adds (`e`).
    pub epoch: u32,
    /// The database counter the rotate asked for (`pe`, sent as `de` when different).
    pub db_epoch: u32,
    /// The new key, base64url. Kept so the entry can be re-posted and so the write
    /// token for the database counter can be derived again.
    pub key_b64: String,
    /// The sealed key event, ready to insert.
    pub iv: String,
    pub ct: String,
    pub created_at_ms: i64,
}

/// Write the journal entry. The file is replaced atomically (write, then rename) so
/// a crash mid-write cannot leave a half-parsed journal.
pub fn save(path: &Path, pending: &PendingRotation) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| Error::Crypto(format!("could not create the journal directory: {e}")))?;
    }

    let json = serde_json::to_vec_pretty(pending)
        .map_err(|e| Error::Crypto(format!("could not encode the journal: {e}")))?;

    let temporary = path.with_extension("tmp");

    std::fs::write(&temporary, &json)
        .map_err(|e| Error::Crypto(format!("could not write the journal: {e}")))?;

    std::fs::rename(&temporary, path)
        .map_err(|e| Error::Crypto(format!("could not commit the journal: {e}")))?;

    Ok(())
}

/// Read the journal, if there is one. A corrupt entry is reported as "none" and
/// removed, because a broken journal must not stop the app from starting.
pub fn load(path: &Path) -> Option<PendingRotation> {
    let text = std::fs::read_to_string(path).ok()?;

    match serde_json::from_str::<PendingRotation>(&text) {
        Ok(pending) => Some(pending),
        Err(_) => {
            let _ = std::fs::remove_file(path);
            None
        }
    }
}

/// Remove the journal entry once the rotation is fully done.
pub fn clear(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Convenience for callers: the write token for a journal entry's key.
pub fn write_token_for(pending: &PendingRotation) -> Result<String> {
    let raw = crate::crypto::unb64u(&pending.key_b64)?;
    let key: [u8; 32] = raw
        .try_into()
        .map_err(|_| Error::Crypto("journal key is not 32 bytes".into()))?;

    Ok(crate::crypto::hkdf_hex(&key, "hive/write/v2"))
}

/// The key id the event was built with, for callers that want to log it.
pub fn key_id_of(pending: &PendingRotation) -> Result<String> {
    let raw = crate::crypto::unb64u(&pending.key_b64)?;
    Ok(crate::crypto::sha256_hex(&format!(
        "hive/srvkey|{}",
        b64u(&raw)
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("target")
            .join("test-tmp-journal");
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    fn fixture() -> PendingRotation {
        PendingRotation {
            pid: "abc".into(),
            epoch: 3,
            db_epoch: 5,
            key_b64: crate::crypto::b64u(&[7u8; 32]),
            iv: "x:abc".into(),
            ct: "ciphertext".into(),
            created_at_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn a_pending_rotation_survives_a_round_trip() {
        let path = scratch("round-trip.json");
        let _ = std::fs::remove_file(&path);

        let pending = fixture();
        save(&path, &pending).unwrap();
        assert_eq!(load(&path), Some(pending.clone()));

        clear(&path);
        assert_eq!(load(&path), None);
    }

    #[test]
    fn an_absent_journal_is_not_an_error() {
        let path = scratch("absent.json");
        let _ = std::fs::remove_file(&path);
        assert_eq!(load(&path), None);
    }

    #[test]
    fn a_corrupt_journal_is_dropped_rather_than_fatal() {
        let path = scratch("corrupt.json");
        std::fs::write(&path, b"{ not json").unwrap();

        assert_eq!(load(&path), None);
        assert!(!path.exists(), "the broken entry is removed");
    }

    #[test]
    fn the_write_token_derives_from_the_journal_key() {
        let pending = fixture();
        let token = write_token_for(&pending).unwrap();
        assert_eq!(token.len(), 64);

        // Same key, same token: a retry after a crash posts with the token the
        // database already stored the hash of.
        assert_eq!(token, write_token_for(&pending).unwrap());
        assert_eq!(key_id_of(&pending).unwrap().len(), 64);
    }
}
