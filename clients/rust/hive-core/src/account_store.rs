//! Account data: the blobs a vault key unlocks.
//!
//! An account stores a handful of sealed blobs in `hive_user_data`, addressed by a
//! short key. The one that matters first is `identity`: the signing key (and, in
//! this client, the ECDH key too) sealed with the vault key, so signing in on
//! another machine restores the same uid instead of minting a new one.
//!
//! The vault record itself is *not* writable through `hive_set` — the server refuses
//! that key on purpose, so the vault can only change together with the password.
//!
//! Format of our identity blob (sealed under `hive/identity/v1`):
//!
//! ```json
//! { "priv": "<signing scalar, b64u>", "ecdh": "<ecdh scalar, b64u>", "pub": "<public point, b64u>" }
//! ```
//!
//! The reference client stores only the signing key here and keeps its ECDH key
//! per device; this client keeps both, because a device that cannot reproduce the
//! ECDH key cannot unwrap the server keys wrapped to it after a restore. That is a
//! deliberate difference, and it is why the blob carries `ecdh`.

use serde_json::{json, Value};

use crate::account::{self, SealedBlob};
use crate::crypto::unb64u;
use crate::identity::Identity;
use crate::rest::Rest;
use crate::{Error, Result};

/// AAD for the identity blob.
pub const IDENTITY_AAD: &str = "hive/identity/v1";

/// Account-data keys are `^[a-z0-9_-]{1,40}$` on the server; refuse early so a
/// typo is an error here rather than a Postgres exception later.
fn check_key(key: &str) -> Result<()> {
    let ok = !key.is_empty()
        && key.len() <= 40
        && key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');

    if ok {
        Ok(())
    } else {
        Err(Error::Config(format!(
            "{key:?} is not a valid account-data key (lowercase letters, digits, _ and - only)"
        )))
    }
}

/// Read one account blob. `None` when the account has no such key.
pub async fn get_data(rest: &Rest, token: &str, key: &str) -> Result<Option<Value>> {
    check_key(key)?;
    let value = rest
        .rpc(
            "hive_get",
            &json!({ "p_token": token, "p_key": key }),
        )
        .await?;

    Ok(if value.is_null() { None } else { Some(value) })
}

/// Write one account blob. Refuses `"vault"`, which only the password RPCs change.
pub async fn set_data(rest: &Rest, token: &str, key: &str, value: &Value) -> Result<()> {
    check_key(key)?;
    if key == "vault" {
        return Err(Error::Config(
            "the vault can only change together with the password".into(),
        ));
    }

    rest.rpc(
        "hive_set",
        &json!({ "p_token": token, "p_key": key, "p_value": value }),
    )
    .await?;

    Ok(())
}

/// Seal this device's identity with a vault key.
pub fn seal_identity(vault_key: &[u8; 32], identity: &Identity) -> Result<SealedBlob> {
    let value = json!({
        "priv": identity.private_b64(),
        "ecdh": identity.ecdh_private_b64(),
        "pub": identity.public_b64(),
    });

    account::seal_blob(vault_key, IDENTITY_AAD, &value)
}

/// Restore an identity from a sealed blob.
pub fn open_identity(vault_key: &[u8; 32], blob: &SealedBlob) -> Result<Identity> {
    if !account::blob_matches_vault(vault_key, blob) {
        return Err(Error::Crypto(
            "this identity blob belongs to a different vault".into(),
        ));
    }

    let value = account::unseal_blob(vault_key, IDENTITY_AAD, blob)?;

    let signing = value
        .get("priv")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("identity blob has no private key".into()))?;
    let ecdh = value
        .get("ecdh")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("identity blob has no ECDH key".into()))?;

    Identity::from_parts(&unb64u(signing)?, &unb64u(ecdh)?)
}

/// Store an identity under the account's `identity` key.
pub async fn save_identity(
    rest: &Rest,
    token: &str,
    vault_key: &[u8; 32],
    identity: &Identity,
) -> Result<()> {
    let blob = seal_identity(vault_key, identity)?;
    let value = serde_json::to_value(&blob)?;
    set_data(rest, token, "identity", &value).await
}

/// Load the account's identity blob, if it has one.
pub async fn load_identity(
    rest: &Rest,
    token: &str,
    vault_key: &[u8; 32],
) -> Result<Option<Identity>> {
    let Some(value) = get_data(rest, token, "identity").await? else {
        return Ok(None);
    };

    let blob: SealedBlob = serde_json::from_value(value)
        .map_err(|e| Error::Crypto(format!("identity blob is malformed: {e}")))?;
    Ok(Some(open_identity(vault_key, &blob)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_identity_survives_the_vault_round_trip() {
        let vault = account::new_vault_key();
        let id = Identity::generate();

        let blob = seal_identity(&vault, &id).unwrap();
        let back = open_identity(&vault, &blob).unwrap();

        assert_eq!(id.uid(), back.uid(), "the signing identity must come back");
        assert_eq!(
            id.ecdh_public_bytes(),
            back.ecdh_public_bytes(),
            "the ECDH key must come back too, or wrapped server keys are lost"
        );
        assert_eq!(blob.vid, account::vault_id(&vault));
    }

    #[test]
    fn another_vault_cannot_open_it() {
        let vault = account::new_vault_key();
        let other = account::new_vault_key();
        let blob = seal_identity(&vault, &Identity::generate()).unwrap();

        assert!(open_identity(&other, &blob).is_err());
    }

    #[test]
    fn account_data_keys_are_validated() {
        assert!(check_key("identity").is_ok());
        assert!(check_key("read-marks_2").is_ok());
        assert!(check_key("").is_err());
        assert!(check_key("Identity").is_err());
        assert!(check_key("has space").is_err());
        assert!(check_key(&"x".repeat(41)).is_err());
    }
}
