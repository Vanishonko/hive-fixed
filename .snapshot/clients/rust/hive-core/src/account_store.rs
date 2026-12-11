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

/// AAD for the server-list blob.
pub const SERVERS_AAD: &str = "hive/servers/v1";

/// One server this account knows: its display name and the secret that opens it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServerEntry {
    pub name: String,
    pub secret: String,
}

/// Load the account's server list from the vault.
///
/// The reference client seals `{v:1, list:[{id, secret, name, at}], gone:{…}}`
/// under `hive/servers/v1`. Signing in without this is why an account appeared to
/// work but had nothing in it.
pub async fn load_servers(
    rest: &Rest,
    token: &str,
    vault_key: &[u8; 32],
) -> Result<Option<Vec<ServerEntry>>> {
    let Some(value) = get_data(rest, token, "servers").await? else {
        return Ok(None);
    };

    let blob: SealedBlob = serde_json::from_value(value)
        .map_err(|e| Error::Crypto(format!("server list blob is malformed: {e}")))?;

    let value = account::unseal_blob(vault_key, SERVERS_AAD, &blob)?;
    let list = value
        .get("list")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut out = Vec::new();
    for item in list {
        // A server is usable only with both halves; skip damaged entries rather
        // than failing the whole sign-in.
        if let (Some(secret), Some(name)) = (
            item.get("secret").and_then(Value::as_str),
            item.get("name").and_then(Value::as_str),
        ) {
            if crate::crypto::unb64u(secret).map(|b| b.len() == 32).unwrap_or(false) {
                out.push(ServerEntry {
                    name: name.to_string(),
                    secret: secret.to_string(),
                });
            }
        }
    }

    Ok(Some(out))
}

/// Seal and upload a server list.
pub async fn save_servers(
    rest: &Rest,
    token: &str,
    vault_key: &[u8; 32],
    servers: &[ServerEntry],
) -> Result<()> {
    let list: Vec<Value> = servers
        .iter()
        .map(|s| json!({ "name": s.name, "secret": s.secret }))
        .collect();

    let blob = account::seal_blob(vault_key, SERVERS_AAD, &json!({ "v": 1, "list": list }))?;
    set_data(rest, token, "servers", &serde_json::to_value(&blob)?).await
}

/// Account data keys are `^[a-z0-9_-]{1,40}$` on the server; refuse early so a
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
///
/// The blob is written in the **reference client's** shape, not our own, so an
/// account created here still opens in the web app:
///
/// ```json
/// { "v":1,
///   "priv": <ECDSA private JWK>, "pub": <ECDSA public JWK>,
///   "epriv": <ECDH private JWK>, "epub": <ECDH public JWK> }
/// ```
///
/// Earlier versions of this client wrote `{priv: "<scalar>", ecdh: "<scalar>"}`,
/// which the web app could not read; [`open_identity`] still accepts that shape so
/// nothing that was already stored is lost.
pub fn seal_identity(vault_key: &[u8; 32], identity: &Identity) -> Result<SealedBlob> {
    let signing_public = identity.public_bytes();
    let ecdh_public = identity.ecdh_public_bytes();

    let value = json!({
        "v": 1,
        "priv": jwk(Some(&identity.private_b64()), &signing_public),
        "pub": jwk(None, &signing_public),
        "epriv": jwk(Some(&identity.ecdh_private_b64()), &ecdh_public),
        "epub": jwk(None, &ecdh_public),
    });

    account::seal_blob(vault_key, IDENTITY_AAD, &value)
}

/// A P-256 JWK from a private scalar (optional) and an uncompressed public point.
fn jwk(private_b64: Option<&str>, public_uncompressed: &[u8]) -> Value {
    debug_assert_eq!(public_uncompressed.len(), 65);
    let x = crate::crypto::b64u(&public_uncompressed[1..33]);
    let y = crate::crypto::b64u(&public_uncompressed[33..65]);

    let mut value = json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y });
    if let Some(d) = private_b64 {
        value["d"] = json!(d);
    }
    value
}

/// Read a private scalar from either a JWK object or a bare base64url string.
fn scalar_of(value: Option<&Value>) -> Option<Vec<u8>> {
    match value? {
        Value::Object(map) => {
            let d = map.get("d")?.as_str()?;
            unb64u(d).ok()
        }
        Value::String(s) => unb64u(s).ok(),
        _ => None,
    }
}

/// Restore an identity from a sealed blob.
///
/// Accepts both the reference shape (`priv`/`epriv` as JWKs) and this client's
/// earlier shape (`priv`/`ecdh` as scalars).
pub fn open_identity(vault_key: &[u8; 32], blob: &SealedBlob) -> Result<Identity> {
    if !account::blob_matches_vault(vault_key, blob) {
        return Err(Error::Crypto(
            "this identity blob belongs to a different vault".into(),
        ));
    }

    let value = account::unseal_blob(vault_key, IDENTITY_AAD, blob)?;

    let signing = scalar_of(value.get("priv")).ok_or_else(|| {
        Error::Crypto(
            "the account's identity blob has no signing key, or it is in a format this client \
             does not know"
                .into(),
        )
    })?;

    let ecdh = scalar_of(value.get("epriv"))
        .or_else(|| scalar_of(value.get("ecdh")))
        .ok_or_else(|| {
            Error::Crypto(
                "the account's identity blob has no ECDH key, so this device could not unwrap \
                 server keys wrapped to it"
                    .into(),
            )
        })?;

    Identity::from_parts(&signing, &ecdh)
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
    fn the_blob_is_in_the_reference_jwk_shape() {
        let vault = account::new_vault_key();
        let id = Identity::generate();
        let blob = seal_identity(&vault, &id).unwrap();

        let value = account::unseal_blob(&vault, IDENTITY_AAD, &blob).unwrap();

        assert_eq!(value["v"], 1);
        assert_eq!(value["priv"]["kty"], "EC");
        assert_eq!(value["priv"]["crv"], "P-256");
        assert!(value["priv"]["d"].is_string(), "private JWK carries d");
        assert!(value["epriv"]["d"].is_string(), "ECDH private JWK carries d");
        assert!(value["epub"]["d"].is_null(), "public JWK carries no d");
    }

    #[test]
    fn a_blob_from_the_web_app_opens() {
        // The reference client writes JWKs; this is the shape that broke sign-in
        // for accounts created in the browser.
        let vault = account::new_vault_key();
        let id = Identity::generate();

        let signing_public = id.public_bytes();
        let ecdh_public = id.ecdh_public_bytes();

        let value = json!({
            "v": 1,
            "priv": jwk(Some(&id.private_b64()), &signing_public),
            "pub": jwk(None, &signing_public),
            "epriv": jwk(Some(&id.ecdh_private_b64()), &ecdh_public),
            "epub": jwk(None, &ecdh_public),
        });

        let blob = account::seal_blob(&vault, IDENTITY_AAD, &value).unwrap();
        let back = open_identity(&vault, &blob).unwrap();

        assert_eq!(back.uid(), id.uid());
        assert_eq!(back.ecdh_public_bytes(), id.ecdh_public_bytes());
    }

    #[test]
    fn the_older_scalar_shape_still_opens() {
        let vault = account::new_vault_key();
        let id = Identity::generate();

        let value = json!({
            "priv": id.private_b64(),
            "ecdh": id.ecdh_private_b64(),
            "pub": id.public_b64(),
        });

        let blob = account::seal_blob(&vault, IDENTITY_AAD, &value).unwrap();
        let back = open_identity(&vault, &blob).unwrap();

        assert_eq!(back.uid(), id.uid());
        assert_eq!(back.ecdh_public_bytes(), id.ecdh_public_bytes());
    }

    #[test]
    fn a_blob_without_an_ecdh_key_says_so() {
        let vault = account::new_vault_key();
        let value = json!({ "priv": Identity::generate().private_b64() });
        let blob = account::seal_blob(&vault, IDENTITY_AAD, &value).unwrap();

        // `unwrap_err` would need `Identity: Debug`, and deriving Debug on a type
        // holding private keys is how secrets end up in logs.
        let err = match open_identity(&vault, &blob) {
            Ok(_) => panic!("an identity without an ECDH key must not open"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("ECDH"), "message was {err}");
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
