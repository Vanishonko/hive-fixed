//! Hive accounts: a username and password that unlock a portable identity.
//!
//! Without an account, this device *is* a keypair. With one, the identity lives in
//! an encrypted vault on the server that only the password (or the recovery code)
//! can open, so it follows you to another machine and survives a reinstall.
//!
//! The whole design keeps the server ignorant:
//!
//! ```text
//! username + password
//!     │  PBKDF2-HMAC-SHA256, 600,000 rounds
//!     │  salt = "hive/v2/" + canonical(username)
//!     ▼
//!   master (32 bytes)
//!     │  HKDF-SHA256
//!     ├── "hive/auth"  -> 64 hex chars, sent as the password
//!     └── "hive/vault" -> AES-256-GCM key that never leaves this process
//! ```
//!
//! The server stores bcrypt(auth) and never sees the password or the vault key.
//! Everything important — the signing key, the ECDH key, the server list — is
//! sealed with the vault key before it is uploaded.
//!
//! This module is the API surface; the implementation lands against
//! `docs/map/accounts.md`, which pins every parameter and RPC signature.

use serde_json::Value;

use crate::{Error, Result};

/// What the client keeps in memory after a successful derivation.
pub struct Credentials {
    /// Trimmed, lowercased username: the canonical form used in every salt.
    pub username: String,
    /// 64 lowercase hex characters. This is what travels as the password.
    pub auth_hex: String,
    /// AES-256-GCM key for the vault. Never sent anywhere.
    pub vault_key: [u8; 32],
}

/// A signed-in session.
#[derive(Debug, Clone)]
pub struct AccountSession {
    /// Opaque bearer token. The server stores only sha256(token).
    pub token: String,
    pub username: String,
}

/// An account blob sealed with the vault key: what actually goes on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBlob {
    /// Format version, always 1.
    pub v: u8,
    /// Vault id, so a server can tell which vault a blob belongs to.
    pub vid: String,
    pub iv: String,
    pub ct: String,
}

/// Usernames are compared and salted in one canonical form, or two people who type
/// `Alice ` and `alice` would derive different keys for the same account.
pub fn canonical_username(raw: &str) -> String {
    raw.trim().to_lowercase()
}

/// Derive credentials from a password.
pub fn derive(username: &str, password: &str) -> Result<Credentials> {
    let _ = (username, password);
    Err(Error::Unimplemented("account derivation"))
}

/// Derive credentials from a recovery code instead of a password.
pub fn derive_recovery(username: &str, code: &str) -> Result<Credentials> {
    let _ = (username, code);
    Err(Error::Unimplemented("recovery-code derivation"))
}

/// Seal a value (the identity, the server list) with a vault key.
pub fn seal_blob(vault_key: &[u8; 32], aad: &str, value: &Value) -> Result<SealedBlob> {
    let _ = (vault_key, aad, value);
    Err(Error::Unimplemented("vault sealing"))
}

/// Open a blob sealed with a vault key.
pub fn unseal_blob(vault_key: &[u8; 32], aad: &str, blob: &SealedBlob) -> Result<Value> {
    let _ = (vault_key, aad, blob);
    Err(Error::Unimplemented("vault opening"))
}
