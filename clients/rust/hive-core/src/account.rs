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
//!     │  HKDF-SHA256, salt = 32 zero bytes
//!     ├── "hive/auth"  -> 64 hex chars, sent as the password
//!     └── "hive/vault" -> AES-256-GCM key that never leaves this process
//! ```
//!
//! The server stores bcrypt(auth) and never sees the password or the vault key.
//! Everything important — the signing key, the ECDH key, the server list — is
//! sealed with the vault key before it is uploaded.
//!
//! This module is the API surface; the implementation follows
//! `docs/map/accounts.md`, which pins every parameter and RPC signature.
//!
//! # What lives here
//!
//! * [`derive`] / [`derive_recovery`] — the two PBKDF2 + HKDF derivations.
//! * [`VaultRecord`], [`wrap_vault`], [`unwrap_vault`] — the `{v,id,pw,rc}`
//!   record that stores the vault key under both the password's and the recovery
//!   code's vault keys.
//! * [`seal_blob`] / [`unseal_blob`] — the `{v,vid,iv,ct}` envelope every synced
//!   account value is stored in.
//! * The typed v2 RPCs: [`kdf_version`], [`signup_v2`], [`login`], [`whoami`],
//!   [`recover_vault`], [`change_auth`]. They speak the PostgREST wire contract
//!   from §2 of the spec (exact `p_*` argument names) and turn the server's two
//!   error channels — an HTTP error and a 200 `{"error": "..."}` — into readable
//!   [`Error`]s. A v1 (`kdf = 1`) account is reported by [`kdf_version`] and has
//!   to be upgraded through the server's v1 functions, which are deliberately
//!   not wrapped here.
//!
//! # Secrets
//!
//! [`Credentials`] and [`AccountSession`] are the only types here that hold
//! material which must never appear in a log: the 64-hex `auth` (a password
//! equivalent on the wire), the vault key, and the opaque bearer token. Their
//! `Debug` implementations are hand-written and redact exactly those fields; do
//! not put `#[derive(Debug)]` on them. Nothing in this module logs, and no error
//! built here embeds a password, an `auth`, or a key.
//!
//! # Known gap: NFC normalisation of the password
//!
//! The browser derives over `String(password).normalize("NFC")` (spec §1.1).
//! Full NFC needs the Unicode composition tables, which live in the
//! `unicode-normalization` crate; that is a dependency this client has
//! deliberately not taken, so [`normalize_password`] cannot run the real
//! algorithm. It passes ASCII through unchanged (NFC is the identity on ASCII)
//! and accepts non-ASCII text that contains no combining mark from the common
//! accent blocks — which is what normal keyboard and IME input produces, and
//! which is already NFC in practice. A *decomposed* accented password (base
//! letter plus a combining mark) would derive a different key in the browser, so
//! it is refused loudly rather than hashed wrong. Non-NFC input that carries no
//! detectable mark (decomposed Hangul jamo, singleton decompositions such as
//! U+212B ANGSTROM SIGN) remains a residual gap, stated here rather than
//! silently approximated. See `docs/map/accounts.md` §7.2, item 3.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::crypto::{b64u, hkdf32, hkdf_hex, unseal, unb64u, KEY_LEN};
use crate::rest::Rest;
use crate::{Error, Result};

/// PBKDF2 work factor for the v2 account format.
///
/// This is pinned by the account format, not a performance knob: every device
/// derives `auth` with exactly this many rounds, and changing it locks every
/// existing account out.
pub const PBKDF2_ROUNDS: u32 = 600_000;

/// Symbols in a recovery code, before the display hyphens.
pub const RECOVERY_CODE_SYMBOLS: usize = 16;

/// PBKDF2 salt prefix for the password path (§1.2).
const PW_SALT: &str = "hive/v2/";
/// PBKDF2 salt prefix for the recovery-code path (§1.2).
const RC_SALT: &str = "hive/v2-rc/";
/// HKDF info for the value sent to the server as the password.
const AUTH_INFO: &str = "hive/auth";
/// HKDF info for the AES-256-GCM vault key.
const VAULT_INFO: &str = "hive/vault";
/// Hash prefix for the vault id (§1.3): no separator after `|`.
const VAULT_ID_PREFIX: &str = "hive/vault-id|";
/// AAD of the password half of a vault record.
pub const VAULT_PW_AAD: &str = "hive/vault/pw";
/// AAD of the recovery-code half of a vault record.
pub const VAULT_RC_AAD: &str = "hive/vault/rc";
/// AES-GCM nonce length. WebCrypto's default, and what every stored blob has.
const IV_LEN: usize = 12;
/// Characters of base64url kept from the vault-id digest.
const VAULT_ID_CHARS: usize = 16;
/// A session token is 32 random bytes as lowercase hex (§3.1).
const SESSION_TOKEN_CHARS: usize = 64;
/// Recovery-code alphabet: no `0`, `O`, `1` or `I`.
const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// What the client keeps in memory after a successful derivation.
///
/// `auth_hex` and `vault_key` are secrets: `Debug` is hand-written to redact
/// them (see the module docs), and this type deliberately has no `Serialize`.
#[derive(Clone)]
pub struct Credentials {
    /// Trimmed, lowercased username: the canonical form used in every salt.
    pub username: String,
    /// 64 lowercase hex characters. This is what travels as the password.
    pub auth_hex: String,
    /// AES-256-GCM key for the vault. Never sent anywhere.
    pub vault_key: [u8; KEY_LEN],
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never derive this: the whole point is that `{:?}` on a value that
        // passes through logs cannot leak the password equivalent or vault key.
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("auth_hex", &"<redacted>")
            .field("vault_key", &"<redacted>")
            .finish()
    }
}

/// A signed-in session.
#[derive(Clone)]
pub struct AccountSession {
    /// Opaque bearer token. The server stores only sha256(token).
    pub token: String,
    pub username: String,
}

impl std::fmt::Debug for AccountSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The token is a bearer secret: anyone holding it is signed in. Redact
        // it even though the username is fine to show.
        f.debug_struct("AccountSession")
            .field("token", &"<redacted>")
            .field("username", &self.username)
            .finish()
    }
}

/// An account blob sealed with the vault key: what actually goes on the wire.
///
/// `ct` is `ciphertext ‖ 16-byte tag` and `vid` identifies the vault key it was
/// sealed under; both are safe to show (they are public to the server too).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBlob {
    /// Format version, always 1.
    pub v: u8,
    /// Vault id, so a client can tell which vault a blob belongs to.
    pub vid: String,
    pub iv: String,
    pub ct: String,
}

/// One AES-256-GCM half of a [`VaultRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultWrap {
    /// Base64url 12-byte nonce.
    pub iv: String,
    /// Base64url `ciphertext ‖ tag`.
    pub ct: String,
}

/// Which secret opens a half of a vault record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultHalf {
    /// The password's `hive/vault` key, AAD `hive/vault/pw`.
    Password,
    /// The recovery code's `hive/vault` key, AAD `hive/vault/rc`.
    Recovery,
}

/// The account-data value under the key `"vault"` (§4.2).
///
/// This is **not** a [`SealedBlob`]: it is the record that stores the vault key
/// VK itself, wrapped once under the password's vault key (`pw`) and once under
/// the recovery code's (`rc`). The plaintext of each half is the JSON
/// `{"k": "<b64u VK>"}`; the AADs are [`VAULT_PW_AAD`] / [`VAULT_RC_AAD`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRecord {
    /// Format version, always 1.
    pub v: u8,
    /// Fingerprint of VK: `b64u(SHA256("hive/vault-id|" ‖ VK))[0..16]`.
    pub id: String,
    /// VK wrapped under the password-derived vault key.
    pub pw: VaultWrap,
    /// VK wrapped under the recovery-code-derived vault key.
    pub rc: VaultWrap,
}

impl VaultHalf {
    fn aad(self) -> &'static str {
        match self {
            Self::Password => VAULT_PW_AAD,
            Self::Recovery => VAULT_RC_AAD,
        }
    }

    fn wrap<'a>(self, record: &'a VaultRecord) -> &'a VaultWrap {
        match self {
            Self::Password => &record.pw,
            Self::Recovery => &record.rc,
        }
    }
}

/// Usernames are compared and salted in one canonical form, or two people who type
/// `Alice ` and `alice` would derive different keys for the same account.
///
/// This is `String(value).trim().toLowerCase()` from `app.js:2006`. It is the
/// single source of username normalisation: every salt and every RPC argument in
/// this module goes through it.
pub fn canonical_username(raw: &str) -> String {
    raw.trim().to_lowercase()
}

/// `normCode` in the app: drop every `-` and every JavaScript whitespace
/// character, then uppercase.
///
/// The reference strips `/[\s-]/g` first (`app.js:1655`). The table below is
/// exactly JS `\s`, which is *not* Rust's `char::is_whitespace`: JS also treats
/// U+FEFF as whitespace and Rust also treats U+0085 as whitespace.
pub fn normalize_recovery_code(code: &str) -> String {
    code.chars()
        .filter(|c| *c != '-' && !is_js_whitespace(*c))
        .collect::<String>()
        .to_uppercase()
}

/// A fresh recovery code, formatted `XXXX-XXXX-XXXX-XXXX` (§1.4).
///
/// 16 random bytes taken modulo 32 — unbiased because the alphabet has exactly
/// 32 entries — and each byte picks one symbol. The browser makes the code; the
/// server only ever stores `bcrypt(rc auth)`.
pub fn new_recovery_code() -> String {
    let mut bytes = [0u8; RECOVERY_CODE_SYMBOLS];
    rand::rngs::OsRng.fill_bytes(&mut bytes);

    let mut code = String::with_capacity(RECOVERY_CODE_SYMBOLS + 3);
    for (i, byte) in bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            code.push('-');
        }
        code.push(RECOVERY_ALPHABET[(byte % 32) as usize] as char);
    }
    code
}

/// Canonicalise and validate a username against the server's rule (§1.1):
/// `^[a-z0-9_.-]{3,24}$` after trim + lowercase.
///
/// This is the client-side check the reference dialog does before it spends a
/// PBKDF2 round trip; the server checks the same thing again. Returns the
/// canonical form so the caller does not canonicalise twice.
pub fn validate_username(raw: &str) -> Result<String> {
    let username = canonical_username(raw);
    let allowed = username.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
    });
    if username.len() < 3 || username.len() > 24 || !allowed {
        return Err(Error::Config(
            "Usernames are 3 to 24 characters: letters, numbers, dot, dash or underscore."
                .into(),
        ));
    }
    Ok(username)
}

/// Derive credentials from a password.
///
/// `username` is canonicalised here, so `derive(" Alice ", pw)` and
/// `derive("alice", pw)` are the same derivation. The password is
/// NFC-normalised first — see the module docs for the one edge case this build
/// cannot handle.
///
/// This is deliberately synchronous and expensive (600,000 PBKDF2 rounds, on the
/// order of a second on a normal machine): callers must run it on a blocking
/// executor, exactly where the browser runs WebCrypto off the UI thread.
pub fn derive(username: &str, password: &str) -> Result<Credentials> {
    let username = canonical_username(username);
    let secret = normalize_password(password)?;
    let salt = format!("{PW_SALT}{username}");
    let master = derive_master(secret.as_bytes(), &salt);
    Ok(credentials_from_master(username, &master))
}

/// Derive credentials from a recovery code instead of a password.
///
/// Same construction as [`derive`] with the `"hive/v2-rc/"` salt and the
/// normalised code as the secret. `rc.auth` is the recovery secret; `rc.vault`
/// opens the `rc` half of the [`VaultRecord`]. The two derivations share no
/// state, so a password cannot open the recovery wrap and vice versa.
pub fn derive_recovery(username: &str, code: &str) -> Result<Credentials> {
    let username = canonical_username(username);
    let secret = normalize_recovery_code(code);
    let salt = format!("{RC_SALT}{username}");
    let master = derive_master(secret.as_bytes(), &salt);
    Ok(credentials_from_master(username, &master))
}

/// The real derivation: PBKDF2 over the UTF-8 secret and salt, into the master.
fn derive_master(secret: &[u8], salt: &str) -> [u8; KEY_LEN] {
    let mut master = [0u8; KEY_LEN];
    pbkdf2_hmac::<Sha256>(secret, salt.as_bytes(), PBKDF2_ROUNDS, &mut master);
    master
}

/// Split the master into the two independent outputs of §1.2.
fn credentials_from_master(username: String, master: &[u8; KEY_LEN]) -> Credentials {
    Credentials {
        username,
        auth_hex: hkdf_hex(master, AUTH_INFO),
        vault_key: hkdf32(master, VAULT_INFO),
    }
}

/// NFC-normalise a password the way `String.prototype.normalize("NFC")` does.
///
/// See the module docs: this build has no Unicode composition tables, so it can
/// only pass through text where NFC is known to be a no-op. Decomposed input is
/// refused rather than hashed under bytes the browser would never derive.
fn normalize_password(password: &str) -> Result<String> {
    if password.is_ascii() {
        // NFC is the identity on ASCII.
        return Ok(password.to_string());
    }

    if password.chars().any(is_combining_mark) {
        return Err(Error::Unsupported(
            "this password contains combining accent marks (accents typed as separate \
             characters). Hive normalises passwords to NFC before deriving the key, and this \
             build has no Unicode normalisation tables, so it would derive a different key \
             than Hive on the web. Type the accented letters directly, or use an ASCII \
             password.".into(),
        ));
    }

    // Non-ASCII text without combining marks is what keyboards and IMEs produce
    // and is already NFC in practice. It is passed through unchanged; input that
    // is non-NFC but carries no mark from the blocks below (e.g. decomposed
    // Hangul jamo, or a singleton like U+212B ANGSTROM SIGN) cannot be detected
    // without the same tables and is a documented residual gap here rather than
    // something this function pretends to solve.
    Ok(password.to_string())
}

/// Combining marks that a browser would compose with a preceding base letter.
///
/// These are the blocks a person actually types/pastes as decomposed accents;
/// their presence tells us we would need the real normaliser.
fn is_combining_mark(c: char) -> bool {
    matches!(
        c as u32,
        0x0300..=0x036F   // Combining Diacritical Marks (Latin/Greek/Cyrillic)
        | 0x0483..=0x0489 // Cyrillic combining titlo/pokrytie
        | 0x1AB0..=0x1AFF // Combining Diacritical Marks Extended
        | 0x1DC0..=0x1DFF // Combining Diacritical Marks Supplement
        | 0x20D0..=0x20FF // Combining Diacritical Marks for Symbols
        | 0x3099..=0x309A // Combining kana voiced sound marks
        | 0xFE20..=0xFE2F // Combining Half Marks
    )
}

/// A fresh 32-byte vault key VK (§1.3).
///
/// VK is made on the device that creates the account and is kept per device;
/// the account stores only its two wrapped copies. Losing both the password and
/// the recovery code means the sealed identity is gone for good.
pub fn new_vault_key() -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    rand::rngs::OsRng.fill_bytes(&mut key);
    key
}

/// `vaultIdOf(VK)` (§1.3): the vault-key fingerprint.
///
/// `b64u(SHA256("hive/vault-id|" ‖ VK))` with the **string** cut to its first 16
/// characters (16 base64url characters = the first 12 digest bytes). It is a
/// change detector for stored data, not a secret.
pub fn vault_id(vault_key: &[u8; KEY_LEN]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(VAULT_ID_PREFIX.as_bytes());
    hasher.update(vault_key);
    let digest = hasher.finalize();

    let encoded = b64u(&digest);
    // b64u output is ASCII, so slicing on a byte boundary is safe; it is always
    // 43 characters for a 32-byte digest.
    encoded[..VAULT_ID_CHARS].to_string()
}

/// Seal VK under both the password's and the recovery code's vault keys (§1.5).
///
/// Use this when creating an account or recovering one: both wraps are replaced.
/// A password change must use [`wrap_vault_keeping_rc`] instead, which keeps the
/// existing `rc` wrap byte for byte.
pub fn wrap_vault(
    vault_key: &[u8; KEY_LEN],
    pw_vault_key: &[u8; KEY_LEN],
    rc_vault_key: &[u8; KEY_LEN],
) -> Result<VaultRecord> {
    Ok(VaultRecord {
        v: 1,
        id: vault_id(vault_key),
        pw: wrap_with_iv(pw_vault_key, VAULT_PW_AAD, vault_key, &random_iv())?,
        rc: wrap_with_iv(rc_vault_key, VAULT_RC_AAD, vault_key, &random_iv())?,
    })
}

/// Re-wrap VK for a new password, keeping the existing recovery wrap.
///
/// `app.js:2074`: a password change passes the stored `rc` object through
/// unchanged, so the user's recovery code keeps working without being re-derived.
pub fn wrap_vault_keeping_rc(
    vault_key: &[u8; KEY_LEN],
    new_pw_vault_key: &[u8; KEY_LEN],
    rc_wrap: &VaultWrap,
) -> Result<VaultRecord> {
    Ok(VaultRecord {
        v: 1,
        id: vault_id(vault_key),
        pw: wrap_with_iv(new_pw_vault_key, VAULT_PW_AAD, vault_key, &random_iv())?,
        rc: rc_wrap.clone(),
    })
}

/// Open one half of a vault record and return VK.
///
/// `None` means "cannot open": wrong key, wrong half, tampered ciphertext, or a
/// plaintext that is not exactly a 32-byte key. That mirrors `unwrapVault`, which
/// returns `null` on every failure and lets the caller treat an unreadable vault
/// as "signed in without a vault key" rather than as a fatal error.
pub fn unwrap_vault(
    record: &VaultRecord,
    vault_key: &[u8; KEY_LEN],
    which: VaultHalf,
) -> Option<[u8; KEY_LEN]> {
    let wrap = which.wrap(record);
    let opened = unseal_json(vault_key, which.aad(), &wrap.iv, &wrap.ct)?;
    let encoded = opened.get("k")?.as_str()?;
    let raw = unb64u(encoded).ok()?;
    raw.try_into().ok()
}

/// Seal a value (the identity, the server list) with a vault key.
///
/// Produces the `{v:1, vid, iv, ct}` envelope of §4.3: AES-256-GCM with a fresh
/// 12-byte IV, `aad` as UTF-8 additional data, the JSON serialisation of `value`
/// as plaintext, and the vault id of `vault_key` so readers can tell that the
/// blob belongs to the vault they hold.
pub fn seal_blob(vault_key: &[u8; KEY_LEN], aad: &str, value: &Value) -> Result<SealedBlob> {
    let plaintext = serde_json::to_vec(value)?;
    let (iv, ct) = seal_bytes_with_iv(vault_key, aad, &plaintext, &random_iv())?;
    Ok(SealedBlob {
        v: 1,
        vid: vault_id(vault_key),
        iv,
        ct,
    })
}

/// Open a blob sealed with a vault key.
///
/// Errors only when the GCM tag or the JSON does not check out — that is a real
/// problem (the data is corrupt or sealed under a different key). The `vid` field
/// is **not** checked here; see [`blob_matches_vault`] for the "sealed under an
/// older/replaced vault, so treat it as nothing there" rule.
pub fn unseal_blob(vault_key: &[u8; KEY_LEN], aad: &str, blob: &SealedBlob) -> Result<Value> {
    let plaintext = unseal(vault_key, aad, &blob.iv, &blob.ct)?;
    serde_json::from_slice(&plaintext)
        .map_err(|e| Error::Crypto(format!("sealed payload is not JSON: {e}")))
}

/// Does this blob belong to the vault key we hold?
///
/// Upstream treats a `vid` mismatch as "no data" (`undefined`) rather than an
/// error: after a vault key was replaced on another device, old blobs must be
/// ignored so the next sync can upload this device's data. A matching `vid` with
/// a bad tag is still an error — that is [`unseal_blob`].
pub fn blob_matches_vault(vault_key: &[u8; KEY_LEN], blob: &SealedBlob) -> bool {
    blob.vid == vault_id(vault_key)
}

/// Which sign-in generation an account uses: `hive_kdf(p_username)` (§2.3).
///
/// Returns `1` for a legacy account that still has `bcrypt(password)` stored —
/// it has to sign in through the v1 path and be upgraded — or `2` for the current
/// format. Unknown usernames report `2` by design.
pub async fn kdf_version(rest: &Rest, username: &str) -> Result<u8> {
    let reply = rpc(
        rest,
        "hive_kdf",
        &json!({ "p_username": canonical_username(username) }),
    )
    .await?;
    parse_kdf(&reply)
}

/// Create a v2 account: `hive_signup_v2` (§2.3).
///
/// The caller makes VK with [`new_vault_key`] and the record with [`wrap_vault`];
/// this sends only `auth`, `rc auth` and the wrapped record. On success the
/// server has minted a 90-day session token — store it, and show the recovery
/// code to the user exactly once.
pub async fn signup_v2(
    rest: &Rest,
    password: &Credentials,
    recovery: &Credentials,
    vault: &VaultRecord,
) -> Result<AccountSession> {
    let username = validate_username(&password.username)?;
    if recovery.username != username {
        return Err(Error::Config(
            "the password and the recovery code were derived for different usernames".into(),
        ));
    }

    let reply = rpc(
        rest,
        "hive_signup_v2",
        &json!({
            "p_username": username,
            "p_auth": password.auth_hex,
            "p_rc_auth": recovery.auth_hex,
            "p_vault": vault,
        }),
    )
    .await?;
    parse_session(&reply)
}

/// Sign in with a password for a `kdf = 2` account: `hive_login` (§2.3).
///
/// The wire argument is the derived `auth`, never the password. For a legacy
/// `kdf = 1` account the server wants the raw password instead, which is why
/// [`kdf_version`] exists; that path is not wrapped here.
pub async fn login(rest: &Rest, password: &Credentials) -> Result<AccountSession> {
    let username = validate_username(&password.username)?;
    let reply = rpc(
        rest,
        "hive_login",
        &json!({
            "p_username": username,
            "p_password": password.auth_hex,
        }),
    )
    .await?;
    parse_session(&reply)
}

/// Who is this session? `hive_whoami` (§2.3).
///
/// `None` means the token is expired or unknown — boot treats that as "signed
/// out". `hive_whoami` answers `null` rather than raising, and it does not extend
/// the session's fixed 90-day lifetime. A locally malformed token (corrupt
/// storage) is reported as `None` too, without a network round trip.
pub async fn whoami(rest: &Rest, token: &str) -> Result<Option<String>> {
    if !is_session_token(token) {
        return Ok(None);
    }
    let reply = rpc(rest, "hive_whoami", &json!({ "p_token": token })).await?;
    parse_whoami(&reply)
}

/// Recovery step one: fetch the stored vault record. `hive_recover_vault` (§2.3).
///
/// `None` means the account has no stored vault. Otherwise open it with
/// `unwrap_vault(record, &rc.vault_key, VaultHalf::Recovery)`; if that fails the
/// user has lost the old vault key and recovery continues with a fresh
/// [`new_vault_key`] (the old synced identity is then unreachable).
pub async fn recover_vault(
    rest: &Rest,
    recovery: &Credentials,
) -> Result<Option<VaultRecord>> {
    let username = validate_username(&recovery.username)?;
    let reply = rpc(
        rest,
        "hive_recover_vault",
        &json!({
            "p_username": username,
            "p_rc_auth": recovery.auth_hex,
        }),
    )
    .await?;
    parse_vault(&reply)
}

/// Change the password while signed in: `hive_change_auth` (§2.3).
///
/// Re-wrap VK with [`wrap_vault_keeping_rc`] and pass `Some(record)`; pass `None`
/// when this device cannot obtain VK, in which case the server leaves the stored
/// vault record untouched. The current session is kept and the account's other
/// sessions are signed out.
pub async fn change_auth(
    rest: &Rest,
    token: &str,
    old: &Credentials,
    new: &Credentials,
    vault: Option<&VaultRecord>,
) -> Result<()> {
    if !is_session_token(token) {
        return Err(Error::Config(
            "not signed in: the saved session token is not a Hive token".into(),
        ));
    }
    if old.username != new.username {
        return Err(Error::Config(
            "the old and the new password were derived for different usernames".into(),
        ));
    }

    // `p_vault = null` is not an error: the server reads it as "leave the stored
    // vault alone" (upstream does exactly this when VK is not available).
    let p_vault = match vault {
        Some(record) => serde_json::to_value(record)?,
        None => Value::Null,
    };

    let reply = rpc(
        rest,
        "hive_change_auth",
        &json!({
            "p_token": token,
            "p_old_auth": old.auth_hex,
            "p_new_auth": new.auth_hex,
            "p_vault": p_vault,
        }),
    )
    .await?;
    ensure_ok("hive_change_auth", &reply)
}

// ---------------------------------------------------------------------------
// The AES-GCM envelope
// ---------------------------------------------------------------------------

/// AES-256-GCM with a caller-chosen IV, producing `(iv, ct)` in base64url.
///
/// This is the same envelope as [`crate::crypto::seal`] with `zip = false`; the
/// IV is an argument because the account interop vectors fix it, and having one
/// deterministic entry point lets the tests pin the exact bytes this module
/// writes (a random-IV version cannot be compared to a fixture).
fn seal_bytes_with_iv(
    key: &[u8; KEY_LEN],
    aad: &str,
    plaintext: &[u8],
    iv: &[u8; IV_LEN],
) -> Result<(String, String)> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| Error::Crypto(format!("AES-GCM key: {e}")))?;

    // RustCrypto appends the 16-byte tag to the ciphertext, which is exactly what
    // WebCrypto's SubtleCrypto.encrypt returns and what the browser stores in `ct`.
    let ct = cipher
        .encrypt(
            Nonce::from_slice(iv),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| Error::Crypto("sealing failed".into()))?;

    Ok((b64u(iv), b64u(&ct)))
}

/// Wrap VK under one vault key with a fixed IV: plaintext `{"k": b64u(VK)}`.
fn wrap_with_iv(
    key: &[u8; KEY_LEN],
    aad: &str,
    vault_key: &[u8; KEY_LEN],
    iv: &[u8; IV_LEN],
) -> Result<VaultWrap> {
    let plaintext = serde_json::to_vec(&json!({ "k": b64u(vault_key) }))?;
    let (iv, ct) = seal_bytes_with_iv(key, aad, &plaintext, iv)?;
    Ok(VaultWrap { iv, ct })
}

/// Decrypt and parse a vault half, folding every failure into `None`.
fn unseal_json(key: &[u8; KEY_LEN], aad: &str, iv: &str, ct: &str) -> Option<Value> {
    let plaintext = unseal(key, aad, iv, ct).ok()?;
    serde_json::from_slice(&plaintext).ok()
}

fn random_iv() -> [u8; IV_LEN] {
    let mut iv = [0u8; IV_LEN];
    rand::rngs::OsRng.fill_bytes(&mut iv);
    iv
}

// ---------------------------------------------------------------------------
// Reading the server's replies
// ---------------------------------------------------------------------------

/// Call an account RPC, with the "this backend was never set up" case explained.
async fn rpc(rest: &Rest, function: &str, args: &Value) -> Result<Value> {
    rest.rpc(function, args)
        .await
        .map_err(|err| explain_rpc_error(function, err))
}

/// Turn PostgREST's errors into the two shapes this client cares about.
///
/// The human messages (`Wrong username or password.`, lock messages, ...) are
/// produced by the SQL and already readable; [`Rest::rpc`] extracts them from the
/// HTTP error body. The one thing worth adding is context when the function does
/// not exist at all (`PGRST202`), because that means the accounts SQL was never
/// deployed — a setup problem, not a rejected request.
fn explain_rpc_error(function: &str, err: Error) -> Error {
    if let Error::Backend { body, .. } = &err {
        if body.contains("Could not find the function") || body.contains("PGRST202") {
            return Error::Unsupported(format!(
                "this Hive backend has no `{function}` function, so accounts are not set up \
                 on it. Run setup-accounts.sql and setup-accounts-v2.sql."
            ));
        }
    }
    err
}

/// A 200 `{"error": "..."}` reply: the reference returns these instead of raising
/// so the failed-try counter commits (spec §2.5). Readable verbatim.
fn rejected(message: String) -> Error {
    Error::Backend {
        status: 200,
        body: message,
    }
}

/// A reply that does not have the documented shape. The messages are about the
/// protocol, never about the caller's secrets.
fn unexpected(function: &str) -> Error {
    Error::Backend {
        status: 200,
        body: format!("the server returned an unexpected reply for {function}"),
    }
}

/// The `{"error": "..."}` channel, if present.
fn rpc_error(reply: &Value) -> Option<String> {
    reply
        .get("error")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// `{"token", "username"}` from sign-up, login or recovery.
fn parse_session(reply: &Value) -> Result<AccountSession> {
    if let Some(message) = rpc_error(reply) {
        return Err(rejected(message));
    }

    let token = reply
        .get("token")
        .and_then(Value::as_str)
        .ok_or_else(|| unexpected("sign-in"))?;
    let username = reply
        .get("username")
        .and_then(Value::as_str)
        .ok_or_else(|| unexpected("sign-in"))?;

    if !is_session_token(token) {
        return Err(unexpected("sign-in"));
    }

    Ok(AccountSession {
        token: token.to_string(),
        username: canonical_username(username),
    })
}

/// The integer returned by `hive_kdf`.
fn parse_kdf(reply: &Value) -> Result<u8> {
    if let Some(message) = rpc_error(reply) {
        return Err(rejected(message));
    }

    match reply.as_u64() {
        Some(version @ 1..=2) => Ok(version as u8),
        Some(other) => Err(Error::Unsupported(format!(
            "this account uses sign-in version {other}, which this client does not support"
        ))),
        None => Err(unexpected("hive_kdf")),
    }
}

/// `{"username": ...}` or JSON `null` from `hive_whoami`.
fn parse_whoami(reply: &Value) -> Result<Option<String>> {
    if reply.is_null() {
        return Ok(None);
    }
    if let Some(message) = rpc_error(reply) {
        return Err(rejected(message));
    }

    reply
        .get("username")
        .and_then(Value::as_str)
        .map(|name| Some(canonical_username(name)))
        .ok_or_else(|| unexpected("hive_whoami"))
}

/// `{"vault": <record or null>}` from `hive_recover_vault`.
fn parse_vault(reply: &Value) -> Result<Option<VaultRecord>> {
    if let Some(message) = rpc_error(reply) {
        return Err(rejected(message));
    }

    let stored = reply
        .get("vault")
        .ok_or_else(|| unexpected("hive_recover_vault"))?;
    if stored.is_null() {
        return Ok(None);
    }

    VaultRecord::deserialize(stored)
        .map(Some)
        .map_err(|e| Error::Backend {
            status: 200,
            body: format!("the stored vault record is not a vault record: {e}"),
        })
}

/// `{"ok": true}` from an operation that returns no session.
fn ensure_ok(function: &str, reply: &Value) -> Result<()> {
    if let Some(message) = rpc_error(reply) {
        return Err(rejected(message));
    }

    match reply.get("ok").and_then(Value::as_bool) {
        Some(true) => Ok(()),
        _ => Err(unexpected(function)),
    }
}

/// A session token is 32 bytes as lowercase hex (§3.1); anything else is a
/// corrupt stored value, not a token the server would accept.
fn is_session_token(token: &str) -> bool {
    token.len() == SESSION_TOKEN_CHARS
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The exact character class of JavaScript's `\s` (used by `normCode`).
fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{0009}'..='\u{000d}'
            | ' '
            | '\u{00a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use super::*;

    const VECTOR_USER: &str = "alice";
    const VECTOR_PASSWORD: &str = "Test-Passw0rd!";
    /// Normalises to `ABCDEFGHJKLMNPQR`; the fixture pins the normalisation by
    /// deriving the recovery keys from this messy form.
    const VECTOR_CODE_INPUT: &str = "abcd-efgh-jklm-npqr";

    // §1.7, computed with the same WebCrypto calls the browser makes.
    const VECTOR_PW_MASTER: &str =
        "f863be906af5d3cee9da6c6c109a131e5e881be09eb90e576c3fa4aa4721c85d";
    const VECTOR_PW_AUTH: &str =
        "1765ea8dc05548294de3f50952ac3786b06829675c9d79534c8be788bc891bae";
    const VECTOR_PW_VAULT: &str =
        "16a4df0b4ea28ed25122df39fda477004677536e17ba1f94064c157aa2af20f2";
    const VECTOR_RC_MASTER: &str =
        "5182ce314fee2383e1214df3697902af58766732d937ca80c235980447c037ef";
    const VECTOR_RC_AUTH: &str =
        "594655ed4a039273d2c58103c51e62ec0ed9e04dc22639508d4daab05f3d38aa";
    const VECTOR_RC_VAULT: &str =
        "ab40c5fdfdbcc67567c13be15a508f817f34da2ff4061764b499834a8de3f938";
    const VECTOR_VAULT_ID: &str = "vmjFI7F1NRaYvYLN";
    /// Deterministic IV bytes 00..0b, as in the spec's wrap vector.
    const VECTOR_IV: [u8; IV_LEN] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    const VECTOR_IV_B64: &str = "AAECAwQFBgcICQoL";
    const VECTOR_PW_WRAP_CT: &str = "R7tOBAJX9Mqah8zyGNFi_wB3tUP7UjRG580hqLDmBfaiVYY0VtxjJQdFYfvshn4LNQEbs5wwmNPUEzCqeG1CiU0u0w";
    const VECTOR_RC_WRAP_CT: &str = "jjW3IQMIsAutapOWTM0cvWTfaenpgGEHhDRg9rFuDuDzkmFpAxv6E58zKutIdEtBXXf7jY0fJ5Cukzm6CGNxGZasWQ";

    struct Fixture {
        pw_master: [u8; KEY_LEN],
        rc_master: [u8; KEY_LEN],
        pw: Credentials,
        rc: Credentials,
        /// VK = bytes 00..1f, as the spec vectors use.
        vk: [u8; KEY_LEN],
    }

    /// One shared derivation of the two 600k-round PBKDF2 vectors. Every test
    /// that needs them borrows this; the suite spends four PBKDF2 runs, not
    /// one per test.
    fn fixture() -> &'static Fixture {
        static FIXTURE: OnceLock<Fixture> = OnceLock::new();
        FIXTURE.get_or_init(|| {
            let pw_salt = format!("{PW_SALT}{VECTOR_USER}");
            let pw_master = derive_master(VECTOR_PASSWORD.as_bytes(), &pw_salt);

            let rc_code = normalize_recovery_code(VECTOR_CODE_INPUT);
            let rc_salt = format!("{RC_SALT}{VECTOR_USER}");
            let rc_master = derive_master(rc_code.as_bytes(), &rc_salt);

            Fixture {
                pw: credentials_from_master(VECTOR_USER.to_string(), &pw_master),
                rc: credentials_from_master(VECTOR_USER.to_string(), &rc_master),
                pw_master,
                rc_master,
                vk: std::array::from_fn(|i| i as u8),
            }
        })
    }

    fn vault_record() -> VaultRecord {
        let f = fixture();
        wrap_vault(&f.vk, &f.pw.vault_key, &f.rc.vault_key).unwrap()
    }

    #[test]
    fn password_derivation_matches_the_reference_vectors() {
        let f = fixture();

        assert_eq!(hex::encode(f.pw_master), VECTOR_PW_MASTER, "pw.master");
        assert_eq!(f.pw.auth_hex, VECTOR_PW_AUTH, "pw.auth");
        assert_eq!(hex::encode(f.pw.vault_key), VECTOR_PW_VAULT, "pw.vault");

        assert_eq!(f.pw.auth_hex.len(), 64, "auth is 64 hex chars");
        assert!(
            f.pw
                .auth_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "auth must be lowercase hex: {}",
            f.pw.auth_hex
        );
    }

    #[test]
    fn recovery_derivation_matches_the_reference_vectors() {
        let f = fixture();

        assert_eq!(hex::encode(f.rc_master), VECTOR_RC_MASTER, "rc.master");
        assert_eq!(f.rc.auth_hex, VECTOR_RC_AUTH, "rc.auth");
        assert_eq!(hex::encode(f.rc.vault_key), VECTOR_RC_VAULT, "rc.vault");

        // The derivation above fed the messy input through normCode; a password
        // and the same code must not share any output.
        assert_ne!(f.rc.auth_hex, f.pw.auth_hex);
        assert_ne!(f.rc.vault_key, f.pw.vault_key);
    }

    #[test]
    fn vault_id_and_wrapped_halves_match_the_reference_vectors() {
        let f = fixture();
        assert_eq!(vault_id(&f.vk), VECTOR_VAULT_ID, "vaultId");

        // §1.7 pins the exact ciphertext for VK = 00..1f and IV = 00..0b.
        let pw_wrap = wrap_with_iv(&f.pw.vault_key, VAULT_PW_AAD, &f.vk, &VECTOR_IV).unwrap();
        assert_eq!(pw_wrap.iv, VECTOR_IV_B64);
        assert_eq!(pw_wrap.ct, VECTOR_PW_WRAP_CT, "wrap.pw.ct");

        let rc_wrap = wrap_with_iv(&f.rc.vault_key, VAULT_RC_AAD, &f.vk, &VECTOR_IV).unwrap();
        assert_eq!(rc_wrap.iv, VECTOR_IV_B64);
        assert_eq!(rc_wrap.ct, VECTOR_RC_WRAP_CT, "wrap.rc.ct");

        // The wrapped plaintext is JSON `{"k": "<b64u VK>"}`, not the raw key:
        // 51 UTF-8 bytes for a 43-character VK, and the spec's `ct` must decrypt
        // to exactly that under the right AAD.
        let expected = serde_json::to_vec(&json!({ "k": b64u(&f.vk) })).unwrap();
        assert_eq!(expected.len(), 51, "JSON wrap plaintext size");
        let opened = unseal(
            &f.pw.vault_key,
            VAULT_PW_AAD,
            &VECTOR_IV_B64,
            VECTOR_PW_WRAP_CT,
        )
        .unwrap();
        assert_eq!(opened, expected, "wrap.pw plaintext");
    }

    #[test]
    fn a_vault_record_has_the_upstream_shape() {
        let record = vault_record();
        assert_eq!(record.v, 1);
        assert_eq!(record.id, VECTOR_VAULT_ID);

        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["v"], 1);
        assert_eq!(value["id"], VECTOR_VAULT_ID);
        for half in ["pw", "rc"] {
            assert!(
                value[half]["iv"].is_string() && value[half]["ct"].is_string(),
                "{half} must be {{iv, ct}}"
            );
            let iv = unb64u(value[half]["iv"].as_str().unwrap()).unwrap();
            assert_eq!(iv.len(), 12, "{half}.iv is a 12-byte nonce");
            let ct = unb64u(value[half]["ct"].as_str().unwrap()).unwrap();
            assert!(ct.len() > 16, "{half}.ct is ciphertext plus tag");
        }

        let parsed: VaultRecord = serde_json::from_value(value).unwrap();
        assert_eq!(parsed, record, "record round-trips through JSON");
    }

    #[test]
    fn a_sealed_blob_round_trips_and_carries_the_vault_id() {
        let f = fixture();
        let value = json!({
            "v": 1,
            "list": [{ "id": "abc", "secret": "s", "name": "server", "at": 1 }],
            "gone": {}
        });

        let blob = seal_blob(&f.vk, "hive/servers/v1", &value).unwrap();
        assert_eq!(blob.v, 1);
        assert_eq!(blob.vid, VECTOR_VAULT_ID);
        assert_eq!(unb64u(&blob.iv).unwrap().len(), 12, "12-byte GCM nonce");
        assert!(
            unb64u(&blob.ct).unwrap().len() > 16,
            "ciphertext with a 16-byte tag"
        );

        assert_eq!(
            unseal_blob(&f.vk, "hive/servers/v1", &blob).unwrap(),
            value,
            "the JSON payload must survive the envelope"
        );
        assert!(blob_matches_vault(&f.vk, &blob));

        // A fresh seal must use a fresh nonce, or the GCM proof collapses.
        let again = seal_blob(&f.vk, "hive/servers/v1", &value).unwrap();
        assert_ne!(blob.iv, again.iv, "IVs must not repeat");
    }

    #[test]
    fn a_wrong_key_or_aad_cannot_open_a_blob() {
        let f = fixture();
        let blob = seal_blob(&f.vk, "hive/identity/v1", &json!({ "v": 1 })).unwrap();

        assert!(
            unseal_blob(&[0u8; KEY_LEN], "hive/identity/v1", &blob).is_err(),
            "another vault key must not open it"
        );
        assert!(
            unseal_blob(&f.vk, "hive/servers/v1", &blob).is_err(),
            "the AAD is authenticated"
        );
    }

    #[test]
    fn a_blob_with_another_vault_id_is_treated_as_absent() {
        let f = fixture();
        let mut blob = seal_blob(&f.vk, "hive/read/v1", &json!({ "v": 1, "r": {} })).unwrap();
        assert!(blob_matches_vault(&f.vk, &blob));

        blob.vid = "AAAAAAAAAAAAAAAA".to_string();
        assert!(
            !blob_matches_vault(&f.vk, &blob),
            "vid mismatch means 'no data', not an error"
        );
        // The tag still opens: vid is a change detector, the GCM tag is the check.
        assert!(
            unseal_blob(&f.vk, "hive/read/v1", &blob).is_ok(),
            "vid is not part of the authentication"
        );
    }

    #[test]
    fn vault_halves_open_only_with_their_own_secret() {
        let f = fixture();
        let record = vault_record();

        assert_eq!(
            unwrap_vault(&record, &f.pw.vault_key, VaultHalf::Password),
            Some(f.vk)
        );
        assert_eq!(
            unwrap_vault(&record, &f.rc.vault_key, VaultHalf::Recovery),
            Some(f.vk)
        );
        assert_eq!(
            unwrap_vault(&record, &f.rc.vault_key, VaultHalf::Password),
            None,
            "the recovery vault key must not open the password half"
        );
        assert_eq!(
            unwrap_vault(&record, &f.pw.vault_key, VaultHalf::Recovery),
            None
        );
        assert_eq!(
            unwrap_vault(&record, &[0u8; KEY_LEN], VaultHalf::Password),
            None,
            "a wrong key is 'cannot open', not a panic"
        );
    }

    #[test]
    fn a_password_change_keeps_the_stored_recovery_wrap() {
        let f = fixture();
        let record = vault_record();

        let new_pw_vault_key = [42u8; KEY_LEN];
        let changed = wrap_vault_keeping_rc(&f.vk, &new_pw_vault_key, &record.rc).unwrap();

        assert_eq!(changed.id, record.id, "VK did not change");
        assert_eq!(changed.rc, record.rc, "the rc wrap is reused verbatim");
        assert_eq!(
            unwrap_vault(&changed, &new_pw_vault_key, VaultHalf::Password),
            Some(f.vk)
        );
        assert_eq!(
            unwrap_vault(&changed, &f.pw.vault_key, VaultHalf::Password),
            None,
            "the old password must no longer open the vault"
        );
        assert_eq!(
            unwrap_vault(&changed, &f.rc.vault_key, VaultHalf::Recovery),
            Some(f.vk),
            "the recovery code still works"
        );
    }

    #[test]
    fn two_passwords_derive_different_auth_and_vault_keys() {
        let f = fixture();

        // One character more: PBKDF2 must not map these to the same account.
        let other = derive(VECTOR_USER, "Test-Passw0rd!!").unwrap();
        assert_ne!(other.auth_hex, f.pw.auth_hex, "different password, auth");
        assert_ne!(other.vault_key, f.pw.vault_key, "different password, vault");

        // auth and vault are independent HKDF expansions of the same master.
        assert_ne!(f.pw.auth_hex, hex::encode(f.pw.vault_key));
    }

    #[test]
    fn usernames_are_canonicalized_before_derivation() {
        assert_eq!(canonical_username("  Alice  "), "alice");
        assert_eq!(canonical_username("ALICE"), "alice");
        assert_eq!(canonical_username("alice"), "alice");

        // The salt contains the canonical form, so the same password typed with
        // a differently-cased username must derive the same credentials.
        let f = fixture();
        let spaced = derive("  Alice  ", VECTOR_PASSWORD).unwrap();
        assert_eq!(spaced.username, "alice");
        assert_eq!(spaced.auth_hex, f.pw.auth_hex);
        assert_eq!(spaced.vault_key, f.pw.vault_key);
    }

    #[test]
    fn usernames_are_validated_against_the_server_rule() {
        assert_eq!(validate_username(" Alice ").unwrap(), "alice");
        assert!(validate_username("a.b-c_9").is_ok(), "the full alphabet");

        for bad in ["", "ab", "alice smith", "Ålice", "alice!", "alice/"] {
            assert!(validate_username(bad).is_err(), "accepted {bad:?}");
        }
        assert!(validate_username(&"a".repeat(25)).is_err(), "25 is too long");
    }

    #[test]
    fn recovery_codes_are_normalized_and_well_formed() {
        // §1.4/§8: the messy input normalises to 16 uppercase symbols.
        assert_eq!(
            normalize_recovery_code(VECTOR_CODE_INPUT),
            "ABCDEFGHJKLMNPQR"
        );
        assert_eq!(
            normalize_recovery_code(" abcd efgh\njklm\tnpqr "),
            "ABCDEFGHJKLMNPQR"
        );

        for _ in 0..8 {
            let code = new_recovery_code();
            assert_eq!(code.len(), 19, "16 symbols and 3 hyphens: {code}");
            assert_eq!(code.matches('-').count(), 3);

            let symbols = normalize_recovery_code(&code);
            assert_eq!(symbols.len(), RECOVERY_CODE_SYMBOLS);
            assert!(
                symbols
                    .bytes()
                    .all(|b| RECOVERY_ALPHABET.contains(&b)),
                "only the unambiguous alphabet: {code}"
            );
        }
    }

    #[test]
    fn nfc_limitation_is_reported_not_guessed() {
        // ASCII and precomposed (already-NFC) text pass through unchanged.
        assert_eq!(
            normalize_password("Plain-ASCII-1").unwrap(),
            "Plain-ASCII-1"
        );
        assert_eq!(normalize_password("café").unwrap(), "café");

        // Decomposed input is the case this build cannot reproduce; it must fail
        // loudly, before PBKDF2, instead of deriving a different account.
        let decomposed = "cafe\u{0301}";
        match normalize_password(decomposed) {
            Err(Error::Unsupported(message)) => {
                assert!(message.contains("NFC"), "message was: {message}");
            }
            other => panic!("decomposed input must be refused, got {other:?}"),
        }
        assert!(derive("alice", decomposed).is_err());
    }

    #[test]
    fn debug_output_never_prints_secrets() {
        let f = fixture();
        let text = format!("{:?}", f.pw);
        assert!(text.contains(VECTOR_USER), "username stays readable: {text}");
        assert!(
            !text.contains(&f.pw.auth_hex),
            "auth hex must be redacted: {text}"
        );
        assert!(
            !text.contains(&hex::encode(f.pw.vault_key)),
            "vault key must be redacted: {text}"
        );

        let token = "0123456789abcdef".repeat(4);
        let session = AccountSession {
            token: token.clone(),
            username: "alice".into(),
        };
        let text = format!("{session:?}");
        assert!(!text.contains(&token), "session token must be redacted");
        assert!(text.contains("alice"));
    }

    #[test]
    fn account_rpc_replies_parse_into_typed_results() {
        let token = "0123456789abcdef".repeat(4);
        let session =
            parse_session(&json!({ "token": token, "username": "Alice" })).unwrap();
        assert_eq!(session.username, "alice", "the server name is canonicalised");
        assert_eq!(session.token, token);

        // A malformed token is a protocol violation, not a session.
        assert!(parse_session(&json!({ "token": "short", "username": "alice" })).is_err());
        assert!(parse_session(&json!({ "token": token.to_uppercase(), "username": "alice" })).is_err(), "tokens are lowercase hex");

        assert_eq!(parse_whoami(&Value::Null).unwrap(), None);
        assert_eq!(
            parse_whoami(&json!({ "username": "Bob" })).unwrap(),
            Some("bob".to_string())
        );

        assert_eq!(parse_kdf(&json!(1)).unwrap(), 1);
        assert_eq!(parse_kdf(&json!(2)).unwrap(), 2);
        assert!(matches!(parse_kdf(&json!(3)), Err(Error::Unsupported(_))));

        assert!(parse_vault(&json!({ "vault": null })).unwrap().is_none());
        let record = vault_record();
        let reply = json!({ "vault": serde_json::to_value(&record).unwrap() });
        assert_eq!(parse_vault(&reply).unwrap(), Some(record));

        assert!(ensure_ok("x", &json!({ "ok": true })).is_ok());
        assert!(ensure_ok("x", &json!({})).is_err());
    }

    #[test]
    fn rpc_error_replies_become_readable_errors() {
        // The 200 `{"error"}` channel is passed through verbatim, because these
        // strings are shown to a person (spec §2.5).
        let wrong = parse_session(&json!({ "error": "Wrong username or password." }))
            .unwrap_err();
        assert!(wrong.to_string().contains("Wrong username or password."));

        let locked = parse_vault(&json!({
            "error": "Too many wrong tries. This account is locked for 14 more minute(s)."
        }))
        .unwrap_err();
        assert!(locked.to_string().contains("locked for 14 more minute(s)"));

        // A missing function is a setup problem with a helpful message.
        let missing = explain_rpc_error(
            "hive_signup_v2",
            Error::Backend {
                status: 404,
                body: "Could not find the function public.hive_signup_v2(p_username text) in the \
                       schema cache"
                    .into(),
            },
        );
        match missing {
            Error::Unsupported(message) => {
                assert!(message.contains("hive_signup_v2"), "message: {message}");
                assert!(message.contains("setup-accounts"), "message: {message}");
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }

        // Every other backend error keeps its status and body.
        let kept = explain_rpc_error(
            "hive_kdf",
            Error::Backend {
                status: 400,
                body: "Bad username.".into(),
            },
        );
        assert!(matches!(kept, Error::Backend { status: 400, .. }));
    }
}
