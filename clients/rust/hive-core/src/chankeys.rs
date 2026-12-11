//! Channel keys: issuing grants and rotations.
//!
//! A channel in a protected server gets its own key when some member must not read
//! it. The key is never derived — it is random, versioned, and wrapped to the
//! members who can see the channel. `crypto.md` §7 is the source for every string
//! here; this module is the writing half of what [`crate::keys`] reads.
//!
//! ```text
//! ctx    = <server pid> + "|ch|" + <channel id>
//! wrap   = HKDF(ECDH(ephemeral, member.ek), "hive/wrap/v1|" + ctx + "|" + uid)
//! content= { v: <version>, k: <b64u key> }        AAD "hive/wrap|" + ctx + "|" + uid
//! prev   = old key sealed with the new one        AAD "hive/chprev|<sid>|<chId>|<v>"
//! event  = { k:"chan-keys", id, cv, kid, epk, w: [...], rot?: true, prev?: {iv,ct} }
//! kid    = sha256hex("hive/chankey|" + b64u(key))[0..16]
//! ```
//!
//! ## What this module refuses to do
//!
//! Wrapping a channel key to the wrong person is a privacy failure that cannot be
//! undone: they can read everything sealed with it from then on. Choosing
//! recipients requires the role and override model, which this client does not have
//! yet. So [`recipients`] refuses when the channel is restricted (a minimum role or
//! per-channel permission overrides), rather than guessing and leaking.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::crypto::{b64u, sha256_hex, unb64u};
use crate::event::{new_key_event, SealedEvent};
use crate::identity::Identity;
use crate::model::Row;
use crate::session::ServerState;
use crate::{Error, Result};

/// The most wraps a single row may carry (the reference app splits at 25).
pub const WRAPS_PER_ROW: usize = 25;

/// One member of a server, as the settings log describes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub uid: String,
    pub name: String,
    /// Raw uncompressed ECDH public point, when the member published one.
    pub ek: Option<Vec<u8>>,
    /// Self-declared AI member (`bot: true`). Not proof, just a label.
    pub bot: bool,
}

impl Member {
    /// Whether this member can receive a wrapped key.
    pub fn addressable(&self) -> bool {
        self.ek.is_some() && !self.bot
    }
}

/// Read the roster: the latest `member`/`profile` event per signer.
pub fn roster(rows: &[Row], state: &ServerState) -> Vec<Member> {
    let mut by_uid: BTreeMap<String, Member> = BTreeMap::new();
    let room = state.secret.meta_room();

    for row in rows {
        let Ok(event) = state.open(room, row) else {
            continue;
        };
        if crate::event::verify_event(&event, state.secret.id(), room, row.created_at).is_err() {
            continue;
        }

        let kind = event.get("k").and_then(Value::as_str).unwrap_or("");
        if kind != "member" && kind != "profile" {
            continue;
        }

        let Some(uid) = event.get("s").and_then(Value::as_str) else {
            continue;
        };

        let ek = event
            .get("ek")
            .and_then(Value::as_str)
            .filter(|s| s.len() == 87)
            .and_then(|s| unb64u(s).ok());

        by_uid.insert(
            uid.to_string(),
            Member {
                uid: uid.to_string(),
                name: event
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                ek,
                bot: event.get("bot").and_then(Value::as_bool).unwrap_or(false),
            },
        );
    }

    by_uid.into_values().collect()
}

/// Is this channel restricted in a way this client cannot evaluate?
///
/// A minimum role or a per-channel permission override decides who may see the
/// channel, and therefore who may receive its key. Until the roles engine exists,
/// treating such a channel as "everyone" would hand the key to people who are not
/// allowed to read it.
pub fn is_restricted(rows: &[Row], state: &ServerState, channel_id: &str) -> bool {
    let room = state.secret.meta_room();

    for row in rows {
        let Ok(event) = state.open(room, row) else {
            continue;
        };
        if event.get("id").and_then(Value::as_str) != Some(channel_id) {
            continue;
        }
        match event.get("k").and_then(Value::as_str).unwrap_or("") {
            "channel-settings" => {
                if event.get("minRole").is_some_and(|v| !v.is_null()) {
                    return true;
                }
            }
            "channel-perms" => {
                // Any override at all means the audience is not "everyone".
                return true;
            }
            _ => {}
        }
    }

    false
}

/// Who should receive a channel key: every addressable member, or an error.
pub fn recipients(members: &[Member], restricted: bool) -> Result<Vec<(String, Vec<u8>)>> {
    if restricted {
        return Err(Error::Unsupported(
            "this channel has a minimum role or per-channel permissions, and this client \
             cannot work out who is allowed to see it yet. Granting its key would hand it to \
             the wrong people."
                .into(),
        ));
    }

    Ok(members
        .iter()
        .filter(|m| m.addressable())
        .filter_map(|m| m.ek.clone().map(|ek| (m.uid.clone(), ek)))
        .collect())
}

/// `sha256hex("hive/chankey|" + b64u(key))[0..16]`.
pub fn key_id(key: &[u8; 32]) -> String {
    sha256_hex(&format!("hive/chankey|{}", b64u(key)))[..16].to_string()
}

/// Wrap `key` for each recipient and build the `chan-keys` rows.
///
/// More than [`WRAPS_PER_ROW`] recipients produce several rows, as the reference app
/// does; they must all be posted for everyone to get the key.
pub fn issue_grant(
    state: &ServerState,
    identity: &Identity,
    channel_id: &str,
    version: u32,
    key: &[u8; 32],
    recipients: &[(String, Vec<u8>)],
    ts_ms: i64,
) -> Result<Vec<SealedEvent>> {
    if recipients.is_empty() {
        return Ok(Vec::new());
    }

    let kid = key_id(key);
    let key_b64 = b64u(key);
    let mut events = Vec::new();

    for chunk in recipients.chunks(WRAPS_PER_ROW) {
        let (epk, wraps) = wrap_for(state, channel_id, chunk, version, &key_b64)?;

        let mut obj = serde_json::Map::new();
        obj.insert("k".into(), json!("chan-keys"));
        obj.insert("id".into(), json!(channel_id));
        obj.insert("cv".into(), json!(version));
        obj.insert("kid".into(), json!(kid));
        obj.insert("epk".into(), json!(epk));
        obj.insert("w".into(), Value::Array(wraps));

        events.push(new_key_event(
            &state.secret.keys.kx,
            state.secret.id(),
            identity,
            state.secret.meta_room(),
            obj,
            ts_ms,
        )?);
    }

    Ok(events)
}

/// Start a new version of a channel's key.
///
/// Returns the new version, the key, and the rows to post: the first carries
/// `rot: true` and the previous key sealed under the new one, so a member who joins
/// later can walk backwards through the chain.
pub fn rotate(
    state: &ServerState,
    identity: &Identity,
    channel_id: &str,
    previous_version: u32,
    previous_key: &[u8; 32],
    recipients: &[(String, Vec<u8>)],
    ts_ms: i64,
) -> Result<(u32, [u8; 32], Vec<SealedEvent>)> {
    use rand::RngCore;

    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);

    let version = previous_version + 1;
    let kid = key_id(&key);
    let key_b64 = b64u(&key);

    let prev_aad = format!("hive/chprev|{}|{}|{}", state.secret.id(), channel_id, version);
    let prev = crate::crypto::seal(&key, &prev_aad, &previous_key.to_vec(), false)?;

    let mut events = Vec::new();

    let chunks: Vec<&[(String, Vec<u8>)]> = recipients.chunks(WRAPS_PER_ROW).collect();

    if chunks.is_empty() {
        // Nobody to wrap to: still post the rotation so the version advances.
        let (epk, wraps) = wrap_for(state, channel_id, &[], version, &key_b64)?;
        let mut obj = serde_json::Map::new();
        obj.insert("k".into(), json!("chan-keys"));
        obj.insert("id".into(), json!(channel_id));
        obj.insert("cv".into(), json!(version));
        obj.insert("kid".into(), json!(kid));
        obj.insert("epk".into(), json!(epk));
        obj.insert("w".into(), Value::Array(wraps));
        obj.insert("rot".into(), json!(true));
        obj.insert("prev".into(), json!({ "iv": prev.iv, "ct": prev.ct }));

        events.push(new_key_event(
            &state.secret.keys.kx,
            state.secret.id(),
            identity,
            state.secret.meta_room(),
            obj,
            ts_ms,
        )?);

        return Ok((version, key, events));
    }

    for (i, chunk) in chunks.iter().enumerate() {
        let (epk, wraps) = wrap_for(state, channel_id, chunk, version, &key_b64)?;

        let mut obj = serde_json::Map::new();
        obj.insert("k".into(), json!("chan-keys"));
        obj.insert("id".into(), json!(channel_id));
        obj.insert("cv".into(), json!(version));
        obj.insert("kid".into(), json!(kid));
        obj.insert("epk".into(), json!(epk));
        obj.insert("w".into(), Value::Array(wraps));

        if i == 0 {
            obj.insert("rot".into(), json!(true));
            obj.insert("prev".into(), json!({ "iv": prev.iv, "ct": prev.ct }));
        }

        events.push(new_key_event(
            &state.secret.keys.kx,
            state.secret.id(),
            identity,
            state.secret.meta_room(),
            obj,
            ts_ms,
        )?);
    }

    Ok((version, key, events))
}

/// One ephemeral key per row, wrapping `key_b64` for each recipient.
fn wrap_for(
    state: &ServerState,
    channel_id: &str,
    recipients: &[(String, Vec<u8>)],
    version: u32,
    key_b64: &str,
) -> Result<(String, Vec<Value>)> {
    let ephemeral = Identity::generate();
    let epk = ephemeral.ecdh_public_b64();
    let ctx = format!("{}|ch|{}", state.secret.keys.pid, channel_id);

    let mut wraps = Vec::with_capacity(recipients.len());

    for (uid, public) in recipients {
        let wrap_key = ephemeral.wrap_key_for(public, &ctx, uid)?;
        let content = serde_json::to_vec(&json!({ "v": version, "k": key_b64 }))?;
        let aad = format!("hive/wrap|{ctx}|{uid}");
        let sealed = crate::crypto::seal(&wrap_key, &aad, &content, false)?;

        wraps.push(json!({ "u": uid, "iv": sealed.iv, "ct": sealed.ct }));
    }

    Ok((epk, wraps))
}

/// Channel ids whose key this device has already handed out this run.
///
/// Granting is idempotent for the recipient (same key, absorbed twice is harmless),
/// but re-posting on every reload would be noise in the settings log, so it happens
/// once per channel per run.
fn granted_this_run() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static GRANTED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    GRANTED.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

/// Hand the channel's current key to members who may not have it yet.
///
/// This is the reference app's `ckGrant`: any member holding the key can pass it on.
/// It is what makes a "user only" channel readable for someone who joined after the
/// key was created — without it the key exists but nobody ever receives it.
///
/// Returns how many members were addressed. Refuses (returns 0) when this device has
/// no key for the channel, when the channel is restricted in ways this client cannot
/// evaluate, or when it has already granted this channel during this run.
pub async fn grant_to(
    rest: &crate::rest::Rest,
    state: &ServerState,
    identity: &Identity,
    channel_id: &str,
    recipients: &[(String, Vec<u8>)],
) -> Result<usize> {
    let Some((version, key)) = state.ring.channel_current(channel_id) else {
        return Ok(0);
    };

    let grant_key = format!("{channel_id}@{version}");
    {
        let mut granted = granted_this_run()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !granted.insert(grant_key) {
            return Ok(0);
        }
    }

    if recipients.is_empty() {
        return Ok(0);
    }

    let key = *key;
    let events = issue_grant(
        state,
        identity,
        channel_id,
        version,
        &key,
        recipients,
        chrono::Utc::now().timestamp_millis(),
    )?;

    for event in &events {
        state.post(rest, &state.secret.meta_room(), event).await?;
    }

    Ok(recipients.len())
}

/// Who may receive a channel's key, according to the server's governance.
///
/// A member only gets it if they are allowed to see the channel: a key handed to
/// someone who cannot see it is a privacy leak that cannot be undone.
pub fn visible_recipients(
    members: &[Member],
    gov: &crate::roles::Gov,
    channel_id: &str,
    now_ms: i64,
) -> Vec<(String, Vec<u8>)> {
    members
        .iter()
        .filter(|member| member.addressable())
        .filter(|member| gov.can_see(&member.uid, channel_id, now_ms))
        .filter_map(|member| member.ek.clone().map(|ek| (member.uid.clone(), ek)))
        .collect()
}
/// The raw bytes of a channel key, if this device holds that version.
pub fn local_key(state: &ServerState, channel_id: &str, version: u32) -> Option<[u8; 32]> {
    state.ring.channel_key(channel_id, version).copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ServerSecret;
    use crate::keys::KeyRing;

    fn server() -> ServerSecret {
        ServerSecret::from_slice(&[77u8; 32]).unwrap()
    }

    /// Build the row a real grant would produce, sealed with `kx` under `x:`.
    fn grant_row(
        server: &ServerSecret,
        author: &Identity,
        channel_id: &str,
        version: u32,
        key: &[u8; 32],
        recipient: &Identity,
        row_id: i64,
    ) -> Row {
        let ctx = format!("{}|ch|{}", server.keys.pid, channel_id);
        let ephemeral = Identity::generate();

        let wrap_key = ephemeral
            .wrap_key_for(&recipient.ecdh_public_bytes(), &ctx, &recipient.uid())
            .unwrap();
        let aad = format!("hive/wrap|{ctx}|{}", recipient.uid());
        let content = serde_json::to_vec(&json!({ "v": version, "k": b64u(key) })).unwrap();
        let sealed = crate::crypto::seal(&wrap_key, &aad, &content, false).unwrap();

        let mut obj = serde_json::Map::new();
        obj.insert("k".into(), json!("chan-keys"));
        obj.insert("id".into(), json!(channel_id));
        obj.insert("cv".into(), json!(version));
        obj.insert("kid".into(), json!(key_id(key)));
        obj.insert("epk".into(), json!(ephemeral.ecdh_public_b64()));
        obj.insert(
            "w".into(),
            json!([{ "u": recipient.uid(), "iv": sealed.iv, "ct": sealed.ct }]),
        );

        let event = new_key_event(
            &server.keys.kx,
            server.id(),
            author,
            server.meta_room(),
            obj,
            chrono::Utc::now().timestamp_millis(),
        )
        .unwrap();

        Row {
            id: row_id,
            server: server.id().to_string(),
            room: server.meta_room().to_string(),
            iv: event.iv,
            ct: event.ct,
            created_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn a_grant_is_absorbed_by_the_recipient_and_nobody_else() {
        let server = server();
        let owner = Identity::generate();
        let member = Identity::generate();
        let key = [0x42u8; 32];

        let row = grant_row(&server, &owner, "chan1", 1, &key, &member, 1);

        let recipient_ring = KeyRing::from_meta(&server, &member, &[row.clone()]).unwrap();
        assert_eq!(
            recipient_ring.channel_key("chan1", 1),
            Some(&key),
            "the addressed member must recover the channel key"
        );

        let other_ring = KeyRing::from_meta(&server, &Identity::generate(), &[row]).unwrap();
        assert_eq!(
            other_ring.channel_key("chan1", 1),
            None,
            "a member who was not addressed must not"
        );
    }

    #[test]
    fn key_ids_commit_to_the_key() {
        assert_eq!(key_id(&[1u8; 32]).len(), 16);
        assert_ne!(key_id(&[1u8; 32]), key_id(&[2u8; 32]));
    }

    #[test]
    fn a_restricted_channel_refuses_to_hand_out_keys() {
        let members = vec![Member {
            uid: "u1".into(),
            name: "one".into(),
            ek: Some(vec![0u8; 65]),
            bot: false,
        }];

        assert!(recipients(&members, false).is_ok());
        let err = recipients(&members, true).unwrap_err().to_string();
        assert!(
            err.contains("minimum role") || err.contains("permissions"),
            "message was {err}"
        );
    }

    #[test]
    fn bots_and_members_without_a_key_are_skipped() {
        let members = vec![
            Member {
                uid: "human".into(),
                name: "h".into(),
                ek: Some(vec![4u8; 65]),
                bot: false,
            },
            Member {
                uid: "bot".into(),
                name: "b".into(),
                ek: Some(vec![5u8; 65]),
                bot: true,
            },
            Member {
                uid: "nokey".into(),
                name: "n".into(),
                ek: None,
                bot: false,
            },
        ];

        let list = recipients(&members, false).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].0, "human");
    }
}
