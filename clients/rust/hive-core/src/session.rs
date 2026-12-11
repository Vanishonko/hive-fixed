//! A server as this client holds it: secret, key ring, and how to read or post.
//!
//! This is the layer the UI and CLI talk to, so neither has to know whether a
//! server is protected. The difference is entirely here:
//!
//! | | unprotected (legacy) | protected |
//! |---|---|---|
//! | read | server key from the secret | epoch key from the key ring |
//! | write | direct insert | `hive_post` with the epoch's write token |
//! | iv | plain base64 | `e<n>:` prefix once rotated |

use serde_json::Value;

use crate::crypto::ServerSecret;
use crate::event::{new_event_at, SealedEvent};
use crate::identity::Identity;
use crate::keys::KeyRing;
use crate::layer::{self, Layer};
use crate::model::Row;
use crate::rest::{Rest, ServerInfo};
use crate::{Error, Result};

/// Everything needed to read from and post to one server.
#[derive(Clone)]
pub struct ServerState {
    pub secret: ServerSecret,
    pub ring: KeyRing,
    pub info: ServerInfo,
}

impl ServerState {
    /// Load the settings log and ask the database what kind of server this is.
    ///
    /// Both halves matter: the log gives the keys this device can unwrap, and
    /// `hive_server_info` gives the epoch the database will actually accept. A
    /// device can hold keys the database has moved past, and vice versa.
    pub async fn load(rest: &Rest, secret: ServerSecret, identity: &Identity) -> Result<Self> {
        let meta = rest.oldest(secret.meta_room(), 500).await?;
        let ring = KeyRing::from_meta(&secret, identity, &meta)?;
        let info = rest.server_info(&secret.keys.pid).await?;

        Ok(Self { secret, ring, info })
    }

    /// The key version rows are sealed with right now.
    pub fn epoch(&self) -> u32 {
        if self.info.registered {
            self.info.epoch
        } else {
            0
        }
    }

    pub fn is_protected(&self) -> bool {
        self.info.registered
    }

    /// True when this device holds the key the database currently wants.
    ///
    /// False is the "kicked, or not let in yet" state: rows above the key this
    /// device has cannot be read, and posting is refused.
    pub fn unlocked(&self) -> bool {
        !self.info.registered || self.ring.has(self.info.epoch)
    }

    /// The epoch key rows are sealed with, if this device has it.
    pub fn key(&self) -> Option<&[u8; 32]> {
        self.ring.key(self.epoch())
    }

    /// Decrypt one row, choosing the key by the `iv` layer.
    ///
    /// `channel_id` is needed because a `c<v>:` row names only the key version, not
    /// the channel — the caller knows which channel it just read.
    pub fn open_in(&self, channel_id: Option<&str>, room: &str, row: &Row) -> Result<Value> {
        match layer::parse(&row.iv) {
            Layer::Plaintext => serde_json::from_str(&row.ct)
                .map_err(|e| Error::Crypto(format!("plaintext row is not JSON: {e}"))),

            Layer::Epoch { epoch, iv } => {
                let key = self.ring.key(epoch).ok_or_else(|| {
                    Error::Unsupported(format!(
                        "this row was sealed with server key version {epoch}, which this device \
                         does not have. It was removed from the server, or never let in after a \
                         rotation."
                    ))
                })?;
                let bytes = crate::crypto::unseal(key, room, &iv, &row.ct)?;
                serde_json::from_slice(&bytes)
                    .map_err(|e| Error::Crypto(format!("row payload is not JSON: {e}")))
            }

            Layer::KeyExchange { .. } => Err(Error::Unsupported(
                "this is a key event, not a message".into(),
            )),

            Layer::Channel { version, iv, .. } => {
                let Some(channel_id) = channel_id else {
                    return Err(Error::Unsupported(
                        "a private-channel row was read without knowing its channel".into(),
                    ));
                };
                let key = self.ring.channel_key(channel_id, version).ok_or_else(|| {
                    Error::Unsupported(format!(
                        "this channel uses its own key (version {version}) and this device does \
                         not have it"
                    ))
                })?;
                let bytes = crate::crypto::unseal(key, room, &iv, &row.ct)?;
                serde_json::from_slice(&bytes)
                    .map_err(|e| Error::Crypto(format!("row payload is not JSON: {e}")))
            }
        }
    }

    /// Decrypt a row that is not tied to a channel (settings log, lobby).
    pub fn open(&self, room: &str, row: &Row) -> Result<Value> {
        self.open_in(None, room, row)
    }

    /// Sign and seal an arbitrary event at the current epoch.
    ///
    /// Used for settings-log writes (rename, new channel) as well as messages, so a
    /// protected server's governance goes through the same gate as its chat.
    pub fn seal_event(
        &self,
        identity: &Identity,
        room: &str,
        obj: serde_json::Map<String, Value>,
        ts_ms: i64,
    ) -> Result<SealedEvent> {
        let epoch = self.epoch();
        let key = self.ring.key(epoch).ok_or_else(|| {
            Error::Unsupported(format!(
                "this device does not have server key version {epoch}, so it cannot post. \
                 Someone in the server has to let it in again."
            ))
        })?;

        new_event_at(self.secret.id(), key, epoch, identity, room, obj, ts_ms, false)
    }

    /// Sign and seal an event for a channel, using that channel's own key when it has
    /// one.
    ///
    /// This matters for writing, not just reading: once a channel has a key, the
    /// reference client drops rows that are still sealed with the server key
    /// (`rowAllowed`). Posting with the wrong key would look like it worked and be
    /// invisible to everyone else.
    pub fn seal_in_channel(
        &self,
        identity: &Identity,
        channel: &crate::settings::Channel,
        obj: serde_json::Map<String, Value>,
        ts_ms: i64,
        allow_zip: bool,
    ) -> Result<SealedEvent> {
        if let Some((version, key)) = self.ring.channel_current(&channel.id) {
            return crate::event::new_event_with_prefix(
                self.secret.id(),
                key,
                &format!("c{version}:"),
                identity,
                &channel.room,
                obj,
                ts_ms,
                allow_zip,
            );
        }

        let epoch = self.epoch();
        let key = self.ring.key(epoch).ok_or_else(|| {
            Error::Unsupported(format!(
                "this device does not have server key version {epoch}, so it cannot post. \
                 Someone in the server has to let it in again."
            ))
        })?;

        crate::event::new_event_at(
            self.secret.id(),
            key,
            epoch,
            identity,
            &channel.room,
            obj,
            ts_ms,
            allow_zip,
        )
    }

    /// Sign and seal a message to send into a channel.
    ///
    /// `channel_is_keyed` is whether the caller has seen rows sealed with a
    /// `c<v>:` channel key in this channel. If so and this device does not hold that
    /// key, posting with the server key would produce a row the reference client
    /// silently drops — so it is refused instead, with a reason the user can act on.
    pub fn seal_message(
        &self,
        identity: &Identity,
        channel: &crate::settings::Channel,
        text: &str,
        ts_ms: i64,
        channel_is_keyed: bool,
    ) -> Result<SealedEvent> {
        if channel_is_keyed && self.ring.channel_current(&channel.id).is_none() {
            return Err(Error::Unsupported(format!(
                "this channel has its own key and this device does not have it, so a message \
                 from here would be invisible to everyone. A member has to send something in \
                 #{} to hand the key out.",
                channel.name
            )));
        }

        let mut obj = serde_json::Map::new();
        obj.insert("k".into(), serde_json::json!("msg"));
        obj.insert("t".into(), serde_json::json!(text));
        self.seal_in_channel(identity, channel, obj, ts_ms, true)
    }

    /// Publish this device's roster entry: `{k:"member", name, ek}`.
    ///
    /// This is how the rest of the server learns that this device exists and, more
    /// importantly for a protected server, its ECDH public key. Without a roster row
    /// other clients cannot wrap anything to us — no channel keys, no nickname, no
    /// member-list entry — so it is posted immediately after joining and on rename.
    pub fn member_event(
        &self,
        identity: &Identity,
        display_name: &str,
        ts_ms: i64,
    ) -> Result<SealedEvent> {
        let mut obj = serde_json::Map::new();
        obj.insert("k".into(), serde_json::json!("member"));
        obj.insert("name".into(), serde_json::json!(display_name));
        // 87 base64url characters: the raw uncompressed P-256 point.
        obj.insert("ek".into(), serde_json::json!(identity.ecdh_public_b64()));

        self.seal_event(identity, self.secret.meta_room(), obj, ts_ms)
    }

    /// Update the roster entry after a change (`k:"profile"`, same fields).
    pub fn profile_event(
        &self,
        identity: &Identity,
        display_name: &str,
        ts_ms: i64,
    ) -> Result<SealedEvent> {
        let mut obj = serde_json::Map::new();
        obj.insert("k".into(), serde_json::json!("profile"));
        obj.insert("name".into(), serde_json::json!(display_name));
        obj.insert("ek".into(), serde_json::json!(identity.ecdh_public_b64()));

        self.seal_event(identity, self.secret.meta_room(), obj, ts_ms)
    }

    /// Append a sealed row: direct insert when unprotected, `hive_post` when not.
    pub async fn post(&self, rest: &Rest, room: &str, sealed: &SealedEvent) -> Result<Row> {
        if !self.info.registered {
            return rest
                .insert(self.secret.id(), room, &sealed.iv, &sealed.ct)
                .await;
        }

        let token = self.ring.write_token(self.info.epoch)?;
        rest.post_protected(
            &self.secret.keys.pid,
            room,
            &sealed.iv,
            &sealed.ct,
            &token,
        )
        .await
    }

    /// Whether the settings log's own rows can be read with this device's keys.
    ///
    /// Used to distinguish "empty server" from "I cannot see this server".
    pub fn can_read_settings(&self) -> bool {
        self.unlocked()
    }
}

/// Whether any of these rows is sealed with a channel key.
///
/// A caller uses this to tell "this channel has its own key" from "everyone is
/// using the server key", which decides whether posting is possible at all.
pub fn channel_is_keyed(rows: &[Row]) -> bool {
    rows.iter()
        .any(|row| matches!(layer::parse(&row.iv), Layer::Channel { .. }))
}

/// A server id that is used in the database: `pid` once registered, `id` before.///
/// Kept as a helper because mixing the two up produces rows nobody can find.
pub fn db_server_id(secret: &ServerSecret, registered: bool) -> &str {
    if registered {
        &secret.keys.pid
    } else {
        &secret.keys.id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::seal;

    fn state(registered: bool, epoch: u32, keys: &[u32]) -> ServerState {
        let secret = ServerSecret::from_slice(&[31u8; 32]).unwrap();
        let mut ring = KeyRing {
            epochs: std::collections::BTreeMap::from([(0u32, secret.keys.key)]),
            wt0: secret.keys.wt0.clone(),
            ..Default::default()
        };
        for e in keys {
            ring.epochs.insert(*e, [(*e as u8) + 1; 32]);
        }
        ring.current = *ring.epochs.keys().next_back().unwrap();

        ServerState {
            secret,
            ring,
            info: ServerInfo {
                registered,
                epoch,
                deleted: false,
            },
        }
    }

    #[test]
    fn unprotected_servers_use_epoch_zero() {
        let s = state(false, 0, &[]);
        assert_eq!(s.epoch(), 0);
        assert!(s.unlocked());
        assert_eq!(db_server_id(&s.secret, false), s.secret.id());
    }

    #[test]
    fn registered_servers_use_the_database_epoch() {
        let s = state(true, 3, &[1, 2, 3]);
        assert_eq!(s.epoch(), 3);
        assert!(s.unlocked());
        assert_eq!(db_server_id(&s.secret, true), s.secret.keys.pid);
    }

    #[test]
    fn a_missing_epoch_key_reads_as_locked() {
        let s = state(true, 4, &[1, 2, 3]);
        assert!(!s.unlocked(), "epoch 4 key is missing");
        assert!(s.key().is_none());
    }

    #[test]
    fn opening_a_row_picks_the_key_from_the_iv_prefix() {
        let s = state(true, 2, &[1, 2]);
        let room = "room";
        let key = *s.ring.key(2).unwrap();

        let sealed = seal(&key, room, br#"{"k":"msg","t":"hi"}"#, false).unwrap();
        let row = Row {
            id: 1,
            server: s.secret.id().to_string(),
            room: room.to_string(),
            iv: format!("e2:{}", sealed.iv),
            ct: sealed.ct,
            created_at: chrono::Utc::now(),
        };

        let event = s.open(room, &row).unwrap();
        assert_eq!(event["t"], "hi");
    }

    #[test]
    fn opening_a_row_for_a_missing_epoch_says_so() {
        let s = state(true, 2, &[1]);
        let room = "room";
        let sealed = seal(&[9u8; 32], room, br#"{"k":"msg"}"#, false).unwrap();
        let row = Row {
            id: 1,
            server: s.secret.id().to_string(),
            room: room.to_string(),
            iv: format!("e9:{}", sealed.iv),
            ct: sealed.ct,
            created_at: chrono::Utc::now(),
        };

        let err = s.open(room, &row).unwrap_err().to_string();
        assert!(err.contains("version 9"), "message was: {err}");
    }

    #[test]
    fn sealed_messages_carry_the_epoch_prefix() {
        let s = state(true, 2, &[1, 2]);
        let me = Identity::generate();
        let channel = crate::settings::Channel {
            id: "chan".into(),
            name: "general".into(),
            room: "room".into(),
        };
        let sealed = s.seal_message(&me, &channel, "hello", 1, false).unwrap();
        assert!(sealed.iv.starts_with("e2:"), "iv was {}", sealed.iv);
    }

    #[test]
    fn a_channel_key_takes_precedence_over_the_server_key() {
        let mut s = state(true, 2, &[1, 2]);
        s.ring
            .channels
            .entry("chan".into())
            .or_default()
            .insert(1, [0x5Au8; 32]);

        let me = Identity::generate();
        let channel = crate::settings::Channel {
            id: "chan".into(),
            name: "general".into(),
            room: "room".into(),
        };

        let sealed = s.seal_message(&me, &channel, "hello", 1, false).unwrap();
        assert!(sealed.iv.starts_with("c1:"), "iv was {}", sealed.iv);
    }

    #[test]
    fn unprotected_messages_have_no_prefix() {
        let s = state(false, 0, &[]);
        let me = Identity::generate();
        let channel = crate::settings::Channel {
            id: "chan".into(),
            name: "general".into(),
            room: "room".into(),
        };
        let sealed = s.seal_message(&me, &channel, "hello", 1, false).unwrap();
        assert!(!sealed.iv.contains(':'), "iv was {}", sealed.iv);
    }

    #[test]
    fn a_locked_device_cannot_seal() {
        let s = state(true, 5, &[1, 2]);
        let me = Identity::generate();
        let channel = crate::settings::Channel {
            id: "chan".into(),
            name: "general".into(),
            room: "room".into(),
        };
        let err = s
            .seal_message(&me, &channel, "hello", 1, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("version 5"), "message was: {err}");
    }

    #[test]
    fn a_keyed_channel_without_its_key_refuses_to_post() {
        // Posting with the server key into a keyed channel produces a row the
        // reference client silently drops, so it must fail loudly instead.
        let s = state(true, 0, &[]);
        let me = Identity::generate();
        let channel = crate::settings::Channel {
            id: "chan".into(),
            name: "general".into(),
            room: "room".into(),
        };

        let err = s
            .seal_message(&me, &channel, "hello", 1, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("own key"), "message was: {err}");
    }
}
