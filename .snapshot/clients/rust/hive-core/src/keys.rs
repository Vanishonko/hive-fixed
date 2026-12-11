//! The key ring for protected servers.
//!
//! A protected server does not have one key. It has a sequence of them: each kick,
//! ban or explicit rotation issues a new epoch, and the database refuses posts made
//! with a stale one. Members receive the new key wrapped to their ECDH key inside a
//! **key event** — an ordinary signed row in the settings log, sealed with `kx`
//! under an `x:` prefix (upstream `absorbKeys`, app.js:4164).
//!
//! A key event:
//!
//! ```text
//! { k: "keys" | "protect",
//!   e:  <epoch>,
//!   epk: <ephemeral ECDH public point, base64url, 65 bytes>,
//!   w: [ { u: <uid>, iv: <b64url>, ct: <b64url>, m?: 1, o?: 1 }, ... ],
//!   rot?: true, prev?: <sealed older key> }
//! ```
//!
//! Each `w` entry is unsealed with
//! `HKDF(ECDH(my ECDH key, epk), "hive/wrap/v1|<server pid>|<my uid>")`, using
//! `hive/wrap|<server pid>|<my uid>` as AAD, and yields `{e, k, m?, o?}` where `k`
//! is the epoch key and `m`/`o` are the manage and owner tokens.
//!
//! Consequence worth knowing: a client that only holds the invite secret and was
//! never in the roster has no wrap, so it can read epoch 0 and nothing after the
//! first rotation. That is the whole point of kicking someone — and the reason
//! joining a protected server needs the invite/lobby flow rather than just a link.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::crypto::{hkdf_hex, unb64u, ServerSecret};
use crate::identity::Identity;
use crate::model::Row;
use crate::{Error, Result};

/// A server's epoch keys, as this client is able to unwrap them.
#[derive(Debug, Clone, Default)]
pub struct KeyRing {
    /// epoch -> AES-256-GCM key. Epoch 0 is always the key derived from the secret.
    pub epochs: BTreeMap<u32, [u8; 32]>,
    /// Manage tokens, when a wrap included one. Not needed to read or post.
    pub manage: BTreeMap<u32, String>,
    pub owner: Option<String>,
    /// Highest epoch with a key, which is what new rows must be sealed with.
    pub current: u32,
    /// The database's key counter, as the last key event described it.
    ///
    /// Usually the same as [`Self::current`]. They differ after a reset that repaired
    /// a key change which never finished: the database had moved ahead on its own, so
    /// the new key event carries `de` (the database's counter) separately from `e`
    /// (the key version this client will use). See upstream PR #21.
    pub db_epoch: u32,
    /// The epoch-0 write token, derived straight from the secret
    /// (`hive/write/v2/e0`). Not a function of the key, which is why it is stored.
    pub wt0: String,
    /// Per-channel keys: channel id -> version -> key.
    ///
    /// A channel in a protected server gets its own key when not everyone in the
    /// server may read it. Channel rows are then sealed with it and carry a `c<v>:`
    /// prefix instead of `e<n>:` (upstream `chanLayer`).
    pub channels: BTreeMap<String, BTreeMap<u32, [u8; 32]>>,
    /// Key events this client could not read. Non-zero on a protected server where
    /// this device is not in the roster: it means rows above epoch 0 will be locked.
    pub skipped: usize,
}

impl KeyRing {
    /// Build a ring from a settings log.
    ///
    /// Epoch 0 always comes from the secret. Everything else needs a wrap addressed
    /// to this identity; rows that fail to open or verify are skipped, because one
    /// bad key event must not make the whole server unreadable.
    pub fn from_meta(server: &ServerSecret, identity: &Identity, rows: &[Row]) -> Result<Self> {
        let mut ring = KeyRing {
            epochs: BTreeMap::from([(0u32, server.keys.key)]),
            wt0: server.keys.wt0.clone(),
            ..Default::default()
        };

        let meta_room = server.meta_room();
        let uid = identity.uid();
        let mut skipped = 0usize;

        for row in rows {
            // Only `x:` rows carry key events; everything else is a normal entry.
            let crate::layer::Layer::KeyExchange { iv } = crate::layer::parse(&row.iv) else {
                continue;
            };

            let event: Value =
                match crate::crypto::unseal(&server.keys.kx, meta_room, &iv, &row.ct)
                    .and_then(|bytes| {
                        serde_json::from_slice(&bytes)
                            .map_err(|e| Error::Crypto(format!("key event is not JSON: {e}")))
                    }) {
                    Ok(e) => e,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                };

            let kind = event.get("k").and_then(Value::as_str).unwrap_or("");

            // Per-channel keys travel in their own event kind, wrapped with a
            // different context (`pid|ch|<channelId>`), so they are handled apart
            // from the server-key events below.
            if kind == "chan-keys" {
                if absorb_chan_keys(server, identity, &event, &mut ring, &uid) {
                    // absorbed
                } else {
                    skipped += 1;
                }
                continue;
            }

            if kind != "keys" && kind != "protect" {
                continue;
            }

            // The epoch is inside each wrap; the event's own `e` is only a sanity
            // check that this is a key event at all.
            if event.get("e").and_then(Value::as_u64).is_none() {
                skipped += 1;
                continue;
            }
            let Some(epk) = event.get("epk").and_then(Value::as_str) else {
                skipped += 1;
                continue;
            };
            let Some(wraps) = event.get("w").and_then(Value::as_array) else {
                skipped += 1;
                continue;
            };

            // Find my wrap. Everyone else's is unreadable by design.
            let Some(wrap) = wraps
                .iter()
                .find(|w| w.get("u").and_then(Value::as_str) == Some(uid.as_str()))
            else {
                continue;
            };

            let is_rotation = event.get("rot").and_then(Value::as_bool).unwrap_or(false);
            // The database's counter, when a reset repaired an unfinished key change.
            let wire_db_epoch = event.get("de").and_then(Value::as_u64).map(|v| v as u32);

            match unwrap_for(identity, &server.keys.pid, epk, wrap) {
                Ok((e, key, manage, owner)) => {
                    ring.epochs.insert(e, key);
                    if let Some(m) = manage {
                        ring.manage.insert(e, m);
                    }
                    if owner.is_some() {
                        ring.owner = owner;
                    }

                    ring.db_epoch = match kind {
                        "protect" => e,
                        _ if is_rotation => wire_db_epoch.unwrap_or(e),
                        _ => ring.db_epoch,
                    };
                }
                Err(_) => skipped += 1,
            }

            ring.current = *ring.epochs.keys().next_back().unwrap_or(&0);
        }

        ring.skipped = skipped;
        Ok(ring)
    }

    pub fn key(&self, epoch: u32) -> Option<&[u8; 32]> {
        self.epochs.get(&epoch)
    }

    pub fn has(&self, epoch: u32) -> bool {
        self.epochs.contains_key(&epoch)
    }

    /// The current key for a channel, if this device has one.
    ///
    /// Returns the highest version it holds; a channel with no key uses the server
    /// key instead, which is the unprotected and pre-key case.
    pub fn channel_current(&self, channel_id: &str) -> Option<(u32, &[u8; 32])> {
        let versions = self.channels.get(channel_id)?;
        let (version, key) = versions.iter().next_back()?;
        Some((*version, key))
    }

    pub fn channel_key(&self, channel_id: &str, version: u32) -> Option<&[u8; 32]> {
        self.channels.get(channel_id)?.get(&version)
    }

    /// The write token for an epoch.
    ///
    /// Epoch 0 is the exception: its token is `hive/write/v2/e0` from the secret,
    /// not `HKDF(K_0, "hive/write/v2")` (upstream `writeToken`, app.js:3942). Every
    /// later epoch derives from its key.
    pub fn write_token(&self, epoch: u32) -> Result<String> {
        if epoch == 0 {
            return Ok(self.wt0.clone());
        }
        let key = self
            .key(epoch)
            .ok_or_else(|| Error::Crypto(format!("no key for epoch {epoch}")))?;
        Ok(hkdf_hex(key, "hive/write/v2"))
    }

    pub fn current_write_token(&self) -> Result<String> {
        self.write_token(self.current)
    }
}

/// Absorb one `chan-keys` event: unwrap this member's copy of a channel key.
///
/// Returns false only when the event is malformed. An event that carries wraps for
/// other members but none for us is not a failure — it simply is not our key.
fn absorb_chan_keys(
    server: &ServerSecret,
    identity: &Identity,
    event: &Value,
    ring: &mut KeyRing,
    uid: &str,
) -> bool {
    let Some(channel_id) = event.get("id").and_then(Value::as_str) else {
        return false;
    };
    let Some(epk) = event.get("epk").and_then(Value::as_str) else {
        return false;
    };
    let Some(wraps) = event.get("w").and_then(Value::as_array) else {
        return false;
    };

    let Some(wrap) = wraps
        .iter()
        .find(|w| w.get("u").and_then(Value::as_str) == Some(uid))
    else {
        return true;
    };

    let Some(iv) = wrap.get("iv").and_then(Value::as_str) else {
        return false;
    };
    let Some(ct) = wrap.get("ct").and_then(Value::as_str) else {
        return false;
    };

    // Channel wraps use their own context, which is why they cannot be confused
    // with a server-key wrap for the same member.
    let ctx = format!("{}|ch|{}", server.keys.pid, channel_id);
    let wrap_key = match identity.wrap_key_for(&unb64u(epk).unwrap_or_default(), &ctx, uid) {
        Ok(k) => k,
        Err(_) => return false,
    };

    let aad = format!("hive/wrap|{ctx}|{uid}");
    let inner: Value = match crate::crypto::unseal(&wrap_key, &aad, iv, ct)
        .and_then(|bytes| {
            serde_json::from_slice(&bytes)
                .map_err(|e| Error::Crypto(format!("channel wrap is not JSON: {e}")))
        }) {
        Ok(v) => v,
        Err(_) => return false,
    };

    let version = inner
        .get("v")
        .and_then(Value::as_u64)
        .or_else(|| event.get("cv").and_then(Value::as_u64));

    let Some(version) = version else {
        return false;
    };

    let Some(key_b64) = inner.get("k").and_then(Value::as_str) else {
        return false;
    };

    let Ok(raw) = unb64u(key_b64) else {
        return false;
    };
    if raw.len() != 32 {
        return false;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);

    ring.channels
        .entry(channel_id.to_string())
        .or_default()
        .insert(version as u32, key);

    true
}

/// Unwrap one `w` entry into `(epoch, key, manage, owner)`.
fn unwrap_for(
    identity: &Identity,
    ctx: &str,
    epk: &str,
    wrap: &Value,
) -> Result<(u32, [u8; 32], Option<String>, Option<String>)> {
    let iv = wrap
        .get("iv")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("wrap has no iv".into()))?;
    let ct = wrap
        .get("ct")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("wrap has no ct".into()))?;

    let uid = identity.uid();
    let ephemeral_public = unb64u(epk)?;
    let wrap_key = identity.wrap_key_for(&ephemeral_public, ctx, &uid)?;

    let aad = format!("hive/wrap|{ctx}|{uid}");
    let inner: Value = serde_json::from_slice(&crate::crypto::unseal(&wrap_key, &aad, iv, ct)?)
        .map_err(|e| Error::Crypto(format!("wrap is not JSON: {e}")))?;

    let epoch = inner
        .get("e")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::Crypto("wrap has no epoch".into()))? as u32;

    let key_b64 = inner
        .get("k")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("wrap has no key".into()))?;
    let raw = unb64u(key_b64)?;
    if raw.len() != 32 {
        return Err(Error::Crypto(format!(
            "epoch key must be 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);

    Ok((
        epoch,
        key,
        inner.get("m").and_then(Value::as_str).map(str::to_string),
        inner.get("o").and_then(Value::as_str).map(str::to_string),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{b64u, seal};
    use chrono::Utc;
    use serde_json::{json, Map};

    /// Build the key event a rotation would post: wraps for `members` at `epoch`.
    fn key_event(
        server: &ServerSecret,
        author: &Identity,
        epoch: u32,
        members: &[&Identity],
        key: &[u8; 32],
    ) -> crate::event::SealedEvent {
        // The sender makes one ephemeral key per event; every wrap uses it.
        let ephemeral = Identity::generate();
        let epk = ephemeral.ecdh_public_b64();

        let wraps: Vec<Value> = members
            .iter()
            .map(|m| {
                let wrap_key = ephemeral
                    .wrap_key_for(&m.ecdh_public_bytes(), &server.keys.pid, &m.uid())
                    .unwrap();
                let aad = format!("hive/wrap|{}|{}", server.keys.pid, m.uid());
                let sealed = seal(&wrap_key, &aad, &serde_json::to_vec(&json!({
                    "e": epoch,
                    "k": b64u(key),
                })).unwrap(), false)
                .unwrap();
                json!({ "u": m.uid(), "iv": sealed.iv, "ct": sealed.ct })
            })
            .collect();

        // The event itself is sealed with kx under an `x:` prefix.
        let ev = crate::event::new_event(
            server,
            author,
            server.meta_room(),
            {
                let mut m = Map::new();
                m.insert("k".into(), json!("keys"));
                m.insert("e".into(), json!(epoch));
                m.insert("epk".into(), json!(epk));
                m.insert("w".into(), json!(wraps));
                m
            },
            Utc::now().timestamp_millis(),
            false,
        )
        .unwrap();

        ev
    }

    fn key_row(server: &ServerSecret, ev: &crate::event::SealedEvent, id: i64) -> Row {
        // Re-seal the same event body with kx under the x: prefix, which is what
        // postKeyRows does (seal(s.kx, metaRoom, ...) then "x:" + iv).
        let body = serde_json::to_vec(&ev.event).unwrap();
        let sealed = seal(&server.keys.kx, server.meta_room(), &body, false).unwrap();
        Row {
            id,
            server: server.id().to_string(),
            room: server.meta_room().to_string(),
            iv: format!("x:{}", sealed.iv),
            ct: sealed.ct,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn epoch_zero_always_comes_from_the_secret() {
        let server = ServerSecret::from_slice(&[21u8; 32]).unwrap();
        let me = Identity::generate();
        let ring = KeyRing::from_meta(&server, &me, &[]).unwrap();

        assert_eq!(ring.key(0), Some(&server.keys.key));
        assert_eq!(ring.current, 0);
        assert_eq!(ring.write_token(0).unwrap(), server.keys.wt0);
    }

    #[test]
    fn a_wrapped_epoch_key_is_recovered() {
        let server = ServerSecret::from_slice(&[22u8; 32]).unwrap();
        let me = Identity::generate();
        let new_key = [0xABu8; 32];

        let ev = key_event(&server, &me, 1, &[&me], &new_key);

        // The event body must be sealed with kx; `key_row` does that.
        let ring = KeyRing::from_meta(&server, &me, &[key_row(&server, &ev, 1)]).unwrap();

        assert_eq!(ring.key(1), Some(&new_key), "epoch 1 key must be recovered");
        assert_eq!(ring.current, 1);
        assert_ne!(ring.write_token(1).unwrap(), ring.write_token(0).unwrap());
    }

    #[test]
    fn a_wrap_for_someone_else_is_not_mine() {
        let server = ServerSecret::from_slice(&[23u8; 32]).unwrap();
        let me = Identity::generate();
        let someone_else = Identity::generate();

        let ev = key_event(&server, &me, 1, &[&someone_else], &[0xCDu8; 32]);
        let ring = KeyRing::from_meta(&server, &me, &[key_row(&server, &ev, 1)]).unwrap();

        assert_eq!(ring.key(1), None, "must not be able to unwrap another member's copy");
        assert_eq!(ring.current, 0);
    }

    #[test]
    fn a_garbage_key_row_is_skipped() {
        let server = ServerSecret::from_slice(&[24u8; 32]).unwrap();
        let me = Identity::generate();

        let bad = Row {
            id: 1,
            server: server.id().to_string(),
            room: server.meta_room().to_string(),
            iv: "x:not-base64".into(),
            ct: b64u(&[0u8; 40]),
            created_at: Utc::now(),
        };

        let ring = KeyRing::from_meta(&server, &me, &[bad]).unwrap();
        assert_eq!(ring.current, 0, "a broken row must not break the ring");
        assert_eq!(ring.skipped, 1, "the failure is counted, not fatal");
    }
}
