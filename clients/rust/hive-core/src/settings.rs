//! The settings log: how a server describes itself.
//!
//! A server's name and channel list are not stored in a table. They are an
//! append-only log of signed, encrypted events in one special room (the "meta"
//! room), and every client replays it to know what the server is
//! (upstream `applyMeta`, app.js:2635).
//!
//! This is the difference between a channel that exists and a channel that
//! merely has rows in it: without `{k:"channel"}` in the log, a client has no
//! idea the room should be shown. Writing this log is what makes a server
//! created here openable by any Hive client.
//!
//! The events are ordinary signed events, sealed with the server key and the
//! meta room as AAD. Shapes, from `applyMeta`:
//!
//! ```text
//! {k:"server",        name}          the server's name
//! {k:"rename-server", name}          later rename
//! {k:"channel",       id, name}      create a channel
//! {k:"rename-channel",id, name}      rename it
//! {k:"topic",         id, topic}     channel topic
//! {k:"category",      id, name}      category
//! {k:"order",         ids:[...]}     preferred channel order
//! ```
//!
//! Everything here is additive and idempotent by id: a channel event for an id
//! that already exists is ignored by clients, which is what makes a replayed log
//! deterministic.

use serde_json::{json, Map, Value};

use crate::crypto::{b64u, ServerSecret};
use crate::event::{new_event, open_row, verify_event};
use crate::identity::Identity;
use crate::model::Row;
use crate::{Error, Result};

/// A channel as it appears in the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Channel {
    pub id: String,
    pub name: String,
    /// The room its messages live in, derived from the id.
    pub room: String,
}

/// A fresh channel id. Ids are random and opaque; the name is just a label, so
/// renaming a channel never moves its messages.
pub fn new_channel_id() -> Result<String> {
    use rand::RngCore;
    let mut buf = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut buf);
    Ok(b64u(&buf)) // 16 base64url characters
}

/// `{k:"server", name}` — names the server.
pub fn server_name_event(
    server: &ServerSecret,
    identity: &Identity,
    name: &str,
    ts_ms: i64,
) -> Result<crate::event::SealedEvent> {
    let mut obj = Map::new();
    obj.insert("k".into(), json!("server"));
    obj.insert("name".into(), json!(name));
    new_event(server, identity, server.meta_room(), obj, ts_ms, false)
}

/// `{k:"rename-server", name}` — renames an existing server.
pub fn rename_server_event(
    server: &ServerSecret,
    identity: &Identity,
    name: &str,
    ts_ms: i64,
) -> Result<crate::event::SealedEvent> {
    let mut obj = Map::new();
    obj.insert("k".into(), json!("rename-server"));
    obj.insert("name".into(), json!(name));
    new_event(server, identity, server.meta_room(), obj, ts_ms, false)
}

/// `{k:"channel", id, name}` — declares that a channel exists.
pub fn channel_event(
    server: &ServerSecret,
    identity: &Identity,
    channel: &Channel,
    ts_ms: i64,
) -> Result<crate::event::SealedEvent> {
    let mut obj = Map::new();
    obj.insert("k".into(), json!("channel"));
    obj.insert("id".into(), json!(channel.id));
    obj.insert("name".into(), json!(channel.name));
    new_event(server, identity, server.meta_room(), obj, ts_ms, false)
}

/// Build a `Channel` for a new server: a random id, the given name, and the room
/// derived from the id.
pub fn make_channel(server: &ServerSecret, name: &str) -> Result<Channel> {
    let id = new_channel_id()?;
    Ok(Channel {
        room: server.room_for(&id),
        id,
        name: name.to_string(),
    })
}

/// Replay a meta log into the channel list.
///
/// Mirrors the parts of `applyMeta` a reader needs: `channel` adds a channel,
/// `rename-channel` renames it, and ids are stable. Invalid or unverifiable rows
/// are skipped rather than failing the whole log — one bad row must not make a
/// server unreadable, and upstream skips them too.
///
/// This variant takes the row opener, because on a protected server the settings
/// log itself is sealed with epoch keys and only `ServerState` knows which.
pub fn channels_from_log_with<F>(
    server: &ServerSecret,
    rows: &[Row],
    open: F,
) -> Result<Vec<Channel>>
where
    F: Fn(&Row) -> Result<Value>,
{
    let room = server.meta_room();
    let mut channels: Vec<Channel> = Vec::new();
    let mut skipped = 0usize;

    for row in rows {
        let event = match open(row) {
            Ok(e) => e,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        if verify_event(&event, server.id(), room, row.created_at).is_err() {
            skipped += 1;
            continue;
        }

        let kind = event.get("k").and_then(Value::as_str).unwrap_or("");

        match kind {
            "channel" => {
                let (Some(id), Some(name)) = (
                    event.get("id").and_then(Value::as_str),
                    event.get("name").and_then(Value::as_str),
                ) else {
                    skipped += 1;
                    continue;
                };
                if channels.iter().any(|c| c.id == id) {
                    continue; // already known; the first definition wins
                }
                channels.push(Channel {
                    id: id.to_string(),
                    name: name.to_string(),
                    room: server.room_for(id),
                });
            }
            "rename-channel" => {
                if let (Some(id), Some(name)) = (
                    event.get("id").and_then(Value::as_str),
                    event.get("name").and_then(Value::as_str),
                ) {
                    if let Some(c) = channels.iter_mut().find(|c| c.id == id) {
                        c.name = name.to_string();
                    }
                }
            }
            _ => {}
        }
    }

    if channels.is_empty() && skipped > 0 {
        return Err(Error::Crypto(format!(
            "{skipped} settings rows could not be read and no channels were found"
        )));
    }

    Ok(channels)
}

/// Replay a meta log sealed with the base server key (an unprotected server).
pub fn channels_from_log(server: &ServerSecret, rows: &[Row]) -> Result<Vec<Channel>> {
    channels_from_log_with(server, rows, |row| {
        open_row(server, server.meta_room(), row)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn row_for(server: &ServerSecret, event: &crate::event::SealedEvent, id: i64, at: chrono::DateTime<Utc>) -> Row {
        Row {
            id,
            server: server.id().to_string(),
            room: server.meta_room().to_string(),
            iv: event.iv.clone(),
            ct: event.ct.clone(),
            created_at: at,
        }
    }

    #[test]
    fn channel_ids_are_16_base64url_chars_and_unique() {
        let a = new_channel_id().unwrap();
        let b = new_channel_id().unwrap();
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_ne!(a, b, "ids must not collide in practice");
    }

    #[test]
    fn replays_a_channel_into_existence() {
        let server = ServerSecret::from_slice(&[11u8; 32]).unwrap();
        let me = Identity::generate();
        let now = Utc::now();

        let chan = make_channel(&server, "general").unwrap();
        let ev = channel_event(&server, &me, &chan, now.timestamp_millis()).unwrap();
        let rows = vec![row_for(&server, &ev, 1, now)];

        let channels = channels_from_log(&server, &rows).unwrap();
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].name, "general");
        assert_eq!(channels[0].id, chan.id);
        assert_eq!(channels[0].room, server.room_for(&chan.id));
    }

    #[test]
    fn rename_wins_over_the_original() {
        let server = ServerSecret::from_slice(&[12u8; 32]).unwrap();
        let me = Identity::generate();
        let now = Utc::now();
        let chan = make_channel(&server, "general").unwrap();

        let created = channel_event(&server, &me, &chan, now.timestamp_millis()).unwrap();

        let mut obj = Map::new();
        obj.insert("k".into(), json!("rename-channel"));
        obj.insert("id".into(), json!(chan.id));
        obj.insert("name".into(), json!("lobby"));
        let renamed = new_event(
            &server,
            &me,
            server.meta_room(),
            obj,
            now.timestamp_millis(),
            false,
        )
        .unwrap();

        let rows = vec![
            row_for(&server, &created, 1, now),
            row_for(&server, &renamed, 2, now),
        ];

        let channels = channels_from_log(&server, &rows).unwrap();
        assert_eq!(channels.len(), 1);
        assert_eq!(channels[0].name, "lobby", "rename must apply");
    }

    #[test]
    fn an_unverifiable_row_is_skipped_not_fatal() {
        let server = ServerSecret::from_slice(&[13u8; 32]).unwrap();
        let me = Identity::generate();
        let now = Utc::now();
        let chan = make_channel(&server, "general").unwrap();
        let ev = channel_event(&server, &me, &chan, now.timestamp_millis()).unwrap();

        // A row whose ct has been tampered with must not take the log down.
        let mut bad = row_for(&server, &ev, 2, now);
        bad.ct = b64u(&[0u8; 40]);

        let rows = vec![row_for(&server, &ev, 1, now), bad];
        let channels = channels_from_log(&server, &rows).unwrap();
        assert_eq!(channels.len(), 1, "the good row still counts");
    }
}
