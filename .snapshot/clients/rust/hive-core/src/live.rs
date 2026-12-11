//! Presence and typing: the live, non-row half of a server.
//!
//! Neither is stored. Presence rides the Realtime presence state and typing rides a
//! Realtime broadcast, so both disappear when the socket does — which is the right
//! model: "online" means "has a socket open".
//!
//! The two differ in what protects them:
//!
//! * **Presence is signed.** The payload is an ordinary signed event whose room
//!   literal is `"presence"`, sealed with the server key under AAD
//!   `"presence:<server id>"`. A member cannot claim to be someone else without that
//!   person's key.
//! * **Typing is not signed.** It is sealed with the server key under AAD
//!   `"typing:<server id>"` and carries `{n, s, c}`. Anyone holding the server key can
//!   forge it for any uid; the reference app documents the same limitation, so the UI
//!   must not present it as proof of anything.
//!
//! Staleness is the receiver's problem: presence is accepted while `ts` is under 40
//! minutes old, typing expires 5 seconds after the last payload, and there is no
//! "stopped typing" message.

use serde_json::{json, Map, Value};

use crate::crypto::KEY_LEN;
use crate::event::{new_live_event, new_unsigned_live_event, SealedEvent};
use crate::identity::Identity;
use crate::session::ServerState;
use crate::{Error, Result};

/// Presence older than this is ignored (upstream `PRES_FRESH_MS`).
pub const PRESENCE_FRESH_MS: i64 = 40 * 60 * 1000;

/// How long a typing indicator stays visible after the last payload.
pub const TYPING_TTL_MS: i64 = 5_000;

/// One person currently online, as the UI shows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presence {
    pub uid: String,
    pub name: String,
    pub status: String,
    pub idle: bool,
}

impl Presence {
    /// Whether this person should render as online rather than idle/dnd.
    pub fn is_active(&self) -> bool {
        !self.idle && self.status != "idle" && self.status != "dnd"
    }
}

/// Build and seal this device's presence payload.
pub fn seal_presence(
    state: &ServerState,
    identity: &Identity,
    name: &str,
    ts_ms: i64,
) -> Result<SealedEvent> {
    let key = current_key(state)?;

    let mut obj = Map::new();
    obj.insert("n".into(), json!(name));
    obj.insert("idle".into(), json!(false));
    obj.insert("st".into(), json!("online"));

    new_live_event(
        state.secret.id(),
        key,
        state.epoch(),
        identity,
        "presence",
        &format!("presence:{}", state.secret.id()),
        obj,
        ts_ms,
    )
}

/// Build a typing payload for one channel. `uid` is this device's id.
pub fn seal_typing(
    state: &ServerState,
    uid: &str,
    name: &str,
    channel_id: &str,
) -> Result<SealedEvent> {
    let key = current_key(state)?;

    let value = json!({ "n": name, "s": uid, "c": channel_id });

    new_unsigned_live_event(
        key,
        state.epoch(),
        &format!("typing:{}", state.secret.id()),
        &value,
    )
}

/// Open a presence payload and check its signature.
///
/// Unsigned or badly-signed presence is ignored rather than shown: claiming to be
/// another member is exactly what the signature exists to prevent.
pub fn open_presence(
    state: &ServerState,
    identity: &Identity,
    iv: &str,
    ct: &str,
    now_ms: i64,
) -> Result<Presence> {
    let event = open_live(state, "presence", &format!("presence:{}", state.secret.id()), iv, ct)?;

    let _ = identity;

    let signed = verify_presence(&event, state.secret.id(), now_ms)?;

    Ok(Presence {
        uid: signed,
        name: event
            .get("n")
            .and_then(Value::as_str)
            .map(|n| n.chars().take(30).collect())
            .unwrap_or_else(|| "someone".to_string()),
        status: event
            .get("st")
            .and_then(Value::as_str)
            .unwrap_or("online")
            .to_string(),
        idle: event.get("idle").and_then(Value::as_bool).unwrap_or(false),
    })
}

/// Open a typing payload. `None` when it is not for this server or cannot be opened.
pub fn open_typing(
    state: &ServerState,
    iv: &str,
    ct: &str,
) -> Result<(String, String, String)> {
    let value = open_live(state, "typing", &format!("typing:{}", state.secret.id()), iv, ct)?;

    let uid = value
        .get("s")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("typing payload has no uid".into()))?;
    let name = value
        .get("n")
        .and_then(Value::as_str)
        .unwrap_or("someone");
    let channel = value
        .get("c")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("typing payload has no channel".into()))?;

    Ok((uid.to_string(), name.to_string(), channel.to_string()))
}

/// Unseal a live payload with the server key for the epoch its `iv` announces.
fn open_live(
    state: &ServerState,
    _kind: &str,
    aad: &str,
    iv: &str,
    ct: &str,
) -> Result<Value> {
    let layer = crate::layer::parse(iv);
    let epoch = match &layer {
        crate::layer::Layer::Epoch { epoch, .. } => *epoch,
        _ => 0,
    };
    let bare = layer.iv().unwrap_or(iv).to_string();

    let key = state.ring.key(epoch).ok_or_else(|| {
        Error::Crypto(format!(
            "this device has no server key version {epoch}, so it cannot read live traffic"
        ))
    })?;

    let bytes = crate::crypto::unseal(key, aad, &bare, ct)?;

    serde_json::from_slice(&bytes)
        .map_err(|e| Error::Crypto(format!("live payload is not JSON: {e}")))
}

/// Verify a presence payload and return its uid.
///
/// Mirrors `presenceSigOk`: `s` must equal `uid(pk)`, the signature must verify over
/// `canon(payload - sig) + "|" + server id + "|presence"`, and `ts` must be fresh.
fn verify_presence(event: &Value, server_id: &str, now_ms: i64) -> Result<String> {
    let uid = event
        .get("s")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("presence has no signer".into()))?;
    let ts = event
        .get("ts")
        .and_then(Value::as_i64)
        .ok_or_else(|| Error::Crypto("presence has no timestamp".into()))?;

    if (now_ms - ts).abs() > PRESENCE_FRESH_MS {
        return Err(Error::Crypto("presence is stale".into()));
    }

    crate::event::verify_event(
        event,
        server_id,
        "presence",
        chrono::DateTime::from_timestamp_millis(now_ms).unwrap_or_else(chrono::Utc::now),
    )?;

    Ok(uid.to_string())
}

fn current_key(state: &ServerState) -> Result<&[u8; KEY_LEN]> {
    state.ring.key(state.epoch()).ok_or_else(|| {
        Error::Unsupported(format!(
            "this device does not have server key version {}, so it cannot go online",
            state.epoch()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presence_freshness_matches_the_reference() {
        assert_eq!(PRESENCE_FRESH_MS, 2_400_000);
        assert_eq!(TYPING_TTL_MS, 5_000);
    }

    #[test]
    fn presence_activity_is_idle_and_dnd_aware() {
        let online = Presence {
            uid: "u".into(),
            name: "n".into(),
            status: "online".into(),
            idle: false,
        };
        let idle = Presence {
            status: "online".into(),
            idle: true,
            ..online.clone()
        };
        let dnd = Presence {
            status: "dnd".into(),
            ..online.clone()
        };

        assert!(online.is_active());
        assert!(!idle.is_active());
        assert!(!dnd.is_active());
    }

    #[test]
    fn a_presence_without_a_signer_is_refused() {
        let value = json!({ "n": "x", "ts": 1 });
        assert!(verify_presence(&value, "sid", 1).is_err());
    }

    #[test]
    fn stale_presence_is_refused() {
        let now = 1_000_000_000_000i64;
        let value = json!({ "s": "uid", "ts": now - PRESENCE_FRESH_MS - 1 });
        let err = verify_presence(&value, "sid", now).unwrap_err().to_string();
        assert!(err.contains("stale") || err.contains("no"), "was {err}");
    }
}
