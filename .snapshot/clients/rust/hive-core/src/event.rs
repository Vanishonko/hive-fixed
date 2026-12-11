//! Events: the signed, sealed objects that live inside message rows.
//!
//! A row is `{server, room, iv, ct}`; the event is inside `ct`. Upstream's rules
//! (app.js:644-671) are reproduced here, because a client that is lenient where
//! the reference is strict will happily accept forged messages:
//!
//! - `v` must be `2`, and `sig`, `pk`, `s`, `nc`, `ts` must all be present
//! - `s` is 22 base64url characters, and must equal `sha256(pk)[0..22]`
//! - `ts` is within 10 minutes of the row's `created_at`
//! - the signature covers `canon(event without sig) + "|" + serverId + "|" + room`
//!
//! Replay protection (lowest row id wins per nonce) is stateful, so it belongs to
//! the store, not here — see `verify_event`'s `nonce` output.

use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};

use crate::canon::signing_payload;
use crate::crypto::{b64u, seal, unseal, ServerSecret};
use crate::identity::{uid_of, verify, Identity};
use crate::layer::{self, Layer};
use crate::model::Row;
use crate::{Error, Result};

/// How far an event's `ts` may drift from the row's `created_at`.
pub const TS_SKEW_MS: i64 = 10 * 60 * 1000;

/// The database's limit on `ct`. Longer payloads are sealed compressed.
pub const CT_MAX: usize = 12_000;

/// A signed event and the sealed envelope that carries it.
#[derive(Debug, Clone)]
pub struct SealedEvent {
    pub event: Value,
    pub iv: String,
    pub ct: String,
    /// True when the payload had to be oflated to fit `CT_MAX`.
    pub zipped: bool,
}

/// Build and sign a plain text message for `room`.
pub fn new_message(
    server: &ServerSecret,
    identity: &Identity,
    room: &str,
    text: &str,
    ts_ms: i64,
) -> Result<SealedEvent> {
    let mut obj = Map::new();
    obj.insert("k".into(), json!("msg"));
    obj.insert("t".into(), json!(text));
    new_event(server, identity, room, obj, ts_ms, true)
}

/// Sign and seal any event object.
///
/// Every row in Hive is the same shape: a signed payload inside the AES-GCM
/// envelope. Messages and settings-log entries differ only in which key they are
/// sealed with and whether compression is allowed, so they share this path.
///
/// `allow_zip` should be false for settings rows: upstream never compresses them
/// (`rowFor` excludes the meta room), and an old client that cannot inflate would
/// silently skip the channel list.
pub fn new_event(
    server: &ServerSecret,
    identity: &Identity,
    room: &str,
    obj: Map<String, Value>,
    ts_ms: i64,
    allow_zip: bool,
) -> Result<SealedEvent> {
    new_event_at(
        server.id(),
        &server.keys.key,
        0,
        identity,
        room,
        obj,
        ts_ms,
        allow_zip,
    )
}

/// Sign and seal an event with a specific key and epoch.
///
/// On a protected server, rows are sealed with the current epoch key and their `iv`
/// carries an `e<n>:` prefix so a reader knows which key to use before it tries
/// (upstream `sealRow`, app.js:3956). Epoch 0 has no prefix.
pub fn new_event_at(
    server_id: &str,
    key: &[u8; crate::crypto::KEY_LEN],
    epoch: u32,
    identity: &Identity,
    room: &str,
    obj: Map<String, Value>,
    ts_ms: i64,
    allow_zip: bool,
) -> Result<SealedEvent> {
    let prefix = if epoch > 0 {
        format!("e{epoch}:")
    } else {
        String::new()
    };
    new_event_with_prefix(
        server_id, key, &prefix, identity, room, obj, ts_ms, allow_zip,
    )
}

/// Sign and seal an event with any `iv` prefix: none, `e<n>:`, or `c<v>:`.
///
/// The prefix is how a reader knows which key to use before trying, so it has to
/// match the key it was sealed with exactly.
#[allow(clippy::too_many_arguments)]
pub fn new_event_with_prefix(
    server_id: &str,
    key: &[u8; crate::crypto::KEY_LEN],
    prefix: &str,
    identity: &Identity,
    room: &str,
    obj: Map<String, Value>,
    ts_ms: i64,
    allow_zip: bool,
) -> Result<SealedEvent> {
    let event = sign_object(identity, server_id, room, obj, ts_ms)?;

    let mut sealed = seal_event(key, room, &event, allow_zip)?;
    if !prefix.is_empty() {
        sealed.iv = format!("{prefix}{}", sealed.iv);
    }
    Ok(sealed)
}

/// Build a signed, sealed **key event**: sealed with `kx` under an `x:` prefix.
///
/// Key events are the one kind of settings row that uses a different key from the
/// server key, because a member who is not yet in the roster must still be able to
/// read the event that lets them in (upstream `postKeyRows`).
pub fn new_key_event(
    kx: &[u8; crate::crypto::KEY_LEN],
    server_id: &str,
    identity: &Identity,
    room: &str,
    obj: Map<String, Value>,
    ts_ms: i64,
) -> Result<SealedEvent> {
    let event = sign_object(identity, server_id, room, obj, ts_ms)?;
    let mut sealed = seal_event(kx, room, &event, false)?;
    sealed.iv = format!("x:{}", sealed.iv);
    Ok(sealed)
}

/// Add the envelope fields and sign. Key order is canonicalised later; `sig` is
/// over everything else.
fn sign_object(
    identity: &Identity,
    server_id: &str,
    room: &str,
    mut obj: Map<String, Value>,
    ts_ms: i64,
) -> Result<Value> {
    obj.insert("s".into(), json!(identity.uid()));
    obj.insert("v".into(), json!(2));
    obj.insert("nc".into(), json!(b64u(&random_bytes(12)?)));
    obj.insert("ts".into(), json!(ts_ms));
    obj.insert("pk".into(), json!(identity.public_b64()));

    let unsigned = Value::Object(obj.clone());
    let sig = identity.sign(signing_payload(&unsigned, server_id, room).as_bytes());

    obj.insert("sig".into(), json!(sig));
    Ok(Value::Object(obj))
}

/// Sign and seal a **live** payload: presence, typing, acks.
///
/// Live payloads are not rows. They are signed over a literal room (`"presence"`) but
/// sealed with a different AAD (`"presence:<server id>"`), so the two strings cannot
/// be the same one. That difference is the whole reason this function exists.
#[allow(clippy::too_many_arguments)]
pub fn new_live_event(
    server_id: &str,
    key: &[u8; crate::crypto::KEY_LEN],
    epoch: u32,
    identity: &Identity,
    sign_room: &str,
    aad: &str,
    obj: Map<String, Value>,
    ts_ms: i64,
) -> Result<SealedEvent> {
    let event = sign_object(identity, server_id, sign_room, obj, ts_ms)?;
    let sealed = seal(key, aad, &serde_json::to_vec(&event)?, false)?;

    let prefix = if epoch > 0 {
        format!("e{epoch}:")
    } else {
        String::new()
    };

    Ok(SealedEvent {
        event,
        iv: format!("{prefix}{}", sealed.iv),
        ct: sealed.ct,
        zipped: false,
    })
}

/// Seal an **unsigned** live payload (typing, acks). Nothing authenticates it beyond
/// the server key, which is exactly the reference behaviour.
pub fn new_unsigned_live_event(
    key: &[u8; crate::crypto::KEY_LEN],
    epoch: u32,
    aad: &str,
    value: &Value,
) -> Result<SealedEvent> {
    let sealed = seal(key, aad, &serde_json::to_vec(value)?, false)?;
    let prefix = if epoch > 0 {
        format!("e{epoch}:")
    } else {
        String::new()
    };

    Ok(SealedEvent {
        event: value.clone(),
        iv: format!("{prefix}{}", sealed.iv),
        ct: sealed.ct,
        zipped: false,
    })
}

/// Seal an already-signed event, compressing only when it would not fit.
fn seal_event(
    key: &[u8; crate::crypto::KEY_LEN],
    room: &str,
    event: &Value,
    allow_zip: bool,
) -> Result<SealedEvent> {
    let body = serde_json::to_vec(event)?;

    let plain = seal(key, room, &body, false)?;
    if plain.ct.len() <= CT_MAX || !allow_zip {
        if plain.ct.len() > CT_MAX {
            return Err(Error::Crypto(format!(
                "event is {} characters sealed, over the {} limit",
                plain.ct.len(),
                CT_MAX
            )));
        }
        return Ok(SealedEvent {
            event: event.clone(),
            iv: plain.iv,
            ct: plain.ct,
            zipped: false,
        });
    }

    let zipped = seal(key, room, &body, true)?;
    if zipped.ct.len() > CT_MAX {
        return Err(Error::Crypto(format!(
            "event is {} characters sealed, over the {} limit even compressed",
            zipped.ct.len(),
            CT_MAX
        )));
    }
    Ok(SealedEvent {
        event: event.clone(),
        iv: zipped.iv,
        ct: zipped.ct,
        zipped: true,
    })
}

/// Decrypt a row's payload and parse it. Does not verify the signature.
pub fn open_row(server: &ServerSecret, room: &str, row: &Row) -> Result<Value> {
    let layer = layer::parse(&row.iv);

    let bytes = match &layer {
        Layer::Plaintext => {
            return serde_json::from_str(&row.ct)
                .map_err(|e| Error::Crypto(format!("plaintext row is not JSON: {e}")))
        }
        Layer::Epoch { epoch: 0, iv } => unseal(&server.keys.key, room, iv, &row.ct)?,
        Layer::Epoch { epoch, .. } => {
            return Err(Error::Crypto(format!(
                "rows sealed under a rotated server key (epoch {epoch}) need the epoch key ring, which is not built yet"
            )))
        }
        Layer::KeyExchange { .. } => {
            return Err(Error::Crypto(
                "key-exchange rows (x:) carry key events, not messages".into(),
            ))
        }
        Layer::Channel { version, .. } => {
            return Err(Error::Crypto(format!(
                "private-channel rows need that channel's own key (version {version})"
            )))
        }
    };

    serde_json::from_slice(&bytes)
        .map_err(|e| Error::Crypto(format!("row payload is not JSON: {e}")))
}

/// What a verified event tells us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The signer's uid, proven by the key that signed.
    pub uid: String,
    /// Replay nonce: the store keeps the lowest row id seen for each one.
    pub nonce: String,
    /// Event kind, `k` (defaults to `msg`, as upstream does).
    pub kind: String,
    /// Millisecond timestamp the signer claims.
    pub ts: i64,
}

/// Check an event's signature and freshness.
///
/// `row_created_at` is the database's timestamp for the row, which is what `ts`
/// is compared against — the client's clock is never trusted alone.
pub fn verify_event(
    event: &Value,
    server_id: &str,
    room: &str,
    row_created_at: DateTime<Utc>,
) -> Result<Verified> {
    let obj = event
        .as_object()
        .ok_or_else(|| Error::Crypto("event is not an object".into()))?;

    if obj.get("v").and_then(Value::as_u64) != Some(2) {
        return Err(Error::Crypto("unsigned: not event version 2".into()));
    }

    let sig = obj
        .get("sig")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("unsigned: no sig".into()))?;
    let pk = obj
        .get("pk")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("bad: no pk".into()))?;
    let claimed_uid = obj
        .get("s")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("bad: no s".into()))?;
    let nonce = obj
        .get("nc")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("bad: no nc".into()))?;
    let ts = obj
        .get("ts")
        .and_then(Value::as_i64)
        .ok_or_else(|| Error::Crypto("bad: ts must be a number".into()))?;

    if claimed_uid.len() != 22
        || !claimed_uid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(Error::Crypto("bad: s is not a uid".into()));
    }
    if !(8..=40).contains(&nonce.len()) {
        return Err(Error::Crypto("bad: nc length".into()));
    }

    let drift = (ts - row_created_at.timestamp_millis()).abs();
    if drift > TS_SKEW_MS {
        return Err(Error::Crypto(format!(
            "stale: ts is {drift} ms from the row timestamp"
        )));
    }

    let public = crate::crypto::unb64u(pk)?;
    let derived_uid = uid_of(&public);
    if derived_uid != claimed_uid {
        return Err(Error::Crypto(format!(
            "bad: pk belongs to {derived_uid}, event claims {claimed_uid}"
        )));
    }

    // The signature covers everything except itself.
    let mut rest = obj.clone();
    rest.remove("sig");
    let payload = signing_payload(&Value::Object(rest), server_id, room);
    verify(&public, payload.as_bytes(), sig)?;

    Ok(Verified {
        uid: claimed_uid.to_string(),
        nonce: nonce.to_string(),
        kind: obj
            .get("k")
            .and_then(Value::as_str)
            .unwrap_or("msg")
            .to_string(),
        ts,
    })
}

fn random_bytes(n: usize) -> Result<Vec<u8>> {
    use rand::RngCore;
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (ServerSecret, Identity, String) {
        let server = ServerSecret::from_slice(&[5u8; 32]).unwrap();
        let id = Identity::generate();
        let room = server.room_for("general");
        (server, id, room)
    }

    #[test]
    fn round_trips_a_signed_message() {
        let (server, id, room) = setup();
        let now = Utc::now();
        let sealed = new_message(&server, &id, &room, "hello", now.timestamp_millis()).unwrap();

        let row = Row {
            id: 1,
            server: server.id().to_string(),
            room: room.clone(),
            iv: sealed.iv.clone(),
            ct: sealed.ct.clone(),
            created_at: now,
        };

        let opened = open_row(&server, &room, &row).unwrap();
        let v = verify_event(&opened, server.id(), &room, now).unwrap();
        assert_eq!(v.uid, id.uid());
        assert_eq!(v.kind, "msg");
        assert_eq!(opened["t"], "hello");
    }

    #[test]
    fn rejects_a_message_sealed_for_another_room() {
        let (server, id, room) = setup();
        let other = server.room_for("other");
        let now = Utc::now();
        let sealed = new_message(&server, &id, &room, "hi", now.timestamp_millis()).unwrap();

        let row = Row {
            id: 1,
            server: server.id().to_string(),
            room: other.clone(),
            iv: sealed.iv,
            ct: sealed.ct,
            created_at: now,
        };

        // Sealed with `room` as aad, opened as `other`: must fail.
        assert!(open_row(&server, &other, &row).is_err());
    }

    #[test]
    fn rejects_a_tampered_payload() {
        let (server, id, room) = setup();
        let now = Utc::now();
        let sealed = new_message(&server, &id, &room, "hello", now.timestamp_millis()).unwrap();
        let mut event = sealed.event.clone();
        event["t"] = json!("goodbye");

        let err = verify_event(&event, server.id(), &room, now);
        assert!(err.is_err(), "an edited payload must not verify");
    }

    #[test]
    fn rejects_a_stale_timestamp() {
        let (server, id, room) = setup();
        let now = Utc::now();
        let old = now - chrono::Duration::minutes(11);
        let sealed = new_message(&server, &id, &room, "hello", old.timestamp_millis()).unwrap();
        let event = sealed.event;

        let err = verify_event(&event, server.id(), &room, now);
        assert!(err.is_err(), "ts 11 minutes off must be stale");
    }

    #[test]
    fn rejects_a_forged_signer() {
        let (server, id, room) = setup();
        let impostor = Identity::generate();
        let now = Utc::now();
        let sealed = new_message(&server, &id, &room, "hello", now.timestamp_millis()).unwrap();

        // Claim someone else's id but keep our own pk/sig.
        let mut event = sealed.event.clone();
        event["s"] = json!(impostor.uid());

        let err = verify_event(&event, server.id(), &room, now);
        assert!(err.is_err(), "uid must be bound to the signing key");
    }

    #[test]
    fn compresses_only_when_needed() {
        let (server, id, room) = setup();
        let now = Utc::now();

        let small = new_message(&server, &id, &room, "short", now.timestamp_millis()).unwrap();
        assert!(!small.zipped);

        let big = new_message(&server, &id, &room, &"a".repeat(9000), now.timestamp_millis()).unwrap();
        assert!(big.zipped, "a 9k message must be compressed to fit");
        assert!(big.ct.len() <= CT_MAX);
    }
}
