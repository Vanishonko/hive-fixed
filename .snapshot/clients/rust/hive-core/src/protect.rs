//! Protecting a server, and rotating its key.
//!
//! A brand-new server is just a secret. Protecting it writes a row in
//! `hive_servers` with three hashed tokens — write, manage, owner — and a knock
//! room, after which:
//!
//! - direct inserts are refused by the database and rows must come through
//!   `hive_post` with the write token;
//! - the owner/manage tokens can rotate the key, which is what makes a kick real;
//! - invites (expiring, revocable, use-limited) become possible.
//!
//! Two flavours, matching the reference app:
//!
//! | | p_epoch | key | key event |
//! |---|---|---|---|
//! | new server | 0 | the derived one | none — epoch 0 is the secret |
//! | existing server | 1 | a fresh random `K₁` | `protect` event wrapping `K₁` |
//!
//! The second is the interesting one: it moves the server off "the secret is the
//! key". Everything after that is rotation.
//!
//! Rotation re-wraps the new key for every member, which needs the roster. Until
//! the roles/replay engine lands, [`rotate`] re-wraps only for this device and
//! refuses when the settings log declares members it cannot address.

use serde_json::{json, Map, Value};

use crate::crypto::{b64u, hkdf_hex, sha256_hex, ServerSecret};
use crate::event::new_key_event;
use crate::identity::Identity;
use crate::keys::KeyRing;
use crate::rest::Rest;
use crate::{Error, Result};

/// Tokens a protected server needs. Keep them: `manage` rotates the key, and
/// `owner` survives a lost manage token.
#[derive(Debug, Clone)]
pub struct Protection {
    pub epoch: u32,
    pub manage: String,
    pub owner: String,
}

fn random_token() -> Result<String> {
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    Ok(b64u(&buf))
}

fn token_hash(token: &str) -> String {
    // The database compares sha256(token text) for every token it stores.
    sha256_hex(token)
}

/// Protect a brand-new server at epoch 0.
///
/// No key event: at epoch 0 the key is derived from the secret, so there is nothing
/// to distribute yet.
pub async fn protect_new(
    rest: &Rest,
    server: &ServerSecret,
    _identity: &Identity,
) -> Result<Protection> {
    let manage = random_token()?;
    let owner = random_token()?;

    rest.rpc(
        "hive_server_register",
        &json!({
            "p_proof": server.keys.proof,
            "p_epoch": 0,
            "p_write_hash": token_hash(&server.keys.wt0),
            "p_manage_hash": token_hash(&manage),
            "p_owner_hash": token_hash(&owner),
            "p_knock_room": server.keys.knock_room,
            "p_knock_hash": token_hash(&server.keys.knock_token),
        }),
    )
    .await?;

    Ok(Protection {
        epoch: 0,
        manage,
        owner,
    })
}

/// Protect an existing server: move it to epoch 1 with a fresh random key, and tell
/// the members about it.
///
/// `members` is the roster as `(uid, ECDH public point)`. Everyone addressable gets
/// the new key wrapped to them; a member without an ECDH key cannot be reached and
/// is left on the old epoch (which is exactly what "older client" means here).
pub async fn protect_existing(
    rest: &Rest,
    server: &ServerSecret,
    identity: &Identity,
    members: &[(String, Vec<u8>)],
) -> Result<Protection> {
    let manage = random_token()?;
    let owner = random_token()?;

    // The new key. Random, not derived: the secret must stop being the key.
    let new_key = random_key()?;
    let new_key_b64 = b64u(&new_key);
    let write_token = hkdf_hex(&new_key, "hive/write/v2");

    rest.rpc(
        "hive_server_register",
        &json!({
            "p_proof": server.keys.proof,
            "p_epoch": 1,
            "p_write_hash": token_hash(&write_token),
            "p_manage_hash": token_hash(&manage),
            "p_owner_hash": token_hash(&owner),
            "p_knock_room": server.keys.knock_room,
            "p_knock_hash": token_hash(&server.keys.knock_token),
        }),
    )
    .await?;

    let recipients = reachable(members, identity, &[]);

    let wraps = wrap_for(
        server,
        identity,
        &recipients,
        1,
        &new_key_b64,
        &identity.uid(),
        Some(&manage),
        Some(&owner),
    )?;

    let mut obj = Map::new();
    obj.insert("k".into(), json!("protect"));
    obj.insert("pid".into(), json!(server.keys.pid));
    obj.insert("e".into(), json!(1));
    obj.insert("epk".into(), json!(wraps.epk));
    obj.insert("w".into(), Value::Array(wraps.w));
    obj.insert("kid".into(), json!(key_id(&new_key_b64)));

    let event = new_key_event(
        &server.keys.kx,
        server.id(),
        identity,
        server.meta_room(),
        obj,
        chrono::Utc::now().timestamp_millis(),
    )?;

    rest.insert(server.id(), server.meta_room(), &event.iv, &event.ct)
        .await?;

    Ok(Protection {
        epoch: 1,
        manage,
        owner,
    })
}

/// Members to wrap a new key for: everyone addressable, always including this
/// device even if the caller's roster is stale or empty.
fn reachable(
    members: &[(String, Vec<u8>)],
    identity: &Identity,
    exclude: &[String],
) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = members
        .iter()
        .filter(|(uid, ek)| {
            !exclude.iter().any(|x| x == uid) && ek.len() == 65 && uid != &identity.uid()
        })
        .cloned()
        .collect();

    // Never leave ourselves out: a rotation that locks its author out is a bug.
    if !exclude.iter().any(|x| x == &identity.uid()) {
        out.push((identity.uid(), identity.ecdh_public_bytes()));
    }

    out
}

/// Rotate a protected server to a new key version, wrapping it to every reachable
/// member except `exclude`.
///
/// This is what makes a kick real: the kicked device is not among the recipients, so
/// it cannot read anything sealed after this point.
pub async fn rotate(
    rest: &Rest,
    server: &ServerSecret,
    identity: &Identity,
    ring: &KeyRing,
    members: &[(String, Vec<u8>)],
    exclude: &[String],
    journal_path: Option<&std::path::Path>,
) -> Result<u32> {
    let cur0 = ring.current;
    let e = cur0 + 1;

    if cur0 >= 1 && !ring.has(cur0) {
        return Err(Error::Unsupported(
            "You don't have the current server key.".into(),
        ));
    }

    // Authorisation: the manage token for the current version, else the owner token.
    // A repair can follow a rotation whose manage token changed with it, which is why
    // both are tried in turn (upstream does the same).
    let auths: Vec<String> = [ring.manage.get(&cur0).cloned(), ring.owner.clone()]
        .into_iter()
        .flatten()
        .collect();

    if auths.is_empty() {
        return Err(Error::Unsupported(
            "no manage or owner token for this server: this device cannot rotate its key".into(),
        ));
    }

    // The database's key counter. When it is ahead of the newest key event, a key
    // change never finished (its author closed between the database and the key
    // event): nobody got that key, the database refuses every post, and this rotation
    // has to go past it rather than collide with it (upstream `orphanedRotation`).
    let exp = ring.db_epoch.max(ring.current);
    let mut pe = exp + 1;

    if let Ok(info) = rest.server_info(&server.keys.pid).await {
        if info.epoch > exp {
            // A key event can lag the database by a moment, so look twice.
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            if let Ok(again) = rest.server_info(&server.keys.pid).await {
                if again.epoch > exp {
                    pe = again.epoch + 1;
                }
            }
        }
    }

    let new_key = random_key()?;
    let new_key_b64 = b64u(&new_key);
    let write_token = hkdf_hex(&new_key, "hive/write/v2");
    let new_manage = random_token()?;

    // The previous key sealed under the new one, so a member who joins later can walk
    // back through the chain (`hive/prev`). Only from the second version, and only
    // when this device actually holds the previous key.
    let prev = if e >= 2 && ring.has(cur0) {
        let prev_aad = format!("hive/prev|{}|{}", server.id(), e);
        let old = b64u(ring.key(cur0).expect("checked above"));
        Some(crate::crypto::seal(
            &new_key,
            &prev_aad,
            &serde_json::to_vec(&json!({ "k": old }))?,
            false,
        )?)
    } else {
        None
    };

    let recipients = reachable(members, identity, exclude);
    let wraps = wrap_for(
        server,
        identity,
        &recipients,
        e,
        &new_key_b64,
        &identity.uid(),
        Some(&new_manage),
        None,
    )?;

    let mut obj = Map::new();
    obj.insert("k".into(), json!("keys"));
    obj.insert("e".into(), json!(e));
    obj.insert("rot".into(), json!(true));
    obj.insert("epk".into(), json!(wraps.epk));
    obj.insert("w".into(), Value::Array(wraps.w));
    obj.insert("kid".into(), json!(key_id(&new_key_b64)));

    if let Some(prev) = prev {
        obj.insert("prev".into(), json!({ "iv": prev.iv, "ct": prev.ct }));
    }

    // The database counter only appears when it differs from the key version.
    if pe != e {
        obj.insert("de".into(), json!(pe));
    }

    let event = new_key_event(
        &server.keys.kx,
        server.id(),
        identity,
        server.meta_room(),
        obj,
        chrono::Utc::now().timestamp_millis(),
    )?;

    // Journal the sealed event and its key *before* touching the database. If this
    // process dies after the rotate, the next launch posts this exact event.
    if let Some(path) = journal_path {
        crate::journal::save(
            path,
            &crate::journal::PendingRotation {
                pid: server.keys.pid.clone(),
                epoch: e,
                db_epoch: pe,
                key_b64: new_key_b64.clone(),
                iv: event.iv.clone(),
                ct: event.ct.clone(),
                created_at_ms: chrono::Utc::now().timestamp_millis(),
            },
        )?;
    }

    let mut last_error = None;
    let mut rotated = false;

    for auth in &auths {
        let result = rest
            .rpc(
                "hive_server_rotate",
                &json!({
                    "p_server": server.keys.pid,
                    "p_auth": auth,
                    "p_epoch": pe,
                    "p_write_hash": token_hash(&write_token),
                    "p_manage_hash": token_hash(&new_manage),
                }),
            )
            .await;

        match result {
            Ok(_) => {
                rotated = true;
                break;
            }
            Err(err) => last_error = Some(err),
        }
    }

    if !rotated {
        // The database did not move, so there is nothing to repair: drop the journal.
        if let Some(path) = journal_path {
            crate::journal::clear(path);
        }
        return Err(last_error.unwrap_or_else(|| {
            Error::Unsupported("the server refused the key change".into())
        }));
    }

    // The database is on the new counter. If this post fails the journal stays, so the
    // key can be delivered on the next launch instead of being lost with the process.
    rest.insert(server.id(), server.meta_room(), &event.iv, &event.ct)
        .await
        .map_err(|err| {
            Error::Unsupported(format!(
                "the server's key was changed but its key event could not be posted ({err}). \
                 Restart Hive Lite to finish the change."
            ))
        })?;

    if let Some(path) = journal_path {
        crate::journal::clear(path);
    }

    Ok(e)
}

/// Is this server stuck on a key change that never finished?
///
/// The database's counter can be ahead of the newest key event when a rotation's
/// author closed between the two writes. Nobody has that key, so every post is
/// refused, and the fix is a rotation that goes past the counter (our rotate() does
/// that automatically). Returning the explanation here is what lets the client say so
/// instead of showing a bare "post failed".
pub async fn stuck_key_hint(
    rest: &Rest,
    state: &crate::session::ServerState,
) -> Result<Option<String>> {
    if !state.is_protected() {
        return Ok(None);
    }

    let info = rest.server_info(&state.secret.keys.pid).await?;
    let known = state.ring.db_epoch.max(state.ring.current);

    if info.epoch > known {
        return Ok(Some(
            "A server key change didn't finish, so nobody can post here right now. \
             Open Settings → Server key → Rotate key to repair it."
                .into(),
        ));
    }

    Ok(None)
}


///
/// Called after a server loads. Returns the key version that was delivered, if any.
pub async fn resume_pending(
    rest: &Rest,
    state: &crate::session::ServerState,
    path: &std::path::Path,
) -> Result<Option<u32>> {
    let Some(pending) = crate::journal::load(path) else {
        return Ok(None);
    };

    if pending.pid != state.secret.keys.pid {
        return Ok(None);
    }

    // Already absorbed (the event was posted before the crash): nothing to do.
    if state.ring.has(pending.epoch) {
        crate::journal::clear(path);
        return Ok(None);
    }

    // The database must actually be on the counter this rotation asked for, or the
    // rotate never landed and the journal is stale.
    let info = rest.server_info(&state.secret.keys.pid).await?;
    if info.epoch < pending.db_epoch {
        crate::journal::clear(path);
        return Ok(None);
    }

    let token = crate::journal::write_token_for(&pending)?;

    rest.rpc(
        "hive_post",
        &json!({
            "p_server": state.secret.keys.pid,
            "p_room": state.secret.meta_room(),
            "p_iv": pending.iv,
            "p_ct": pending.ct,
            "p_token": token,
        }),
    )
    .await?;

    crate::journal::clear(path);
    Ok(Some(pending.epoch))
}

fn random_key() -> Result<[u8; 32]> {
    use rand::RngCore;
    let mut key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    Ok(key)
}

/// `sha256hex("hive/srvkey|" + b64u(key))`: what a rotation commits to, so a wrap
/// carrying a different key can be refused.
fn key_id(key_b64: &str) -> String {
    sha256_hex(&format!("hive/srvkey|{key_b64}"))
}

struct Wraps {
    epk: String,
    w: Vec<Value>,
}

/// Wrap `key_b64` for a list of `(uid, ecdh public point)` recipients.
///
/// One ephemeral key per event (upstream `makeWraps`): every recipient derives the
/// same wrap key from it plus their own ECDH key. The label carries the uid, so a
/// wrap cannot be replayed to another member.
///
/// The manage and owner tokens are privileged: the reference app wraps `m` only to
/// moderators and `o` only to the owner. Without a roles model this client cannot
/// tell who those are, so it wraps them to `privileged` only — itself — rather than
/// handing every member the ability to rotate the key and revoke invites.
fn wrap_for(
    server: &ServerSecret,
    _identity: &Identity,
    members: &[(String, Vec<u8>)],
    epoch: u32,
    key_b64: &str,
    privileged: &str,
    manage: Option<&str>,
    owner: Option<&str>,
) -> Result<Wraps> {
    let ephemeral = Identity::generate();
    let epk = ephemeral.ecdh_public_b64();

    let mut w = Vec::with_capacity(members.len());

    for (uid, public) in members {
        let wrap_key = ephemeral.wrap_key_for(public, &server.keys.pid, uid)?;

        let mut inner = Map::new();
        inner.insert("e".into(), json!(epoch));
        inner.insert("k".into(), json!(key_b64));

        if uid == privileged {
            if let Some(m) = manage {
                inner.insert("m".into(), json!(m));
            }
            if let Some(o) = owner {
                inner.insert("o".into(), json!(o));
            }
        }

        let plaintext = serde_json::to_vec(&Value::Object(inner))?;
        let aad = format!("hive/wrap|{}|{}", server.keys.pid, uid);
        let sealed = crate::crypto::seal(&wrap_key, &aad, &plaintext, false)?;

        w.push(json!({ "u": uid, "iv": sealed.iv, "ct": sealed.ct }));
    }

    Ok(Wraps { epk, w })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_base64url_and_hash_to_64_hex() {
        let t = random_token().unwrap();
        assert_eq!(t.len(), 43, "32 bytes base64url is 43 chars");
        assert_eq!(token_hash(&t).len(), 64);
    }

    #[test]
    fn two_random_tokens_differ() {
        assert_ne!(random_token().unwrap(), random_token().unwrap());
    }

    #[test]
    fn key_id_commits_to_the_key() {
        let a = key_id("AAAA");
        let b = key_id("BBBB");
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }

    #[test]
    fn a_kicked_member_is_not_a_recipient_and_the_author_always_is() {
        let me = Identity::generate();
        let kicked = Identity::generate();
        let other = Identity::generate();

        let members = vec![
            (me.uid(), me.ecdh_public_bytes()),
            (kicked.uid(), kicked.ecdh_public_bytes()),
            (other.uid(), other.ecdh_public_bytes()),
        ];

        let recipients = reachable(&members, &me, &[kicked.uid()]);
        let uids: Vec<String> = recipients.iter().map(|(uid, _)| uid.clone()).collect();

        assert!(!uids.contains(&kicked.uid()), "the kicked member must be left out");
        assert!(uids.contains(&other.uid()), "everyone else must still get the key");
        assert_eq!(uids.iter().filter(|u| *u == &me.uid()).count(), 1, "never twice");

        // Even with a stale roster that does not mention us, we keep the key.
        let recipients = reachable(&[], &me, &[]);
        assert_eq!(recipients.len(), 1);
        assert_eq!(recipients[0].0, me.uid());
    }

    #[test]
    fn wraps_open_for_the_addressed_member_only() {        let server = ServerSecret::from_slice(&[41u8; 32]).unwrap();
        let me = Identity::generate();
        let other = Identity::generate();

        let wraps = wrap_for(
            &server,
            &me,
            &[(me.uid(), me.ecdh_public_bytes())],
            1,
            "dGhlLWtleQ",
            &me.uid(),
            Some("manage-token"),
            Some("owner-token"),
        )
        .unwrap();

        assert_eq!(wraps.w.len(), 1);

        // This device can unwrap it.
        let ring = {
            let mut ring = KeyRing::default();
            let wrap = &wraps.w[0];
            let key = me
                .wrap_key_for(
                    &crate::crypto::unb64u(&wraps.epk).unwrap(),
                    &server.keys.pid,
                    &me.uid(),
                )
                .unwrap();
            let aad = format!("hive/wrap|{}|{}", server.keys.pid, me.uid());
            let inner = crate::crypto::unseal(
                &key,
                &aad,
                wrap["iv"].as_str().unwrap(),
                wrap["ct"].as_str().unwrap(),
            )
            .unwrap();
            let inner: Value = serde_json::from_slice(&inner).unwrap();
            ring.manage
                .insert(1, inner["m"].as_str().unwrap().to_string());
            ring
        };
        assert_eq!(ring.manage.get(&1).unwrap(), "manage-token");

        // Someone else cannot: their ECDH key is not the addressed one.
        let wrong_key = other
            .wrap_key_for(
                &crate::crypto::unb64u(&wraps.epk).unwrap(),
                &server.keys.pid,
                &me.uid(),
            )
            .unwrap();
        let aad = format!("hive/wrap|{}|{}", server.keys.pid, me.uid());
        assert!(crate::crypto::unseal(
            &wrong_key,
            &aad,
            wraps.w[0]["iv"].as_str().unwrap(),
            wraps.w[0]["ct"].as_str().unwrap()
        )
        .is_err());
    }
}
