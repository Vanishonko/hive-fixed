//! Joining a protected server through an invite link.
//!
//! An invite link is `#i.<base64url secret>`. It is **not** the server secret: from
//! it a client derives a separate key that opens a small encrypted blob (the
//! server's name, owner and a lobby secret), and a lobby where it can ask to be let
//! in. Only a member who is already inside can answer, by wrapping the actual server
//! secret back to the newcomer's ECDH key.
//!
//! ```text
//! I = base64url-decoded token
//!   hkdfHex(I, "hive/invite/open/v1")  -> open token   (hive_invite_open)
//!   sha256hex(open)                    -> invite id    (also the AAD suffix)
//!   hkdfRaw(I, "hive/invite/key/v1")   -> AES key for the blob
//!   hkdfHex(I, "hive/invite/revoke/v1")-> revoke token
//!
//! blob {v:1, pid, g, n, o, ch?}   unsealed with aad "hive/invite/<id>"
//!
//! G = base64url-decoded g  (the lobby secret)
//!   hkdfHex(G, "hive/lobby/room/v1")   -> lobby room
//!   hkdfRaw(G, "hive/lobby/key/v1")    -> AES key for lobby rows
//!   hkdfHex(G, "hive/lobby/write/v1")  -> lobby write token (only to knock here)
//! ```
//!
//! The newcomer posts a signed `{k:"join", inv, ek, name}` row into the lobby using
//! the lobby token, then waits for `{k:"grant", u, epk, w}` and unwraps the server
//! secret from it. Nothing about the server is readable until that grant arrives.

use serde_json::{json, Map, Value};

use crate::crypto::{hkdf32, hkdf_hex, sha256_hex, unb64u, ServerSecret};
use crate::event::new_event_at;
use crate::identity::Identity;
use crate::rest::Rest;
use crate::{Error, Result};

/// Keys derived from the invite token.
pub struct InviteKeys {
    pub open: String,
    pub id: String,
    pub key: [u8; 32],
    pub revoke: String,
}

/// Keys derived from the lobby secret inside an invite.
#[derive(Debug, Clone)]
pub struct LobbyKeys {
    pub room: String,
    pub key: [u8; 32],
    pub token: String,
}

/// What an invite says about the server.
#[derive(Debug, Clone)]
pub struct OpenedInvite {
    /// The server's public id (`pid`), which is what `hive_post` takes.
    pub pid: String,
    pub name: String,
    pub owner: String,
    /// Channel to open after joining, when the invite names one.
    pub channel: Option<String>,
    /// The invite's own id: also the signature of the lobby row.
    pub invite_id: String,
    pub lobby: LobbyKeys,
    /// Kept so the join row can be signed and re-sent if a grant never comes.
    pub token: String,
}

/// Derive the invite keys from the raw token bytes.
pub fn invite_keys(raw: &[u8]) -> InviteKeys {
    let open = hkdf_hex(raw, "hive/invite/open/v1");
    InviteKeys {
        id: sha256_hex(&open),
        key: hkdf32(raw, "hive/invite/key/v1"),
        revoke: hkdf_hex(raw, "hive/invite/revoke/v1"),
        open,
    }
}

/// Derive the lobby keys from the lobby secret bytes.
pub fn lobby_keys(raw: &[u8]) -> LobbyKeys {
    LobbyKeys {
        room: hkdf_hex(raw, "hive/lobby/room/v1"),
        key: hkdf32(raw, "hive/lobby/key/v1"),
        token: hkdf_hex(raw, "hive/lobby/write/v1"),
    }
}

/// Extract the token from anything a person might paste: a full link, `#i.<token>`,
/// or the bare token.
pub fn token_from_link(input: &str) -> Result<String> {
    let trimmed = input.trim();
    let fragment = trimmed.rsplit('#').next().unwrap_or(trimmed).trim();

    let token = fragment.strip_prefix("i.").ok_or_else(|| {
        Error::Config(
            "that is not an invite link. A protected-server invite looks like \
             https://<host>/#i.<token>; a bare server secret opens an unprotected server."
                .into(),
        )
    })?;

    if token.is_empty() {
        return Err(Error::Config("the invite link has no token after `i.`".into()));
    }
    Ok(token.to_string())
}

/// Open an invite: fetch its blob and derive the lobby.
///
/// This consumes one use of the invite on the server side, so it is called once per
/// join attempt, not speculatively.
pub async fn open(rest: &Rest, link_or_token: &str) -> Result<OpenedInvite> {
    let token = token_from_link(link_or_token)?;
    let raw = unb64u(&token)?;
    let keys = invite_keys(&raw);

    let reply = rest
        .rpc("hive_invite_open", &json!({ "p_token": keys.open }))
        .await
        .map_err(|e| match e {
            Error::Backend { body, .. } if body.contains("setup") => Error::Unsupported(
                "this Hive has not run setup-servers.sql, so invites do not work there".into(),
            ),
            other => other,
        })?;

    let pid = reply
        .get("server")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("invite reply has no server id".into()))?
        .to_string();

    let iv = reply
        .get("iv")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("invite reply has no iv".into()))?;
    let ct = reply
        .get("ct")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("invite reply has no ct".into()))?;

    let aad = format!("hive/invite/{}", keys.id);
    let plain = crate::crypto::unseal(&keys.key, &aad, iv, ct)?;
    let blob: Value = serde_json::from_slice(&plain)
        .map_err(|e| Error::Crypto(format!("invite blob is not JSON: {e}")))?;

    if blob.get("pid").and_then(Value::as_str) != Some(pid.as_str()) {
        return Err(Error::Crypto(
            "the invite blob names a different server than the database did".into(),
        ));
    }

    let lobby_secret = blob
        .get("g")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("invite blob has no lobby secret".into()))?;

    Ok(OpenedInvite {
        pid,
        name: blob
            .get("n")
            .and_then(Value::as_str)
            .unwrap_or("Server")
            .to_string(),
        owner: blob
            .get("o")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        channel: blob.get("ch").and_then(Value::as_str).map(str::to_string),
        invite_id: keys.id.clone(),
        lobby: lobby_keys(&unb64u(lobby_secret)?),
        token,
    })
}

/// Post the join request into the lobby.
///
/// The row is signed like any event but sealed with the lobby key, and posted with
/// the lobby token — which is only allowed into that one room while the invite is
/// valid.
pub async fn request_join(
    rest: &Rest,
    identity: &Identity,
    invite: &OpenedInvite,
    display_name: &str,
) -> Result<()> {
    let mut obj = Map::new();
    obj.insert("k".into(), json!("join"));
    obj.insert("inv".into(), json!(invite.invite_id));
    // The ECDH public key is how a member wraps the server secret back to us.
    obj.insert("ek".into(), json!(identity.ecdh_public_b64()));
    obj.insert("name".into(), json!(display_name));

    let sealed = new_event_at(
        &invite.pid,
        &invite.lobby.key,
        0,
        identity,
        &invite.lobby.room,
        obj,
        chrono::Utc::now().timestamp_millis(),
        false,
    )?;

    rest.post_protected(
        &invite.pid,
        &invite.lobby.room,
        &sealed.iv,
        &sealed.ct,
        &invite.lobby.token,
    )
    .await?;

    Ok(())
}

/// Look through the lobby's rows for a grant addressed to us and unwrap the secret.
///
/// Returns `Ok(None)` when there is no grant yet: joining is asynchronous, and a
/// member has to be online to let you in.
pub async fn find_grant(
    rest: &Rest,
    identity: &Identity,
    invite: &OpenedInvite,
) -> Result<Option<ServerSecret>> {
    let rows = rest.oldest(&invite.lobby.room, 200).await?;
    find_grant_in(identity, invite, &rows)
}

/// The pure half of [`find_grant`], so it can be tested without a server.
pub fn find_grant_in(
    identity: &Identity,
    invite: &OpenedInvite,
    rows: &[crate::model::Row],
) -> Result<Option<ServerSecret>> {
    let uid = identity.uid();

    for row in rows {
        if row.room != invite.lobby.room {
            continue;
        }
        let plain = match crate::crypto::unseal(&invite.lobby.key, &row.room, &row.iv, &row.ct) {
            Ok(p) => p,
            Err(_) => continue, // not ours, or not a lobby row we can read
        };
        let event: Value = match serde_json::from_slice(&plain) {
            Ok(v) => v,
            Err(_) => continue,
        };

        if event.get("k").and_then(Value::as_str) != Some("grant") {
            continue;
        }
        if event.get("u").and_then(Value::as_str) != Some(uid.as_str()) {
            continue;
        }

        let Some(epk) = event.get("epk").and_then(Value::as_str) else {
            continue;
        };
        let Some(wraps) = event.get("w").and_then(Value::as_array) else {
            continue;
        };

        for wrap in wraps {
            if wrap.get("u").and_then(Value::as_str) != Some(uid.as_str()) {
                continue;
            }
            let Some(iv) = wrap.get("iv").and_then(Value::as_str) else {
                continue;
            };
            let Some(ct) = wrap.get("ct").and_then(Value::as_str) else {
                continue;
            };

            if let Ok(secret) = unwrap_grant(identity, &invite.pid, epk, iv, ct) {
                return Ok(Some(secret));
            }
        }
    }

    Ok(None)
}

/// Unwrap `{s: <server secret>}` from a grant entry.
fn unwrap_grant(
    identity: &Identity,
    pid: &str,
    epk: &str,
    iv: &str,
    ct: &str,
) -> Result<ServerSecret> {
    let uid = identity.uid();
    let wrap_key = identity.wrap_key_for(&unb64u(epk)?, pid, &uid)?;
    let aad = format!("hive/wrap|{pid}|{uid}");
    let plain = crate::crypto::unseal(&wrap_key, &aad, iv, ct)?;
    let inner: Value = serde_json::from_slice(&plain)
        .map_err(|e| Error::Crypto(format!("grant is not JSON: {e}")))?;

    let secret_b64 = inner
        .get("s")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Crypto("grant carries no server secret".into()))?;

    // Only the real server's secret counts: a grant from someone who did not have
    // the server would derive a different id.
    let secret = ServerSecret::from_fragment(secret_b64)?;
    if secret.keys.pid != pid {
        return Err(Error::Crypto(
            "the granted secret belongs to a different server".into(),
        ));
    }

    Ok(secret)
}

/// A convenience wrapper: open, ask, and wait for the grant.
pub async fn join(
    rest: &Rest,
    identity: &Identity,
    link_or_token: &str,
    display_name: &str,
    attempts: u32,
    delay: std::time::Duration,
) -> Result<ServerSecret> {
    let invite = open(rest, link_or_token).await?;
    request_join(rest, identity, &invite, display_name).await?;

    for _ in 0..attempts {
        if let Some(secret) = find_grant(rest, identity, &invite).await? {
            return Ok(secret);
        }
        tokio::time::sleep(delay).await;
    }

    Err(Error::Unsupported(format!(
        "asked to join {}, but no member answered yet. Someone in the server has to have Hive \
         open to let you in; the request stays valid while the invite does.",
        invite.name
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_keys_are_deterministic_and_separated() {
        let raw = [7u8; 32];
        let a = invite_keys(&raw);
        let b = invite_keys(&raw);
        let other = invite_keys(&[8u8; 32]);

        assert_eq!(a.id, b.id);
        assert_ne!(a.id, other.id, "different invites must not collide");
        assert_eq!(a.open.len(), 64);
        assert_eq!(a.id.len(), 64);
        assert_eq!(a.revoke.len(), 64);
        assert_ne!(a.open, a.revoke, "open and revoke must be different tokens");
    }

    #[test]
    fn lobby_keys_are_separated_from_invite_keys() {
        let raw = [9u8; 32];
        let lobby = lobby_keys(&raw);
        let invite = invite_keys(&raw);

        assert_eq!(lobby.room.len(), 64);
        assert_eq!(lobby.token.len(), 64);
        assert_ne!(lobby.room, invite.open);
    }

    #[test]
    fn token_from_link_accepts_links_and_tokens() {
        let token = "S1nuq1QcNRUPw2udtEPpc6lrvLkdHuGWKkQDohUF2M0";
        for input in [
            format!("https://hive.kiripad.dev/#i.{token}"),
            format!("#i.{token}"),
            format!("i.{token}"),
        ] {
            assert_eq!(token_from_link(&input).unwrap(), token, "input {input}");
        }
    }

    #[test]
    fn token_from_link_refuses_a_bare_secret() {
        let err = token_from_link("https://x/#S1nuq1QcNRUP").unwrap_err().to_string();
        assert!(err.contains("not an invite link"), "message was {err}");
    }
}
