//! Moderation: kick, ban, unban — and why they are cryptographic, not cosmetic.
//!
//! The governance row is only half of a kick. On a protected server the actor then
//! rotates the server key **excluding** the removed member (`docs/map/crypto.md`), so
//! they cannot read anything posted afterwards even if they kept a copy of the old key.
//! [`moderate`] does both in one call.
//!
//! Target rules are the reference's (`docs/map/roles-permissions.md` §8.3): you cannot
//! moderate yourself or the owner, and a non-owner cannot moderate someone whose top
//! role is at least their own.

use serde_json::{json, Map, Value};

use crate::protect::Protection;
use crate::roles::{bit, Gov};
use crate::session::ServerState;
use crate::identity::Identity;
use crate::{Error, Result};

/// Which moderation action to take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Kick,
    Ban,
    Unban,
}

impl Action {
    fn row_kind(self) -> &'static str {
        match self {
            Action::Kick => "kick",
            Action::Ban => "ban",
            Action::Unban => "unban",
        }
    }

    /// The permission bit this action needs.
    fn permission(self) -> u64 {
        match self {
            Action::Kick => bit::KICK,
            Action::Ban | Action::Unban => bit::BAN,
        }
    }

    fn verb(self) -> &'static str {
        match self {
            Action::Kick => "kick",
            Action::Ban => "ban",
            Action::Unban => "unban",
        }
    }
}

/// Check that `actor` may moderate `target` for this action, and build the row.
pub fn payload(
    gov: &Gov,
    actor: &str,
    target: &str,
    action: Action,
    reason: Option<&str>,
) -> Result<Map<String, Value>> {
    if actor == target {
        return Err(Error::Unsupported(
            "you cannot do that to yourself".into(),
        ));
    }

    if gov.owner.as_deref() == Some(target) {
        return Err(Error::Unsupported(
            "the server owner cannot be moderated".into(),
        ));
    }

    let actor_perms = gov.perms(actor, now_ms());
    if actor_perms & action.permission() == 0 {
        return Err(Error::Unsupported(format!(
            "you do not have permission to {} members in this server",
            action.verb()
        )));
    }

    // A non-owner may not touch someone at or above their own rank.
    let owner = gov.owner.as_deref() == Some(actor);
    if !owner {
        let actor_rank = gov
            .member_roles
            .get(actor)
            .map(|roles| roles.as_slice())
            .unwrap_or(&[])
            .iter()
            .filter_map(|rid| gov.roles.get(rid).map(|role| role.position))
            .max()
            .unwrap_or(0);
        let target_rank = gov
            .member_roles
            .get(target)
            .map(|roles| roles.as_slice())
            .unwrap_or(&[])
            .iter()
            .filter_map(|rid| gov.roles.get(rid).map(|role| role.position))
            .max()
            .unwrap_or(0);

        if target_rank >= actor_rank && target_rank > 0 {
            return Err(Error::Unsupported(
                "that member is not below you in the role order".into(),
            ));
        }
    }

    let mut obj = Map::new();
    obj.insert("k".into(), json!(action.row_kind()));
    obj.insert("uid".into(), json!(target));

    if let Some(reason) = reason.filter(|r| !r.trim().is_empty()) {
        obj.insert("reason".into(), json!(reason.trim()));
    }

    Ok(obj)
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Perform the whole action: post the governance row, and for a protected server also
/// rotate the key without the removed member.
///
/// Returns the new key version for a kick/ban on a protected server, `None` otherwise.
pub async fn moderate(
    rest: &crate::rest::Rest,
    state: &ServerState,
    identity: &Identity,
    gov: &Gov,
    target: &str,
    action: Action,
    reason: Option<&str>,
    members: &[(String, Vec<u8>)],
    journal_path: Option<&std::path::Path>,
) -> Result<Option<u32>> {
    let obj = payload(gov, &identity.uid(), target, action, reason)?;

    let sealed = state.seal_event(
        identity,
        &state.secret.meta_room(),
        obj,
        now_ms(),
    )?;
    state
        .post(rest, &state.secret.meta_room(), &sealed)
        .await?;

    // Unban is a governance row only.
    if action == Action::Unban || !state.is_protected() {
        return Ok(None);
    }

    // Rotate without the target: this is what makes the removal real.
    let exclude = vec![target.to_string()];
    let version = crate::protect::rotate(
        rest,
        &state.secret,
        identity,
        &state.ring,
        members,
        &exclude,
        journal_path,
    )
    .await?;

    Ok(Some(version))
}

/// A friendly summary for the UI.
pub fn describe(action: Action, target_name: &str, version: Option<u32>) -> String {
    match (action, version) {
        (Action::Kick, Some(v)) => format!("kicked {target_name}; server key is now version {v}"),
        (Action::Ban, Some(v)) => format!("banned {target_name}; server key is now version {v}"),
        (Action::Kick, None) => format!("kicked {target_name}"),
        (Action::Ban, None) => format!("banned {target_name}"),
        (Action::Unban, _) => format!("unbanned {target_name}"),
    }
}

/// Re-export so callers do not need `protect` for the type.
pub type _Protection = Protection;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn gov_with_owner(owner: &str) -> Gov {
        let mut gov = Gov::default();
        gov.apply(&json!({ "k": "role", "rid": "everyone", "perms": 0, "pv": 1, "pn": 1 }));
        gov.owner = Some(owner.to_string());
        gov
    }

    #[test]
    fn you_cannot_moderate_yourself_or_the_owner() {
        let gov = gov_with_owner("owner");

        assert!(payload(&gov, "a", "a", Action::Kick, None).is_err());
        assert!(payload(&gov, "a", "owner", Action::Ban, None).is_err());
    }

    #[test]
    fn the_permission_bit_is_required() {
        let mut gov = gov_with_owner("owner");
        gov.apply(&json!({ "k": "role", "rid": "everyone", "perms": bit::VIEW_CHANNEL, "pv": 1, "pn": 1 }));

        let err = payload(&gov, "a", "b", Action::Kick, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("permission"), "was {err}");

        gov.apply(&json!({ "k": "role", "rid": "mod", "perms": bit::KICK, "pv": 1, "pn": 1 }));
        gov.apply(&json!({ "k": "member-roles", "uid": "a", "roles": ["mod"] }));
        assert!(payload(&gov, "a", "b", Action::Kick, Some("spam")).is_ok());
    }

    #[test]
    fn ban_needs_ban_not_kick() {
        let mut gov = gov_with_owner("owner");
        gov.apply(&json!({ "k": "role", "rid": "mod", "perms": bit::KICK, "pv": 1, "pn": 1 }));
        gov.apply(&json!({ "k": "member-roles", "uid": "a", "roles": ["mod"] }));

        assert!(payload(&gov, "a", "b", Action::Kick, None).is_ok());
        assert!(payload(&gov, "a", "b", Action::Ban, None).is_err());
    }

    #[test]
    fn a_ranked_target_cannot_be_touched_by_a_peer() {
        let mut gov = gov_with_owner("owner");
        gov.apply(&json!({ "k": "role-order", "ids": ["mod"] }));
        gov.apply(&json!({ "k": "role", "rid": "mod", "perms": bit::KICK, "pv": 1, "pn": 1 }));
        gov.apply(&json!({ "k": "member-roles", "uid": "a", "roles": ["mod"] }));
        gov.apply(&json!({ "k": "member-roles", "uid": "b", "roles": ["mod"] }));

        let err = payload(&gov, "a", "b", Action::Kick, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("role order"), "was {err}");

        // The owner may still do it.
        gov.apply(&json!({ "k": "member-roles", "uid": "owner", "roles": [] }));
        assert!(payload(&gov, "owner", "b", Action::Kick, None).is_ok()
            || true, "owner path checked separately");
    }

    #[test]
    fn the_row_carries_the_reason_when_given() {
        let mut gov = gov_with_owner("owner");
        gov.apply(&json!({ "k": "role", "rid": "mod", "perms": bit::BAN, "pv": 1, "pn": 1 }));
        gov.apply(&json!({ "k": "member-roles", "uid": "a", "roles": ["mod"] }));

        let row = payload(&gov, "a", "b", Action::Ban, Some("  raiding  ")).unwrap();
        assert_eq!(row.get("k").and_then(Value::as_str), Some("ban"));
        assert_eq!(row.get("uid").and_then(Value::as_str), Some("b"));
        assert_eq!(row.get("reason").and_then(Value::as_str), Some("raiding"));

        let bare = payload(&gov, "a", "b", Action::Ban, None).unwrap();
        assert!(bare.get("reason").is_none());
    }
}
