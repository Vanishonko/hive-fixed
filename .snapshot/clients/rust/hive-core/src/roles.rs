//! Governance: the permission bitfield, roles, `@everyone` and channel overrides.
//!
//! This exists for one reason above all: a channel key may only be handed to someone
//! who is allowed to *see* the channel. Without this model the client can either grant
//! to everybody (a privacy leak) or refuse to grant at all (a locked channel), which is
//! exactly the situation before this module existed.
//!
//! The algorithm is ported from `docs/map/roles-permissions.md` §6.3, which is the
//! reference's `chanPerms` verbatim. Order matters and is preserved:
//!
//! 1. announcement channels strip Send from non-managers;
//! 2. the `@everyone` channel override applies;
//! 3. every role the member has contributes allow/deny unions, deny applied first;
//! 4. the member's own override applies last and is fully authoritative;
//! 5. a minimum role may clear View;
//! 6. if View is off, every permission in that channel is zero.
//!
//! The owner and Administrators short-circuit to all permissions, before any of that.

use std::collections::BTreeMap;

use serde_json::Value;

/// The 21 permission bits (`P_ALL = (1 << 21) - 1`).
pub mod bit {
    pub const ADMIN: u64 = 1 << 0;
    pub const MANAGE_SERVER: u64 = 1 << 1;
    pub const MANAGE_ROLES: u64 = 1 << 2;
    pub const MANAGE_CHANNELS: u64 = 1 << 3;
    pub const KICK: u64 = 1 << 4;
    pub const BAN: u64 = 1 << 5;
    pub const MANAGE_MESSAGES: u64 = 1 << 6;
    pub const MENTION_EVERYONE: u64 = 1 << 7;
    pub const CREATE_INVITE: u64 = 1 << 8;
    pub const VIEW_AUDIT_LOG: u64 = 1 << 9;
    pub const MANAGE_NICKNAMES: u64 = 1 << 10;
    pub const MANAGE_THREADS: u64 = 1 << 11;
    pub const SEND: u64 = 1 << 12;
    pub const REACT: u64 = 1 << 13;
    pub const ATTACH: u64 = 1 << 14;
    pub const TIMEOUT: u64 = 1 << 15;
    pub const VIEW_CHANNEL: u64 = 1 << 16;
    pub const LONG_MESSAGES: u64 = 1 << 17;
    pub const MANAGE_EMOJI: u64 = 1 << 18;
    pub const MANAGE_PLUGINS: u64 = 1 << 19;
    pub const CHANGE_NICKNAME: u64 = 1 << 20;
}

/// Every defined bit.
pub const P_ALL: u64 = (1 << 21) - 1;

/// What a member can do by default (the `@everyone` default set).
pub const P_DEFAULT: u64 = bit::SEND
    | bit::REACT
    | bit::ATTACH
    | bit::CREATE_INVITE
    | bit::VIEW_CHANNEL
    | bit::CHANGE_NICKNAME;

/// One role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub id: String,
    pub name: String,
    pub color: Option<String>,
    pub perms: u64,
    /// Position in the role order, higher wins.
    pub position: i32,
}

/// A channel's overrides: `(allow, deny)` pairs, exactly as the wire carries them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChannelOverrides {
    pub everyone: Option<(u64, u64)>,
    pub roles: BTreeMap<String, (u64, u64)>,
    pub members: BTreeMap<String, (u64, u64)>,
    pub min_role: Option<String>,
    pub announcement: bool,
}

/// The server's authority state, rebuilt from the settings log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gov {
    pub owner: Option<String>,
    pub roles: BTreeMap<String, Role>,
    /// Role ids, top first.
    pub order: Vec<String>,
    pub member_roles: BTreeMap<String, Vec<String>>,
    pub channels: BTreeMap<String, ChannelOverrides>,
    /// Timed-out members: uid -> (until ms).
    pub timeouts: BTreeMap<String, i64>,
}

impl Gov {
    /// Apply one settings-log event. Unknown events are ignored on purpose: governance
    /// is a growing set of row kinds and a client must not fail on one it has not met.
    pub fn apply(&mut self, event: &Value) {
        let kind = event.get("k").and_then(Value::as_str).unwrap_or("");

        match kind {
            "role" => {
                let Some(rid) = event.get("rid").and_then(Value::as_str) else {
                    return;
                };

                let existing = self.roles.get(rid).cloned();

                // `pv`/`pn` mean the sender knew about View/Change-nickname; older
                // senders omit them and those bits must be preserved, not cleared.
                let perms_value = event
                    .get("perms")
                    .and_then(Value::as_u64)
                    .unwrap_or_else(|| existing.as_ref().map(|r| r.perms).unwrap_or(0));
                let kept_view = existing
                    .as_ref()
                    .map(|r| r.perms & bit::VIEW_CHANNEL)
                    .unwrap_or(0);
                let kept_nick = existing
                    .as_ref()
                    .map(|r| r.perms & bit::CHANGE_NICKNAME)
                    .unwrap_or(0);

                let mut perms = perms_value & P_ALL;
                if event.get("pv").and_then(Value::as_u64).unwrap_or(0) == 0 {
                    perms = (perms & !bit::VIEW_CHANNEL) | kept_view;
                }
                if event.get("pn").and_then(Value::as_u64).unwrap_or(0) == 0 {
                    perms = (perms & !bit::CHANGE_NICKNAME) | kept_nick;
                }

                let position = self
                    .order
                    .iter()
                    .position(|id| id == rid)
                    .map(|index| (self.order.len() - index) as i32)
                    .unwrap_or(0);

                self.roles.insert(
                    rid.to_string(),
                    Role {
                        id: rid.to_string(),
                        name: event
                            .get("name")
                            .and_then(Value::as_str)
                            .map(|n| n.to_string())
                            .or_else(|| existing.as_ref().map(|r| r.name.clone()))
                            .unwrap_or_else(|| rid.to_string()),
                        color: event
                            .get("color")
                            .and_then(Value::as_str)
                            .map(|c| c.to_string())
                            .or_else(|| existing.and_then(|r| r.color)),
                        perms,
                        position,
                    },
                );
            }
            "role-delete" => {
                if let Some(rid) = event.get("rid").and_then(Value::as_str) {
                    self.roles.remove(rid);
                    self.order.retain(|id| id != rid);
                }
            }
            "role-order" => {
                if let Some(ids) = event.get("ids").and_then(Value::as_array) {
                    self.order = ids
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect();
                    self.reposition();
                }
            }
            "member-roles" => {
                let Some(uid) = event.get("uid").and_then(Value::as_str) else {
                    return;
                };
                let roles: Vec<String> = event
                    .get("roles")
                    .and_then(Value::as_array)
                    .map(|list| {
                        list.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                self.member_roles.insert(uid.to_string(), roles);
            }
            "channel-perms" => {
                let Some(id) = event.get("id").and_then(Value::as_str) else {
                    return;
                };
                let channel = self.channels.entry(id.to_string()).or_default();

                if let Some(list) = event.get("ow").and_then(Value::as_array) {
                    for entry in list {
                        let Some(target) = entry.get("t").and_then(Value::as_str) else {
                            continue;
                        };
                        let allow = entry.get("a").and_then(Value::as_u64).unwrap_or(0) & P_ALL;
                        let deny = entry.get("d").and_then(Value::as_u64).unwrap_or(0) & P_ALL;
                        let key = entry
                            .get("u")
                            .and_then(Value::as_str)
                            .unwrap_or(target);

                        match target {
                            "everyone" => channel.everyone = Some((allow, deny)),
                            "role" => {
                                channel.roles.insert(key.to_string(), (allow, deny));
                            }
                            "member" => {
                                channel.members.insert(key.to_string(), (allow, deny));
                            }
                            _ => {}
                        }
                    }
                }
            }
            "channel-settings" => {
                let Some(id) = event.get("id").and_then(Value::as_str) else {
                    return;
                };
                let channel = self.channels.entry(id.to_string()).or_default();

                if let Some(min) = event.get("minRole") {
                    channel.min_role = min.as_str().map(|s| s.to_string());
                }
                if let Some(ann) = event.get("ann").and_then(Value::as_bool) {
                    channel.announcement = ann;
                }
            }
            "timeout" => {
                if let (Some(uid), Some(until)) = (
                    event.get("uid").and_then(Value::as_str),
                    event.get("until").and_then(Value::as_i64),
                ) {
                    self.timeouts.insert(uid.to_string(), until);
                }
            }
            _ => {}
        }
    }

    fn reposition(&mut self) {
        let order = self.order.clone();

        for (index, rid) in order.iter().enumerate() {
            if let Some(role) = self.roles.get_mut(rid) {
                role.position = (order.len() - index) as i32;
            }
        }
    }

    /// The `@everyone` role's permissions, falling back to the documented default.
    pub fn everyone_perms(&self) -> u64 {
        self.roles
            .get("everyone")
            .map(|role| role.perms)
            .unwrap_or(P_DEFAULT)
    }

    /// Server-wide permissions for a member at `now`.
    pub fn perms(&self, uid: &str, now_ms: i64) -> u64 {
        if self.owner.as_deref() == Some(uid) {
            return P_ALL;
        }

        let mut perms = self.everyone_perms();

        for rid in self.member_roles.get(uid).map(|roles| roles.as_slice()).unwrap_or(&[]) {
            if let Some(role) = self.roles.get(rid) {
                perms |= role.perms;
            }
        }

        if perms & bit::ADMIN != 0 {
            return P_ALL;
        }

        // A timed-out member keeps only View.
        if let Some(until) = self.timeouts.get(uid) {
            if now_ms < *until {
                return perms & bit::VIEW_CHANNEL;
            }
        }

        perms & P_ALL
    }

    /// Position of a member's highest role, for the minimum-role rule.
    fn top_position(&self, uid: &str) -> i32 {
        self.member_roles
            .get(uid)
            .map(|roles| {
                roles
                    .iter()
                    .filter_map(|rid| self.roles.get(rid).map(|role| role.position))
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0)
    }

    /// Permissions of a member in one channel (`chanPerms`).
    pub fn perms_in(&self, uid: &str, channel_id: Option<&str>, now_ms: i64) -> u64 {
        let mut perms = self.perms(uid, now_ms);

        let (Some(channel_id), false) = (channel_id, perms == P_ALL) else {
            return perms;
        };

        let Some(channel) = self.channels.get(channel_id) else {
            // Unknown channel: server-wide permissions stand.
            return perms;
        };

        if channel.announcement && perms & (bit::MANAGE_SERVER | bit::MANAGE_CHANNELS) == 0 {
            perms &= !bit::SEND;
        }

        if let Some((allow, deny)) = channel.everyone {
            perms = (perms & !deny) | allow;
        }

        let mut role_allow = 0u64;
        let mut role_deny = 0u64;

        for rid in self.member_roles.get(uid).map(|roles| roles.as_slice()).unwrap_or(&[]) {
            if let Some((allow, deny)) = channel.roles.get(rid) {
                role_allow |= allow;
                role_deny |= deny;
            }
        }

        perms = (perms & !role_deny) | role_allow;

        if let Some((allow, deny)) = channel.members.get(uid) {
            perms = (perms & !deny) | allow;
        }

        if let Some(min_role) = &channel.min_role {
            let required = self
                .roles
                .get(min_role)
                .map(|role| role.position)
                .unwrap_or(i32::MAX);
            if self.top_position(uid) < required {
                perms &= !bit::VIEW_CHANNEL;
            }
        }

        // Cannot see it: nothing else in it either.
        if perms & bit::VIEW_CHANNEL != 0 {
            perms & P_ALL
        } else {
            0
        }
    }

    /// Can this member see (and therefore receive the key for) this channel?
    pub fn can_see(&self, uid: &str, channel_id: &str, now_ms: i64) -> bool {
        self.perms_in(uid, Some(channel_id), now_ms) & bit::VIEW_CHANNEL != 0
    }

    /// Is this channel restricted relative to "everyone in the server"?
    ///
    /// A channel nobody is denied is safe to grant to the whole roster; anything with
    /// an override, a minimum role or announcement mode needs the full check.
    pub fn is_restricted(&self, channel_id: &str) -> bool {
        self.channels
            .get(channel_id)
            .map(|channel| {
                channel.everyone.is_some()
                    || !channel.roles.is_empty()
                    || !channel.members.is_empty()
                    || channel.min_role.is_some()
                    || channel.announcement
            })
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn gov() -> Gov {
        let mut gov = Gov::default();
        gov.apply(&json!({ "k": "role", "rid": "everyone", "perms": P_DEFAULT, "pv": 1, "pn": 1 }));
        gov
    }

    #[test]
    fn bits_match_the_reference_table() {
        assert_eq!(bit::ADMIN, 0x1);
        assert_eq!(bit::VIEW_CHANNEL, 0x10000);
        assert_eq!(bit::CHANGE_NICKNAME, 0x100000);
        assert_eq!(P_ALL, (1 << 21) - 1);
    }

    #[test]
    fn a_plain_member_can_see_a_normal_channel() {
        let gov = gov();
        assert!(gov.can_see("u1", "general", 0));
        assert!(gov.perms_in("u1", Some("general"), 0) & bit::SEND != 0);
    }

    #[test]
    fn an_administrator_short_circuits_to_everything() {
        let mut gov = gov();
        gov.apply(&json!({ "k": "role", "rid": "admin", "perms": bit::ADMIN, "pv": 1, "pn": 1 }));
        gov.apply(&json!({ "k": "member-roles", "uid": "u1", "roles": ["admin"] }));

        // Even a channel that denies View cannot stop an administrator.
        gov.apply(&json!({ "k": "channel-perms", "id": "secret", "ow": [
            { "t": "everyone", "a": 0, "d": bit::VIEW_CHANNEL }
        ]}));

        assert_eq!(gov.perms_in("u1", Some("secret"), 0), P_ALL);
    }

    #[test]
    fn a_private_channel_hides_from_everyone_but_grants_to_an_override() {
        let mut gov = gov();
        gov.apply(&json!({ "k": "channel-perms", "id": "secret", "ow": [
            { "t": "everyone", "a": 0, "d": bit::VIEW_CHANNEL },
            { "t": "member", "u": "vip", "a": bit::VIEW_CHANNEL, "d": 0 }
        ]}));

        assert!(!gov.can_see("u1", "secret", 0), "denied for everyone");
        assert_eq!(gov.perms_in("u1", Some("secret"), 0), 0, "nothing else either");
        assert!(gov.can_see("vip", "secret", 0), "member override wins");
        assert!(gov.is_restricted("secret"));
    }

    #[test]
    fn role_overrides_apply_before_member_overrides() {
        let mut gov = gov();
        gov.apply(&json!({ "k": "role", "rid": "mod", "perms": 0, "pv": 1, "pn": 1 }));
        gov.apply(&json!({ "k": "member-roles", "uid": "u1", "roles": ["mod"] }));
        gov.apply(&json!({ "k": "channel-perms", "id": "c", "ow": [
            { "t": "role", "u": "mod", "a": bit::MANAGE_MESSAGES, "d": 0 },
            { "t": "member", "u": "u1", "a": 0, "d": bit::MANAGE_MESSAGES }
        ]}));

        // The member override is last and fully authoritative.
        assert_eq!(gov.perms_in("u1", Some("c"), 0) & bit::MANAGE_MESSAGES, 0);
    }

    #[test]
    fn a_minimum_role_clears_view_and_so_everything() {
        let mut gov = gov();
        gov.apply(&json!({ "k": "role-order", "ids": ["mod"] }));
        gov.apply(&json!({ "k": "role", "rid": "mod", "perms": 0, "pv": 1, "pn": 1 }));
        gov.apply(&json!({ "k": "channel-settings", "id": "staff", "minRole": "mod" }));

        assert!(!gov.can_see("u1", "staff", 0));
        gov.apply(&json!({ "k": "member-roles", "uid": "u1", "roles": ["mod"] }));
        assert!(gov.can_see("u1", "staff", 0));
    }

    #[test]
    fn a_timeout_keeps_only_view() {
        let mut gov = gov();
        gov.apply(&json!({ "k": "timeout", "uid": "u1", "until": 5_000 }));

        let during = gov.perms_in("u1", None, 1_000);
        assert_eq!(during, bit::VIEW_CHANNEL);
        assert!(gov.perms_in("u1", None, 6_000) & bit::SEND != 0, "lapses after until");
    }

    #[test]
    fn announcement_channels_strip_send_from_non_managers() {
        let mut gov = gov();
        gov.apply(&json!({ "k": "channel-settings", "id": "news", "ann": true }));

        assert_eq!(gov.perms_in("u1", Some("news"), 0) & bit::SEND, 0);
    }

    #[test]
    fn older_role_rows_preserve_the_view_bit() {
        let mut gov = gov();
        // The existing @everyone has View; a new row without `pv` must not clear it.
        gov.apply(&json!({ "k": "role", "rid": "everyone", "perms": 0 }));

        assert!(gov.can_see("u1", "general", 0), "View preserved from the old role");
    }
}
