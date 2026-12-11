//! Message actions: replies, edits, deletes and reactions.
//!
//! They are all rows in the same channel, sealed with the same key, signed by the
//! actor — there is no endpoint, no update and no delete. A channel's state is a
//! fold over its rows, so the reducer here has to be exactly right or two clients
//! will disagree about a message.
//!
//! Payloads (from the reference app):
//!
//! ```text
//! reply → the message itself carries   {k:"msg", t, re:<row id>}
//! edit  → {k:"edit",  ref:<row id>, t:<new text>}
//! del   → {k:"del",   ref:<row id>}
//! react → {k:"react", ref:<row id>, e:<emoji>, on:true|false}
//! ```
//!
//! Rules that matter, all enforced here:
//!
//! - **Only the author may edit or delete** their own message: the action's signer
//!   must be the uid that signed the message. (Moderator delete is a permission
//!   check that needs the roles engine, so it is not implemented yet — see
//!   `docs/map/actions.md` §2.)
//! - **Newest edit wins**: an edit is applied only when its row timestamp is at
//!   least the timestamp of the edit currently applied. Two edits arriving out of
//!   order converge to the same result on every client.
//! - **Delete is terminal**: the message and its reactions go away.
//! - **Reactions are last-applied-wins per (emoji, uid)**: adding twice is idempotent
//!   and removing removes only that person's own mark.
//! - Rows for a message that has not arrived yet are ignored, not buffered: the
//!   reference app buffers up to 100 per target, but a client that reloads its
//!   channel gets the whole log anyway.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};

use crate::event::SealedEvent;
use crate::identity::Identity;
use crate::session::ServerState;
use crate::settings::Channel;
use crate::Result;

/// One emoji and who put it there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reaction {
    pub emoji: String,
    /// Signer uids, sorted, so two clients render the same order without agreeing
    /// on arrival order.
    pub by: Vec<String>,
}

/// A message as the UI shows it after the whole log has been folded in.
#[derive(Debug, Clone)]
pub struct Message {
    /// Row id of the original message.
    pub id: i64,
    pub uid: String,
    pub text: String,
    pub at: DateTime<Utc>,
    /// When the currently applied edit was posted, if any.
    pub edited_at: Option<DateTime<Utc>>,
    /// Row id of the message this replies to.
    pub reply_to: Option<i64>,
    pub reactions: Vec<Reaction>,
}

/// A channel's messages, folded from its rows.
#[derive(Debug, Default)]
pub struct ChannelLog {
    messages: Vec<Message>,
    by_id: BTreeMap<i64, usize>,
}

impl ChannelLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn messages(&self) -> &[Message] {
        &self.messages
    }

    pub fn get(&self, id: i64) -> Option<&Message> {
        self.by_id.get(&id).map(|i| &self.messages[*i])
    }

    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// Fold one verified event into the log.
    ///
    /// `signer` must already have been proven to be the event's author; this
    /// function does not re-check signatures, but it does enforce the author rule
    /// for edits and deletes.
    pub fn apply(&mut self, row_id: i64, at: DateTime<Utc>, event: &Value, signer: &str) {
        let kind = event.get("k").and_then(Value::as_str).unwrap_or("msg");

        match kind {
            "msg" => self.apply_message(row_id, at, event, signer),
            "edit" => self.apply_edit(row_id, at, event, signer),
            "del" => self.apply_delete(event, signer),
            "react" => self.apply_react(event, signer),
            _ => {}
        }
    }

    fn apply_message(&mut self, row_id: i64, at: DateTime<Utc>, event: &Value, signer: &str) {
        if self.by_id.contains_key(&row_id) {
            return;
        }

        let reply_to = event.get("re").and_then(Value::as_i64);

        let message = Message {
            id: row_id,
            uid: signer.to_string(),
            text: event
                .get("t")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            at,
            edited_at: None,
            reply_to,
            reactions: Vec::new(),
        };

        self.by_id.insert(row_id, self.messages.len());
        self.messages.push(message);
    }

    fn apply_edit(&mut self, _row_id: i64, at: DateTime<Utc>, event: &Value, signer: &str) {
        let Some(target) = event.get("ref").and_then(Value::as_i64) else {
            return;
        };
        let Some(index) = self.by_id.get(&target).copied() else {
            return;
        };

        // Author only.
        if self.messages[index].uid != signer {
            return;
        }

        // Newest wins, so out-of-order delivery converges.
        if let Some(applied) = self.messages[index].edited_at {
            if at < applied {
                return;
            }
        }

        if let Some(text) = event.get("t").and_then(Value::as_str) {
            self.messages[index].text = text.to_string();
            self.messages[index].edited_at = Some(at);
        }
    }

    fn apply_delete(&mut self, event: &Value, signer: &str) {
        let Some(target) = event.get("ref").and_then(Value::as_i64) else {
            return;
        };
        let Some(index) = self.by_id.get(&target).copied() else {
            return;
        };

        if self.messages[index].uid != signer {
            return;
        }

        // Terminal: the message and its reactions are gone.
        self.messages.remove(index);
        self.reindex();
    }

    fn apply_react(&mut self, event: &Value, signer: &str) {
        let Some(target) = event.get("ref").and_then(Value::as_i64) else {
            return;
        };
        let Some(index) = self.by_id.get(&target).copied() else {
            return;
        };
        let Some(emoji) = event.get("e").and_then(Value::as_str) else {
            return;
        };
        // `on` absent means "add".
        let on = event.get("on").and_then(Value::as_bool).unwrap_or(true);

        let reactions = &mut self.messages[index].reactions;

        if on {
            match reactions.iter_mut().find(|r| r.emoji == emoji) {
                Some(reaction) => {
                    if !reaction.by.iter().any(|u| u == signer) {
                        reaction.by.push(signer.to_string());
                        reaction.by.sort();
                    }
                }
                None => reactions.push(Reaction {
                    emoji: emoji.to_string(),
                    by: vec![signer.to_string()],
                }),
            }
            reactions.sort_by(|a, b| a.emoji.cmp(&b.emoji));
        } else {
            if let Some(reaction) = reactions.iter_mut().find(|r| r.emoji == emoji) {
                reaction.by.retain(|u| u != signer);
            }
            reactions.retain(|r| !r.by.is_empty());
        }
    }

    fn reindex(&mut self) {
        self.by_id.clear();
        for (i, message) in self.messages.iter().enumerate() {
            self.by_id.insert(message.id, i);
        }
    }
}

/// Build the payload for an edit. Seal it with [`ServerState::seal_event`] or
/// [`ServerState::seal_in_channel`] and post it like any other row.
pub fn edit_payload(target: i64, text: &str) -> Map<String, Value> {
    let mut obj = Map::new();
    obj.insert("k".into(), json!("edit"));
    obj.insert("ref".into(), json!(target));
    obj.insert("t".into(), json!(text));
    obj
}

pub fn delete_payload(target: i64) -> Map<String, Value> {
    let mut obj = Map::new();
    obj.insert("k".into(), json!("del"));
    obj.insert("ref".into(), json!(target));
    obj
}

pub fn react_payload(target: i64, emoji: &str, on: bool) -> Map<String, Value> {
    let mut obj = Map::new();
    obj.insert("k".into(), json!("react"));
    obj.insert("ref".into(), json!(target));
    obj.insert("e".into(), json!(emoji));
    obj.insert("on".into(), json!(on));
    obj
}

pub fn message_payload(text: &str, reply_to: Option<i64>) -> Map<String, Value> {
    let mut obj = Map::new();
    obj.insert("k".into(), json!("msg"));
    obj.insert("t".into(), json!(text));
    if let Some(target) = reply_to {
        obj.insert("re".into(), json!(target));
    }
    obj
}

impl ServerState {
    /// Seal an action for a channel, using that channel's key when it has one.
    pub fn seal_action(
        &self,
        identity: &Identity,
        channel: &Channel,
        obj: Map<String, Value>,
        ts_ms: i64,
    ) -> Result<SealedEvent> {
        self.seal_in_channel(identity, channel, obj, ts_ms, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(seconds: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + seconds, 0).unwrap()
    }

    fn msg(row: i64, text: &str, uid: &str, log: &mut ChannelLog) {
        log.apply(row, at(row), &json!({"k":"msg","t":text}), uid);
    }

    #[test]
    fn a_message_lands_once() {
        let mut log = ChannelLog::new();
        msg(1, "hello", "alice", &mut log);
        msg(1, "hello", "alice", &mut log);
        assert_eq!(log.messages().len(), 1);
    }

    #[test]
    fn only_the_author_may_edit() {
        let mut log = ChannelLog::new();
        msg(1, "hello", "alice", &mut log);

        log.apply(2, at(2), &json!({"k":"edit","ref":1,"t":"hacked"}), "bob");
        assert_eq!(log.get(1).unwrap().text, "hello", "bob must not edit");

        log.apply(3, at(3), &json!({"k":"edit","ref":1,"t":"hello again"}), "alice");
        assert_eq!(log.get(1).unwrap().text, "hello again");
        assert!(log.get(1).unwrap().edited_at.is_some());
    }

    #[test]
    fn the_newest_edit_wins_regardless_of_arrival_order() {
        let mut later = ChannelLog::new();
        msg(1, "start", "alice", &mut later);
        later.apply(2, at(10), &json!({"k":"edit","ref":1,"t":"newer"}), "alice");
        later.apply(3, at(5), &json!({"k":"edit","ref":1,"t":"older"}), "alice");
        assert_eq!(later.get(1).unwrap().text, "newer");

        // Same events, opposite order.
        let mut earlier = ChannelLog::new();
        msg(1, "start", "alice", &mut earlier);
        earlier.apply(3, at(5), &json!({"k":"edit","ref":1,"t":"older"}), "alice");
        earlier.apply(2, at(10), &json!({"k":"edit","ref":1,"t":"newer"}), "alice");
        assert_eq!(earlier.get(1).unwrap().text, "newer", "must converge");
    }

    #[test]
    fn only_the_author_may_delete_and_delete_is_terminal() {
        let mut log = ChannelLog::new();
        msg(1, "hello", "alice", &mut log);

        log.apply(2, at(2), &json!({"k":"del","ref":1}), "bob");
        assert_eq!(log.messages().len(), 1, "bob must not delete");

        log.apply(3, at(3), &json!({"k":"del","ref":1}), "alice");
        assert_eq!(log.messages().len(), 0);
        assert!(log.get(1).is_none());

        // A later edit for a deleted message is ignored, not resurrected.
        log.apply(4, at(4), &json!({"k":"edit","ref":1,"t":"back"}), "alice");
        assert_eq!(log.messages().len(), 0);
    }

    #[test]
    fn reactions_are_idempotent_and_per_person() {
        let mut log = ChannelLog::new();
        msg(1, "hello", "alice", &mut log);

        log.apply(2, at(2), &json!({"k":"react","ref":1,"e":"👍"}), "bob");
        log.apply(3, at(3), &json!({"k":"react","ref":1,"e":"👍"}), "bob");
        assert_eq!(log.get(1).unwrap().reactions[0].by, vec!["bob"]);

        log.apply(4, at(4), &json!({"k":"react","ref":1,"e":"👍"}), "carol");
        assert_eq!(log.get(1).unwrap().reactions[0].by, vec!["bob", "carol"]);

        log.apply(5, at(5), &json!({"k":"react","ref":1,"e":"👍","on":false}), "bob");
        assert_eq!(log.get(1).unwrap().reactions[0].by, vec!["carol"]);

        log.apply(6, at(6), &json!({"k":"react","ref":1,"e":"👍","on":false}), "carol");
        assert!(log.get(1).unwrap().reactions.is_empty(), "last one removes it");
    }

    #[test]
    fn a_reply_remembers_its_target() {
        let mut log = ChannelLog::new();
        msg(1, "original", "alice", &mut log);
        log.apply(
            2,
            at(2),
            &json!({"k":"msg","t":"answering","re":1}),
            "bob",
        );
        assert_eq!(log.get(2).unwrap().reply_to, Some(1));
    }

    #[test]
    fn actions_for_unknown_messages_are_ignored() {
        let mut log = ChannelLog::new();
        log.apply(9, at(9), &json!({"k":"edit","ref":99,"t":"x"}), "alice");
        log.apply(10, at(10), &json!({"k":"react","ref":99,"e":"👍"}), "alice");
        log.apply(11, at(11), &json!({"k":"del","ref":99}), "alice");
        assert!(log.is_empty());
    }

    #[test]
    fn delete_reindexes_the_remaining_messages() {
        let mut log = ChannelLog::new();
        msg(1, "one", "alice", &mut log);
        msg(2, "two", "alice", &mut log);
        msg(3, "three", "alice", &mut log);

        log.apply(4, at(4), &json!({"k":"del","ref":2}), "alice");

        assert_eq!(log.messages().len(), 2);
        assert_eq!(log.get(3).unwrap().text, "three", "ids survive a delete");
        assert_eq!(log.get(1).unwrap().text, "one");
    }
}
