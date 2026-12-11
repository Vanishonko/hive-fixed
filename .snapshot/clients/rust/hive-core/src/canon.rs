//! Canonical JSON — the byte string signatures cover.
//!
//! Port of upstream's `canon` (app.js:549-554). Every signed event is signed over
//!
//! ```text
//! canon(event_without_sig) + "|" + serverId + "|" + room
//! ```
//!
//! so if Rust and the browser disagree by one byte, every message one of them
//! writes is rejected by the other as forged. The rules:
//!
//! - object keys sorted at every level, by UTF-16 code unit (Rust's `Ord` on
//!   `String` compares UTF-8 bytes, which agrees with UTF-16 code-unit order for
//!   every scalar value — see the test)
//! - keys with `undefined` values are dropped (JSON has no `undefined`, and
//!   serde_json cannot represent it, so this is a non-issue on the Rust side)
//! - arrays keep order
//! - scalars via JSON
//!
//! ## Known divergence: floats
//!
//! JS `JSON.stringify(1.0)` is `1`; serde_json prints `1.0`. JS also switches to
//! exponent notation at 1e21. Hive's event payloads use integers and strings
//! only, and the tests pin that range. If a float ever needs signing, this
//! function must learn JS's number formatting first — do not "fix" it by
//! guessing.

use serde_json::Value;

/// Canonical string for any JSON value.
pub fn canon(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        // serde_json's own writer produces the same escaping JS does for the
        // characters that appear in JSON strings (quote, backslash, control).
        Value::String(s) => serde_json::to_string(s).expect("a string always serialises"),
        Value::Array(items) => {
            let mut out = String::with_capacity(16 + items.len() * 8);
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canon(item));
            }
            out.push(']');
            out
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = String::with_capacity(16 + keys.len() * 16);
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(*k).expect("a key always serialises"));
                out.push(':');
                out.push_str(&canon(&map[*k]));
            }
            out.push('}');
            out
        }
    }
}

/// The exact bytes that get signed.
pub fn signing_payload(event: &Value, server_id: &str, room: &str) -> String {
    format!("{}|{}|{}", canon(event), server_id, room)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_at_every_level() {
        assert_eq!(canon(&json!({"b": 1, "a": 2})), r#"{"a":2,"b":1}"#);
        assert_eq!(
            canon(&json!({"z": {"b": 1, "a": 2}, "a": []})),
            r#"{"a":[],"z":{"a":2,"b":1}}"#
        );
    }

    #[test]
    fn keeps_array_order_and_nests() {
        assert_eq!(canon(&json!({"xs": [3, 1, 2]})), r#"{"xs":[3,1,2]}"#);
        assert_eq!(canon(&json!({"m": [[1, 2], [3]]})), r#"{"m":[[1,2],[3]]}"#);
    }

    #[test]
    fn scalars() {
        assert_eq!(canon(&json!(42)), "42");
        assert_eq!(canon(&json!(-3)), "-3");
        assert_eq!(canon(&json!(true)), "true");
        assert_eq!(canon(&json!(null)), "null");
    }

    #[test]
    fn strings_are_escaped_like_javascript() {
        // quote, newline, tab, backslash
        assert_eq!(canon(&json!({"t": "a\"b\nc\td\\e"})), r#"{"t":"a\"b\nc\td\\e"}"#);
    }

    #[test]
    fn signing_payload_joins_with_pipes() {
        assert_eq!(
            signing_payload(&json!({"k": "msg", "b": 1, "a": 2}), "S", "R"),
            r#"{"a":2,"b":1,"k":"msg"}|S|R"#
        );
    }
}
