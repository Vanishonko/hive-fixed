//! Realtime: new rows as they are inserted, over Supabase's Phoenix websocket.
//!
//! Polling works and is what the client falls back to, but a chat that refreshes
//! every few seconds is not the same product. This module keeps one websocket open
//! per server and forwards inserted rows; the caller decides what to do with them.
//!
//! Wire format (docs/map/realtime-wire.md):
//!
//! ```text
//! GET wss://<ref>.supabase.co/realtime/v1/websocket?apikey=<key>&vsn=1.0.0
//!
//! → {"topic":"realtime:hive:<sid[0..24]>","event":"phx_join","ref":"1","join_ref":"1",
//!    "payload":{"config":{"postgres_changes":[
//!        {"event":"INSERT","schema":"public","table":"messages","filter":"server=eq.<id>"}]},
//!        "access_token":"<key>"}}
//! ← {"event":"postgres_changes","payload":{"data":{"record":{...row...}}}}
//! → {"topic":"phoenix","event":"heartbeat","payload":{},"ref":"2"}   every 25 s
//! ```
//!
//! Supabase sends either JSON objects (vsn 1.0.0) or arrays (vsn 2.0.0); this
//! decoder accepts both, because which one arrives is a server detail that has
//! changed before.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use crate::config::SupabaseConfig;
use crate::model::Row;
use crate::Result;

/// How often the Phoenix socket wants a heartbeat.
pub const HEARTBEAT: Duration = Duration::from_secs(25);

/// What a subscription reports.
#[derive(Debug, Clone)]
pub enum RealtimeEvent {
    /// The channel joined; rows will follow.
    Joined,
    /// A row was inserted.
    Row(Row),
    /// Something went wrong; the client should catch up over REST and keep going.
    Error(String),
}

/// A live subscription. Drop it to stop listening.
pub struct Realtime {
    pub events: mpsc::Receiver<RealtimeEvent>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Realtime {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Subscribe to inserts for one or more server ids.
///
/// Several ids are needed because a server that was protected later has old rows
/// under its secret-derived id and new ones under its public id.
pub async fn subscribe(
    config: SupabaseConfig,
    server_ids: Vec<String>,
) -> Result<Realtime> {
    let (tx, rx) = mpsc::channel(256);

    let task = tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);

        loop {
            match run_once(&config, &server_ids, tx.clone()).await {
                Ok(()) => backoff = Duration::from_secs(1),
                Err(e) => {
                    let _ = tx.send(RealtimeEvent::Error(e.to_string())).await;
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(60));
                }
            }
        }
    });

    Ok(Realtime { events: rx, task })
}

async fn run_once(
    config: &SupabaseConfig,
    server_ids: &[String],
    tx: mpsc::Sender<RealtimeEvent>,
) -> Result<()> {
    let url = socket_url(config);

    let (socket, _) = tokio_tungstenite::connect_async(url)
        .await
        .map_err(|e| crate::Error::Unsupported(format!("realtime connect failed: {e}")))?;

    let (mut sink, mut stream) = socket.split();

    let topic = format!("realtime:hive:{}", &server_ids[0][..server_ids[0].len().min(24)]);

    let changes: Vec<Value> = server_ids
        .iter()
        .map(|id| {
            json!({
                "event": "INSERT",
                "schema": "public",
                "table": "messages",
                "filter": format!("server=eq.{id}"),
            })
        })
        .collect();

    let join = json!({
        "topic": topic,
        "event": "phx_join",
        "ref": "1",
        "join_ref": "1",
        "payload": {
            "config": {
                "broadcast": { "ack": false, "self": false },
                "presence": { "key": "", "enabled": false },
                "postgres_changes": changes,
                "private": false,
            },
            "access_token": config.anon_key,
        },
    });

    sink.send(Message::Text(join.to_string().into()))
        .await
        .map_err(|e| crate::Error::Unsupported(format!("realtime join failed: {e}")))?;

    let mut heartbeat = tokio::time::interval(HEARTBEAT);
    let mut refs = 2u32;
    let mut announced = false;

    loop {
        tokio::select! {
            _ = heartbeat.tick() => {
                let frame = json!({
                    "topic": "phoenix",
                    "event": "heartbeat",
                    "payload": {},
                    "ref": refs.to_string(),
                });
                refs += 1;

                if sink.send(Message::Text(frame.to_string().into())).await.is_err() {
                    return Ok(()); // dropped; reconnects on the next loop
                }
            }

            message = stream.next() => {
                let Some(message) = message else { return Ok(()) };
                let message = message.map_err(|e| {
                    crate::Error::Unsupported(format!("realtime socket error: {e}"))
                })?;

                match message {
                    Message::Text(text) => match parse_frame(&text) {
                        Frame::Joined => {
                            // Phoenix replies once per join and again per
                            // postgres_changes subscription; tell the caller once.
                            if !announced {
                                announced = true;
                                let _ = tx.send(RealtimeEvent::Joined).await;
                            }
                        }
                        Frame::Row(row) => { let _ = tx.send(RealtimeEvent::Row(row)).await; }
                        Frame::Error(e) => { let _ = tx.send(RealtimeEvent::Error(e)).await; }
                        Frame::Other => {}
                    },
                    Message::Close(_) => return Ok(()),
                    _ => {}
                }
            }
        }
    }
}

fn socket_url(config: &SupabaseConfig) -> String {
    let host = config
        .url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');

    format!(
        "wss://{host}/realtime/v1/websocket?apikey={}&vsn=1.0.0",
        config.anon_key
    )
}

/// What one frame means to us.
#[derive(Debug, Clone, PartialEq)]
pub enum Frame {
    Joined,
    Row(Row),
    Error(String),
    Other,
}

/// Decode one frame, tolerating both the object (vsn 1.0.0) and array (vsn 2.0.0)
/// envelope shapes.
pub fn parse_frame(text: &str) -> Frame {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Frame::Other;
    };

    let (event, payload) = match &value {
        Value::Object(map) => (
            map.get("event").and_then(Value::as_str).unwrap_or(""),
            map.get("payload").cloned().unwrap_or(Value::Null),
        ),
        // [join_ref, ref, topic, event, payload]
        Value::Array(items) if items.len() >= 5 => (
            items[3].as_str().unwrap_or(""),
            items[4].clone(),
        ),
        _ => return Frame::Other,
    };

    match event {
        "phx_reply" => {
            let status = payload.get("status").and_then(Value::as_str).unwrap_or("");
            if status == "ok" {
                Frame::Joined
            } else {
                Frame::Error(format!("realtime join refused: {payload}"))
            }
        }
        "phx_error" | "phx_close" => Frame::Error(format!("realtime channel {event}")),
        "postgres_changes" => {
            if let Some(errors) = payload.get("data").and_then(|d| d.get("errors")) {
                if !errors.is_null() {
                    return Frame::Error(format!("realtime row error: {errors}"));
                }
            }

            let record = payload
                .get("data")
                .and_then(|d| d.get("record").or_else(|| d.get("new")));

            match record.and_then(row_from_value) {
                Some(row) => Frame::Row(row),
                None => Frame::Other,
            }
        }
        _ => Frame::Other,
    }
}

/// Build a [`Row`] from a realtime record.
///
/// `created_at` arrives as Postgres text (`2026-11-18 10:00:00.123456+00`) rather
/// than RFC 3339, so it is parsed tolerantly instead of through serde.
fn row_from_value(value: &Value) -> Option<Row> {
    Some(Row {
        id: value.get("id").and_then(Value::as_i64)?,
        server: value.get("server").and_then(Value::as_str)?.to_string(),
        room: value.get("room").and_then(Value::as_str)?.to_string(),
        iv: value.get("iv").and_then(Value::as_str)?.to_string(),
        ct: value.get("ct").and_then(Value::as_str)?.to_string(),
        created_at: parse_timestamp(value.get("created_at").and_then(Value::as_str)?)?,
    })
}

/// Accept both RFC 3339 and the Postgres text format.
pub fn parse_timestamp(raw: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(raw) {
        return Some(parsed.with_timezone(&chrono::Utc));
    }

    // `2026-11-18 10:00:00.123456+00` -> `2026-11-18T10:00:00.123456+00:00`
    let with_t = raw.replacen(' ', "T", 1);
    let fixed = if with_t.ends_with("+00") || with_t.ends_with("-00") {
        format!("{with_t}:00")
    } else {
        with_t.clone()
    };

    chrono::DateTime::parse_from_rfc3339(&fixed)
        .ok()
        .map(|d| d.with_timezone(&chrono::Utc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_object_frame() {
        let text = r#"{"topic":"realtime:hive:abc","event":"postgres_changes","payload":{"ids":[1],
            "data":{"type":"INSERT","record":{"id":42,"server":"aa","room":"bb","iv":"plaintext","ct":"{}","created_at":"2026-11-18 10:00:00.123456+00"}}}}"#;

        match parse_frame(text) {
            Frame::Row(row) => {
                assert_eq!(row.id, 42);
                assert_eq!(row.server, "aa");
                assert_eq!(row.room, "bb");
            }
            other => panic!("expected a row, got {other:?}"),
        }
    }

    #[test]
    fn reads_an_array_frame() {
        let text = r#"["1",null,"realtime:hive:abc","postgres_changes",{"ids":[1],
            "data":{"type":"INSERT","record":{"id":7,"server":"aa","room":"bb","iv":"x","ct":"y","created_at":"2026-11-03T09:32:55+00:00"}}}]"#;

        match parse_frame(text) {
            Frame::Row(row) => assert_eq!(row.id, 7),
            other => panic!("expected a row, got {other:?}"),
        }
    }

    #[test]
    fn a_successful_join_is_reported() {
        let text = r#"{"event":"phx_reply","ref":"1","join_ref":"1","payload":{"status":"ok","response":{}}}"#;
        assert_eq!(parse_frame(text), Frame::Joined);
    }

    #[test]
    fn a_refused_join_is_an_error() {
        let text = r#"{"event":"phx_reply","payload":{"status":"error","response":{"reason":"nope"}}}"#;
        assert!(matches!(parse_frame(text), Frame::Error(_)));
    }

    #[test]
    fn a_row_with_errors_does_not_produce_a_message() {
        let text = r#"{"event":"postgres_changes","payload":{"data":{"record":null,"errors":["bad"]}}}"#;
        assert!(matches!(parse_frame(text), Frame::Error(_)));
    }

    #[test]
    fn junk_is_ignored_not_fatal() {
        assert_eq!(parse_frame("not json"), Frame::Other);
        assert_eq!(parse_frame("{}"), Frame::Other);
        assert_eq!(parse_frame("[]"), Frame::Other);
    }

    #[test]
    fn timestamps_parse_in_both_formats() {
        assert!(parse_timestamp("2026-11-18 10:00:00.123456+00").is_some());
        assert!(parse_timestamp("2026-11-03T09:32:55+00:00").is_some());
        assert!(parse_timestamp("nonsense").is_none());
    }

    #[test]
    fn the_socket_url_targets_the_project() {
        let config = SupabaseConfig::new("https://abc.supabase.co", "key123").unwrap();
        let url = socket_url(&config);
        assert_eq!(
            url,
            "wss://abc.supabase.co/realtime/v1/websocket?apikey=key123&vsn=1.0.0"
        );
    }
}
