//! Files and attachments.
//!
//! Attachment bytes are never sent through the row table. They are sealed with the
//! *same key as the message that references them* — the server's epoch key, or the
//! channel's own key when the channel has one — and uploaded to a public storage
//! bucket under a random path. The sealed message carries `f: [refs]`; without the key
//! those refs are useless, and the object name leaks only that some server stored
//! something of some length.
//!
//! Wire facts that matter (docs/map/files-attachments.md §2):
//!
//! * AAD is the ASCII string `"file:" + path` — no separator, exact.
//! * `path` is `<server id, 64 hex>/<random, 24 base64url chars>`.
//! * The object holds the raw ciphertext (`ct ‖ tag`), uploaded as
//!   `application/octet-stream`. On an open channel it holds the plaintext bytes.
//! * The `iv` in the ref is the layered nonce string: bare for epoch 0, `e<n>:` above
//!   it, `c<v>:` for a channel key.
//!
//! Everything goes to the `hive` bucket (10 MiB); larger files need the trusted tier
//! and the `hive-big` bucket, which this client does not implement yet — it refuses
//! instead of silently truncating.

use serde::{Deserialize, Serialize};

use crate::crypto::KEY_LEN;
use crate::session::ServerState;
use crate::{Error, Result};

/// The bucket normal attachments live in.
pub const BUCKET: &str = "hive";

/// Largest plaintext this client will upload (the bucket's object limit minus the
/// GCM tag and a little slack).
pub const MAX_FILE: u64 = 10 * 1024 * 1024 - 64;

/// A file that is too big for the normal bucket.
pub fn needs_big(size: u64) -> bool {
    size > MAX_FILE
}

/// One attachment as it appears inside a sealed message payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRef {
    /// Storage path: `<server id>/<random>`.
    pub p: String,
    /// The file name the sender chose, for display and saving.
    pub name: String,
    /// Claimed MIME type.
    #[serde(rename = "type")]
    pub mime: String,
    pub size: u64,
    /// Layered nonce string. Absent on an open channel, where bytes are plaintext.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iv: Option<String>,
    /// `1` when the object lives in the big bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b: Option<u8>,
}

impl FileRef {
    /// The bucket this ref points at.
    pub fn bucket(&self) -> &'static str {
        if self.b == Some(1) {
            "hive-big"
        } else {
            BUCKET
        }
    }

    /// Human-readable size, e.g. "1.4 MB".
    pub fn human_size(&self) -> String {
        human_size(self.size)
    }
}

/// Best-effort MIME from a file name. Attachments are ciphertext, so this is only
/// advice for the receiving UI.
pub fn guess_mime(name: &str) -> String {
    let extension = std::path::Path::new(name)
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    match extension.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        "json" => "application/json",
        "zip" => "application/zip",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "mp4" => "video/mp4",
        _ => "application/octet-stream",
    }
    .to_string()
}

pub fn human_size(size: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = size as f64;
    let mut unit = 0;

    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{size} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// A random storage path inside this server's folder.
pub fn random_path(server_id: &str) -> String {
    use rand::RngCore;

    let mut random = [0u8; 18];
    rand::rngs::OsRng.fill_bytes(&mut random);

    format!("{server_id}/{}", crate::crypto::b64u(&random))
}

/// Seal a file's bytes with the key the message will use.
///
/// Returns the layered `iv` for the ref and the ciphertext to upload. `channel_id`
/// selects a channel key when this device holds one; otherwise the server key for the
/// current epoch is used, which is exactly what the reference client does.
pub fn seal_file(
    state: &ServerState,
    channel_id: Option<&str>,
    path: &str,
    bytes: &[u8],
) -> Result<(String, Vec<u8>)> {
    let (key, prefix) = file_key(state, channel_id)?;
    let aad = format!("file:{path}");

    let sealed = crate::crypto::seal(key, &aad, bytes, false)?;

    Ok((format!("{prefix}{}", sealed.iv), crate::crypto::unb64u(&sealed.ct)?))
}

/// Open a file's bytes with the key its `iv` announces.
pub fn open_file(
    state: &ServerState,
    channel_id: Option<&str>,
    path: &str,
    iv: &str,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let layer = crate::layer::parse(iv);
    let bare = layer.iv().unwrap_or(iv);

    let key = match &layer {
        crate::layer::Layer::Epoch { epoch, .. } => state.ring.key(*epoch),
        crate::layer::Layer::Channel { version, .. } => {
            channel_id.and_then(|id| state.ring.channel_key(id, *version))
        }
        _ => None,
    }
    .ok_or_else(|| {
        Error::Crypto(
            "this device does not have the key this file was sealed with, so it cannot \
             open it"
                .into(),
        )
    })?;

    let aad = format!("file:{path}");

    let ciphertext = crate::crypto::b64u(bytes);
    crate::crypto::unseal(key, &aad, bare, &ciphertext)
}

/// Which key seals files for this message: the channel's when it has one, else the
/// server's current epoch key.
fn file_key<'a>(
    state: &'a ServerState,
    channel_id: Option<&str>,
) -> Result<(&'a [u8; KEY_LEN], String)> {
    if let Some(channel_id) = channel_id {
        if let Some((version, key)) = state.ring.channel_current(channel_id) {
            return Ok((key, format!("c{version}:")));
        }
    }

    let epoch = state.epoch();
    let key = state.ring.key(epoch).ok_or_else(|| {
        Error::Unsupported(format!(
            "this device does not have server key version {epoch}, so it cannot upload"
        ))
    })?;

    let prefix = if epoch > 0 {
        format!("e{epoch}:")
    } else {
        String::new()
    };

    Ok((key, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bucket_choice_uses_the_plaintext_slack() {
        assert!(!needs_big(MAX_FILE));
        assert!(needs_big(MAX_FILE + 1));
        // A file exactly at the documented limit is fine.
        assert_eq!(MAX_FILE, 10 * 1024 * 1024 - 64);
    }

    #[test]
    fn sizes_are_human_readable() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(900), "900 B");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(10 * 1024 * 1024), "10.0 MB");
    }

    #[test]
    fn a_path_is_inside_the_server_folder() {
        let path = random_path("abc123");
        assert!(path.starts_with("abc123/"));
        assert_eq!(path.len(), "abc123/".len() + 24);
        assert_ne!(path, random_path("abc123"), "paths are random");
    }

    #[test]
    fn refs_round_trip_and_default_the_optional_fields() {
        let json = r#"{"p":"a/b","name":"x.png","type":"image/png","size":12}"#;
        let reference: FileRef = serde_json::from_str(json).unwrap();

        assert_eq!(reference.bucket(), "hive");
        assert_eq!(reference.iv, None);

        let big = FileRef {
            b: Some(1),
            ..reference.clone()
        };
        assert_eq!(big.bucket(), "hive-big");

        // Optional fields are omitted rather than written as null.
        let text = serde_json::to_string(&reference).unwrap();
        assert!(!text.contains("iv"));
        assert!(!text.contains("\"b\""));
    }
}
