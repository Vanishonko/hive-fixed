use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// One row of `public.messages`: the only shape the database ever sees.
///
/// | field        | meaning                                                        |
/// |--------------|----------------------------------------------------------------|
/// | `server`     | 64 hex chars, a hash that groups a server's rows                |
/// | `room`       | 64 hex chars, a hash for one channel (or the settings log)      |
/// | `iv`         | 8..32 chars; the AES-GCM nonce, or the literal `plaintext`      |
/// | `ct`         | 1..12000 chars; base64 ciphertext                               |
/// | `created_at` | the ordering key                                                |
///
/// `id` is a `bigint identity`, so it is a stable cursor for pagination even
/// when two rows share a timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Row {
    pub id: i64,
    pub server: String,
    pub room: String,
    pub iv: String,
    pub ct: String,
    pub created_at: DateTime<Utc>,
}

impl Row {
    /// Rows written before channels could be marked unencrypted store plain
    /// JSON with `iv = "plaintext"`.
    pub fn is_plaintext(&self) -> bool {
        self.iv == "plaintext"
    }

    /// Rough payload size, for sanity-checking a live query without printing
    /// anyone's ciphertext.
    pub fn payload_len(&self) -> usize {
        self.ct.len()
    }
}
