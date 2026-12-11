use thiserror::Error;

/// Everything that can go wrong before a message is decrypted.
///
/// Backend errors keep the status and the response body: Supabase returns a
/// helpful JSON `message` for RLS rejections and constraint violations, and
/// losing it turns a five-second fix into an afternoon.
#[derive(Debug, Error)]
pub enum Error {
    #[error("config: {0}")]
    Config(String),

    #[error("http: {0}")]
    Http(#[from] reqwest::Error),

    #[error("backend rejected the request ({status}): {body}")]
    Backend { status: u16, body: String },

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("not implemented yet: {0}")]
    Unimplemented(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;
