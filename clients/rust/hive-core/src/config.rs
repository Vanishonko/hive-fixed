use crate::{Error, Result};

/// Backend coordinates.
///
/// The anon key is public by design. `setup.sql` enables row level security and
/// grants only `select`/`insert` to `anon`, and a row is useless without the
/// server secret from an invite link. Treat this key like a public URL, not a
/// secret — but still do not paste it into issue trackers, because it identifies
/// the deployment.
#[derive(Debug, Clone)]
pub struct SupabaseConfig {
    pub url: String,
    pub anon_key: String,
}

impl SupabaseConfig {
    pub fn new(url: impl Into<String>, anon_key: impl Into<String>) -> Result<Self> {
        let url = url.into().trim_end_matches('/').to_string();
        let anon_key = anon_key.into();

        if url.is_empty() {
            return Err(Error::Config("supabase url is empty".into()));
        }
        if !url.starts_with("https://") {
            return Err(Error::Config(format!(
                "supabase url must be https, got {url:?}"
            )));
        }
        if anon_key.is_empty() {
            return Err(Error::Config("supabase anon key is empty".into()));
        }

        Ok(Self { url, anon_key })
    }

    /// Build from `HIVE_SUPABASE_URL` / `HIVE_SUPABASE_KEY`.
    pub fn from_env() -> Result<Self> {
        let url = std::env::var("HIVE_SUPABASE_URL")
            .map_err(|_| Error::Config("HIVE_SUPABASE_URL is not set".into()))?;
        let key = std::env::var("HIVE_SUPABASE_KEY")
            .map_err(|_| Error::Config("HIVE_SUPABASE_KEY is not set".into()))?;
        Self::new(url, key)
    }
}
