use crate::{config::SupabaseConfig, model::Row, Error, Result};

/// What `hive_server_info` reports about a server id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerInfo {
    /// True when the id is registered in `hive_servers`: writes must go through
    /// `hive_post`, and the insert policy refuses direct rows.
    pub registered: bool,
    /// The key version the database currently accepts.
    pub epoch: u32,
    pub deleted: bool,
}

/// PostgREST access to the one table that matters.
///
/// PostgREST takes filters as query parameters, so `room=eq.<hash>` is a URL,
/// not a body. Everything is read-only here except [`Rest::insert`], which lands
/// with the crypto module because a row cannot be built without sealing a
/// payload first.
pub struct Rest {
    cfg: SupabaseConfig,
    http: reqwest::Client,
}

/// The columns a client needs. Never `select=*`: the schema may grow, and a
/// client should not silently start depending on a column it never read.
const COLUMNS: &str = "id,server,room,iv,ct,created_at";

impl Rest {
    pub fn new(cfg: SupabaseConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent(concat!("hive-rust/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { cfg, http })
    }

    /// Upload sealed bytes to a public storage bucket (insert only, `x-upsert: false`).
    ///
    /// The object is ciphertext: the name is a random path inside a folder named after
    /// the server, and the plaintext never leaves this process. Uploads are refused by
    /// storage when the object already exists, which is why the path is random.
    pub async fn upload_object(
        &self,
        bucket: &str,
        path: &str,
        bytes: Vec<u8>,
        content_type: &str,
    ) -> Result<()> {
        let url = format!("{}/storage/v1/object/{bucket}/{path}", self.cfg.url);

        let resp = self
            .http
            .post(url)
            .header("apikey", &self.cfg.anon_key)
            .header("Authorization", format!("Bearer {}", self.cfg.anon_key))
            .header("x-upsert", "false")
            .header("Content-Type", content_type)
            .body(bytes)
            .send()
            .await?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }

        let body = resp.text().await.unwrap_or_default();
        let friendly = if status.as_u16() == 404 || body.contains("bucket") {
            "file storage is not set up on this server (run setup-storage.sql)".to_string()
        } else {
            body
        };

        Err(Error::Backend {
            status: status.as_u16(),
            body: friendly,
        })
    }

    /// Download a public storage object. Both buckets are public by design; the bytes
    /// are ciphertext, so a public read does not expose anything.
    pub async fn download_object(&self, bucket: &str, path: &str) -> Result<Vec<u8>> {
        let url = format!("{}/storage/v1/object/public/{bucket}/{path}", self.cfg.url);

        let resp = self.http.get(url).send().await?;
        let status = resp.status();

        if !status.is_success() {
            return Err(Error::Backend {
                status: status.as_u16(),
                body: format!("could not download {bucket}/{path}"),
            });
        }

        Ok(resp.bytes().await?.to_vec())
    }

    pub fn config(&self) -> &SupabaseConfig {
        &self.cfg
    }

    async fn get_rows(&self, query: &[(&str, String)]) -> Result<Vec<Row>> {
        let url = format!("{}/rest/v1/messages", self.cfg.url);
        let resp = self
            .http
            .get(url)
            .query(query)
            .header("apikey", &self.cfg.anon_key)
            .header("Authorization", format!("Bearer {}", self.cfg.anon_key))
            .header("Accept", "application/json")
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::Backend {
                status: status.as_u16(),
                body,
            });
        }

        Ok(resp.json().await?)
    }

    /// Newest rows in one room, newest first.
    ///
    /// `order` follows the index (`room, created_at desc`), and `id` breaks the
    /// tie so pagination is stable.
    pub async fn recent(&self, room: &str, limit: u32) -> Result<Vec<Row>> {
        self.get_rows(&[
            ("select", COLUMNS.to_string()),
            ("room", format!("eq.{room}")),
            ("order", "created_at.desc,id.desc".to_string()),
            ("limit", limit.to_string()),
        ])
        .await
    }

    /// Oldest rows in one room, for replaying a settings log from the start.
    pub async fn oldest(&self, room: &str, limit: u32) -> Result<Vec<Row>> {
        self.get_rows(&[
            ("select", COLUMNS.to_string()),
            ("room", format!("eq.{room}")),
            ("order", "created_at.asc,id.asc".to_string()),
            ("limit", limit.to_string()),
        ])
        .await
    }

    /// Rows in a room older than `before_id`, newest first. This is the
    /// "load older" cursor: page backwards by row id, not by timestamp.
    pub async fn before(&self, room: &str, before_id: i64, limit: u32) -> Result<Vec<Row>> {
        self.get_rows(&[
            ("select", COLUMNS.to_string()),
            ("room", format!("eq.{room}")),
            ("id", format!("lt.{before_id}")),
            ("order", "created_at.desc,id.desc".to_string()),
            ("limit", limit.to_string()),
        ])
        .await
    }

    /// Every server's rows above an id, for catching up after being offline.
    pub async fn server_since(&self, server: &str, after_id: i64, limit: u32) -> Result<Vec<Row>> {
        self.get_rows(&[
            ("select", COLUMNS.to_string()),
            ("server", format!("eq.{server}")),
            ("id", format!("gt.{after_id}")),
            ("order", "id.asc".to_string()),
            ("limit", limit.to_string()),
        ])
        .await
    }

    /// Cheapest possible liveness probe: one row from anywhere.
    ///
    /// Useful as a first smoke test because it exercises DNS, TLS, the anon key
    /// and the RLS policy without needing a server secret.
    pub async fn probe(&self) -> Result<Option<Row>> {
        let rows = self
            .get_rows(&[
                ("select", COLUMNS.to_string()),
                ("order", "id.desc".to_string()),
                ("limit", "1".to_string()),
            ])
            .await?;
        Ok(rows.into_iter().next())
    }

    /// Call a Postgres function through PostgREST.
    ///
    /// Every privileged operation in Hive is an RPC rather than a table write:
    /// `hive_post` (protected-server writes), `hive_server_register`,
    /// `hive_kdf` / `hive_login` (accounts), `hive_invite_open`. The tables
    /// themselves are either unreadable or insert-only for the anon key, so this
    /// is the only door for anything that is not a direct row read.
    ///
    /// Returns whatever the function returns: an object, an array, or a scalar.
    pub async fn rpc(&self, function: &str, args: &serde_json::Value) -> Result<serde_json::Value> {
        let url = format!("{}/rest/v1/rpc/{}", self.cfg.url, function);

        let resp = self
            .http
            .post(url)
            .header("apikey", &self.cfg.anon_key)
            .header("Authorization", format!("Bearer {}", self.cfg.anon_key))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .json(args)
            .send()
            .await?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();

        if !status.is_success() {
            // Postgres `raise exception` text arrives as {"message": "..."} and is
            // written for humans ("This server isn't protected", "Wrong password").
            // Passing it through unchanged is the difference between a usable error
            // and a status code.
            let detail = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| {
                    v.get("message")
                        .or_else(|| v.get("error"))
                        .and_then(|m| m.as_str())
                        .map(str::to_string)
                })
                .unwrap_or(body);

            return Err(Error::Backend {
                status: status.as_u16(),
                body: detail,
            });
        }

        if body.trim().is_empty() {
            return Ok(serde_json::Value::Null);
        }

        serde_json::from_str(&body).map_err(Error::from)
    }

    /// Is this a protected server, and at which key version?
    ///
    /// `hive_server_info` is callable by anyone: the id is public (it is in every
    /// row), and knowing whether the server is protected is what tells a client
    /// whether a plain insert will work or `hive_post` with a write token is needed.
    pub async fn server_info(&self, pid: &str) -> Result<ServerInfo> {
        let value = self
            .rpc("hive_server_info", &serde_json::json!({ "p_server": pid }))
            .await?;

        Ok(ServerInfo {
            registered: value
                .get("registered")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            epoch: value
                .get("epoch")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as u32,
            deleted: value
                .get("deleted")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
        })
    }

    /// Append a row to a protected server through the write gate.
    ///
    /// Direct inserts are refused for registered servers by the insert policy, so
    /// this is the only way in. The token is the epoch's write token; a stale one
    /// comes back as an error naming the problem, which the caller resolves by
    /// reloading the settings log and retrying.
    pub async fn post_protected(
        &self,
        pid: &str,
        room: &str,
        iv: &str,
        ct: &str,
        token: &str,
    ) -> Result<Row> {
        let value = self
            .rpc(
                "hive_post",
                &serde_json::json!({
                    "p_server": pid,
                    "p_room": room,
                    "p_iv": iv,
                    "p_ct": ct,
                    "p_token": token,
                }),
            )
            .await?;

        let id = value
            .get("id")
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| Error::Backend {
                status: 200,
                body: "hive_post returned no row id".into(),
            })?;

        let created_at = value
            .get("created_at")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&chrono::Utc))
            .unwrap_or_else(chrono::Utc::now);

        Ok(Row {
            id,
            server: pid.to_string(),
            room: room.to_string(),
            iv: iv.to_string(),
            ct: ct.to_string(),
            created_at,
        })
    }

    /// Append one sealed row and return what the database stored.
    ///
    /// This is the direct-insert path, which `setup-servers.sql`'s policy allows
    /// only for servers that are **not** registered in `hive_servers` (the
    /// "legacy unprotected server" case). A protected server has to go through
    /// `hive_post` with a write token; that is a later step, and this function
    /// fails loudly rather than silently when the gate rejects the row.
    pub async fn insert(&self, server: &str, room: &str, iv: &str, ct: &str) -> Result<Row> {
        let url = format!("{}/rest/v1/messages", self.cfg.url);
        let body = serde_json::json!({
            "server": server,
            "room": room,
            "iv": iv,
            "ct": ct,
        });

        let resp = self
            .http
            .post(url)
            .query(&[("select", COLUMNS)])
            .header("apikey", &self.cfg.anon_key)
            .header("Authorization", format!("Bearer {}", self.cfg.anon_key))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            // Without this PostgREST answers 201 with an empty body.
            .header("Prefer", "return=representation")
            .json(&body)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::Backend {
                status: status.as_u16(),
                body,
            });
        }

        let rows: Vec<Row> = resp.json().await?;
        rows.into_iter().next().ok_or_else(|| Error::Backend {
            status: status.as_u16(),
            body: "insert returned no row".into(),
        })
    }
}
