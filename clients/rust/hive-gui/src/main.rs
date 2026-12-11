//! The desktop client: a real window, no webview, no browser.
//!
//! All protocol logic lives in `hive-core`. This file owns pixels, a Tokio
//! runtime, and the small amount of state a window needs.
//!
//! Concurrency: egui runs on the main thread and must never block, so network
//! work goes to the runtime and reports back over an `mpsc` channel.

mod theme;

use std::sync::mpsc::{channel, Receiver, Sender};

use eframe::egui::{self, Color32, RichText};
use hive_core::account;
use hive_core::account_store;
use hive_core::config::SupabaseConfig;
use hive_core::crypto::ServerSecret;
use hive_core::event::verify_event;
use hive_core::identity::Identity;
use hive_core::identity_store;
use hive_core::invite;
use hive_core::model::Row;
use hive_core::rest::Rest;
use hive_core::session::ServerState;
use hive_core::settings::{
    channel_event, channels_from_log_with, make_channel, server_name_event, Channel,
};

use theme::Palette;

fn main() -> eframe::Result<()> {
    // Headless proof that this binary can read a server, for machines with no
    // interactive desktop.
    if std::env::args().any(|a| a == "--selftest") {
        match selftest() {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("selftest failed: {e}");
                std::process::exit(1)
            }
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1000.0, 720.0])
            .with_min_inner_size([620.0, 460.0])
            .with_title("Hive Lite"),
        ..Default::default()
    };

    eframe::run_native(
        "Hive Lite",
        options,
        Box::new(|cc| {
            let theme_name = load_theme_name();
            let palette = Palette::by_name(&theme_name);
            theme::apply(&cc.egui_ctx, &palette);
            Ok(Box::new(HiveApp::new(cc, palette, theme_name)))
        }),
    )
}

// ---------------------------------------------------------------- state

/// One message as the UI shows it, after the channel's whole log has been folded.
struct Shown {
    id: i64,
    when: String,
    uid: String,
    text: String,
    /// False when decryption or verification failed. Shown, not hidden.
    trusted: bool,
    why: String,
    edited: bool,
    reply_to: Option<i64>,
    /// Emoji and how many people used it.
    reactions: Vec<(String, usize)>,
    /// Emoji this device has already reacted with, for toggling.
    mine: Vec<String>,
}

impl Shown {
    fn from_message(message: &hive_core::actions::Message, me: &str) -> Self {
        Self {
            id: message.id,
            when: message.at.format("%H:%M:%S").to_string(),
            uid: message.uid.clone(),
            text: message.text.clone(),
            trusted: true,
            why: String::new(),
            edited: message.edited_at.is_some(),
            reply_to: message.reply_to,
            reactions: message
                .reactions
                .iter()
                .map(|r| (r.emoji.clone(), r.by.len()))
                .collect(),
            mine: message
                .reactions
                .iter()
                .filter(|r| r.by.iter().any(|u| u == me))
                .map(|r| r.emoji.clone())
                .collect(),
        }
    }
}

enum UiAction {
    React(i64, String, bool),
    Reply(i64),
    Edit(i64),
    Delete(i64),
}

enum Msg {
    /// A server finished loading: settings log replayed, first channel's messages read.
    Loaded {
        state: ServerState,
        name: Option<String>,
        channels: Vec<Channel>,
        messages: Vec<Shown>,
        keyed: bool,
    },
    Rows {
        rows: Vec<Shown>,
        keyed: bool,
    },
    Posted,
    /// The lobby let us in: a server secret came back from a member.
    Joined(ServerSecret),
    /// Signed in or signed up: the identity now comes from the account vault.
    SignedIn {
        username: String,
        identity: Identity,
        recovery: Option<String>,
    },
    /// A realtime subscription is live.
    Live(hive_core::realtime::Realtime),
    /// A settings write landed; reload from the log.
    Wrote,
    Failed(String),
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Screen {
    Land,
    Server,
}

struct HiveApp {
    runtime: tokio::runtime::Runtime,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    egui_ctx: egui::Context,

    config: SupabaseConfig,
    identity: Identity,

    screen: Screen,

    // landing
    join_input: String,
    create_name: String,
    account_user: String,
    account_pass: String,
    account_name: Option<String>,
    recovery_code: Option<String>,

    // server
    // The secret is what create/join/paste gives us; the loaded state adds the key
    // ring and the protected flag. Keeping both means a server can be re-loaded
    // (after a settings write, or a rotation) without asking the user again.
    secret: Option<ServerSecret>,
    server: Option<ServerState>,
    server_name: Option<String>,
    channels: Vec<Channel>,
    current: Option<Channel>,
    /// Whether the open channel's rows are sealed with a channel key. Posting is
    /// only possible when this device holds that key.
    current_keyed: bool,
    messages: Vec<Shown>,
    invite: Option<String>,

    /// Live row feed for the open server, if connected.
    realtime: Option<hive_core::realtime::Realtime>,
    /// A live row arrived for the open channel; refetch when the UI is free.
    live_dirty: bool,
    /// On a narrow window the channel list collapses behind this.
    side_open: bool,

    /// The colours currently in use, and the name to persist.
    palette: Palette,
    theme_name: String,

    // server settings
    settings_open: bool,
    rename_input: String,
    new_channel_input: String,

    draft: String,
    /// Replying to (row id, short preview).
    reply_to: Option<(i64, String)>,
    /// Editing (row id, original text).
    editing: Option<(i64, String)>,
    status: Option<String>,
    error: Option<String>,
    busy: bool,
}

impl HiveApp {
    fn new(cc: &eframe::CreationContext<'_>, palette: Palette, theme_name: String) -> Self {
        let config = SupabaseConfig::from_env().expect(
            "set HIVE_SUPABASE_URL and HIVE_SUPABASE_KEY before launching the client",
        );

        let (tx, rx) = channel();

        Self {
            runtime: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("tokio runtime"),
            tx,
            rx,
            egui_ctx: cc.egui_ctx.clone(),
            config,
            identity: load_or_create_identity(),
            screen: Screen::Land,
            join_input: String::new(),
            create_name: String::new(),
            account_user: String::new(),
            account_pass: String::new(),
            account_name: None,
            recovery_code: None,
            secret: None,
            server: None,
            server_name: None,
            channels: Vec::new(),
            current: None,
            current_keyed: false,
            messages: Vec::new(),
            invite: None,
            realtime: None,
            live_dirty: false,
            side_open: true,
            palette,
            theme_name,
            settings_open: false,
            rename_input: String::new(),
            new_channel_input: String::new(),
            draft: String::new(),
            reply_to: None,
            editing: None,
            status: None,
            error: None,
            busy: false,
        }
    }

    // ------------------------------------------------------------ actions

    /// Make a new server: a random secret, a settings log, and a #general channel.
    fn create_server(&mut self) {
        self.error = None;

        let name = match self.create_name.trim() {
            "" => "My server".to_string(),
            n => n.to_string(),
        };

        let server = match ServerSecret::generate() {
            Ok(s) => s,
            Err(e) => {
                self.error = Some(e.to_string());
                return;
            }
        };

        self.invite = Some(server.fragment());
        self.server_name = Some(name.clone());
        self.secret = Some(server.clone());
        self.screen = Screen::Server;
        self.busy = true;

        let identity = self.identity.clone();
        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.runtime.spawn(async move {
            let write = async {
                let rest = Rest::new(config)?;
                let now = chrono::Utc::now().timestamp_millis();
                let channel = make_channel(&server, "general")?;

                let name_event = server_name_event(&server, &identity, &name, now)?;
                rest.insert(server.id(), server.meta_room(), &name_event.iv, &name_event.ct)
                    .await?;

                let channel_event = channel_event(&server, &identity, &channel, now)?;
                rest.insert(
                    server.id(),
                    server.meta_room(),
                    &channel_event.iv,
                    &channel_event.ct,
                )
                .await?;

                Ok::<_, hive_core::Error>(())
            }
            .await;

            let msg = match write {
                Ok(()) => Msg::Wrote,
                Err(e) => Msg::Failed(e.to_string()),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    /// Open a server from anything pasted: a secret, or a protected invite link.
    fn open_link(&mut self) {
        self.error = None;
        let input = self.join_input.trim().to_string();

        if input.is_empty() {
            return;
        }

        // An `i.` fragment is an invite: someone in the server has to grant access,
        // so this goes through the lobby instead of deriving a key.
        let looks_like_invite = input
            .rsplit('#')
            .next()
            .unwrap_or(&input)
            .trim()
            .starts_with("i.");

        if looks_like_invite {
            self.join_invite(input);
            return;
        }

        match ServerSecret::from_link(&input) {
            Ok(server) => {
                self.invite = Some(server.fragment());
                self.secret = Some(server);
                self.server = None;
                self.screen = Screen::Server;
                self.channels.clear();
                self.current = None;
                self.messages.clear();
                self.load_server();
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    /// Ask to join a protected server through its lobby, then load it.
    fn join_invite(&mut self, link: String) {
        self.screen = Screen::Server;
        self.busy = true;
        self.status = Some("asking to be let in…".into());
        self.channels.clear();
        self.current = None;
        self.messages.clear();

        let identity = self.identity.clone();
        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                // A member has to be online to answer, so wait a little rather than
                // failing on the first empty poll.
                invite::join(
                    &rest,
                    &identity,
                    &link,
                    "Hive Lite",
                    10,
                    std::time::Duration::from_secs(3),
                )
                .await
            }
            .await;

            let msg = match result {
                Ok(secret) => Msg::Joined(secret),
                Err(e) => Msg::Failed(e.to_string()),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    /// Sign in with an existing account.
    fn sign_in(&mut self) {
        self.error = None;
        let username = self.account_user.trim().to_string();
        let password = self.account_pass.clone();
        if username.is_empty() || password.is_empty() {
            self.error = Some("a username and a password, please".into());
            return;
        }

        self.busy = true;
        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let creds = account::derive(&username, &password)?;

                let version = account::kdf_version(&rest, &creds.username).await?;
                if version != 2 {
                    return Err(hive_core::Error::Unsupported(format!(
                        "this account uses the old kdf (version {version}); signing in with a \
                         raw password is not supported yet"
                    )));
                }

                let session = account::login(&rest, &creds).await?;

                let record_value = account_store::get_data(&rest, &session.token, "vault")
                    .await?
                    .ok_or_else(|| {
                        hive_core::Error::Crypto("this account has no vault record".into())
                    })?;
                let record: account::VaultRecord =
                    serde_json::from_value(record_value).map_err(|e| {
                        hive_core::Error::Crypto(format!("vault record is malformed: {e}"))
                    })?;

                let vault_key =
                    account::unwrap_vault(&record, &creds.vault_key, account::VaultHalf::Password)
                        .ok_or_else(|| {
                            hive_core::Error::Crypto(
                                "that password does not open this account's vault".into(),
                            )
                        })?;

                let identity = match account_store::load_identity(
                    &rest,
                    &session.token,
                    &vault_key,
                )
                .await?
                {
                    Some(id) => id,
                    None => identity_store::load_or_create(&identity_store::default_path()),
                };

                identity_store::save(&identity_store::default_path(), &identity)
                    .map_err(|e| hive_core::Error::Crypto(format!("could not save identity: {e}")))?;
                let _ = identity_store::save_session(&session.token);

                Ok::<_, hive_core::Error>((session.username, identity))
            }
            .await;

            let msg = match result {
                Ok((username, identity)) => Msg::SignedIn {
                    username,
                    identity,
                    recovery: None,
                },
                Err(e) => Msg::Failed(e.to_string()),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    /// Create an account, storing this device's identity in its vault.
    fn sign_up(&mut self) {
        self.error = None;
        let username = self.account_user.trim().to_string();
        let password = self.account_pass.clone();
        if username.is_empty() || password.len() < 8 {
            self.error = Some("pick a username and a password of at least 8 characters".into());
            return;
        }

        self.busy = true;
        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;

                let creds = account::derive(&username, &password)?;
                let code = account::new_recovery_code();
                let recovery = account::derive_recovery(&creds.username, &code)?;

                let vault_key = account::new_vault_key();
                let record =
                    account::wrap_vault(&vault_key, &creds.vault_key, &recovery.vault_key)?;

                let session = account::signup_v2(&rest, &creds, &recovery, &record).await?;

                let identity = identity_store::load_or_create(&identity_store::default_path());
                account_store::save_identity(&rest, &session.token, &vault_key, &identity).await?;
                let _ = identity_store::save_session(&session.token);

                Ok::<_, hive_core::Error>((session.username, identity, code))
            }
            .await;

            let msg = match result {
                Ok((username, identity, code)) => Msg::SignedIn {
                    username,
                    identity,
                    recovery: Some(code),
                },
                Err(e) => Msg::Failed(e.to_string()),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    /// Replay the settings log and read the first channel.
    fn load_server(&mut self) {
        let Some(secret) = self.secret.clone() else { return };
        self.busy = true;

        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();
        let identity = self.identity.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let state = ServerState::load(&rest, secret, &identity).await?;
                let meta = rest.oldest(state.secret.meta_room(), 500).await?;

                let mut keyed = false;

                let channels = channels_from_log_with(&state.secret, &meta, |row| {
                    state.open(state.secret.meta_room(), row)
                })?;
                let name = read_server_name(&state, &meta);

                let messages = match channels.first() {
                    Some(c) => {
                        let rows = rest.recent(&c.room, 60).await?;
                        keyed = hive_core::session::channel_is_keyed(&rows);
                        let mut rows = rows;
                        rows.reverse(); // fold in row order
                        fold(&rows, &state, c, &identity.uid())
                    }
                    None => Vec::new(),
                };

                Ok::<_, hive_core::Error>((state, name, channels, messages, keyed))
            }
            .await;

            let msg = match result {
                Ok((state, name, channels, messages, keyed)) => Msg::Loaded {
                    state,
                    name,
                    channels,
                    messages,
                    keyed,
                },
                Err(e) => Msg::Failed(e.to_string()),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    fn select(&mut self, channel: Channel) {
        let Some(state) = self.server.clone() else { return };

        self.current = Some(channel.clone());
        self.messages.clear();
        self.busy = true;

        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();
        let identity = self.identity.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let rows = rest.recent(&channel.room, 60).await?;
                let keyed = hive_core::session::channel_is_keyed(&rows);
                let mut rows = rows;
                rows.reverse(); // fold in row order
                Ok::<_, hive_core::Error>((fold(&rows, &state, &channel, &identity.uid()), keyed))
            }
            .await;

            let msg = match result {
                Ok((rows, keyed)) => Msg::Rows { rows, keyed },
                Err(e) => Msg::Failed(e.to_string()),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    /// Post one action row (a message, edit, delete or reaction).
    ///
    /// All four are the same shape on the wire, so they share one path — including
    /// the check that this device actually holds the channel's key.
    fn post_action(&mut self, obj: serde_json::Map<String, serde_json::Value>) {
        let (Some(state), Some(channel)) = (self.server.clone(), self.current.clone()) else {
            return;
        };

        if self.current_keyed && state.ring.channel_current(&channel.id).is_none() {
            self.error = Some(format!(
                "#{} has its own key and this device does not have it, so anything from here \
                 would be invisible. A member has to send something in it to hand the key out.",
                channel.name
            ));
            return;
        }

        self.busy = true;
        self.error = None;

        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();
        let identity = self.identity.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let sealed = state.seal_action(
                    &identity,
                    &channel,
                    obj,
                    chrono::Utc::now().timestamp_millis(),
                )?;
                state.post(&rest, &channel.room, &sealed).await?;
                Ok::<_, hive_core::Error>(())
            }
            .await;

            let _ = tx.send(match result {
                Ok(()) => Msg::Posted,
                Err(e) => Msg::Failed(e.to_string()),
            });
            ctx.request_repaint();
        });
    }

    fn react(&mut self, target: i64, emoji: &str, on: bool) {
        self.post_action(hive_core::actions::react_payload(target, emoji, on));
    }

    fn delete_message(&mut self, target: i64) {
        self.post_action(hive_core::actions::delete_payload(target));
    }

    fn send(&mut self) {
        let text = self.draft.trim().to_string();
        if text.is_empty() || self.current.is_none() {
            return;
        }

        self.draft.clear();

        // Editing replaces the message; otherwise it is a new message, optionally
        // answering another one.
        if let Some((target, _)) = self.editing.take() {
            self.post_action(hive_core::actions::edit_payload(target, &text));
        } else {
            let reply = self.reply_to.take().map(|(id, _)| id);
            self.post_action(hive_core::actions::message_payload(&text, reply));
        }
    }


    fn rename_server(&mut self) {
        let Some(state) = self.server.clone() else { return };
        let name = self.rename_input.trim().to_string();
        if name.is_empty() {
            return;
        }

        let identity = self.identity.clone();
        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.busy = true;
        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let mut obj = serde_json::Map::new();
                obj.insert("k".into(), serde_json::json!("rename-server"));
                obj.insert("name".into(), serde_json::json!(name));

                let sealed = state.seal_event(
                    &identity,
                    state.secret.meta_room(),
                    obj,
                    chrono::Utc::now().timestamp_millis(),
                )?;
                state.post(&rest, state.secret.meta_room(), &sealed).await?;
                Ok::<_, hive_core::Error>(())
            }
            .await;

            let _ = tx.send(match result {
                Ok(()) => Msg::Wrote,
                Err(e) => Msg::Failed(e.to_string()),
            });
            ctx.request_repaint();
        });
    }

    fn add_channel(&mut self) {
        let Some(state) = self.server.clone() else { return };
        let name = self.new_channel_input.trim().to_string();
        if name.is_empty() {
            return;
        }

        self.new_channel_input.clear();
        let identity = self.identity.clone();
        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.busy = true;
        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let channel = make_channel(&state.secret, &name)?;

                let mut obj = serde_json::Map::new();
                obj.insert("k".into(), serde_json::json!("channel"));
                obj.insert("id".into(), serde_json::json!(channel.id));
                obj.insert("name".into(), serde_json::json!(channel.name));

                let sealed = state.seal_event(
                    &identity,
                    state.secret.meta_room(),
                    obj,
                    chrono::Utc::now().timestamp_millis(),
                )?;
                state.post(&rest, state.secret.meta_room(), &sealed).await?;
                Ok::<_, hive_core::Error>(())
            }
            .await;

            let _ = tx.send(match result {
                Ok(()) => Msg::Wrote,
                Err(e) => Msg::Failed(e.to_string()),
            });
            ctx.request_repaint();
        });
    }
}

// ---------------------------------------------------------------- helpers

/// Read the server's name out of the settings log.
fn read_server_name(state: &ServerState, rows: &[Row]) -> Option<String> {
    let room = state.secret.meta_room();
    let mut name = None;

    for row in rows {
        if let Ok(event) = state.open(room, row) {
            if verify_event(&event, state.secret.id(), room, row.created_at).is_err() {
                continue;
            }
            if let (Some(k), Some(n)) = (
                event.get("k").and_then(|v| v.as_str()),
                event.get("name").and_then(|v| v.as_str()),
            ) {
                if k == "server" || k == "rename-server" {
                    name = Some(n.to_string());
                }
            }
        }
    }

    name
}

/// Fold a channel's rows into display messages.
///
/// Rows that fail to open or verify are kept and shown with the reason: a client
/// that silently drops bad rows is how tampering goes unnoticed.
fn fold(rows: &[Row], state: &ServerState, channel: &Channel, me: &str) -> Vec<Shown> {
    use hive_core::actions::ChannelLog;

    let mut log = ChannelLog::new();
    let mut bad = Vec::new();

    for row in rows {
        let opened = state.open_in(Some(&channel.id), &channel.room, row);

        let event = match opened {
            Ok(event) => event,
            Err(e) => {
                bad.push(untrusted(row, e.to_string()));
                continue;
            }
        };

        match verify_event(&event, state.secret.id(), &channel.room, row.created_at) {
            Ok(verified) => log.apply(row.id, row.created_at, &event, &verified.uid),
            Err(e) => bad.push(untrusted(row, e.to_string())),
        }
    }

    let mut out: Vec<Shown> = log.messages().iter().map(|m| Shown::from_message(m, me)).collect();
    out.extend(bad);
    out.sort_by_key(|m| m.id);
    out
}

fn untrusted(row: &Row, why: String) -> Shown {
    Shown {
        id: row.id,
        when: row.created_at.format("%H:%M:%S").to_string(),
        uid: "????????".into(),
        text: "(cannot read this row)".into(),
        trusted: false,
        why,
        edited: false,
        reply_to: None,
        reactions: Vec::new(),
        mine: Vec::new(),
    }
}

fn short(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n])
    }
}

/// The chosen theme name, stored beside the identity.
fn theme_path() -> std::path::PathBuf {
    identity_store::default_path().with_file_name("theme")
}

fn load_theme_name() -> String {
    std::fs::read_to_string(theme_path())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Honey".to_string())
}

fn save_theme_name(name: &str) {
    let path = theme_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, name);
}

/// Read the OS clipboard as text, for the Paste buttons.
fn paste_clipboard() -> Option<String> {
    arboard::Clipboard::new().ok()?.get_text().ok()
}

/// The identity persists across launches and is shared with the CLI, so both are
/// the same "device" and see the same servers. See `identity_store` for why.
fn load_or_create_identity() -> Identity {
    identity_store::load_or_create(&identity_store::default_path())
}

// ---------------------------------------------------------------- widgets

/// The app's primary button: accent fill, contrasting label.
fn primary(ui: &mut egui::Ui, palette: &Palette, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(
            RichText::new(label)
                .color(palette.on_accent)
                .strong(),
        )
        .fill(palette.accent)
        .min_size(egui::vec2(ui.available_width().min(140.0), 30.0)),
    )
}

fn label_small(ui: &mut egui::Ui, palette: &Palette, text: &str) {
    ui.label(RichText::new(text).small().color(palette.muted));
}

// ---------------------------------------------------------------- ui

impl eframe::App for HiveApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Ok(msg) = self.rx.try_recv() {
            self.busy = false;
            match msg {
                Msg::Loaded {
                    state,
                    name,
                    channels,
                    messages,
                    keyed,
                } => {
                    let server_ids = vec![
                        state.secret.keys.pid.clone(),
                        state.secret.id().to_string(),
                    ];
                    self.realtime = None;

                    self.server = Some(state);
                    self.server_name = name.or(self.server_name.take());
                    self.rename_input = self.server_name.clone().unwrap_or_default();
                    self.current = channels.first().cloned();
                    self.channels = channels;
                    self.messages = messages;
                    self.current_keyed = keyed;
                    self.status = Some("connected".into());
                    self.error = None;

                    // Live updates: one websocket per open server.
                    let config = self.config.clone();
                    let tx = self.tx.clone();
                    let ctx = self.egui_ctx.clone();
                    self.runtime.spawn(async move {
                        match hive_core::realtime::subscribe(config, server_ids).await {
                            Ok(subscription) => {
                                if tx.send(Msg::Live(subscription)).is_err() {
                                    // The window is gone; dropping it aborts the task.
                                }
                            }
                            Err(e) => {
                                let _ = tx.send(Msg::Failed(format!("live updates: {e}")));
                            }
                        }
                        ctx.request_repaint();
                    });
                }
                Msg::Live(subscription) => {
                    self.realtime = Some(subscription);
                    self.status = Some("live".into());
                }
                Msg::SignedIn {
                    username,
                    identity,
                    recovery,
                } => {
                    self.identity = identity;
                    self.account_name = Some(username.clone());
                    self.recovery_code = recovery;
                    self.account_pass.clear();
                    self.status = Some(format!("signed in as {username}"));
                    self.error = None;

                    // The uid just changed, so anything already open was seen under
                    // the old identity: reload rather than show a half-truth.
                    if self.secret.is_some() {
                        self.load_server();
                    }
                }
                Msg::Joined(secret) => {
                    self.invite = Some(secret.fragment());
                    self.secret = Some(secret);
                    self.status = Some("joined".into());
                    self.load_server();
                }
                Msg::Rows { rows, keyed } => {
                    self.current_keyed = keyed;
                    let bad = rows.iter().filter(|m| !m.trusted).count();
                    self.status = Some(format!(
                        "{} message(s){}",
                        rows.len(),
                        if bad > 0 {
                            format!(" — {bad} did not verify")
                        } else {
                            String::new()
                        }
                    ));
                    self.messages = rows;
                }
                Msg::Posted => self.reload_current(),
                Msg::Wrote => self.load_server(),
                Msg::Failed(e) => {
                    self.error = Some(e);
                    self.status = Some("error".into());
                }
            }
        }

        // Live rows: a row for the open channel means the log has changed, so
        // refetch it (an edit or a reaction needs the whole fold, not one new item).
        if let Some(subscription) = self.realtime.as_mut() {
            while let Ok(event) = subscription.events.try_recv() {
                match event {
                    hive_core::realtime::RealtimeEvent::Row(row) => {
                        if self
                            .current
                            .as_ref()
                            .is_some_and(|channel| channel.room == row.room)
                        {
                            self.live_dirty = true;
                        }
                    }
                    hive_core::realtime::RealtimeEvent::Joined => {
                        self.status = Some("live".into());
                    }
                    hive_core::realtime::RealtimeEvent::Error(e) => {
                        self.status = Some(format!("live: {e}"));
                    }
                }
            }
        }

        if self.live_dirty && !self.busy {
            self.live_dirty = false;
            self.reload_current();
        }

        if self.screen == Screen::Land {
            self.landing(ui);
        } else {
            self.server_ui(ui);
        }

        if self.settings_open {
            self.settings_window(ui);
        }
    }
}

impl HiveApp {
    fn reload_current(&mut self) {
        if let Some(channel) = self.current.clone() {
            self.select(channel);
        }
    }

    fn landing(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(self.palette.bg))
            .show(ui, |ui| {
                ui.add_space((ui.available_height() * 0.12).max(16.0));

                ui.vertical_centered(|ui| {
                    ui.set_max_width(520.0);
                    ui.label(RichText::new("Hive Lite").size(44.0).strong().color(self.palette.accent));
                    ui.label(
                        RichText::new("encrypted chat · the key is in the invite link")
                            .color(self.palette.muted),
                    );

                    ui.add_space(26.0);

                    egui::Frame::NONE
                        .fill(self.palette.bg2)
                        .stroke(egui::Stroke::new(1.0, self.palette.line))
                        .corner_radius(12)
                        .inner_margin(egui::Margin::same(22))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());

                            label_small(ui, &self.palette, "CREATE A SERVER");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.create_name)
                                    .hint_text("name it something")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(6.0);
                            if primary(ui, &self.palette, "Create").clicked() {
                                self.create_server();
                            }

                            ui.add_space(20.0);
                            label_small(ui, &self.palette, "OPEN AN INVITE");
                            ui.horizontal(|ui| {
                                let width = (ui.available_width() - 72.0).max(120.0);
                                ui.add_sized(
                                    [width, 26.0],
                                    egui::TextEdit::singleline(&mut self.join_input)
                                        .hint_text("#secret or a full invite link"),
                                );
                                // A real Paste button: Ctrl+V also works now that the
                                // clipboard feature is on, but a button cannot be
                                // defeated by a platform clipboard quirk.
                                if ui.button("Paste").clicked() {
                                    if let Some(text) = paste_clipboard() {
                                        self.join_input = text.trim().to_string();
                                    }
                                }
                            });
                            ui.add_space(6.0);
                            if ui.button("Open").clicked() {
                                self.open_link();
                            }
                        });

                    ui.add_space(16.0);

                    egui::Frame::NONE
                        .fill(self.palette.bg2)
                        .stroke(egui::Stroke::new(1.0, self.palette.line))
                        .corner_radius(12)
                        .inner_margin(egui::Margin::same(22))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());

                            label_small(ui, &self.palette, "ACCOUNT");
                            ui.label(
                                RichText::new(
                                    "Without an account this device is the identity. With one, \
                                     the key is in the vault and follows you.",
                                )
                                .small()
                                .color(self.palette.muted),
                            );
                            ui.add_space(6.0);

                            ui.add(
                                egui::TextEdit::singleline(&mut self.account_user)
                                    .hint_text("username")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.account_pass)
                                    .password(true)
                                    .hint_text("password")
                                    .desired_width(f32::INFINITY),
                            );

                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                if primary(ui, &self.palette, "Sign in").clicked() {
                                    self.sign_in();
                                }
                                if ui.button("Create account").clicked() {
                                    self.sign_up();
                                }
                            });

                            if let Some(name) = self.account_name.clone() {
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(format!("signed in as {name}"))
                                        .small()
                                        .color(self.palette.good),
                                );
                            }
                        });

                    if let Some(code) = self.recovery_code.clone() {
                        ui.add_space(14.0);
                        egui::Frame::NONE
                            .fill(self.palette.bg3)
                            .stroke(egui::Stroke::new(1.0, self.palette.accent))
                            .corner_radius(10)
                            .inner_margin(egui::Margin::same(16))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new("write down your recovery code")
                                        .small()
                                        .color(self.palette.accent),
                                );
                                ui.label(RichText::new(&code).size(20.0).strong());
                                ui.label(
                                    RichText::new(
                                        "It is shown once, and it is the only way back in if \
                                         the password is lost.",
                                    )
                                    .small()
                                    .color(self.palette.muted),
                                );
                            });
                    }

                    if let Some(e) = self.error.clone() {
                        ui.add_space(10.0);
                        ui.label(RichText::new(e).color(self.palette.danger));
                    }

                    ui.add_space(14.0);
                    ui.label(
                        RichText::new(format!("this device signs as {}", self.identity.uid()))
                            .small()
                            .color(self.palette.muted),
                    );
                });
            });
    }

    fn server_ui(&mut self, ui: &mut egui::Ui) {
        // Responsive enough to matter: below this width the channel list would
        // squeeze the chat, so it folds behind a button instead.
        let narrow = ui.available_width() < 780.0;

        egui::Panel::top("top").frame(egui::Frame::NONE.fill(self.palette.bg2)).show(ui, |ui| {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if narrow && ui.button("☰").on_hover_text("channels").clicked() {
                    self.side_open = !self.side_open;
                }
                ui.label(RichText::new("Hive Lite").size(18.0).strong().color(self.palette.accent));

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Refresh").clicked() {
                        self.reload_current();
                    }
                    if ui.button("⚙ Settings").clicked() {
                        self.settings_open = true;
                    }
                    if self.busy {
                        ui.spinner();
                    }
                });
            });
            ui.add_space(6.0);
        });

        let show_side = !narrow || self.side_open;
        if show_side {
            egui::Panel::left("side")
                .resizable(!narrow)
                .default_size(260.0)
                .frame(egui::Frame::NONE.fill(self.palette.bg2))
                .show(ui, |ui| {
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        ui.label(
                        RichText::new(self.server_name.clone().unwrap_or_else(|| "(unnamed)".into()))
                            .strong()
                            .size(16.0),
                    );
                });

                if let Some(state) = &self.server {
                    ui.label(
                        RichText::new(short(state.secret.id(), 18))
                            .small()
                            .monospace()
                            .color(self.palette.muted),
                    );

                    if state.is_protected() {
                        let text = if state.unlocked() {
                            format!("protected · key version {}", state.epoch())
                        } else {
                            format!("locked · key version {}", state.epoch())
                        };
                        ui.label(RichText::new(text).small().color(if state.unlocked() {
                            self.palette.muted
                        } else {
                            self.palette.danger
                        }));
                    }
                }

                ui.add_space(10.0);
                if let Some(invite) = self.invite.clone() {
                    if ui.button("Copy invite secret").clicked() {
                        ui.ctx().copy_text(invite);
                        self.status = Some("invite secret copied".into());
                    }
                }

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(10.0);
                label_small(ui, &self.palette, "CHANNELS");

                let mut pick = None;
                for channel in &self.channels {
                    let selected = self
                        .current
                        .as_ref()
                        .map(|c| c.id == channel.id)
                        .unwrap_or(false);

                    let text = RichText::new(format!("# {}", channel.name)).color(if selected {
                        self.palette.on_accent
                    } else {
                        self.palette.text
                    });

                    let button = egui::Button::new(text)
                        .fill(if selected { self.palette.accent } else { Color32::TRANSPARENT })
                        .min_size(egui::vec2(ui.available_width(), 26.0));

                    if ui.add(button).clicked() {
                        pick = Some(channel.clone());
                    }
                }
                if let Some(c) = pick {
                    self.select(c);
                }

                if self.channels.is_empty() {
                    ui.label(
                        RichText::new("no channels yet — add one in Settings")
                            .small()
                            .color(self.palette.muted),
                    );
                }
                });
        }

        egui::Panel::bottom("statusbar")
            .frame(egui::Frame::NONE.fill(self.palette.bg2))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let text = self
                        .error
                        .clone()
                        .or_else(|| self.status.clone())
                        .unwrap_or_else(|| "ready".into());
                    let color = if self.error.is_some() { self.palette.danger } else { self.palette.muted };
                    ui.label(RichText::new(text).small().color(color));

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("you {}", short(&self.identity.uid(), 8)))
                                .small()
                                .color(self.palette.muted),
                        );
                    });
                });
            });

        egui::Panel::bottom("composer")
            .frame(egui::Frame::NONE.fill(self.palette.bg))
            .show(ui, |ui| {
                ui.add_space(8.0);

                if let Some((id, preview)) = self.reply_to.clone() {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("↩ replying to #{id}  {preview}"))
                                .small()
                                .color(self.palette.muted),
                        );
                        if ui.small_button("cancel").clicked() {
                            self.reply_to = None;
                        }
                    });
                }

                if let Some((id, _)) = self.editing.clone() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("✏ editing #{id}")).small().color(self.palette.accent));
                        if ui.small_button("cancel").clicked() {
                            self.editing = None;
                            self.draft.clear();
                        }
                    });
                }

                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    self.reply_to = None;
                    self.editing = None;
                }

                ui.horizontal(|ui| {
                    let can_send = self.current.is_some();

                    ui.add_enabled_ui(can_send, |ui| {
                        let hint = if self.editing.is_some() {
                            "Edit the message, Enter to save".to_string()
                        } else {
                            match &self.current {
                                Some(c) => format!("Message #{}", c.name),
                                None => "Message".into(),
                            }
                        };

                        let response = ui.add_sized(
                            [ui.available_width() - 96.0, 32.0],
                            egui::TextEdit::singleline(&mut self.draft)
                                .hint_text(hint)
                                .desired_width(f32::INFINITY),
                        );

                        let entered = response.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));

                        if (primary(ui, &self.palette, "Send").clicked() || entered)
                            && !self.draft.trim().is_empty()
                        {
                            self.send();
                            response.request_focus();
                        }
                    });
                });
                ui.add_space(8.0);
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(self.palette.bg))
            .show(ui, |ui| {
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let title = match &self.current {
                        Some(c) => format!("# {}", c.name),
                        None => "No channel".into(),
                    };
                    ui.label(RichText::new(title).strong().size(16.0));
                    ui.label(
                        RichText::new(format!("{} messages", self.messages.len()))
                            .small()
                            .color(self.palette.muted),
                    );
                });
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(8.0);

                let mut actions: Vec<UiAction> = Vec::new();

                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for m in &self.messages {
                            let mine = m.uid == self.identity.uid();

                            if let Some(target) = m.reply_to {
                                ui.label(
                                    RichText::new(format!("↩ replying to #{target}"))
                                        .small()
                                        .color(self.palette.muted),
                                );
                            }

                            let row = ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(&m.when).small().monospace().color(self.palette.muted),
                                )
                                .on_hover_text(format!("row #{}", m.id));

                                let who = if mine {
                                    "you".to_string()
                                } else {
                                    short(&m.uid, 8)
                                };
                                ui.label(
                                    RichText::new(who)
                                        .small()
                                        .monospace()
                                        .color(if mine { self.palette.accent } else { self.palette.link }),
                                );

                                if m.edited {
                                    ui.label(RichText::new("(edited)").small().color(self.palette.muted));
                                }

                                ui.label(
                                    RichText::new(&m.text)
                                        .color(if m.trusted { self.palette.text } else { self.palette.danger }),
                                );
                            });

                            if !m.trusted {
                                ui.label(
                                    RichText::new(format!("⚠ {}", m.why))
                                        .small()
                                        .color(self.palette.danger),
                                );
                            } else if !m.reactions.is_empty() || row.response.hovered() {
                                ui.horizontal(|ui| {
                                    // Existing reactions, clickable to toggle.
                                    for (emoji, count) in m.reactions.clone() {
                                        let is_mine = m.mine.contains(&emoji);
                                        let label = format!("{emoji} {count}");
                                        let button = egui::Button::new(
                                            RichText::new(label).small().color(if is_mine {
                                                self.palette.on_accent
                                            } else {
                                                self.palette.muted
                                            }),
                                        )
                                        .fill(if is_mine { self.palette.accent } else { self.palette.bg3 });

                                        if ui.add(button).clicked() {
                                            actions.push(UiAction::React(
                                                m.id,
                                                emoji.clone(),
                                                !is_mine,
                                            ));
                                        }
                                    }

                                    // Quick reactions.
                                    for (emoji, glyph) in
                                        [("👍", "👍"), ("❤️", "❤"), ("😂", "😂")]
                                    {
                                        let button = egui::Button::new(
                                            RichText::new(glyph).small().color(self.palette.muted),
                                        )
                                        .fill(Color32::TRANSPARENT);

                                        if ui.add(button).on_hover_text("react").clicked() {
                                            let on = !m.mine.iter().any(|e| e == emoji);
                                            actions.push(UiAction::React(
                                                m.id,
                                                emoji.to_string(),
                                                on,
                                            ));
                                        }
                                    }

                                    if ui.small_button("↩").on_hover_text("reply").clicked() {
                                        actions.push(UiAction::Reply(m.id));
                                    }

                                    if mine {
                                        if ui.small_button("✏").on_hover_text("edit").clicked() {
                                            actions.push(UiAction::Edit(m.id));
                                        }
                                        if ui.small_button("🗑").on_hover_text("delete").clicked() {
                                            actions.push(UiAction::Delete(m.id));
                                        }
                                    }
                                });
                            }

                            ui.add_space(8.0);
                        }

                        if self.messages.is_empty() {
                            ui.add_space(20.0);
                            ui.label(
                                RichText::new("Nothing here yet. Say something.")
                                    .color(self.palette.muted),
                            );
                        }
                    });

                // Applied after the loop: the loop borrows `self.messages`.
                for action in actions {
                    match action {
                        UiAction::React(id, emoji, on) => self.react(id, &emoji, on),
                        UiAction::Reply(id) => {
                            let preview = self
                                .messages
                                .iter()
                                .find(|m| m.id == id)
                                .map(|m| short(&m.text, 40))
                                .unwrap_or_default();
                            self.reply_to = Some((id, preview));
                        }
                        UiAction::Edit(id) => {
                            if let Some(m) = self.messages.iter().find(|m| m.id == id) {
                                self.draft = m.text.clone();
                                self.editing = Some((id, m.text.clone()));
                            }
                        }
                        UiAction::Delete(id) => self.delete_message(id),
                    }
                }
            });
    }

    fn settings_window(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut open = self.settings_open;

        egui::Window::new("Server settings")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(440.0)
            .show(&ctx, |ui| {
                label_small(ui, &self.palette, "SERVER NAME");
                ui.add(
                    egui::TextEdit::singleline(&mut self.rename_input)
                        .hint_text("server name")
                        .desired_width(f32::INFINITY),
                );
                if ui.button("Save name").clicked() {
                    self.rename_server();
                }

                ui.add_space(18.0);
                label_small(ui, &self.palette, "NEW CHANNEL");
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_channel_input)
                        .hint_text("channel name")
                        .desired_width(f32::INFINITY),
                );
                if ui.button("Create channel").clicked() {
                    self.add_channel();
                }

                ui.add_space(18.0);
                label_small(ui, &self.palette, "INVITE");
                if let Some(invite) = self.invite.clone() {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("#{invite}")).monospace().small());
                    });
                    if ui.button("Copy invite secret").clicked() {
                        ctx.copy_text(invite);
                    }
                    ui.label(
                        RichText::new(
                            "Anyone with this can read and post. Send it privately.",
                        )
                        .small()
                        .color(self.palette.muted),
                    );
                }

                ui.add_space(18.0);
                label_small(ui, &self.palette, "THEME");
                ui.horizontal_wrapped(|ui| {
                    for (name, palette) in Palette::all() {
                        let selected = self.theme_name == name;
                        let text = RichText::new(name).color(if selected {
                            palette.on_accent
                        } else {
                            palette.text
                        });

                        let button = egui::Button::new(text)
                            .fill(if selected { palette.accent } else { palette.bg3 });

                        if ui.add(button).clicked() {
                            self.palette = palette;
                            self.theme_name = name.to_string();
                            theme::apply(&ctx, &palette);
                            save_theme_name(name);
                        }
                    }
                });
                ui.label(
                    RichText::new("Colours only: no layout or effects change.")
                        .small()
                        .color(self.palette.muted),
                );

                ui.add_space(14.0);
                label_small(ui, &self.palette, "CHANNELS");
                for channel in &self.channels {
                    ui.label(RichText::new(format!("# {}  ·  {}", channel.name, short(&channel.room, 10))).small().color(self.palette.muted));
                }

                if let Some(e) = self.error.clone() {
                    ui.add_space(10.0);
                    ui.label(RichText::new(e).color(self.palette.danger));
                }
            });

        self.settings_open = open;
    }
}

// ---------------------------------------------------------------- selftest

/// The GUI's data path, without a window.
fn selftest() -> Result<(), Box<dyn std::error::Error>> {
    let secret = std::env::var("HIVE_SELFTEST_SECRET")
        .map_err(|_| "set HIVE_SELFTEST_SECRET to the server's #fragment")?;

    let runtime = tokio::runtime::Runtime::new()?;

    runtime.block_on(async {
        let server = ServerSecret::from_link(&secret)?;
        let rest = Rest::new(SupabaseConfig::from_env()?)?;
        let identity = load_or_create_identity();

        let state = ServerState::load(&rest, server, &identity).await?;
        let meta = rest.oldest(state.secret.meta_room(), 500).await?;

        let name = read_server_name(&state, &meta).unwrap_or_else(|| "(unnamed)".to_string());
        let channels = channels_from_log_with(&state.secret, &meta, |row| {
            state.open(state.secret.meta_room(), row)
        })?;

        println!("server   {name}");
        println!("id       {}", state.secret.id());
        println!(
            "kind     {}{}",
            if state.is_protected() {
                "protected"
            } else {
                "unprotected"
            },
            if state.is_protected() {
                format!(", key version {}", state.epoch())
            } else {
                String::new()
            }
        );
        println!("channels {}", channels.len());

        let mut total = 0;
        let mut bad = 0;

        for channel in &channels {
            let rows = rest.recent(&channel.room, 20).await?;
            println!("\n#{0}  ({1} rows)", channel.name, rows.len());

            for row in rows.iter().rev() {
                let shown = fold(std::slice::from_ref(row), &state, channel, &identity.uid());
                let Some(message) = shown.into_iter().next() else {
                    continue;
                };
                total += 1;
                if !message.trusted {
                    bad += 1;
                }
                println!(
                    "  {}  {:<8}  {:<4} {}",
                    message.when,
                    message.uid,
                    if message.trusted { "ok" } else { "BAD" },
                    message.text
                );
            }
        }

        println!("\n{total} message(s), {bad} untrusted");
        if bad > 0 {
            return Err("at least one message did not verify".into());
        }
        Ok(())
    })
}
