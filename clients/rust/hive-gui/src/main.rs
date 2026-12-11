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

/// Paint the Windows title bar to match the app instead of leaving a white strip
/// above a dark window.
///
/// The caption is composited by DWM, so egui's palette cannot reach it; these are
/// documented DWM attributes (dark mode 20, caption colour 35, text colour 36).
/// Failures are ignored: a default title bar is not a reason to refuse to start.
#[cfg(target_os = "windows")]
fn match_title_bar(cc: &eframe::CreationContext<'_>, palette: &Palette) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut core::ffi::c_void,
            attribute: u32,
            value: *const core::ffi::c_void,
            size: u32,
        ) -> i32;
    }

    let Ok(handle) = cc.window_handle() else {
        return;
    };
    let RawWindowHandle::Win32(win32) = handle.as_raw() else {
        return;
    };
    let hwnd = win32.hwnd.get() as *mut core::ffi::c_void;

    // COLORREF is 0x00BBGGRR.
    let color_ref = |c: egui::Color32| -> u32 {
        u32::from(c.b()) << 16 | u32::from(c.g()) << 8 | u32::from(c.r())
    };

    let dark: i32 = 1;
    let caption = color_ref(palette.bg2);
    let text = color_ref(palette.text);
    let border = color_ref(palette.line);

    unsafe {
        DwmSetWindowAttribute(hwnd, 20, (&dark as *const i32).cast(), 4);
        DwmSetWindowAttribute(hwnd, 35, (&caption as *const u32).cast(), 4);
        DwmSetWindowAttribute(hwnd, 36, (&text as *const u32).cast(), 4);
        DwmSetWindowAttribute(hwnd, 34, (&border as *const u32).cast(), 4);
    }
}

#[cfg(not(target_os = "windows"))]
fn match_title_bar(_cc: &eframe::CreationContext<'_>, _palette: &Palette) {}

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
            .with_inner_size([1080.0, 740.0])
            .with_min_inner_size([620.0, 460.0])
            .with_title("Hive Lite"),
        ..Default::default()
    };

    // `--open <secret>` (or HIVE_SECRET) opens a server straight away.
    let args: Vec<String> = std::env::args().collect();
    let autostart = args
        .iter()
        .position(|a| a == "--open")
        .and_then(|i| args.get(i + 1).cloned())
        .or_else(|| std::env::var("HIVE_SECRET").ok())
        .filter(|s| !s.trim().is_empty());

    // An app remembers where you were. If this device has opened a server before,
    // launch into it instead of the form — being signed in should never look like
    // being logged out.
    let remembered = load_ui_state();
    let autostart = autostart.or_else(|| remembered.last_server.clone());

    eframe::run_native(
        "Hive Lite",
        options,
        Box::new(move |cc| {
            let theme_name = load_theme_name();
            let palette = Palette::by_name(&theme_name);
            theme::apply(&cc.egui_ctx, &palette);
            match_title_bar(cc, &palette);
            Ok(Box::new(HiveApp::new(
                cc,
                palette,
                theme_name,
                autostart.clone(),
            )))
        }),
    )
}

// ---------------------------------------------------------------- state

/// One message as the UI shows it, after the channel's whole log has been folded.
struct Shown {
    id: i64,
    when: String,
    /// When the row was created, for grouping decisions.
    at_ms: i64,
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
    /// Attachments referenced by this message.
    files: Vec<hive_core::files::FileRef>,
}

impl Shown {
    fn from_message(message: &hive_core::actions::Message, me: &str) -> Self {
        Self {
            id: message.id,
            when: message.at.format("%H:%M:%S").to_string(),
            at_ms: message.at.timestamp_millis(),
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
            files: Vec::new(),
        }
    }
}

/// Which panel the first screen is showing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LandingTab {
    SignIn,
    Create,
    Server,
}

/// A destructive action waiting for confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Confirm {
    Protect,
    Rotate,
}

enum UiAction {
    React(i64, String, bool),
    Reply(i64),
    Edit(i64),
    Delete(i64),
    Save(hive_core::files::FileRef),
}

enum Msg {
    /// A server finished loading: settings log replayed, first channel's messages read.
    Loaded {
        state: ServerState,
        name: Option<String>,
        channels: Vec<Channel>,
        messages: Vec<Shown>,
        log: hive_core::actions::ChannelLog,
        keyed: bool,
        unread: std::collections::BTreeMap<String, usize>,
        mentions: std::collections::BTreeMap<String, usize>,
        roster: Vec<hive_core::chankeys::Member>,
        gov: Box<hive_core::roles::Gov>,
    },
    Rows {
        rows: Vec<Shown>,
        log: hive_core::actions::ChannelLog,
        keyed: bool,
        last_id: i64,
    },
    Posted,
    /// The lobby let us in: a server secret came back from a member.
    Joined(ServerSecret),
    /// Signed in or signed up: the identity now comes from the account vault.
    SignedIn {
        username: String,
        identity: Identity,
        servers: Vec<hive_core::account_store::ServerEntry>,
        recovery: Option<String>,
    },
    /// A realtime subscription is live.
    Live(hive_core::realtime::Realtime),
    /// A saved session was still valid: this account is signed in.
    Resumed(String),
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
    landing_tab: LandingTab,
    join_input: String,
    create_name: String,
    account_user: String,
    account_pass: String,
    account_name: Option<String>,
    recovery_code: Option<String>,
    /// Keep the session token on disk, so the next launch is signed in.
    remember_me: bool,
    /// Servers this device knows, so they can be reopened without a secret.
    known: Vec<hive_core::account_store::ServerEntry>,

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
    /// Who is online right now (presence projection) and who is typing.
    online: Vec<hive_core::live::Presence>,
    typing: std::collections::BTreeMap<String, (String, String, i64)>,
    last_typing_sent: i64,

    /// Roster and governance for the open server, for the member panel and for
    /// permission checks.
    roster: Vec<hive_core::chankeys::Member>,
    gov: hive_core::roles::Gov,
    members_open: bool,

    /// Unread counts and mention counts per channel id, for the open server.
    unread: std::collections::BTreeMap<String, usize>,
    mentions: std::collections::BTreeMap<String, usize>,

    /// The folded log behind `messages`, kept so live rows can be applied in place.
    log: hive_core::actions::ChannelLog,
    invite: Option<String>,

    /// Live row feed for the open server, if connected.
    realtime: Option<hive_core::realtime::Realtime>,
    /// A live row arrived for the open channel; refetch when the UI is free.
    live_dirty: bool,
    /// On a narrow window the channel list collapses behind this.
    side_open: bool,
    /// The server switcher window.
    servers_open: bool,

    /// The colours currently in use, and the name to persist.
    palette: Palette,
    theme_name: String,
    /// A server to open on the first frame (`--open <secret>` or `HIVE_SECRET`).
    autostart: Option<String>,
    /// The server and channel to reopen next launch.
    ui_state: UiState,
    /// A key operation waiting for the user to confirm it.
    confirm: Option<Confirm>,
    /// Whether we have tried to resume a saved session this run.
    resume_attempted: bool,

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
    /// A modal for the two operations that change keys and cannot be undone.
    fn confirm_window(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let Some(action) = self.confirm else { return };
        let palette = self.palette;

        let mut cancel = false;
        let mut go = false;

        egui::Window::new("Confirm")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .default_width(440.0)
            .show(&ctx, |ui| {
                let (title, detail) = match action {
                    Confirm::Protect => (
                        "Protect this server?",
                        "Everyone still in the server gets a fresh key, and from then on the \
                         database refuses posts without it. The invite link stops being the key. \
                         Anyone not reachable loses access. This cannot be undone.",
                    ),
                    Confirm::Rotate => (
                        "Rotate the key?",
                        "A new key version goes to every member this client can reach. Anyone it \
                         cannot reach will not read what is posted afterwards. This cannot be \
                         undone.",
                    ),
                };

                ui.label(RichText::new(title).strong().size(15.0));
                ui.add_space(6.0);
                ui.label(RichText::new(detail).size(12.5).color(palette.muted));
                ui.add_space(16.0);

                ui.horizontal(|ui| {
                    if ui.button("Cancel").clicked() {
                        cancel = true;
                    }
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Yes, rotate")
                                    .color(palette.on_accent)
                                    .strong(),
                            )
                            .fill(palette.accent),
                        )
                        .clicked()
                    {
                        go = true;
                    }
                });
            });

        if cancel {
            self.confirm = None;
        }

        if go {
            self.confirm = None;
            match action {
                Confirm::Protect => self.protect_server(),
                Confirm::Rotate => self.rotate_key(Vec::new()),
            }
        }
    }

    fn new(
        cc: &eframe::CreationContext<'_>,
        palette: Palette,
        theme_name: String,
        autostart: Option<String>,
    ) -> Self {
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
            landing_tab: LandingTab::SignIn,
            join_input: String::new(),
            create_name: String::new(),
            account_user: String::new(),
            account_pass: String::new(),
            account_name: None,
            recovery_code: None,
            remember_me: true,
            known: load_known_servers(),
            secret: None,
            server: None,
            server_name: None,
            channels: Vec::new(),
            current: None,
            current_keyed: false,
            messages: Vec::new(),
            log: hive_core::actions::ChannelLog::new(),
            roster: Vec::new(),
            gov: hive_core::roles::Gov::default(),
            members_open: false,
            online: Vec::new(),
            typing: std::collections::BTreeMap::new(),
            last_typing_sent: 0,
            unread: std::collections::BTreeMap::new(),
            mentions: std::collections::BTreeMap::new(),
            invite: None,
            realtime: None,
            live_dirty: false,
            side_open: true,
            servers_open: false,
            palette,
            theme_name,
            resume_attempted: false,
            autostart,
            ui_state: load_ui_state(),
            confirm: None,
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
        self.error = None;
        self.status = Some("signing in…".into());
        let remember = self.remember_me;
        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.runtime.spawn(async move {
            // Each step is labelled: "it didn't work" is useless, "opening the
            // vault: wrong password" is actionable.
            let step = |name: &str, e: hive_core::Error| {
                hive_core::Error::Unsupported(format!("{name}: {e}"))
            };

            let result = async {
                let rest = Rest::new(config)?;
                let creds = account::derive(&username, &password)?;

                let version = account::kdf_version(&rest, &creds.username)
                    .await
                    .map_err(|e| step("checking the account", e))?;

                // `vault_key` unlocks the identity and the server list;
                // `recovery` is Some when this sign-in had to upgrade a legacy account.
                let (session, vault_key, recovery) = if version == 2 {
                    let session = account::login(&rest, &creds).await.map_err(|e| {
                        step(
                            "signing in (username must exist; 3-24 chars, a-z 0-9 . _ -)",
                            e,
                        )
                    })?;

                    let record_value = account_store::get_data(&rest, &session.token, "vault")
                        .await
                        .map_err(|e| step("reading the vault", e))?
                        .ok_or_else(|| {
                            hive_core::Error::Crypto(
                                "this account has no vault record stored".into(),
                            )
                        })?;
                    let record: account::VaultRecord =
                        serde_json::from_value(record_value).map_err(|e| {
                            hive_core::Error::Crypto(format!("vault record is malformed: {e}"))
                        })?;

                    let vault_key = account::unwrap_vault(
                        &record,
                        &creds.vault_key,
                        account::VaultHalf::Password,
                    )
                    .ok_or_else(|| {
                        hive_core::Error::Crypto(
                            "opening the vault: that password does not fit it".into(),
                        )
                    })?;

                    (session, vault_key, None)
                } else {
                    // A legacy account: the server still holds bcrypt(password), so the
                    // raw password signs in once, and the account is upgraded to the
                    // current scheme before anything else happens.
                    let session = account::login_v1(&rest, &username, &password)
                        .await
                        .map_err(|e| step("signing in to an old account", e))?;

                    let vault_key = account::new_vault_key();
                    let new_recovery = account::new_recovery_code();
                    let rc = account::derive_recovery(&session.username, &new_recovery)?;
                    let record =
                        account::wrap_vault(&vault_key, &creds.vault_key, &rc.vault_key)?;

                    account::upgrade_kdf(
                        &rest,
                        &session.token,
                        &password,
                        &creds.auth_hex,
                        &rc.auth_hex,
                        &record,
                    )
                    .await
                    .map_err(|e| step("upgrading this account to the new sign-in", e))?;

                    (session, vault_key, Some(new_recovery))
                };

                let stored = account_store::load_identity(&rest, &session.token, &vault_key)
                    .await
                    .map_err(|e| step("restoring the identity", e))?;

                let identity = match &stored {
                    Some(id) => id.clone(),
                    None => identity_store::load_or_create(&identity_store::default_path()),
                };

                // Deliberately NOT uploading this device's identity when the account has
                // none. Doing so would put a different key in the vault, and the user's
                // browser — which may be holding its own identity it simply has not
                // synced yet — would adopt ours on its next boot, changing their uid and
                // orphaning every key wrapped to the old one. Only account creation may
                // put an identity in a vault.

                // The server list is the other half of "signing in": without it the
                // account opens and looks empty.
                let mut servers = account_store::load_servers(&rest, &session.token, &vault_key)
                    .await
                    .map_err(|e| step("reading the server list", e))?
                    .unwrap_or_default();

                if servers.is_empty() {
                    servers = load_known_servers();
                }

                identity_store::save(&identity_store::default_path(), &identity).ok();
                if remember {
                    let _ = identity_store::save_session(&session.token);
                } else {
                    identity_store::clear_session();
                }

                Ok::<_, hive_core::Error>((session.username, identity, servers, recovery))
            }
            .await;

            let msg = match result {
                Ok((username, identity, servers, recovery)) => Msg::SignedIn {
                    username,
                    identity,
                    servers,
                    recovery,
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
        self.error = None;
        self.status = Some("creating the account…".into());
        let remember = self.remember_me;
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
                if remember {
                    let _ = identity_store::save_session(&session.token);
                } else {
                    identity_store::clear_session();
                }

                Ok::<_, hive_core::Error>((session.username, identity, code))
            }
            .await;

            let msg = match result {
                Ok((username, identity, code)) => Msg::SignedIn {
                    username,
                    identity,
                    servers: Vec::new(),
                    recovery: Some(code),
                },
                Err(e) => Msg::Failed(e.to_string()),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    /// Add servers to the known list, keeping one entry per secret.
    fn merge_known(&mut self, servers: Vec<hive_core::account_store::ServerEntry>) -> usize {
        let mut added = 0;

        for entry in servers {
            if entry.secret.is_empty() {
                continue;
            }

            match self.known.iter_mut().find(|k| k.secret == entry.secret) {
                Some(existing) => existing.name = entry.name,
                None => {
                    self.known.push(entry);
                    added += 1;
                }
            }
        }

        if added > 0 {
            save_known_servers(&self.known);
        }
        added
    }

    /// Remember the server that just loaded, so it can be reopened later.
    fn remember_server(&mut self, name: &str, secret: &str) {
        let entry = hive_core::account_store::ServerEntry {
            name: name.to_string(),
            secret: secret.to_string(),
        };

        match self.known.iter_mut().find(|k| k.secret == entry.secret) {
            Some(existing) => existing.name = entry.name,
            None => self.known.push(entry),
        }

        save_known_servers(&self.known);
    }

    /// Protect this server: register it and move everybody to a fresh epoch-1 key.
    fn protect_server(&mut self) {
        let Some(state) = self.server.clone() else { return };
        self.busy = true;
        self.error = None;

        let identity = self.identity.clone();
        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let meta = rest.oldest(state.secret.meta_room(), 500).await?;
                let members: Vec<(String, Vec<u8>)> =
                    hive_core::chankeys::roster(&meta, &state)
                        .into_iter()
                        .filter_map(|m| m.ek.map(|ek| (m.uid, ek)))
                        .collect();

                hive_core::protect::protect_existing(&rest, &state.secret, &identity, &members)
                    .await
            }
            .await;

            let _ = tx.send(match result {
                Ok(_) => Msg::Wrote,
                Err(e) => Msg::Failed(format!("protect: {e}")),
            });
            ctx.request_repaint();
        });
    }

    /// Rotate the key, leaving out anyone named in `exclude`.
    fn rotate_key(&mut self, exclude: Vec<String>) {
        let Some(state) = self.server.clone() else { return };
        self.busy = true;
        self.error = None;

        let identity = self.identity.clone();
        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let meta = rest.oldest(state.secret.meta_room(), 500).await?;
                let members: Vec<(String, Vec<u8>)> =
                    hive_core::chankeys::roster(&meta, &state)
                        .into_iter()
                        .filter_map(|m| m.ek.map(|ek| (m.uid, ek)))
                        .collect();

                hive_core::protect::rotate(
                    &rest,
                    &state.secret,
                    &identity,
                    &state.ring,
                    &members,
                    &exclude,
                    Some(&pending_rotation_path()),
                )
                .await
            }
            .await;

            let _ = tx.send(match result {
                Ok(version) => {
                    Msg::Failed(format!("rotated to key version {version}"))
                }
                Err(e) => Msg::Failed(format!("rotate: {e}")),
            });
            ctx.request_repaint();
        });
    }

    /// Leave the open server and go back to the first screen.
    fn go_landing(&mut self) {
        self.screen = Screen::Land;
        self.server = None;
        self.secret = None;
        self.channels.clear();
        self.current = None;
        self.messages.clear();
        self.realtime = None;
        self.servers_open = false;
        self.reply_to = None;
        self.editing = None;
        self.error = None;
        self.status = None;
        self.landing_tab = LandingTab::Server;
    }

    /// Open a known server by its secret.
    fn open_known(&mut self, secret: String) {
        self.join_input = secret;
        self.servers_open = false;
        self.open_link();
    }

    /// Forget the account session. The device identity stays, so servers keep working.
    fn sign_out(&mut self) {
        identity_store::clear_session();
        self.account_name = None;
        self.recovery_code = None;
        self.status = Some("signed out".into());
    }

    /// Replay the settings log and read the first channel.
    fn load_server(&mut self) {
        let Some(secret) = self.secret.clone() else { return };
        self.busy = true;

        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();
        let identity = self.identity.clone();

        let read_marks = self.ui_state.read.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let mut state = ServerState::load(&rest, secret, &identity).await?;

                // Finish a key change this device started but did not confirm, before
                // anything reads the settings log: otherwise the server looks half-keyed
                // and every post is refused.
                let journal = pending_rotation_path();
                if matches!(
                    hive_core::protect::resume_pending(&rest, &state, &journal).await,
                    Ok(Some(_))
                ) {
                    state = ServerState::load(&rest, state.secret.clone(), &identity).await?;
                }

                let meta = rest.oldest(state.secret.meta_room(), 500).await?;

                let mut keyed = false;

                let channels = channels_from_log_with(&state.secret, &meta, |row| {
                    state.open(state.secret.meta_room(), row)
                })?;
                let name = read_server_name(&state, &meta);

                let (messages, log) = match channels.first() {
                    Some(c) => {
                        let rows = rest.recent(&c.room, 60).await?;
                        keyed = hive_core::session::channel_is_keyed(&rows);
                        let mut rows = rows;
                        rows.reverse(); // fold in row order
                        let (shown, log) = fold(&rows, &state, c, &identity.uid());
                        (shown, log)
                    }
                    None => (Vec::new(), hive_core::actions::ChannelLog::new()),
                };

                // Hand channel keys to members who may lack them. This is the grant
                // the reference app performs on a visibility change; without it a
                // member who joined later has no way to ever receive the key.
                if state.is_protected() {
                    let members = hive_core::chankeys::roster(&meta, &state);

                    // Governance decides who may see a channel, and therefore who may
                    // receive its key. Built from the same log the channels came from.
                    let mut gov = hive_core::roles::Gov::default();
                    for row in &meta {
                        if let Ok(event) = state.open(state.secret.meta_room(), row) {
                            gov.apply(&event);
                        }
                    }

                    let now = chrono::Utc::now().timestamp_millis();

                    for channel in &channels {
                        if state.ring.channel_current(&channel.id).is_none() {
                            continue;
                        }

                        let recipients = hive_core::chankeys::visible_recipients(
                            &members,
                            &gov,
                            &channel.id,
                            now,
                        );

                        let _ = hive_core::chankeys::grant_to(
                            &rest,
                            &state,
                            &identity,
                            &channel.id,
                            &recipients,
                        )
                        .await;
                    }
                }

                // Unread counts: rows newer than this device's read mark, split into
                // mentions of our own name and everything else. Our own messages never
                // count as unread.
                let my_name = hive_core::chankeys::roster(&meta, &state)
                    .into_iter()
                    .find(|m| m.uid == identity.uid())
                    .map(|m| m.name.to_lowercase())
                    .unwrap_or_default();

                let mut unread = std::collections::BTreeMap::new();
                let mut mentions = std::collections::BTreeMap::new();

                for channel in &channels {
                    let last_read = read_marks.get(&channel.id).copied().unwrap_or(0);
                    let rows = rest.recent(&channel.room, 60).await.unwrap_or_default();

                    let mut count = 0usize;
                    let mut mention = 0usize;

                    for row in &rows {
                        if row.id <= last_read {
                            continue;
                        }
                        let Ok(event) = state.open_in(Some(&channel.id), &channel.room, row) else {
                            count += 1;
                            continue;
                        };
                        let Ok(verified) =
                            verify_event(&event, state.secret.id(), &channel.room, row.created_at)
                        else {
                            count += 1;
                            continue;
                        };
                        if verified.uid == identity.uid() {
                            continue;
                        }
                        count += 1;

                        if !my_name.is_empty() {
                            let text = event
                                .get("t")
                                .and_then(|t| t.as_str())
                                .unwrap_or("")
                                .to_lowercase();
                            if text.contains(&format!("@{my_name}"))
                                || text.contains(&format!("@{my_name} "))
                            {
                                mention += 1;
                            }
                        }
                    }

                    unread.insert(channel.id.clone(), count);
                    mentions.insert(channel.id.clone(), mention);
                }
                let roster = hive_core::chankeys::roster(&meta, &state);

                let mut gov = hive_core::roles::Gov::default();
                for row in &meta {
                    if let Ok(event) = state.open(state.secret.meta_room(), row) {
                        gov.apply(&event);
                    }
                }

                Ok::<_, hive_core::Error>((state, name, channels, messages, log, keyed, unread, mentions, roster, gov))
            }
            .await;

            let msg = match result {
                Ok((state, name, channels, messages, log, keyed, unread, mentions, roster, gov)) => Msg::Loaded {
                    state,
                    name,
                    channels,
                    messages,
                    log,
                    keyed,
                    unread,
                    mentions,
                    roster,
                    gov: Box::new(gov),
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

        // Remember the channel too, so relaunching returns to it.
        self.ui_state.last_channel = Some(channel.name.clone());
        save_ui_state(&self.ui_state);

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
                let (shown, log) = fold(&rows, &state, &channel, &identity.uid());
                let last_id = rows.iter().map(|row| row.id).max().unwrap_or(0);
                Ok::<_, hive_core::Error>((shown, log, keyed, last_id))
            }
            .await;

            let msg = match result {
                Ok((rows, log, keyed, last_id)) => Msg::Rows { rows, log, keyed, last_id },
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

                match state.post(&rest, &channel.room, &sealed).await {
                    Ok(_) => Ok::<_, hive_core::Error>(()),
                    Err(err) => {
                        // A refused post may mean the database moved to a key nobody
                        // received. Say that instead of leaving the bare error.
                        match hive_core::protect::stuck_key_hint(&rest, &state).await {
                            Ok(Some(hint)) => Err(hive_core::Error::Unsupported(hint)),
                            _ => Err(err),
                        }
                    }
                }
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

/// Fold a channel's rows into display messages, keeping the log so live rows can be
/// applied to it instead of refetching the channel.
///
/// Rows that fail to open or verify are kept and shown with the reason: a client
/// that silently drops bad rows is how tampering goes unnoticed.
fn fold(
    rows: &[Row],
    state: &ServerState,
    channel: &Channel,
    me: &str,
) -> (Vec<Shown>, hive_core::actions::ChannelLog) {
    use hive_core::actions::ChannelLog;

    let mut log = ChannelLog::new();
    let mut bad = Vec::new();
    let mut attachments: std::collections::BTreeMap<i64, Vec<hive_core::files::FileRef>> =
        std::collections::BTreeMap::new();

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
            Ok(verified) => {
                if let Some(list) = event.get("f").and_then(|f| f.as_array()) {
                    let files: Vec<hive_core::files::FileRef> = list
                        .iter()
                        .filter_map(|value| serde_json::from_value(value.clone()).ok())
                        .collect();
                    if !files.is_empty() {
                        attachments.insert(row.id, files);
                    }
                }
                log.apply(row.id, row.created_at, &event, &verified.uid)
            }
            Err(e) => bad.push(untrusted(row, e.to_string())),
        }
    }

    let mut out: Vec<Shown> = log.messages().iter().map(|m| Shown::from_message(m, me)).collect();
    for shown in &mut out {
        if let Some(files) = attachments.get(&shown.id) {
            shown.files = files.clone();
        }
    }
    out.extend(bad);
    out.sort_by_key(|m| m.id);
    (out, log)
}

/// Display messages from a folded log, without any untrusted leftovers.
fn shown_from_log(log: &hive_core::actions::ChannelLog, me: &str) -> Vec<Shown> {
    log.messages().iter().map(|m| Shown::from_message(m, me)).collect()
}

fn untrusted(row: &Row, why: String) -> Shown {
    Shown {
        id: row.id,
        when: row.created_at.format("%H:%M:%S").to_string(),
        at_ms: row.created_at.timestamp_millis(),
        uid: "????????".into(),
        text: "(cannot read this row)".into(),
        trusted: false,
        why,
        edited: false,
        reply_to: None,
        reactions: Vec::new(),
        mine: Vec::new(),
        files: Vec::new(),
    }
}

fn short(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n])
    }
}

/// Where a started-but-unconfirmed key rotation is journaled.
fn pending_rotation_path() -> std::path::PathBuf {
    identity_store::default_path().with_file_name("pending-rotation.json")
}

/// Remembered window state: which server and channel to reopen.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct UiState {
    last_server: Option<String>,
    last_channel: Option<String>,
    /// channel id -> the newest row this device has read.
    #[serde(default)]
    read: std::collections::BTreeMap<String, i64>,
}

fn ui_state_path() -> std::path::PathBuf {
    identity_store::default_path().with_file_name("ui.json")
}

fn load_ui_state() -> UiState {
    std::fs::read_to_string(ui_state_path())
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn save_ui_state(state: &UiState) {
    let path = ui_state_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(json) = serde_json::to_string_pretty(state) {
        let _ = std::fs::write(path, json);
    }
}

/// Where the known-server list lives, beside the identity.
fn known_servers_path() -> std::path::PathBuf {
    identity_store::default_path().with_file_name("servers.json")
}

fn load_known_servers() -> Vec<hive_core::account_store::ServerEntry> {
    std::fs::read_to_string(known_servers_path())
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn save_known_servers(list: &[hive_core::account_store::ServerEntry]) {
    let path = known_servers_path();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(json) = serde_json::to_string_pretty(list) {
        let _ = std::fs::write(path, json);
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

/// Draw one parsed inline run with its style.
fn inline_text(ui: &mut egui::Ui, palette: &Palette, inline: &hive_core::format::Inline, muted: bool) {
    use hive_core::format::Inline;

    let text = match inline {
        Inline::Text(t)
        | Inline::Bold(t)
        | Inline::Italic(t)
        | Inline::Strike(t)
        | Inline::Code(t)
        | Inline::Spoiler(t)
        | Inline::Link(t)
        | Inline::Mention(t) => t,
    };

    let mut rich = RichText::new(text).color(if muted { palette.muted } else { palette.text });

    rich = match inline {
        Inline::Bold(_) => rich.strong(),
        Inline::Italic(_) => rich.italics(),
        Inline::Strike(_) => rich.strikethrough(),
        // Inline code keeps the body size: dropping to the monospace text style
        // would shrink it to 13 pt mid-sentence.
        Inline::Code(_) => rich.monospace().size(14.5).background_color(palette.bg3),
        // A spoiler is painted out until the reader points at it: same colour as
        // its own background, revealed by the hover tooltip below.
        Inline::Spoiler(_) => rich.background_color(palette.muted).color(palette.bg3),
        Inline::Link(_) => rich.color(palette.link).underline(),
        Inline::Mention(_) => rich.color(palette.accent),
        Inline::Text(_) => rich,
    };

    ui.label(rich);
}

/// Draw a whole message body: paragraphs, code, quotes, lists.
fn message_body(ui: &mut egui::Ui, palette: &Palette, blocks: &[hive_core::format::Block]) {
    use hive_core::format::Block;

    for block in blocks {
        match block {
            Block::Paragraph(inlines) => {
                ui.horizontal_wrapped(|ui| {
                    for inline in inlines {
                        inline_text(ui, palette, inline, false);
                    }
                });
            }
            Block::Heading(inlines) => {
                ui.horizontal_wrapped(|ui| {
                    for inline in inlines {
                        let text = match inline {
                            hive_core::format::Inline::Text(t)
                            | hive_core::format::Inline::Bold(t) => t.clone(),
                            other => format!("{other:?}"),
                        };
                        ui.label(RichText::new(text).strong().size(17.0).color(palette.text));
                    }
                });
            }
            Block::Quote(inlines) => {
                egui::Frame::NONE
                    .fill(palette.bg3)
                    .inner_margin(egui::Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("▏").color(palette.accent));
                            for inline in inlines {
                                inline_text(ui, palette, inline, true);
                            }
                        });
                    });
            }
            Block::Code { text, lang } => {
                egui::Frame::NONE
                    .fill(palette.bg3)
                    .corner_radius(6)
                    .inner_margin(egui::Margin::same(10))
                    .show(ui, |ui| {
                        if let Some(lang) = lang {
                            ui.label(RichText::new(lang).small().color(palette.muted));
                        }
                        ui.label(RichText::new(text).monospace().color(palette.text));
                    });
            }
            Block::List { ordered, items } => {
                for (index, item) in items.iter().enumerate() {
                    ui.horizontal_wrapped(|ui| {
                        let marker = if *ordered {
                            format!("{}.", index + 1)
                        } else {
                            "•".to_string()
                        };
                        ui.label(RichText::new(marker).color(palette.muted));
                        for inline in item {
                            inline_text(ui, palette, inline, false);
                        }
                    });
                }
            }
            Block::Greentext(inlines) => {
                ui.horizontal_wrapped(|ui| {
                    for inline in inlines {
                        inline_text(ui, palette, inline, false);
                    }
                });
            }
            Block::GtLine { msg_id, rest } => {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!(">>{msg_id}")).color(palette.link));
                    for inline in rest {
                        inline_text(ui, palette, inline, false);
                    }
                });
            }
            Block::Subtext(inlines) => {
                ui.horizontal_wrapped(|ui| {
                    for inline in inlines {
                        inline_text(ui, palette, inline, true);
                    }
                });
            }
        }
    }
}

/// First letters of a server or account name, for the rail bubbles.
fn initials(name: &str) -> String {
    let mut out = String::new();

    for word in name.split_whitespace().take(2) {
        if let Some(c) = word.chars().next() {
            out.extend(c.to_uppercase());
        }
    }

    if out.is_empty() {
        "#".to_string()
    } else {
        out
    }
}

/// A small frameless icon button for row actions. 20 by 20 keeps the row quiet;
/// the tooltip carries the label, so nothing is icon-only without a name.
fn icon_button(
    ui: &mut egui::Ui,
    palette: &Palette,
    glyph: &str,
    tooltip: &str,
) -> egui::Response {
    // Scoped padding: the app-wide button padding (14, 7) is right for buttons but
    // turns these 13 px glyphs into chunky blocks.
    let mut response = None;

    ui.scope(|ui| {
        ui.spacing_mut().button_padding = egui::vec2(4.0, 2.0);
        response = Some(
            ui.add(
                egui::Button::new(RichText::new(glyph).size(13.0).color(palette.muted))
                    .frame(false)
                    .min_size(egui::vec2(18.0, 18.0)),
            )
            .on_hover_text(tooltip),
        );
    });

    response.expect("icon button always builds")
}

/// A reaction pill: accented when this device reacted.
fn reaction_chip(
    ui: &mut egui::Ui,
    palette: &Palette,
    emoji: &str,
    count: usize,
    mine: bool,
) -> egui::Response {
    let fill = if mine {
        palette.accent.gamma_multiply(0.16)
    } else {
        palette.bg3
    };

    let text = format!("{emoji} {count}");
    let mut response = None;

    ui.scope(|ui| {
        ui.spacing_mut().button_padding = egui::vec2(7.0, 1.0);

        response = Some(
            ui.add(
                egui::Button::new(
                    RichText::new(text)
                        .size(11.0)
                        .color(if mine { palette.accent } else { palette.muted }),
                )
                .fill(fill)
                .min_size(egui::vec2(0.0, 17.0)),
            )
            .on_hover_text(if mine { "click to remove" } else { "react" }),
        );
    });

    response.expect("reaction chip always builds")
}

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
                    log,
                    keyed,
                    unread,
                    mentions,
                    roster,
                    gov,
                } => {
                    self.unread = unread;
                    self.mentions = mentions;
                    self.roster = roster;
                    self.gov = *gov;
                    // A secret that opens nothing is not a server screen: say so and
                    // stay on the landing page rather than showing an empty shell.
                    if channels.is_empty() {
                        self.busy = false;
                        self.realtime = None;
                        self.error = Some(
                            "that secret opened a server, but it has no readable settings log. \
                             The link may be wrong or from a different server."
                                .into(),
                        );
                        self.status = Some("could not open".into());
                        self.go_landing();
                        continue;
                    }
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
                    self.log = log;
                    self.current_keyed = keyed;
                    self.status = Some("connected".into());
                    self.error = None;

                    // Reopen the channel this device was last looking at.
                    let remembered = self.ui_state.last_channel.clone();
                    if let Some(name) = remembered {
                        let target = self
                            .channels
                            .iter()
                            .find(|c| c.name.eq_ignore_ascii_case(&name))
                            .cloned();

                        if let Some(channel) = target {
                            let differs = self
                                .current
                                .as_ref()
                                .map(|c| c.id != channel.id)
                                .unwrap_or(true);
                            if differs {
                                self.select(channel);
                            }
                        }
                    }

                    // A server that opened is a server worth reopening later.
                    if let Some(secret) = self.secret.clone() {
                        let name = self
                            .server_name
                            .clone()
                            .unwrap_or_else(|| "server".to_string());
                        self.remember_server(&name, &secret.fragment());

                        self.ui_state.last_server = Some(secret.fragment());
                        save_ui_state(&self.ui_state);
                    }

                    // Live updates: one websocket per open server.
                    let config = self.config.clone();
                    let tx = self.tx.clone();
                    let ctx = self.egui_ctx.clone();
                    let presence_key = self.identity.uid();
                    self.runtime.spawn(async move {
                        let presence_key = presence_key;
                        match hive_core::realtime::subscribe(config, server_ids, presence_key).await {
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
                    servers,
                    recovery,
                } => {
                    self.busy = false;
                    self.identity = identity;
                    self.account_name = Some(username.clone());
                    self.recovery_code = recovery;
                    self.account_pass.clear();

                    let added = self.merge_known(servers);
                    self.error = None;

                    // Sign-in has to land somewhere: open the first known server, or
                    // explain that the account has none yet. Staying on the form is
                    // what made a successful sign-in look like nothing happened.
                    let first = self.known.first().cloned();

                    self.status = Some(format!(
                        "signed in as {username}{}",
                        if added > 0 {
                            format!(" · {added} new server(s)")
                        } else {
                            String::new()
                        }
                    ));

                    match first {
                        Some(server) => self.open_known(server.secret),
                        None => {
                            self.landing_tab = LandingTab::Server;
                            self.status =
                                Some(format!("signed in as {username} · no servers yet"));
                        }
                    }
                }
                Msg::Joined(secret) => {
                    self.invite = Some(secret.fragment());
                    self.secret = Some(secret);
                    self.status = Some("joined".into());
                    self.load_server();
                }
                Msg::Rows { rows, log, keyed, last_id } => {
                    self.current_keyed = keyed;
                    self.log = log;

                    // Seeing a channel reads it.
                    if let Some(channel) = self.current.clone() {
                        self.ui_state.read.insert(channel.id.clone(), last_id);
                        save_ui_state(&self.ui_state);
                        self.unread.remove(&channel.id);
                        self.mentions.remove(&channel.id);
                    }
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
                Msg::Resumed(username) => {
                    self.account_name = Some(username.clone());
                    self.status = Some(format!("signed in as {username}"));
                }
                Msg::Failed(e) => {
                    self.busy = false;
                    self.error = Some(e);
                    self.status = Some("error".into());
                }
            }
        }

        // Resume a saved account session once per run. The vault needs the password,
        // but the session token is enough to know who is signed in — and the identity
        // was saved to disk at sign-in, so nothing has to be unlocked again.
        if !self.resume_attempted {
            self.resume_attempted = true;

            // `--open <secret>` or HIVE_SECRET: go straight into a server.
            if let Some(secret) = self.autostart.take() {
                self.join_input = secret;
                self.open_link();
            }

            if let Some(token) = identity_store::load_session() {
                let config = self.config.clone();
                let tx = self.tx.clone();
                let ctx = self.egui_ctx.clone();

                self.runtime.spawn(async move {
                    if let Ok(rest) = Rest::new(config) {
                        match hive_core::account::whoami(&rest, &token).await {
                            Ok(Some(username)) => {
                                let _ = tx.send(Msg::Resumed(username));
                            }
                            Ok(None) => identity_store::clear_session(),
                            Err(_) => {}
                        }
                    }
                    ctx.request_repaint();
                });
            }
        }

        // Live rows: apply them to the folded log in place. Refetching the whole
        // channel would work, but it scrolls, flickers and costs a round trip for
        // every reply — a live row should just appear.
        if let Some(subscription) = self.realtime.as_mut() {
            // Collect first: applying a row needs `&mut self`, which the borrow of
            // the subscription would otherwise forbid.
            let mut incoming: Vec<Row> = Vec::new();
            let mut joined = false;
            let mut presence_state: Option<Vec<hive_core::realtime::LiveMeta>> = None;
            let mut presence_joined: Vec<hive_core::realtime::LiveMeta> = Vec::new();
            let mut presence_left: Vec<String> = Vec::new();
            let mut typings: Vec<(String, String)> = Vec::new();

            while let Ok(event) = subscription.events.try_recv() {
                use hive_core::realtime::RealtimeEvent;

                match event {
                    RealtimeEvent::Row(row) => incoming.push(row),
                    RealtimeEvent::Joined => joined = true,
                    RealtimeEvent::PresenceState(list) => presence_state = Some(list),
                    RealtimeEvent::PresenceDiff { joined: j, left } => {
                        presence_joined.extend(j);
                        presence_left.extend(left);
                    }
                    RealtimeEvent::Typing { iv, ct } => typings.push((iv, ct)),
                    RealtimeEvent::Error(e) => {
                        self.status = Some(format!("live: {e}"));
                    }
                }
            }

            if joined {
                self.status = Some("live".into());
                self.announce_presence();
            }

            if let Some(list) = presence_state {
                self.absorb_presence(list);
            }

            if !presence_joined.is_empty() || !presence_left.is_empty() {
                for key in &presence_left {
                    self.online.retain(|person| &person.uid != key);
                }
                self.absorb_presence(presence_joined);
            }

            for (iv, ct) in typings {
                self.absorb_typing(&iv, &ct);
            }

            let mut meta_changed = false;

            for row in incoming {
                // A key event in the settings room changes what this device can read:
                // reload the server so the ring absorbs it (and so a channel that was
                // waiting for its key opens on its own).
                if self
                    .server
                    .as_ref()
                    .is_some_and(|state| row.room == state.secret.meta_room())
                {
                    meta_changed = true;
                }

                self.apply_live_row(row);
            }

            if meta_changed && !self.busy {
                self.load_server();
            }
        }

        if !self.typing.is_empty() {
            self.egui_ctx
                .request_repaint_after(std::time::Duration::from_millis(500));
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

        if self.servers_open {
            self.servers_window(ui);
        }

        if self.confirm.is_some() {
            self.confirm_window(ui);
        }
    }

}

impl HiveApp {
    /// Announce this device's presence on the open server's socket.
    fn announce_presence(&mut self) {
        let (Some(state), Some(subscription)) = (self.server.as_ref(), self.realtime.as_ref())
        else {
            return;
        };

        let name = self
            .account_name
            .clone()
            .unwrap_or_else(|| "Hive Lite".to_string());

        if let Ok(sealed) =
            hive_core::live::seal_presence(state, &self.identity, &name, chrono::Utc::now().timestamp_millis())
        {
            subscription.track(&sealed.iv, &sealed.ct);
        }
    }

    /// Merge a batch of presence metas into the online list.
    fn absorb_presence(&mut self, metas: Vec<hive_core::realtime::LiveMeta>) {
        let Some(state) = self.server.clone() else { return };
        let now = chrono::Utc::now().timestamp_millis();

        for meta in metas {
            match hive_core::live::open_presence(&state, &self.identity, &meta.iv, &meta.ct, now) {
                Ok(person) => {
                    if let Some(existing) = self.online.iter_mut().find(|p| p.uid == person.uid) {
                        *existing = person;
                    } else {
                        self.online.push(person);
                    }
                }
                // Unsigned or stale presence is not shown: that is what the signature is for.
                Err(_) => {}
            }
        }
    }

    /// Record a typing payload, dropping our own and anything for another channel.
    fn absorb_typing(&mut self, iv: &str, ct: &str) {
        let Some(state) = self.server.clone() else { return };

        let Ok((uid, name, channel)) = hive_core::live::open_typing(&state, iv, ct) else {
            return;
        };

        if uid == self.identity.uid() {
            return;
        }

        let current = self.current.as_ref().map(|c| c.id.clone());
        if current.as_deref() != Some(channel.as_str()) {
            return;
        }

        let until = chrono::Utc::now().timestamp_millis() + hive_core::live::TYPING_TTL_MS;
        self.typing.insert(uid, (name, channel, until));
    }

    /// Send a typing payload at most once every three seconds.
    fn maybe_send_typing(&mut self) {
        let now = chrono::Utc::now().timestamp_millis();
        if now - self.last_typing_sent < 3_000 {
            return;
        }

        let (Some(state), Some(subscription), Some(channel)) = (
            self.server.as_ref(),
            self.realtime.as_ref(),
            self.current.as_ref(),
        ) else {
            return;
        };

        let name = self
            .account_name
            .clone()
            .unwrap_or_else(|| "Hive Lite".to_string());

        if let Ok(sealed) =
            hive_core::live::seal_typing(state, &self.identity.uid(), &name, &channel.id)
        {
            subscription.typing(&sealed.iv, &sealed.ct);
            self.last_typing_sent = now;
        }
    }

    /// The line above the composer: who is typing in this channel.
    fn typing_line(&self) -> Option<String> {
        let now = chrono::Utc::now().timestamp_millis();

        let names: Vec<&str> = self
            .typing
            .values()
            .filter(|(_, _, until)| *until > now)
            .map(|(name, _, _)| name.as_str())
            .take(3)
            .collect();

        match names.len() {
            0 => None,
            1 => Some(format!("{} is typing…", names[0])),
            2 => Some(format!("{} and {} are typing…", names[0], names[1])),
            _ => Some("Several people are typing…".to_string()),
        }
    }

    /// Pick a file, seal it, upload it, and send the message that references it.
    fn attach_file(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Attach a file")
            .pick_file()
        else {
            return;
        };

        let (Some(state), Some(channel)) = (self.server.clone(), self.current.clone()) else {
            return;
        };

        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) => {
                self.error = Some(format!("could not read {}: {e}", path.display()));
                return;
            }
        };

        let size = bytes.len() as u64;
        if hive_core::files::needs_big(size) {
            self.error = Some(format!(
                "{} is {} — over the {} this build uploads. Big files need the trusted tier, \
                 which is not implemented yet.",
                path.display(),
                hive_core::files::human_size(size),
                hive_core::files::human_size(hive_core::files::MAX_FILE)
            ));
            return;
        }

        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".to_string());
        let mime = hive_core::files::guess_mime(&name);
        let caption = self.draft.trim().to_string();

        self.draft.clear();
        self.busy = true;
        self.error = None;
        self.status = Some(format!(
            "uploading {} ({})…",
            name,
            hive_core::files::human_size(size)
        ));

        let identity = self.identity.clone();
        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;

                // The encrypted/plaintext decision mirrors the row rule.
                let encrypted = state.epoch() > 0
                    || state.ring.channel_current(&channel.id).is_some();

                let storage_path = hive_core::files::random_path(state.secret.id());

                let (iv, payload, content_type) = if encrypted {
                    let (iv, ciphertext) = hive_core::files::seal_file(
                        &state,
                        Some(&channel.id),
                        &storage_path,
                        &bytes,
                    )?;
                    (Some(iv), ciphertext, "application/octet-stream")
                } else {
                    (None, bytes, mime.as_str())
                };

                rest.upload_object(hive_core::files::BUCKET, &storage_path, payload, content_type)
                    .await?;

                let reference = hive_core::files::FileRef {
                    p: storage_path,
                    name,
                    mime,
                    size,
                    iv,
                    b: None,
                };

                let mut obj = hive_core::actions::message_payload(caption.trim(), None);
                obj.insert("f".into(), serde_json::json!([reference]));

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
                Err(e) => Msg::Failed(format!("attach: {e}")),
            });
            ctx.request_repaint();
        });
    }

    /// Download an attachment, decrypt it and write it into the user's Downloads folder.
    fn save_attachment(&mut self, file: hive_core::files::FileRef) {
        let (Some(state), Some(channel)) = (self.server.clone(), self.current.clone()) else {
            return;
        };

        self.busy = true;
        self.status = Some(format!("fetching {}…", file.name));

        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;

                let bytes = rest.download_object(file.bucket(), &file.p).await?;

                let plain = match &file.iv {
                    Some(iv) => {
                        hive_core::files::open_file(&state, Some(&channel.id), &file.p, iv, &bytes)?
                    }
                    None => bytes,
                };

                // Downloads: %USERPROFILE%\Downloads on Windows, ~/Downloads elsewhere.
                let base = std::env::var("USERPROFILE")
                    .or_else(|_| std::env::var("HOME"))
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|_| std::path::PathBuf::from("."));
                let downloads = base.join("Downloads");
                let dir = if downloads.is_dir() { downloads } else { base };

                let safe = std::path::Path::new(&file.name)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "attachment".to_string());

                let mut target = dir.join(&safe);

                // Never overwrite silently: add a numeric suffix.
                let mut counter = 1;
                while target.exists() {
                    target = dir.join(format!(
                        "{}-{counter}-{safe}",
                        std::path::Path::new(&safe)
                            .file_stem()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| "file".into())
                    ));
                    counter += 1;
                }

                std::fs::write(&target, &plain).map_err(|e| {
                    hive_core::Error::Crypto(format!("could not write {}: {e}", target.display()))
                })?;

                Ok::<_, hive_core::Error>(target.display().to_string())
            }
            .await;

            let _ = tx.send(match result {
                Ok(path) => Msg::Failed(format!("saved to {path}")),
                Err(e) => Msg::Failed(format!("download failed: {e}")),
            });
            ctx.request_repaint();
        });
    }

    /// Roster panel with moderation actions, when the member list is open.
    fn members_panel(&mut self, ui: &mut egui::Ui) {
        egui::Panel::right("members")
            .default_size(212.0)
            .resizable(true)
            .frame(egui::Frame::NONE.fill(self.palette.bg2))
            .show(ui, |ui| {
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.add_space(12.0);
                    ui.label(
                        RichText::new("MEMBERS")
                            .size(11.0)
                            .strong()
                            .color(self.palette.muted),
                    );
                });
                ui.add_space(8.0);

                let me = self.identity.uid();
                let now = chrono::Utc::now().timestamp_millis();
                let my_perms = self.gov.perms(&me, now);
                let can_kick = my_perms & hive_core::roles::bit::KICK != 0;
                let can_ban = my_perms & hive_core::roles::bit::BAN != 0;

                let mut action: Option<(String, hive_core::moderation::Action)> = None;

                for member in self.roster.clone() {
                    let online = self.online.iter().any(|person| person.uid == member.uid);
                    let is_me = member.uid == me;
                    let is_owner = self.gov.owner.as_deref() == Some(member.uid.as_str());

                    ui.horizontal(|ui| {
                        ui.add_space(12.0);

                        let (rect, _) = ui.allocate_exact_size(
                            egui::vec2(7.0, 7.0),
                            egui::Sense::hover(),
                        );

                        let dot = if online {
                            self.palette.good
                        } else {
                            self.palette.muted.gamma_multiply(0.45)
                        };
                        ui.painter().circle_filled(rect.center(), 3.0, dot);

                        let name = if member.name.is_empty() {
                            short(&member.uid, 8)
                        } else {
                            member.name.clone()
                        };

                        ui.label(
                            RichText::new(name)
                                .size(13.0)
                                .color(if online {
                                    self.palette.text
                                } else {
                                    self.palette.muted
                                }),
                        )
                        .on_hover_text(&member.uid);

                        if is_me {
                            ui.label(
                                RichText::new("(you)")
                                    .size(10.5)
                                    .color(self.palette.muted),
                            );
                        }

                        let can_touch =
                            (can_kick || can_ban) && !is_me && !is_owner && !member.bot;

                        if can_touch {
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.menu_button("⋯", |ui| {
                                        if can_kick
                                            && ui.button("Kick").clicked()
                                        {
                                            action = Some((
                                                member.uid.clone(),
                                                hive_core::moderation::Action::Kick,
                                            ));
                                        }
                                        if can_ban
                                            && ui.button("Ban").clicked()
                                        {
                                            action = Some((
                                                member.uid.clone(),
                                                hive_core::moderation::Action::Ban,
                                            ));
                                        }
                                    });
                                },
                            );
                        }
                    });

                    ui.add_space(2.0);
                }

                if let Some((target, action)) = action {
                    self.moderate_member(target, action);
                }
            });
    }

    /// Kick or ban a member: governance row, then a key rotation without them.
    fn moderate_member(
        &mut self,
        target: String,
        action: hive_core::moderation::Action,
    ) {
        let Some(state) = self.server.clone() else {
            return;
        };

        let gov = self.gov.clone();
        let members: Vec<(String, Vec<u8>)> = self
            .roster
            .iter()
            .filter_map(|member| member.ek.clone().map(|ek| (member.uid.clone(), ek)))
            .collect();

        self.busy = true;
        self.error = None;
        self.status = Some(format!("{action:?}…"));

        let identity = self.identity.clone();
        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;

                hive_core::moderation::moderate(
                    &rest,
                    &state,
                    &identity,
                    &gov,
                    &target,
                    action,
                    None,
                    &members,
                    Some(&pending_rotation_path()),
                )
                .await
            }
            .await;

            let _ = tx.send(match result {
                Ok(_) => Msg::Wrote,
                Err(e) => Msg::Failed(format!("moderation: {e}")),
            });
            ctx.request_repaint();
        });
    }

    /// Apply one live row without refetching the channel.
    ///
    /// New messages append, and edits, deletes and reactions re-fold from the log
    /// this client already holds — so a busy channel updates in place instead of
    /// scrolling and flickering on every insert.
    fn apply_live_row(&mut self, row: Row) {
        let Some(channel) = self.current.clone() else {
            return;
        };
        if row.room != channel.room || self.messages.iter().any(|m| m.id == row.id) {
            return;
        }

        // Decode and verify first, so no borrow of `self.server` is held while the
        // log and messages are updated.
        let verified: Result<(serde_json::Value, String), String> = match self.server.as_ref() {
            Some(state) => match state.open_in(Some(&channel.id), &channel.room, &row) {
                Ok(event) => {
                    match verify_event(&event, state.secret.id(), &channel.room, row.created_at) {
                        Ok(verified) => Ok((event, verified.uid)),
                        Err(e) => Err(e.to_string()),
                    }
                }
                Err(e) => Err(e.to_string()),
            },
            None => return,
        };

        match verified {
            Ok((event, uid)) => {
                self.log.apply(row.id, row.created_at, &event, &uid);
                let shown = shown_from_log(&self.log, &self.identity.uid());
                self.messages = shown;

                // A row we are looking at is read.
                if let Some(channel) = self.current.clone() {
                    let newest = self.ui_state.read.get(&channel.id).copied().unwrap_or(0);
                    if row.id > newest {
                        self.ui_state.read.insert(channel.id.clone(), row.id);
                        save_ui_state(&self.ui_state);
                        self.unread.remove(&channel.id);
                        self.mentions.remove(&channel.id);
                    }
                }
            }
            Err(e) => {
                self.messages.push(untrusted(&row, e));
                self.messages.sort_by_key(|m| m.id);
            }
        }
    }

    fn reload_current(&mut self) {
        if let Some(channel) = self.current.clone() {
            self.select(channel);
        }
    }

    fn landing(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(self.palette.bg))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let width = ui.available_width();
                        let content = width.min(900.0);

                        ui.add_space((ui.available_height() * 0.08).clamp(20.0, 56.0));

                        ui.horizontal_top(|ui| {
                            ui.add_space(((width - content) / 2.0).max(0.0));

                            // Heights follow the window: a fixed card height clips its
                            // content on a short window, which is exactly the
                            // "content below the border" bug.
                            let window_h = ui.ctx().content_rect().height();
                            let column_h = (window_h - 150.0).clamp(320.0, 560.0);

                            let brand_w = 290.0;
                            let card_w = (content - brand_w - 32.0).clamp(320.0, 560.0);

                            // ---- brand ----
                            ui.allocate_ui_with_layout(
                                egui::vec2(brand_w, column_h),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.label(
                                        RichText::new("Hive Lite")
                                            .size(38.0)
                                            .strong()
                                            .color(self.palette.accent),
                                    );
                                    ui.add_space(4.0);
                                    ui.label(
                                        RichText::new(
                                            "encrypted chat, no server that can read it",
                                        )
                                        .color(self.palette.muted),
                                    );
                                    ui.add_space(22.0);
                                    ui.label(
                                        RichText::new(
                                            "Each server has a key that lives in its invite link. \
                                             The backend stores opaque ids and ciphertext, \
                                             nothing else.",
                                        )
                                        .small()
                                        .color(self.palette.muted),
                                    );
                                    ui.add_space(26.0);
                                    ui.label(
                                        RichText::new(format!(
                                            "device  {}",
                                            short(&self.identity.uid(), 12)
                                        ))
                                        .small()
                                        .monospace()
                                        .color(self.palette.muted),
                                    );
                                },
                            );

                            ui.add_space(32.0);

                            // ---- card ----
                            ui.allocate_ui_with_layout(
                                egui::vec2(card_w, column_h),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    egui::Frame::NONE
                                        .fill(self.palette.bg2)
                                        .stroke(egui::Stroke::new(1.0, self.palette.line))
                                        .corner_radius(14)
                                        .inner_margin(egui::Margin::same(24))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.set_min_height(column_h - 48.0);

                                            self.landing_tabs(ui);
                                            ui.add_space(20.0);

                                            // Tabs differ in height; scroll inside the card
                                            // instead of letting content overflow it.
                                            egui::ScrollArea::vertical()
                                                .max_height(column_h - 130.0)
                                                .auto_shrink([false, true])
                                                .show(ui, |ui| {
                                                    match self.landing_tab {
                                                        LandingTab::SignIn => {
                                                            self.landing_sign_in(ui)
                                                        }
                                                        LandingTab::Create => {
                                                            self.landing_create(ui)
                                                        }
                                                        LandingTab::Server => {
                                                            self.landing_server(ui)
                                                        }
                                                    }
                                                });
                                        });
                                },
                            );
                        });

                        ui.add_space(18.0);

                        if let Some(code) = self.recovery_code.clone() {
                            ui.vertical_centered(|ui| {
                                ui.add_space(8.0);
                                egui::Frame::NONE
                                    .fill(self.palette.bg3)
                                    .stroke(egui::Stroke::new(1.0, self.palette.accent))
                                    .corner_radius(10)
                                    .inner_margin(egui::Margin::same(16))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new("write down your recovery code")
                                                .small()
                                                .color(self.palette.accent),
                                        );
                                        ui.label(RichText::new(&code).size(20.0).strong());
                                        ui.label(
                                            RichText::new(
                                                "Shown once. It is the only way back in if the \
                                                 password is lost.",
                                            )
                                            .small()
                                            .color(self.palette.muted),
                                        );
                                    });
                            });
                        }

                        if let Some(e) = self.error.clone() {
                            ui.add_space(12.0);
                            ui.vertical_centered(|ui| {
                                ui.label(RichText::new(e).color(self.palette.danger));
                            });
                        } else if let Some(status) = self.status.clone() {
                            ui.add_space(12.0);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new(status).size(12.5).color(self.palette.good),
                                );
                            });
                        }

                        ui.add_space(28.0);
                    });
            });
    }

    fn landing_tabs(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let tabs = [
                (LandingTab::SignIn, "Sign in"),
                (LandingTab::Create, "Create account"),
                (LandingTab::Server, "A server"),
            ];

            for (tab, label) in tabs {
                let selected = self.landing_tab == tab;
                let button = egui::Button::new(RichText::new(label).color(if selected {
                    self.palette.on_accent
                } else {
                    self.palette.text
                }))
                .fill(if selected {
                    self.palette.accent
                } else {
                    self.palette.bg3
                })
                .min_size(egui::vec2(0.0, 30.0));

                if ui.add(button).clicked() {
                    self.landing_tab = tab;
                }
            }
        });
    }

    fn landing_sign_in(&mut self, ui: &mut egui::Ui) {
        label_small(ui, &self.palette, "USERNAME");
        ui.add(
            egui::TextEdit::singleline(&mut self.account_user)
                .hint_text("your hive username")
                .desired_width(f32::INFINITY),
        );
        ui.add_space(14.0);

        label_small(ui, &self.palette, "PASSWORD");
        let password_field = ui.add(
            egui::TextEdit::singleline(&mut self.account_pass)
                .password(true)
                .hint_text("your password")
                .desired_width(f32::INFINITY),
        );

        // Enter submits, like every sign-in form ever.
        if password_field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            self.sign_in();
        }
        ui.add_space(14.0);

        ui.checkbox(
            &mut self.remember_me,
            RichText::new("Remember me on this device").size(12.5),
        );

        ui.add_space(12.0);

        // Feedback: the button says what is happening, and cannot be pressed twice.
        let label = if self.busy { "Signing in…" } else { "Sign in" };
        let response = ui
            .add_enabled_ui(!self.busy, |ui| primary(ui, &self.palette, label))
            .inner;

        if response.clicked() {
            self.sign_in();
        }

        if self.busy {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    RichText::new("deriving the key (600k rounds), then opening the vault")
                        .size(11.5)
                        .color(self.palette.muted),
                );
            });
        }

        ui.add_space(14.0);
        ui.label(
            RichText::new(
                "Your identity and server list come from the account vault. The password never \
                 leaves this process.",
            )
            .small()
            .color(self.palette.muted),
        );
        ui.add_space(6.0);
        ui.label(
            RichText::new("Username: 3-24 characters, a-z 0-9 . _ -")
                .small()
                .color(self.palette.muted),
        );
    }

    fn landing_create(&mut self, ui: &mut egui::Ui) {
        label_small(ui, &self.palette, "USERNAME");
        ui.add(
            egui::TextEdit::singleline(&mut self.account_user)
                .hint_text("pick a username")
                .desired_width(f32::INFINITY),
        );
        ui.add_space(14.0);

        label_small(ui, &self.palette, "PASSWORD");
        let password_field = ui.add(
            egui::TextEdit::singleline(&mut self.account_pass)
                .password(true)
                .hint_text("at least 8 characters")
                .desired_width(f32::INFINITY),
        );

        if password_field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            self.sign_up();
        }
        ui.add_space(14.0);

        ui.checkbox(
            &mut self.remember_me,
            RichText::new("Remember me on this device").size(12.5),
        );

        ui.add_space(12.0);

        let label = if self.busy {
            "Creating…"
        } else {
            "Create account"
        };
        let response = ui
            .add_enabled_ui(!self.busy, |ui| primary(ui, &self.palette, label))
            .inner;

        if response.clicked() {
            self.sign_up();
        }

        if self.busy {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    RichText::new("deriving the key and sealing the vault")
                        .size(11.5)
                        .color(self.palette.muted),
                );
            });
        }

        ui.add_space(14.0);
        ui.label(
            RichText::new(
                "The key is derived here (PBKDF2, 600k rounds) and wrapped twice: once for the \
                 password, once for a recovery code you are shown once.",
            )
            .small()
            .color(self.palette.muted),
        );
    }

    fn landing_server(&mut self, ui: &mut egui::Ui) {
        label_small(ui, &self.palette, "OPEN AN INVITE");
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 76.0).max(120.0);
            ui.add_sized(
                [width, 28.0],
                egui::TextEdit::singleline(&mut self.join_input)
                    .hint_text("#secret or a full invite link"),
            );
            if ui.button("Paste").clicked() {
                if let Some(text) = paste_clipboard() {
                    self.join_input = text.trim().to_string();
                }
            }
        });
        ui.add_space(10.0);
        if primary(ui, &self.palette, "Open").clicked() {
            self.open_link();
        }

        ui.add_space(22.0);
        ui.separator();
        ui.add_space(18.0);

        label_small(ui, &self.palette, "OR CREATE A SERVER");
        ui.add(
            egui::TextEdit::singleline(&mut self.create_name)
                .hint_text("name it something")
                .desired_width(f32::INFINITY),
        );
        ui.add_space(10.0);
        if ui.button("Create").clicked() {
            self.create_server();
        }

        ui.add_space(14.0);
        ui.label(
            RichText::new(
                "A new server starts unprotected: the invite link is the key. Protect it later \
                 to make kicks and bans real.",
            )
            .small()
            .color(self.palette.muted),
        );

        if !self.known.is_empty() {
            ui.add_space(22.0);
            ui.separator();
            ui.add_space(16.0);
            label_small(ui, &self.palette, "YOUR SERVERS");

            let mut pick = None;
            for server in &self.known {
                if ui
                    .add_sized(
                        [ui.available_width(), 28.0],
                        egui::Button::new(format!("# {}", server.name))
                            .fill(self.palette.bg3),
                    )
                    .clicked()
                {
                    pick = Some(server.secret.clone());
                }
            }

            if let Some(secret) = pick {
                self.join_input = secret;
                self.open_link();
            }
        }
    }

    /// The server rail: one bubble per server, the way Hive's own sidebar does it.
    fn rail(&mut self, ui: &mut egui::Ui) {
        let rail_bg = self.palette.bg.gamma_multiply(0.82);

        egui::Panel::left("rail")
            .default_size(74.0)
            .resizable(false)
            .frame(egui::Frame::NONE.fill(rail_bg))
            .show(ui, |ui| {
                ui.add_space(10.0);

                let active_secret = self.secret.as_ref().map(|s| s.fragment());
                let servers = self.known.clone();
                let mut open: Option<String> = None;
                let mut add = false;

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(
                        egui::scroll_area::ScrollBarVisibility::AlwaysHidden,
                    )
                    .show(ui, |ui| {
                        ui.vertical_centered(|ui| {
                            for server in &servers {
                                let active = active_secret.as_deref() == Some(server.secret.as_str());
                                let response =
                                    self.rail_bubble(ui, &initials(&server.name), active);
                                let response = response.on_hover_text(&server.name);

                                if response.clicked() && !active {
                                    open = Some(server.secret.clone());
                                }
                                ui.add_space(6.0);
                            }

                            ui.add_space(2.0);
                            if self.rail_add(ui).on_hover_text("add or join a server").clicked() {
                                add = true;
                            }
                        });
                    });

                // account bubble, pinned to the bottom
                let account = self.account_name.clone().unwrap_or_else(|| "?".into());
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
                    ui.add_space(10.0);
                    let response = self.rail_bubble(ui, &initials(&account), false);
                    let tooltip = match &self.account_name {
                        Some(name) => format!("{name} · signed in"),
                        None => "not signed in".to_string(),
                    };
                    if response.on_hover_text(tooltip).clicked() {
                        self.servers_open = true;
                    }
                });

                if let Some(secret) = open {
                    self.open_known(secret);
                }
                if add {
                    self.go_landing();
                }
            });
    }

    /// One server bubble. Active servers get the accent fill and a marker bar.
    fn rail_bubble(&self, ui: &mut egui::Ui, label: &str, active: bool) -> egui::Response {
        let (rect, response) =
            ui.allocate_exact_size(egui::vec2(46.0, 46.0), egui::Sense::click());

        let hovered = response.hovered();
        let painter = ui.painter();
        let center = rect.center();

        // Hover eases the bubble smaller, the way a pressed circle reads.
        let t = ui
            .ctx()
            .animate_bool(egui::Id::new(("rail", label)), hovered);

        let fill = if active {
            self.palette.accent
        } else if hovered {
            self.palette.bg3
        } else {
            self.palette.bg3.gamma_multiply(0.7)
        };

        painter.circle_filled(center, 22.0 - 1.5 * t, fill);

        let text_color = if active {
            self.palette.on_accent
        } else {
            self.palette.text
        };

        painter.text(
            center,
            egui::Align2::CENTER_CENTER,
            label,
            egui::FontId::proportional(16.0),
            text_color,
        );

        if active {
            let marker = egui::Rect::from_min_size(
                egui::pos2(rect.left() - 9.0, center.y - 14.0),
                egui::vec2(4.0, 28.0),
            );
            painter.rect_filled(marker, 2.0, self.palette.text);

            // A dot when the open server has unread channels.
            if self.unread.values().any(|count| *count > 0) {
                painter.circle_filled(
                    egui::pos2(rect.right() - 5.0, rect.top() + 5.0),
                    4.0,
                    self.palette.accent,
                );
            }
        }

        response
    }

    /// The "+" bubble at the end of the rail.
    fn rail_add(&self, ui: &mut egui::Ui) -> egui::Response {
        let (rect, response) =
            ui.allocate_exact_size(egui::vec2(46.0, 46.0), egui::Sense::click());

        let painter = ui.painter();
        let fill = if response.hovered() {
            self.palette.accent.gamma_multiply(0.22)
        } else {
            self.palette.bg3.gamma_multiply(0.7)
        };

        painter.circle_filled(rect.center(), 22.0, fill);
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "+",
            egui::FontId::proportional(20.0),
            self.palette.accent,
        );

        response
    }

    /// Channels for the open server.
    fn channel_sidebar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::left("side")
            .default_size(238.0)
            .resizable(true)
            .frame(egui::Frame::NONE.fill(self.palette.bg2))
            .show(ui, |ui| {
                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    ui.add_space(14.0);
                    ui.label(
                        RichText::new(
                            self.server_name.clone().unwrap_or_else(|| "server".into()),
                        )
                        .strong()
                        .size(15.0),
                    );

                    ui.with_layout(
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            ui.add_space(8.0);
                            if icon_button(ui, &self.palette, "⚙", "settings").clicked() {
                                self.settings_open = true;
                            }
                            if icon_button(ui, &self.palette, "⟳", "reload").clicked() {
                                self.reload_current();
                            }
                        },
                    );
                });

                ui.add_space(3.0);
                ui.horizontal(|ui| {
                    ui.add_space(14.0);
                    if let Some(state) = &self.server {
                        let (text, color) = if state.is_protected() {
                            if state.unlocked() {
                                (
                                    format!("protected · key v{}", state.epoch()),
                                    self.palette.muted,
                                )
                            } else {
                                (
                                    format!("locked · key v{}", state.epoch()),
                                    self.palette.danger,
                                )
                            }
                        } else {
                            ("unprotected".to_string(), self.palette.muted)
                        };
                        ui.label(RichText::new(text).small().color(color));
                    }
                });

                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    ui.add_space(16.0);
                    ui.label(
                        RichText::new("CHANNELS")
                            .size(11.0)
                            .strong()
                            .color(self.palette.muted),
                    );
                });
                ui.add_space(6.0);

                let mut pick = None;

                for channel in &self.channels {
                    let selected = self
                        .current
                        .as_ref()
                        .map(|c| c.id == channel.id)
                        .unwrap_or(false);

                    let (rect, response) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 30.0),
                        egui::Sense::click(),
                    );

                    let hovered = response.hovered();
                    let painter = ui.painter();
                    let inner = rect.shrink2(egui::vec2(8.0, 3.0));

                    // Animated hover: a fill that eases in rather than snapping,
                    // which is most of what makes a list feel alive.
                    let t = ui
                        .ctx()
                        .animate_bool(egui::Id::new(("channel", channel.id.as_str())), hovered);

                    if selected {
                        painter.rect_filled(inner, 6.0, self.palette.bg3);
                    } else if t > 0.0 {
                        let base = self.palette.bg3;
                        painter.rect_filled(
                            inner,
                            6.0,
                            egui::Color32::from_rgba_unmultiplied(
                                base.r(),
                                base.g(),
                                base.b(),
                                (t * 150.0) as u8,
                            ),
                        );
                    }

                    painter.text(
                        egui::pos2(inner.left() + 10.0, inner.center().y),
                        egui::Align2::LEFT_CENTER,
                        format!("#  {}", channel.name),
                        egui::FontId::proportional(14.0),
                        if selected {
                            self.palette.text
                        } else {
                            self.palette.muted
                        },
                    );

                    // Unread badge: "@n" in the danger colour when we were mentioned,
                    // otherwise the count in the accent colour.
                    let count = self.unread.get(&channel.id).copied().unwrap_or(0);
                    let mentioned = self.mentions.get(&channel.id).copied().unwrap_or(0);

                    if count > 0 {
                        let label = if mentioned > 0 {
                            format!("@{mentioned}")
                        } else {
                            count.to_string()
                        };
                        let fill = if mentioned > 0 {
                            self.palette.danger
                        } else {
                            self.palette.accent
                        };

                        let galley = painter.layout_no_wrap(
                            label,
                            egui::FontId::proportional(10.5),
                            self.palette.on_accent,
                        );
                        let size = galley.size() + egui::vec2(10.0, 2.0);
                        let pill = egui::Rect::from_min_size(
                            egui::pos2(
                                inner.right() - size.x - 8.0,
                                inner.center().y - size.y / 2.0,
                            ),
                            size,
                        );
                        painter.rect_filled(pill, size.y / 2.0, fill);
                        painter.galley(pill.min + egui::vec2(5.0, 1.0), galley, self.palette.on_accent);
                    }

                    if response.clicked() {
                        pick = Some(channel.clone());
                    }
                }

                if let Some(channel) = pick {
                    self.select(channel);
                }

                if self.channels.is_empty() {
                    ui.horizontal(|ui| {
                        ui.add_space(16.0);
                        ui.label(
                            RichText::new("no channels — add one in settings")
                                .small()
                                .color(self.palette.muted),
                        );
                    });
                }

                // bottom: invite, status
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.add_space(10.0);

                    if let Some(invite) = self.invite.clone() {
                        ui.horizontal(|ui| {
                            ui.add_space(10.0);
                            if ui
                                .add_sized(
                                    [ui.available_width() - 14.0, 26.0],
                                    egui::Button::new(
                                        RichText::new("Copy invite").size(12.0),
                                    )
                                    .fill(self.palette.bg3),
                                )
                                .clicked()
                            {
                                ui.ctx().copy_text(invite);
                                self.status = Some("invite copied".into());
                            }
                        });
                        ui.add_space(6.0);
                    }

                    let text = self
                        .error
                        .clone()
                        .or_else(|| self.status.clone())
                        .unwrap_or_default();
                    if !text.is_empty() {
                        ui.horizontal(|ui| {
                            ui.add_space(14.0);
                            let color = if self.error.is_some() {
                                self.palette.danger
                            } else {
                                self.palette.muted
                            };
                            ui.label(RichText::new(text).size(11.0).color(color));
                        });
                    }
                });
            });
    }

    /// Channel header + messages.
    fn chat_area(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(self.palette.bg))
            .show(ui, |ui| {
                // header
                ui.horizontal(|ui| {
                    ui.add_space(18.0);
                    ui.label(
                        RichText::new(match &self.current {
                            Some(c) => format!("# {}", c.name),
                            None => "no channel".into(),
                        })
                        .strong()
                        .size(15.0),
                    );
                    ui.label(
                        RichText::new(format!("{} messages", self.messages.len()))
                            .size(11.0)
                            .color(self.palette.muted),
                    );
                });
                ui.add_space(8.0);
                let line = ui.available_rect_before_wrap();
                ui.painter().hline(
                    line.x_range(),
                    line.top(),
                    egui::Stroke::new(1.0, self.palette.line.gamma_multiply(0.6)),
                );
                ui.add_space(4.0);

                // A keyed channel this device has no key for: say so plainly, because
                // "cannot read" rows look like corruption rather than a delivery wait.
                let waiting_for_key = self.current.as_ref().is_some_and(|channel| {
                    self.current_keyed
                        && self
                            .server
                            .as_ref()
                            .is_some_and(|state| state.ring.channel_current(&channel.id).is_none())
                });

                let mut actions: Vec<UiAction> = Vec::new();

                if waiting_for_key {
                    ui.horizontal(|ui| {
                        ui.add_space(18.0);
                        egui::Frame::NONE
                            .fill(self.palette.bg3)
                            .corner_radius(8)
                            .inner_margin(egui::Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("waiting for this channel's key")
                                        .strong()
                                        .size(12.5)
                                        .color(self.palette.accent),
                                );
                                ui.label(
                                    RichText::new(
                                        "It arrives on its own from a member whose device is \
                                         open, and this channel unlocks when it does.",
                                    )
                                    .size(11.5)
                                    .color(self.palette.muted),
                                );
                            });
                    });
                    ui.add_space(6.0);
                }

                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add_space(6.0);

                        let mut indent = 16.0f32;
                        let mut previous: Option<&Shown> = None;

                        for m in &self.messages {
                            let mine = m.uid == self.identity.uid();

                            // Group with the message above when it is the same person,
                            // within five minutes, and not a reply: a conversation stops
                            // repeating the same name and time down the page.
                            // Grouping is off until the continuation indent can be measured
                            // from the laid-out row rather than guessed; a mis-aligned row is
                            // worse than a repeated one.
                            let grouped = false && previous.is_some_and(|p| {
                                p.uid == m.uid
                                    && p.trusted
                                    && m.trusted
                                    && m.reply_to.is_none()
                                    && m.at_ms.saturating_sub(p.at_ms) < 5 * 60 * 1000
                            });

                            indent = self.message_row(ui, m, mine, grouped, indent, &mut actions);
                            previous = Some(m);
                        }

                        if self.messages.is_empty() {
                            ui.add_space(24.0);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new("nothing here yet — say something")
                                        .color(self.palette.muted),
                                );
                            });
                        }

                        ui.add_space(8.0);
                    });

                for action in actions {
                    match action {
                        UiAction::React(target, emoji, on) => {
                            self.react(target, &emoji, on)
                        }
                        UiAction::Reply(target) => {
                            let preview = self
                                .messages
                                .iter()
                                .find(|m| m.id == target)
                                .map(|m| short(&m.text, 40))
                                .unwrap_or_default();
                            self.reply_to = Some((target, preview));
                        }
                        UiAction::Edit(target) => {
                            if let Some(m) = self.messages.iter().find(|m| m.id == target) {
                                self.editing = Some((target, m.text.clone()));
                                self.draft = m.text.clone();
                            }
                        }
                        UiAction::Delete(target) => self.delete_message(target),
                        UiAction::Save(file) => self.save_attachment(file),
                    }
                }
            });
    }

    /// One message: time gutter, author and body on one line, hover actions.
    /// One message: time, author and body on one line, reactions beneath.
    /// One message. Returns the x where its text starts, so a grouped follow-up
    /// lines up under it.
    fn message_row(
        &self,
        ui: &mut egui::Ui,
        m: &Shown,
        mine: bool,
        grouped: bool,
        indent: f32,
        actions: &mut Vec<UiAction>,
    ) -> f32 {
        let blocks = hive_core::format::parse(&m.text);
        let mut text_start = indent;

        let row = ui.horizontal_top(|ui| {
            ui.add_space(if grouped { 78.0 } else { 16.0 });

            let column = ui.vertical(|ui| {
                if let Some(target) = m.reply_to {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("replying to #{target}"))
                                .size(11.0)
                                .color(self.palette.muted),
                        );
                    });
                }

                ui.horizontal_wrapped(|ui| {
                    // One even gap between every part of the line.
                    ui.spacing_mut().item_spacing.x = 8.0;

                    if !grouped {
                        ui.label(
                            RichText::new(&m.when)
                                .size(11.0)
                                .monospace()
                                .color(self.palette.muted),
                        )
                        .on_hover_text(format!("message #{}", m.id));

                        ui.label(
                            RichText::new(if mine {
                                "you".to_string()
                            } else {
                                short(&m.uid, 8)
                            })
                            .size(13.5)
                            .strong()
                            .color(if mine {
                                self.palette.accent
                            } else {
                                self.palette.link
                            }),
                        );

                        if m.edited {
                            ui.label(
                                RichText::new("(edited)")
                                    .size(11.0)
                                    .color(self.palette.muted),
                            );
                        }
                    }

                    text_start = ui.cursor().min.x;

                    if !m.trusted {
                        ui.label(
                            RichText::new("cannot read")
                                .size(12.0)
                                .color(self.palette.danger),
                        )
                        .on_hover_text(&m.why);
                    } else if let [hive_core::format::Block::Paragraph(inlines)] =
                        blocks.as_slice()
                    {
                        for inline in inlines {
                            inline_text(ui, &self.palette, inline, false);
                        }
                    }
                });

                if m.trusted
                    && !blocks.is_empty()
                    && !matches!(blocks.as_slice(), [hive_core::format::Block::Paragraph(_)])
                {
                    message_body(ui, &self.palette, &blocks);
                }

                if !m.files.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        for file in &m.files {
                            egui::Frame::NONE
                                .fill(self.palette.bg3)
                                .corner_radius(6)
                                .inner_margin(egui::Margin::symmetric(9, 4))
                                .show(ui, |ui| {
                                    let label = format!(
                                        "📎  {} · {}",
                                        file.name,
                                        file.human_size()
                                    );

                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(label)
                                                    .size(12.0)
                                                    .color(self.palette.link),
                                            )
                                            .frame(false),
                                        )
                                        .on_hover_text(format!(
                                            "{} · {} — click to save",
                                            file.mime, file.p
                                        ))
                                        .clicked()
                                    {
                                        actions.push(UiAction::Save(file.clone()));
                                    }
                                });
                        }
                    });
                }

                if !m.reactions.is_empty() {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        for (emoji, count) in &m.reactions {
                            let mine_here = m.mine.iter().any(|e| e == emoji);
                            if reaction_chip(ui, &self.palette, emoji, *count, mine_here)
                                .clicked()
                            {
                                actions.push(UiAction::React(
                                    m.id,
                                    emoji.clone(),
                                    !mine_here,
                                ));
                            }
                        }
                    });
                }
            });

            if column.response.hovered() {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                    ui.add_space(12.0);

                    let can_manage = self.gov.perms(&self.identity.uid(), chrono::Utc::now().timestamp_millis())
                        & hive_core::roles::bit::MANAGE_MESSAGES
                        != 0;

                    if (mine || can_manage) && icon_button(ui, &self.palette, "✕", "delete").clicked() {
                        actions.push(UiAction::Delete(m.id));
                    }
                    if mine && icon_button(ui, &self.palette, "✎", "edit").clicked() {
                        actions.push(UiAction::Edit(m.id));
                    }
                    if icon_button(ui, &self.palette, "↩", "reply").clicked() {
                        actions.push(UiAction::Reply(m.id));
                    }
                    for emoji in ["👍", "❤️", "😂"] {
                        if icon_button(ui, &self.palette, emoji, emoji).clicked() {
                            let on = !m.mine.iter().any(|e| e == emoji);
                            actions.push(UiAction::React(m.id, emoji.to_string(), on));
                        }
                    }
                });
            }
        });

        // A grouped line sits closer to the one above it than a new speaker does.
        ui.add_space(if grouped { 2.0 } else { 6.0 });

        let _ = row;
        text_start
    }

    /// The composer bar at the bottom of the chat.
    fn composer_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("composer")
            .frame(egui::Frame::NONE.fill(self.palette.bg))
            .show(ui, |ui| {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add_space(18.0);
                    ui.vertical(|ui| {
                        ui.set_width(ui.available_width() - 86.0);

                        if let Some((id, preview)) = self.reply_to.clone() {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("↩ {preview}"))
                                        .size(11.0)
                                        .color(self.palette.muted),
                                );
                                if ui.small_button("✕").on_hover_text("cancel reply").clicked() {
                                    self.reply_to = None;
                                }
                            });
                        }

                        if let Some((id, _)) = self.editing.clone() {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("✎ editing #{id}"))
                                        .size(11.0)
                                        .color(self.palette.accent),
                                );
                                if ui.small_button("✕").on_hover_text("cancel edit").clicked() {
                                    self.editing = None;
                                    self.draft.clear();
                                }
                            });
                        }

                        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                            self.reply_to = None;
                            self.editing = None;
                        }

                        egui::Frame::NONE
                            .fill(self.palette.bg3)
                            .corner_radius(8)
                            .inner_margin(egui::Margin::symmetric(12, 2))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());

                                let hint = match &self.current {
                                    Some(c) => format!("Message #{}", c.name),
                                    None => "Message".into(),
                                };

                                let response = ui.add_sized(
                                    [ui.available_width(), 30.0],
                                    egui::TextEdit::singleline(&mut self.draft)
                                        .hint_text(hint)
                                        .frame(egui::Frame::NONE)
                                        .desired_width(f32::INFINITY),
                                );

                                let entered = response.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));

                                if entered && !self.draft.trim().is_empty() {
                                    self.send();
                                    response.request_focus();
                                }
                            });
                    });

                    if ui
                        .add(
                            egui::Button::new(RichText::new("📎").size(15.0))
                                .frame(false)
                                .min_size(egui::vec2(26.0, 26.0)),
                        )
                        .on_hover_text("attach a file")
                        .clicked()
                    {
                        self.attach_file();
                    }

                    if ui
                        .add_enabled(
                            self.current.is_some() && !self.draft.trim().is_empty(),
                            egui::Button::new(
                                RichText::new("Send")
                                    .color(self.palette.on_accent)
                                    .strong(),
                            )
                            .fill(self.palette.accent)
                            .min_size(egui::vec2(64.0, 30.0)),
                        )
                        .clicked()
                    {
                        self.send();
                    }
                });
                ui.add_space(8.0);
            });
    }

    fn server_ui(&mut self, ui: &mut egui::Ui) {
        let narrow = ui.available_width() < 820.0;

        self.rail(ui);

        if self.members_open {
            self.members_panel(ui);
        }

        if !narrow || self.side_open {
            self.channel_sidebar(ui);
        }

        self.composer_bar(ui);
        self.chat_area(ui);

        // On a narrow window the channel list has no room; the rail's server
        // bubbles still switch servers, and this button brings the list back.
        if narrow && !self.side_open {
            egui::Area::new(egui::Id::new("channels-toggle"))
                .fixed_pos(egui::pos2(84.0, 8.0))
                .show(ui.ctx(), |ui| {
                    if ui
                        .add(
                            egui::Button::new("# channels")
                                .fill(self.palette.bg3)
                                .corner_radius(8),
                        )
                        .clicked()
                    {
                        self.side_open = true;
                    }
                });
        }
    }
    fn servers_window(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut open = self.servers_open;

        // Cloned so the closure does not borrow `self` while the results are applied.
        let known = self.known.clone();
        let account = self.account_name.clone();
        let palette = self.palette;

        let mut pick: Option<String> = None;
        let mut go_landing = false;
        let mut sign_out = false;

        egui::Window::new("Servers")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .vscroll(true)
            .max_height(ui.ctx().content_rect().height() - 120.0)
            .default_width(360.0)
            .show(&ctx, |ui| {
                if known.is_empty() {
                    ui.label(
                        RichText::new("Nothing here yet. Join an invite or create a server.")
                            .small()
                            .color(palette.muted),
                    );
                }

                for server in &known {
                    let button = egui::Button::new(format!("# {}", server.name))
                        .fill(palette.bg3)
                        .min_size(egui::vec2(ui.available_width(), 28.0));

                    if ui.add(button).clicked() {
                        pick = Some(server.secret.clone());
                    }
                }

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);

                if ui.button("+ Add or join a server…").clicked() {
                    go_landing = true;
                }

                ui.add_space(10.0);

                match &account {
                    Some(name) => {
                        ui.label(
                            RichText::new(format!("signed in as {name}"))
                                .small()
                                .color(palette.good),
                        );
                        if ui.button("Sign out").clicked() {
                            sign_out = true;
                        }
                    }
                    None => {
                        ui.label(RichText::new("not signed in").small().color(palette.muted));
                    }
                }
            });

        self.servers_open = open;

        if let Some(secret) = pick {
            self.open_known(secret);
        }
        if go_landing {
            self.go_landing();
        }
        if sign_out {
            self.sign_out();
        }
    }

    fn settings_window(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let mut open = self.settings_open;

        egui::Window::new("Server settings")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .vscroll(true)
            .max_height(ctx.content_rect().height() - 120.0)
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
                label_small(ui, &self.palette, "SERVER KEY");

                let key_state = self
                    .server
                    .as_ref()
                    .map(|state| (state.is_protected(), state.epoch(), state.unlocked()));

                match key_state {
                    Some((true, epoch, unlocked)) => {
                        ui.label(
                            RichText::new(format!("protected · key version {epoch}"))
                                .small()
                                .color(if unlocked {
                                    self.palette.muted
                                } else {
                                    self.palette.danger
                                }),
                        );
                        if ui
                            .button("Rotate key")
                            .on_hover_text(
                                "A fresh key for everyone still in the server. Anyone left out \
                                 cannot read what is posted afterwards.",
                            )
                            .clicked()
                        {
                            // Destructive and not undoable: never on a single click.
                            self.confirm = Some(Confirm::Rotate);
                        }
                    }
                    Some((false, _, _)) => {
                        if ui.button("Protect this server").clicked() {
                            self.confirm = Some(Confirm::Protect);
                        }
                        ui.label(
                            RichText::new(
                                "Kicks and bans become real: a fresh key goes to everyone, and \
                                 the database refuses posts without the current write token.",
                            )
                            .small()
                            .color(self.palette.muted),
                        );
                    }
                    None => {}
                }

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
                let (shown, _) = fold(std::slice::from_ref(row), &state, channel, &identity.uid());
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
