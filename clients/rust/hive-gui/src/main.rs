//! The desktop client: a real window, no webview, no browser.
//!
//! All protocol logic lives in `hive-core`. This file owns pixels, a Tokio
//! runtime, and the small amount of state a window needs.
//!
//! Concurrency: egui runs on the main thread and must never block, so network
//! work goes to the runtime and reports back over an `mpsc` channel.

mod theme;

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};

use eframe::egui::{self, Color32, RichText};
use hive_core::config::SupabaseConfig;
use hive_core::crypto::{unb64u, ServerSecret};
use hive_core::event::{new_message, open_row, verify_event};
use hive_core::identity::Identity;
use hive_core::model::Row;
use hive_core::rest::Rest;
use hive_core::settings::{
    channel_event, channels_from_log, make_channel, rename_server_event, server_name_event, Channel,
};

use theme::*;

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
            .with_title("Hive"),
        ..Default::default()
    };

    eframe::run_native(
        "Hive",
        options,
        Box::new(|cc| {
            theme::apply(&cc.egui_ctx);
            Ok(Box::new(HiveApp::new(cc)))
        }),
    )
}

// ---------------------------------------------------------------- state

/// One message as the UI shows it.
struct Shown {
    id: i64,
    when: String,
    uid: String,
    text: String,
    trusted: bool,
    why: String,
}

enum Msg {
    /// A server finished loading: settings log replayed, first channel's messages read.
    Loaded {
        name: Option<String>,
        channels: Vec<Channel>,
        messages: Vec<Shown>,
    },
    Rows(Vec<Shown>),
    Posted,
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

    // server
    server: Option<ServerSecret>,
    server_name: Option<String>,
    channels: Vec<Channel>,
    current: Option<Channel>,
    messages: Vec<Shown>,
    invite: Option<String>,

    // server settings
    settings_open: bool,
    rename_input: String,
    new_channel_input: String,

    draft: String,
    status: Option<String>,
    error: Option<String>,
    busy: bool,
}

impl HiveApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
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
            server: None,
            server_name: None,
            channels: Vec::new(),
            current: None,
            messages: Vec::new(),
            invite: None,
            settings_open: false,
            rename_input: String::new(),
            new_channel_input: String::new(),
            draft: String::new(),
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
        self.server = Some(server.clone());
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

    /// Open a server from anything pasted: full link, `#secret`, or bare secret.
    fn open_link(&mut self) {
        self.error = None;

        match ServerSecret::from_link(&self.join_input) {
            Ok(server) => {
                self.invite = Some(server.fragment());
                self.server = Some(server);
                self.screen = Screen::Server;
                self.channels.clear();
                self.current = None;
                self.messages.clear();
                self.load_server();
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    /// Replay the settings log and read the first channel.
    fn load_server(&mut self) {
        let Some(server) = self.server.clone() else { return };
        self.busy = true;

        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();
        let server_id = server.id().to_string();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let meta = rest.oldest(server.meta_room(), 500).await?;
                let channels = channels_from_log(&server, &meta)?;
                let name = read_server_name(&server, &meta);

                let messages = match channels.first() {
                    Some(c) => {
                        let rows = rest.recent(&c.room, 60).await?;
                        rows.into_iter()
                            .map(|row| show(&server, &server_id, &c.room, row))
                            .collect()
                    }
                    None => Vec::new(),
                };

                Ok::<_, hive_core::Error>((name, channels, messages))
            }
            .await;

            let msg = match result {
                Ok((name, channels, messages)) => Msg::Loaded {
                    name,
                    channels,
                    messages,
                },
                Err(e) => Msg::Failed(e.to_string()),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    fn select(&mut self, channel: Channel) {
        let Some(server) = self.server.clone() else { return };
        let server_id = server.id().to_string();

        self.current = Some(channel.clone());
        self.messages.clear();
        self.busy = true;

        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let rows = rest.recent(&channel.room, 60).await?;
                Ok::<_, hive_core::Error>(
                    rows.into_iter()
                        .map(|row| show(&server, &server_id, &channel.room, row))
                        .collect::<Vec<_>>(),
                )
            }
            .await;

            let msg = match result {
                Ok(rows) => Msg::Rows(rows),
                Err(e) => Msg::Failed(e.to_string()),
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    fn send(&mut self) {
        let (Some(server), Some(channel)) = (self.server.clone(), self.current.clone()) else {
            return;
        };
        let text = self.draft.trim().to_string();
        if text.is_empty() {
            return;
        }

        self.draft.clear();
        self.busy = true;
        self.error = None;

        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();
        let identity = self.identity.clone();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let sealed = new_message(
                    &server,
                    &identity,
                    &channel.room,
                    &text,
                    chrono::Utc::now().timestamp_millis(),
                )?;
                rest.insert(server.id(), &channel.room, &sealed.iv, &sealed.ct)
                    .await?;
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

    fn rename_server(&mut self) {
        let (Some(server), name) = (self.server.clone(), self.rename_input.trim().to_string()) else {
            return;
        };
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
                let event = rename_server_event(
                    &server,
                    &identity,
                    &name,
                    chrono::Utc::now().timestamp_millis(),
                )?;
                rest.insert(server.id(), server.meta_room(), &event.iv, &event.ct)
                    .await?;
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
        let (Some(server), name) = (
            self.server.clone(),
            self.new_channel_input.trim().to_string(),
        ) else {
            return;
        };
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
                let channel = make_channel(&server, &name)?;
                let event = channel_event(
                    &server,
                    &identity,
                    &channel,
                    chrono::Utc::now().timestamp_millis(),
                )?;
                rest.insert(server.id(), server.meta_room(), &event.iv, &event.ct)
                    .await?;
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
fn read_server_name(server: &ServerSecret, rows: &[Row]) -> Option<String> {
    let room = server.meta_room();
    let mut name = None;

    for row in rows {
        if let Ok(event) = open_row(server, room, row) {
            if verify_event(&event, server.id(), room, row.created_at).is_err() {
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

/// Decrypt and verify one row, keeping failures visible.
fn show(server: &ServerSecret, server_id: &str, room: &str, row: Row) -> Shown {
    let when = row.created_at.format("%H:%M:%S").to_string();

    match open_row(server, room, &row) {
        Err(e) => Shown {
            id: row.id,
            uid: "????????".into(),
            text: "(cannot read this row)".into(),
            trusted: false,
            why: e.to_string(),
            when,
        },
        Ok(event) => {
            let text = event.get("t").and_then(|t| t.as_str()).unwrap_or("").to_string();
            let claimed = event
                .get("s")
                .and_then(|s| s.as_str())
                .unwrap_or("????????")
                .to_string();

            match verify_event(&event, server_id, room, row.created_at) {
                Ok(v) => Shown {
                    id: row.id,
                    uid: v.uid,
                    text,
                    trusted: true,
                    why: String::new(),
                    when,
                },
                Err(e) => Shown {
                    id: row.id,
                    uid: claimed,
                    text,
                    trusted: false,
                    why: e.to_string(),
                    when,
                },
            }
        }
    }
}

fn short(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n])
    }
}

/// Read the OS clipboard as text, for the Paste buttons.
fn paste_clipboard() -> Option<String> {
    arboard::Clipboard::new().ok()?.get_text().ok()
}

fn load_or_create_identity() -> Identity {
    let path = identity_path();

    if let Ok(text) = std::fs::read_to_string(&path) {
        let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();

        match lines.as_slice() {
            // Two lines: signing scalar, then ECDH scalar.
            [sign, ecdh] => {
                if let (Ok(s), Ok(e)) = (unb64u(sign), unb64u(ecdh)) {
                    if let Ok(id) = Identity::from_parts(&s, &e) {
                        return id;
                    }
                }
            }
            // A file from before ECDH existed: keep the signing identity (so the uid
            // other people see does not change) and mint the ECDH half, then rewrite.
            [sign] => {
                if let Ok(id) = Identity::from_b64(sign) {
                    save_identity(&path, &id);
                    return id;
                }
            }
            _ => {}
        }
    }

    let id = Identity::generate();
    save_identity(&path, &id);
    id
}

fn save_identity(path: &std::path::Path, id: &Identity) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(
        path,
        format!("{}\n{}\n", id.private_b64(), id.ecdh_private_b64()),
    );
}

fn identity_path() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join("hive-rust").join("identity.b64")
}

// ---------------------------------------------------------------- widgets

/// The app's primary button: honey fill, dark label.
fn primary(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(label).color(ON_ACCENT).strong())
            .fill(ACCENT)
            .min_size(egui::vec2(ui.available_width().min(140.0), 30.0)),
    )
}

fn label_small(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).small().color(MUTED));
}

// ---------------------------------------------------------------- ui

impl eframe::App for HiveApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Ok(msg) = self.rx.try_recv() {
            self.busy = false;
            match msg {
                Msg::Loaded {
                    name,
                    channels,
                    messages,
                } => {
                    self.server_name = name.or(self.server_name.take());
                    self.rename_input = self.server_name.clone().unwrap_or_default();
                    self.current = channels.first().cloned();
                    self.channels = channels;
                    self.messages = messages;
                    self.status = Some("connected".into());
                    self.error = None;
                }
                Msg::Rows(rows) => {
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
            .frame(egui::Frame::NONE.fill(BG))
            .show(ui, |ui| {
                ui.add_space((ui.available_height() * 0.12).max(16.0));

                ui.vertical_centered(|ui| {
                    ui.set_max_width(520.0);
                    ui.label(RichText::new("Hive").size(44.0).strong().color(ACCENT));
                    ui.label(
                        RichText::new("encrypted chat · the key is in the invite link")
                            .color(MUTED),
                    );

                    ui.add_space(26.0);

                    egui::Frame::NONE
                        .fill(BG_2)
                        .stroke(egui::Stroke::new(1.0, LINE))
                        .corner_radius(12)
                        .inner_margin(egui::Margin::same(22))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());

                            label_small(ui, "CREATE A SERVER");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.create_name)
                                    .hint_text("name it something")
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(6.0);
                            if primary(ui, "Create").clicked() {
                                self.create_server();
                            }

                            ui.add_space(20.0);
                            label_small(ui, "OPEN AN INVITE");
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

                    if let Some(e) = self.error.clone() {
                        ui.add_space(10.0);
                        ui.label(RichText::new(e).color(DANGER));
                    }

                    ui.add_space(14.0);
                    ui.label(
                        RichText::new(format!("this device signs as {}", self.identity.uid()))
                            .small()
                            .color(MUTED),
                    );
                });
            });
    }

    fn server_ui(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("top").frame(egui::Frame::NONE.fill(BG_2)).show(ui, |ui| {
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Hive").size(18.0).strong().color(ACCENT));
                ui.label(RichText::new("rust client").small().color(MUTED));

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

        egui::Panel::left("side")
            .resizable(true)
            .default_size(260.0)
            .frame(egui::Frame::NONE.fill(BG_2))
            .show(ui, |ui| {
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(self.server_name.clone().unwrap_or_else(|| "(unnamed)".into()))
                            .strong()
                            .size(16.0),
                    );
                });

                if let Some(server) = &self.server {
                    ui.label(
                        RichText::new(short(server.id(), 18))
                            .small()
                            .monospace()
                            .color(MUTED),
                    );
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
                label_small(ui, "CHANNELS");

                let mut pick = None;
                for channel in &self.channels {
                    let selected = self
                        .current
                        .as_ref()
                        .map(|c| c.id == channel.id)
                        .unwrap_or(false);

                    let text = RichText::new(format!("# {}", channel.name)).color(if selected {
                        ON_ACCENT
                    } else {
                        TEXT
                    });

                    let button = egui::Button::new(text)
                        .fill(if selected { ACCENT } else { Color32::TRANSPARENT })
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
                            .color(MUTED),
                    );
                }
            });

        egui::Panel::bottom("statusbar")
            .frame(egui::Frame::NONE.fill(BG_2))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let text = self
                        .error
                        .clone()
                        .or_else(|| self.status.clone())
                        .unwrap_or_else(|| "ready".into());
                    let color = if self.error.is_some() { DANGER } else { MUTED };
                    ui.label(RichText::new(text).small().color(color));

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("you {}", short(&self.identity.uid(), 8)))
                                .small()
                                .color(MUTED),
                        );
                    });
                });
            });

        egui::Panel::bottom("composer")
            .frame(egui::Frame::NONE.fill(BG))
            .show(ui, |ui| {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let can_send = self.current.is_some();

                    ui.add_enabled_ui(can_send, |ui| {
                        let hint = match &self.current {
                            Some(c) => format!("Message #{}", c.name),
                            None => "Message".into(),
                        };

                        let response = ui.add_sized(
                            [ui.available_width() - 96.0, 32.0],
                            egui::TextEdit::singleline(&mut self.draft)
                                .hint_text(hint)
                                .desired_width(f32::INFINITY),
                        );

                        let entered = response.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));

                        if (primary(ui, "Send").clicked() || entered)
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
            .frame(egui::Frame::NONE.fill(BG))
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
                            .color(MUTED),
                    );
                });
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(8.0);

                egui::ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for m in &self.messages {
                            let mine = m.uid == self.identity.uid();

                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(&m.when).small().monospace().color(MUTED),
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
                                        .color(if mine { ACCENT } else { LINK }),
                                );
                            });

                            ui.horizontal_wrapped(|ui| {
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(&m.text)
                                        .color(if m.trusted { TEXT } else { DANGER }),
                                );
                            });

                            if !m.trusted {
                                ui.label(
                                    RichText::new(format!("⚠ {}", m.why))
                                        .small()
                                        .color(DANGER),
                                );
                            }

                            ui.add_space(8.0);
                        }

                        if self.messages.is_empty() {
                            ui.add_space(20.0);
                            ui.label(
                                RichText::new("Nothing here yet. Say something.")
                                    .color(MUTED),
                            );
                        }
                    });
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
                label_small(ui, "SERVER NAME");
                ui.add(
                    egui::TextEdit::singleline(&mut self.rename_input)
                        .hint_text("server name")
                        .desired_width(f32::INFINITY),
                );
                if ui.button("Save name").clicked() {
                    self.rename_server();
                }

                ui.add_space(18.0);
                label_small(ui, "NEW CHANNEL");
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_channel_input)
                        .hint_text("channel name")
                        .desired_width(f32::INFINITY),
                );
                if ui.button("Create channel").clicked() {
                    self.add_channel();
                }

                ui.add_space(18.0);
                label_small(ui, "INVITE");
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
                        .color(MUTED),
                    );
                }

                ui.add_space(14.0);
                label_small(ui, "CHANNELS");
                for channel in &self.channels {
                    ui.label(RichText::new(format!("# {}  ·  {}", channel.name, short(&channel.room, 10))).small().color(MUTED));
                }

                if let Some(e) = self.error.clone() {
                    ui.add_space(10.0);
                    ui.label(RichText::new(e).color(DANGER));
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

        let meta = rest.oldest(server.meta_room(), 500).await?;
        let name = read_server_name(&server, &meta).unwrap_or_else(|| "(unnamed)".to_string());
        let channels = channels_from_log(&server, &meta)?;

        println!("server   {name}");
        println!("id       {}", server.id());
        println!("channels {}", channels.len());

        let mut total = 0;
        let mut bad = 0;

        for channel in &channels {
            let rows = rest.recent(&channel.room, 20).await?;
            println!("\n#{0}  ({1} rows)", channel.name, rows.len());

            for row in rows.iter().rev() {
                let message = show(&server, server.id(), &channel.room, row.clone());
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
