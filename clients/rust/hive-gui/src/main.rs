//! The desktop client: a real window, no webview, no browser.
//!
//! Deliberately thin. All the interesting logic — derivation, sealing, signing,
//! verification, the wire format — lives in `hive-core` and is already covered by
//! tests and cross-implementation checks. This file owns pixels, a runtime, and
//! the small amount of state a window needs.
//!
//! Concurrency model: egui runs on the main thread and must never block. Network
//! work goes to a Tokio runtime; tasks report back over an `mpsc` channel and ask
//! for a repaint. That is the whole pattern — there is no shared mutable state
//! between the UI and the network.

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};

use eframe::egui;
use hive_core::config::SupabaseConfig;
use hive_core::crypto::ServerSecret;
use hive_core::event::{new_message, open_row, verify_event};
use hive_core::identity::Identity;
use hive_core::model::Row;
use hive_core::rest::Rest;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980.0, 720.0])
            .with_min_inner_size([560.0, 420.0])
            .with_title("Hive"),
        ..Default::default()
    };

    eframe::run_native(
        "Hive",
        options,
        Box::new(|cc| Ok(Box::new(HiveApp::new(cc)))),
    )
}

/// One message as the UI shows it.
struct Shown {
    id: i64,
    when: String,
    uid: String,
    text: String,
    /// False when decryption or signature verification failed — shown, not hidden,
    /// because a client that silently drops bad rows is how tampering goes unseen.
    trusted: bool,
    why: String,
}

enum Msg {
    Rows(Vec<Shown>),
    Posted,
    Failed(String),
}

struct HiveApp {
    runtime: tokio::runtime::Runtime,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    egui_ctx: egui::Context,

    config: SupabaseConfig,
    identity: Identity,

    secret_input: String,
    server: Option<ServerSecret>,
    channel: String,
    room: Option<String>,

    messages: Vec<Shown>,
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
            secret_input: String::new(),
            server: None,
            channel: "general".to_string(),
            room: None,
            messages: Vec::new(),
            draft: String::new(),
            status: None,
            error: None,
            busy: false,
        }
    }

    fn connect(&mut self) {
        self.error = None;
        match ServerSecret::from_fragment(&self.secret_input) {
            Ok(server) => {
                self.room = Some(server.room_for(&self.channel));
                self.server = Some(server);
                self.messages.clear();
                self.status = Some("connected".into());
                self.refresh();
            }
            Err(e) => self.error = Some(format!("that secret does not parse: {e}")),
        }
    }

    /// Re-derive the room when the channel name changes.
    fn set_channel(&mut self, channel: String) {
        self.channel = channel;
        if let Some(server) = &self.server {
            self.room = Some(server.room_for(&self.channel));
            self.messages.clear();
            self.refresh();
        }
    }

    fn refresh(&mut self) {
        let (Some(server), Some(room)) = (self.server.clone(), self.room.clone()) else {
            return;
        };
        self.busy = true;
        self.error = None;

        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();
        let server_id = server.id().to_string();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;
                let rows = rest.recent(&room, 60).await?;
                Ok::<_, hive_core::Error>(rows)
            }
            .await;

            let msg = match result {
                Err(e) => Msg::Failed(e.to_string()),
                Ok(rows) => Msg::Rows(rows.into_iter().map(|row| show(&server, &server_id, &room, row)).collect()),
            };

            let _ = tx.send(msg);
            ctx.request_repaint();
        });
    }

    fn send(&mut self) {
        let (Some(server), Some(room)) = (self.server.clone(), self.room.clone()) else {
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
                let sealed =
                    new_message(&server, &identity, &room, &text, chrono::Utc::now().timestamp_millis())?;
                rest.insert(server.id(), &room, &sealed.iv, &sealed.ct).await?;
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
}

/// Decrypt and verify one row, keeping the failures visible.
fn show(server: &ServerSecret, server_id: &str, room: &str, row: Row) -> Shown {
    let when = row.created_at.format("%H:%M:%S").to_string();

    match open_row(server, room, &row) {
        Err(e) => Shown {
            id: row.id,
            uid: "????????".into(),
            text: format!("(cannot read this row: {e})"),
            trusted: false,
            why: e.to_string(),
            when,
        },
        Ok(event) => {
            let text = event
                .get("t")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_string();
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

impl eframe::App for HiveApp {
    // egui 0.38 hands the app a root `Ui` rather than a `Context`, and panels are
    // added inside it in that order (top, bottom, sides, then central).
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Ok(msg) = self.rx.try_recv() {
            self.busy = false;
            match msg {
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
                Msg::Posted => {
                    self.refresh();
                }
                Msg::Failed(e) => {
                    self.error = Some(e);
                }
            }
        }

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading("Hive");
                ui.label(egui::RichText::new("rust client").weak());
                ui.separator();
                ui.label(egui::RichText::new(format!("you {}", self.identity.uid())).monospace());

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Refresh").clicked() {
                        self.refresh();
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
            .show(ui, |ui| {
                ui.add_space(8.0);
                ui.label(egui::RichText::new("INVITE SECRET").small().weak());
                ui.add(
                    egui::TextEdit::singleline(&mut self.secret_input)
                        .hint_text("paste the #fragment")
                        .desired_width(f32::INFINITY),
                );
                if ui
                    .add_sized([ui.available_width(), 28.0], egui::Button::new("Open"))
                    .clicked()
                {
                    self.connect();
                }

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(8.0);

                if let Some(server_id) = self.server.as_ref().map(|s| s.id().to_string()) {
                    ui.label(egui::RichText::new("CHANNEL").small().weak());
                    let mut channel = self.channel.clone();
                    if ui
                        .add(egui::TextEdit::singleline(&mut channel).desired_width(f32::INFINITY))
                        .changed()
                    {
                        self.set_channel(channel);
                    }

                    ui.add_space(12.0);
                    ui.label(egui::RichText::new("SERVER").small().weak());
                    ui.label(egui::RichText::new(short(&server_id, 16)).monospace().weak());
                    ui.add_space(12.0);
                    let channel = self.channel.clone();
                    ui.label(egui::RichText::new(format!("encrypted · {channel}")).weak());
                } else {
                    ui.label(
                        egui::RichText::new(
                            "Paste a server's secret to open it.\n\n\
                             Nothing here is sent to a server: the key\nderives everything locally.",
                        )
                        .weak(),
                    );
                }
            });

        egui::Panel::bottom("composer").show(ui, |ui| {
            ui.add_space(8.0);
            if let Some(err) = &self.error {
                ui.colored_label(egui::Color32::from_rgb(220, 90, 90), err);
            }
            ui.horizontal(|ui| {
                let can_send = self.server.is_some();
                ui.add_enabled_ui(can_send, |ui| {
                    let response = ui.add_sized(
                        [ui.available_width() - 90.0, 30.0],
                        egui::TextEdit::singleline(&mut self.draft)
                            .hint_text("Message")
                            .desired_width(f32::INFINITY),
                    );

                    let entered = response.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter));

                    if (ui.button("Send").clicked() || entered) && !self.draft.trim().is_empty() {
                        self.send();
                        response.request_focus();
                    }
                });
            });
            ui.add_space(6.0);
        });

        egui::Panel::bottom("statusbar").show(ui, |ui| {
            ui.horizontal(|ui| {
                match &self.status {
                    Some(s) => ui.label(egui::RichText::new(s).small().weak()),
                    None => ui.label(egui::RichText::new("not connected").small().weak()),
                };
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new("end-to-end encrypted in this process")
                            .small()
                            .weak(),
                    );
                });
            });
        });

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for m in &self.messages {
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new(&m.when)
                                    .small()
                                    .monospace()
                                    .weak(),
                            )
                            .on_hover_text(format!("row #{}", m.id));
                            ui.label(
                                egui::RichText::new(&m.uid)
                                    .small()
                                    .monospace()
                                    .color(if m.trusted {
                                        egui::Color32::from_rgb(120, 170, 220)
                                    } else {
                                        egui::Color32::from_rgb(220, 90, 90)
                                    }),
                            );
                            ui.label(&m.text);
                        });
                        if !m.trusted {
                            ui.label(
                                egui::RichText::new(format!("  ⚠ {}", m.why))
                                    .small()
                                    .color(egui::Color32::from_rgb(220, 90, 90)),
                            );
                        }
                    }
                });
        });
    }
}

fn short(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n])
    }
}

/// The identity persists across launches, because a client whose uid changes every
/// time it starts is not a client anyone can talk to.
fn load_or_create_identity() -> Identity {
    let path = identity_path();

    if let Ok(saved) = std::fs::read_to_string(&path) {
        if let Ok(id) = Identity::from_b64(saved.trim()) {
            return id;
        }
    }

    let id = Identity::generate();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&path, id.private_b64());
    id
}

fn identity_path() -> PathBuf {
    let base = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    base.join("hive-rust").join("identity.b64")
}
