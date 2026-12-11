//! The desktop client: a real window, no webview, no browser.
//!
//! Deliberately thin. All the interesting logic — derivation, sealing, signing,
//! verification, the settings log, the wire format — lives in `hive-core` and is
//! covered by tests and cross-implementation checks. This file owns pixels, a
//! runtime, and the small amount of state a window needs.
//!
//! Concurrency: egui runs on the main thread and must never block, so network
//! work goes to a Tokio runtime and reports back over an `mpsc` channel.

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};

use eframe::egui;
use hive_core::config::SupabaseConfig;
use hive_core::crypto::ServerSecret;
use hive_core::event::{new_message, open_row, verify_event};
use hive_core::identity::Identity;
use hive_core::model::Row;
use hive_core::rest::Rest;
use hive_core::settings::{channels_from_log, Channel};

fn main() -> eframe::Result<()> {
    // `--selftest` runs this binary's own data path headlessly: open a server,
    // replay its settings log, decrypt and verify its messages, and print what the
    // window would show. It exists because the UI and its network work cannot be
    // observed on a machine with no interactive desktop — and because a "it
    // launches" claim is not the same as "it reads the server".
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
    /// False when decryption or verification failed. Shown, not hidden: a client
    /// that silently drops bad rows is how tampering goes unnoticed.
    trusted: bool,
    why: String,
}

enum Msg {
    /// Settings log replayed: this is a real server.
    Ready {
        server_name: Option<String>,
        channels: Vec<Channel>,
        messages: Vec<Shown>,
    },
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
    server_name: Option<String>,
    channels: Vec<Channel>,
    current: Option<Channel>,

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
            server_name: None,
            channels: Vec::new(),
            current: None,
            messages: Vec::new(),
            draft: String::new(),
            status: None,
            error: None,
            busy: false,
        }
    }

    /// Open a server: replay its settings log, then show the first channel.
    fn connect(&mut self) {
        self.error = None;
        let server = match ServerSecret::from_fragment(&self.secret_input) {
            Ok(s) => s,
            Err(e) => {
                self.error = Some(format!("that secret does not parse: {e}"));
                return;
            }
        };

        self.busy = true;
        self.server = Some(server.clone());
        self.channels.clear();
        self.current = None;
        self.messages.clear();

        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        let config = self.config.clone();
        let server_id = server.id().to_string();

        self.runtime.spawn(async move {
            let result = async {
                let rest = Rest::new(config)?;

                // The settings log is what makes this a server rather than a room
                // of loose rows.
                let meta_rows = rest.oldest(server.meta_room(), 500).await?;
                let channels = channels_from_log(&server, &meta_rows)?;
                let server_name = read_server_name(&server, &meta_rows);

                let messages = match channels.first() {
                    Some(c) => {
                        let rows = rest.recent(&c.room, 60).await?;
                        rows.into_iter()
                            .map(|row| show(&server, &server_id, &c.room, row))
                            .collect()
                    }
                    None => Vec::new(),
                };

                Ok::<_, hive_core::Error>((server_name, channels, messages))
            }
            .await;

            let msg = match result {
                Ok((server_name, channels, messages)) => Msg::Ready {
                    server_name,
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
        let Some(server) = self.server.clone() else {
            return;
        };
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

    fn refresh_current(&mut self) {
        if let Some(channel) = self.current.clone() {
            self.select(channel);
        }
    }
}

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
            let claimed = event.get("s").and_then(|s| s.as_str()).unwrap_or("????????").to_string();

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
    // egui 0.38 hands the app a root `Ui`; panels go inside it in this order.
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Ok(msg) = self.rx.try_recv() {
            self.busy = false;
            match msg {
                Msg::Ready {
                    server_name,
                    channels,
                    messages,
                } => {
                    self.server_name = server_name;
                    self.current = channels.first().cloned();
                    self.channels = channels;
                    self.messages = messages;
                    self.status = Some("connected".into());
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
                Msg::Posted => self.refresh_current(),
                Msg::Failed(e) => self.error = Some(e),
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
                        self.refresh_current();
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
            .default_size(280.0)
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

                if self.server.is_some() {
                    if let Some(name) = &self.server_name {
                        ui.label(egui::RichText::new(name).strong());
                    } else {
                        ui.label(egui::RichText::new("(unnamed server)").weak());
                    }
                    ui.add_space(8.0);

                    ui.label(egui::RichText::new("CHANNELS").small().weak());
                    let mut pick = None;
                    for channel in &self.channels {
                        let selected = self
                            .current
                            .as_ref()
                            .map(|c| c.id == channel.id)
                            .unwrap_or(false);
                        if ui
                            .selectable_label(selected, format!("# {}", channel.name))
                            .clicked()
                        {
                            pick = Some(channel.clone());
                        }
                    }
                    if let Some(c) = pick {
                        self.select(c);
                    }
                    if self.channels.is_empty() {
                        ui.label(
                            egui::RichText::new(
                                "This server's settings log declares no channels.",
                            )
                            .weak(),
                        );
                    }

                    ui.add_space(12.0);
                    if let Some(server) = &self.server {
                        ui.label(egui::RichText::new("SERVER ID").small().weak());
                        ui.label(
                            egui::RichText::new(short(server.id(), 16))
                                .monospace()
                                .weak(),
                        );
                    }
                } else {
                    ui.label(
                        egui::RichText::new(
                            "Paste a server's secret to open it.\n\n\
                             The key derives everything locally: the\n\
                             backend never learns the server's name,\n\
                             its channels or its messages.",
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
                let can_send = self.current.is_some();
                ui.add_enabled_ui(can_send, |ui| {
                    let response = ui.add_sized(
                        [ui.available_width() - 90.0, 30.0],
                        egui::TextEdit::singleline(&mut self.draft)
                            .hint_text("Message")
                            .desired_width(f32::INFINITY),
                    );

                    let entered =
                        response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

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
                                egui::RichText::new(&m.uid).small().monospace().color(
                                    if m.trusted {
                                        egui::Color32::from_rgb(120, 170, 220)
                                    } else {
                                        egui::Color32::from_rgb(220, 90, 90)
                                    },
                                ),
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

/// The GUI's data path, without a window.
///
/// Uses the same functions the window calls: `channels_from_log`, `read_server_name`
/// and `show`.
fn selftest() -> Result<(), Box<dyn std::error::Error>> {
    let secret = std::env::var("HIVE_SELFTEST_SECRET")
        .map_err(|_| "set HIVE_SELFTEST_SECRET to the server's #fragment")?;

    let runtime = tokio::runtime::Runtime::new()?;

    runtime.block_on(async {
        let server = ServerSecret::from_fragment(&secret)?;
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
                if !message.trusted {
                    println!("      ⚠ {}", message.why);
                }
            }
        }

        println!("\n{total} message(s), {bad} untrusted");
        if bad > 0 {
            return Err("at least one message did not verify".into());
        }
        Ok(())
    })
}

fn short(s: &str, n: usize) -> String {    if s.len() <= n {
        s.to_string()
    } else {
        format!("{}…", &s[..n])
    }
}

/// The identity persists across launches: a client whose uid changes every time
/// it starts is not a client anyone can reply to.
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
