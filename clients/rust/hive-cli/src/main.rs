//! `hive` — the command line over the core crate.
//!
//! This is the honest answer to "does it actually work yet?": it speaks the real
//! protocol to the real backend, so the core is proven without a single pixel.
//!
//! Usage:
//!   hive probe                       can we reach the backend and read a row?
//!   hive create [text] [channel]     make a server (settings log + a message)
//!   hive tail [secret] [channel-id]  read, decrypt and verify a channel
//!   hive channels [secret]           replay the settings log
//!
//! Config comes from HIVE_SUPABASE_URL and HIVE_SUPABASE_KEY.

use hive_core::{
    config::SupabaseConfig,
    crypto::ServerSecret,
    event::new_message,
    identity::Identity,
    identity_store,
    rest::Rest,
    session::ServerState,
    settings::{self, Channel},
};

/// This device's identity, shared with the GUI so both see the same servers.
fn device_identity() -> Identity {
    identity_store::load_or_create(&identity_store::default_path())
}

fn usage() -> ! {
    eprintln!(
        "hive {}\n\
         \n\
         usage:\n  \
         hive probe                        can we reach the backend?\n  \
         hive create [text] [channel]      new server: settings log + first message\n  \
         hive join <invite link>           knock on a protected server's lobby\n  \
         hive say <secret> <text>          post into its first channel\n  \
         hive channels [secret]            replay the settings log (or HIVE_SECRET)\n  \
         hive tail [secret] [channel-id]   decrypt and verify a channel\n  \
         hive recent <room> [limit]        raw rows, no decryption\n\
         \n\
         env:\n  \
         HIVE_SUPABASE_URL   project url, https://<ref>.supabase.co\n  \
         HIVE_SUPABASE_KEY   the public anon/publishable key\n  \
         HIVE_SECRET         server secret (the #fragment), for tail/channels\n",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2);
}

/// Build the backend client.
///
/// Only commands that talk to the network call this, so `bench` runs with no
/// configuration at all — a benchmark that needs a database to start is not a
/// benchmark.
/// Best-effort MIME from a file name. Attachments are ciphertext, so this is only
/// advice for the receiving UI.
fn guess_mime(name: &str) -> String {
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

/// Where a started-but-unconfirmed key rotation is journaled.
fn journal_path() -> std::path::PathBuf {
    let mut path = identity_store::default_path();
    path.set_file_name("pending-rotation.json");
    path
}
fn api() -> anyhow::Result<Rest> {
    Ok(Rest::new(SupabaseConfig::from_env()?)?)
}

fn supabase_config() -> anyhow::Result<SupabaseConfig> {
    Ok(SupabaseConfig::from_env()?)
}

/// The roster as (uid, ECDH public point) pairs, for wrapping keys.
fn roster_pairs(meta: &[hive_core::model::Row], state: &ServerState) -> Vec<(String, Vec<u8>)> {
    hive_core::chankeys::roster(meta, state)
        .into_iter()
        .filter_map(|member| member.ek.map(|ek| (member.uid, ek)))
        .collect()
}

/// Resolve a channel by name or id in a server's settings log.
async fn channel_for(
    rest: &Rest,
    state: &ServerState,
    selector: &str,
) -> anyhow::Result<Channel> {
    let meta = rest.oldest(state.secret.meta_room(), 500).await?;
    let channels = settings::channels_from_log_with(&state.secret, &meta, |row| {
        state.open(state.secret.meta_room(), row)
    })?;

    let wanted = selector.trim_start_matches('#').to_lowercase();
    channels
        .into_iter()
        .find(|c| c.id == selector || c.name.to_lowercase() == wanted)
        .ok_or_else(|| anyhow::anyhow!("no channel called {selector:?} in this server"))
}

fn limit_arg(raw: Option<&String>, fallback: u32) -> u32 {    match raw {
        None => fallback,
        Some(v) => v.parse::<u32>().unwrap_or_else(|_| {
            eprintln!("limit must be a number, got {v:?}");
            std::process::exit(2)
        }),
    }
}

fn secret_arg(args: &[String], at: usize, what: &str) -> String {
    args.get(at)
        .cloned()
        .or_else(|| std::env::var("HIVE_SECRET").ok())
        .unwrap_or_else(|| {
            eprintln!("{what} needs a server secret (the #fragment), or set HIVE_SECRET");
            usage()
        })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_target(false)
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else { usage() };

    match cmd.as_str() {
        "probe" => {
            let rest = api()?;
            println!("backend: {}", rest.config().url);
            match rest.probe().await? {
                None => println!("reachable, but the table is empty"),
                Some(row) => println!(
                    "ok: 1 row readable, id={} server={}.. ct={}B at {}",
                    row.id,
                    &row.server[..row.server.len().min(8)],
                    row.payload_len(),
                    row.created_at
                ),
            }
        }

        "create" => {
            let rest = api()?;
            let text = args
                .get(1)
                .cloned()
                .unwrap_or_else(|| "hello from rust".into());
            let channel_name = args.get(2).cloned().unwrap_or_else(|| "general".into());

            let server = ServerSecret::generate()?;
            let identity = device_identity();
            let channel = settings::make_channel(&server, &channel_name)?;
            let now = chrono::Utc::now().timestamp_millis();

            // 1. The settings log: without these rows the server has no name and
            //    no channels, and no other client can show it.
            let name_event = settings::server_name_event(&server, &identity, "Rust test server", now)?;
            rest.insert(
                server.id(),
                server.meta_room(),
                &name_event.iv,
                &name_event.ct,
            )
            .await?;

            let channel_event = settings::channel_event(&server, &identity, &channel, now)?;
            rest.insert(
                server.id(),
                server.meta_room(),
                &channel_event.iv,
                &channel_event.ct,
            )
            .await?;

            // 2. The first message, in the channel's own room.
            let sealed = new_message(&server, &identity, &channel.room, &text, now)?;
            let row = rest
                .insert(server.id(), &channel.room, &sealed.iv, &sealed.ct)
                .await?;

            println!("server id  {}", server.id());
            println!("channel    #{}  (id {}, room {})", channel.name, channel.id, channel.room);
            println!("you        {}", identity.uid());
            println!(
                "posted     row {} ({} B{})",
                row.id,
                row.ct.len(),
                if sealed.zipped { ", deflated" } else { "" }
            );
            println!();
            println!("secret     {}", server.fragment());
            println!("invite     #{}", server.fragment());
            println!();
            println!("Keep the secret: it is the only key to this server.");
            println!("Read it back with:  hive tail {}", server.fragment());
        }

        "join" => {
            let rest = api()?;
            let link = args
                .get(1)
                .cloned()
                .or_else(|| std::env::var("HIVE_INVITE").ok())
                .unwrap_or_else(|| {
                    eprintln!("join needs an invite link, or set HIVE_INVITE");
                    usage()
                });
            let identity = device_identity();

            println!("device     {}", identity.uid());
            println!("invite     {link}");
            println!();
            println!("opening the invite and asking to be let in…");

            let secret = hive_core::invite::join(
                &rest,
                &identity,
                &link,
                "Hive Light",
                20,
                std::time::Duration::from_secs(3),
            )
            .await?;

            println!();
            println!("joined!");
            println!("server id  {}", secret.id());
            println!("secret     {}", secret.fragment());

            // Announce this device in the roster. Without it the other clients cannot
            // address us at all — no channel keys, no member list entry.
            let state = ServerState::load(&rest, secret.clone(), &identity).await?;
            let event = state.member_event(
                &identity,
                "Hive Light",
                chrono::Utc::now().timestamp_millis(),
            )?;
            match state.post(&rest, state.secret.meta_room(), &event).await {
                Ok(row) => println!("roster     published as Hive Light (row {})", row.id),
                Err(e) => println!("roster     could not publish: {e}"),
            }

            println!();
            println!("Open it with:  hive tail {}", secret.fragment());
        }

        "profile" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, "profile");
            let name = args.get(2).cloned().unwrap_or_else(|| "Hive Light".into());
            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;

            let event =
                state.profile_event(&identity, &name, chrono::Utc::now().timestamp_millis())?;
            let row = state.post(&rest, state.secret.meta_room(), &event).await?;
            println!("roster updated: {name} (row {})", row.id);
        }

        "log" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, "log");
            let selector = args.get(2).cloned().unwrap_or_else(|| "general".into());
            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;
            let channel = channel_for(&rest, &state, &selector).await?;

            let mut rows = rest.recent(&channel.room, 200).await?;
            rows.reverse();

            let mut log = hive_core::actions::ChannelLog::new();
            for row in &rows {
                match state.open_in(Some(&channel.id), &channel.room, row) {
                    Ok(event) => {
                        match hive_core::event::verify_event(
                            &event,
                            state.secret.id(),
                            &channel.room,
                            row.created_at,
                        ) {
                            Ok(verified) => {
                                log.apply(row.id, row.created_at, &event, &verified.uid)
                            }
                            Err(e) => println!("  #{:<5} [not verified: {e}]", row.id),
                        }
                    }
                    Err(e) => println!("  #{:<5} [unreadable: {e}]", row.id),
                }
            }

            println!("#{} — {} message(s)", channel.name, log.messages().len());
            for message in log.messages() {
                let edited = if message.edited_at.is_some() {
                    " (edited)"
                } else {
                    ""
                };
                let reply = match message.reply_to {
                    Some(target) => format!(" ↩#{target}"),
                    None => String::new(),
                };
                println!(
                    "  #{:<5} {} {:<8}{reply}{edited}  {}",
                    message.id,
                    message.at.format("%H:%M:%S"),
                    &message.uid[..message.uid.len().min(8)],
                    message.text
                );
                if !message.reactions.is_empty() {
                    let parts: Vec<String> = message
                        .reactions
                        .iter()
                        .map(|r| format!("{} ×{}", r.emoji, r.by.len()))
                        .collect();
                    println!("         reactions: {}", parts.join("  "));
                }
            }
        }

        "react" | "edit" | "del" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, cmd);
            let selector = args.get(2).cloned().unwrap_or_else(|| "general".into());
            let target: i64 = args
                .get(3)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| anyhow::anyhow!("{cmd} needs a row id"))?;

            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;
            let channel = channel_for(&rest, &state, &selector).await?;

            let obj = match cmd.as_str() {
                "react" => {
                    let emoji = args.get(4).cloned().unwrap_or_else(|| "👍".into());
                    let on = args.get(5).map(|s| s != "off").unwrap_or(true);
                    hive_core::actions::react_payload(target, &emoji, on)
                }
                "edit" => {
                    let text = args.iter().skip(4).cloned().collect::<Vec<_>>().join(" ");
                    hive_core::actions::edit_payload(target, &text)
                }
                _ => hive_core::actions::delete_payload(target),
            };

            let sealed = state.seal_action(
                &identity,
                &channel,
                obj,
                chrono::Utc::now().timestamp_millis(),
            )?;
            let row = state.post(&rest, &channel.room, &sealed).await?;
            println!("posted {} on #{target} as row {}", cmd, row.id);
        }

        "chankeys" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, "chankeys");
            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;
            let meta = rest.oldest(state.secret.meta_room(), 500).await?;

            let members = hive_core::chankeys::roster(&meta, &state);
            let addressable = members.iter().filter(|m| m.addressable()).count();
            println!(
                "roster: {} member(s), {addressable} addressable (have an ECDH key)",
                members.len()
            );
            for m in &members {
                println!(
                    "  {:<10} {:<20} ek={} bot={}",
                    &m.uid[..m.uid.len().min(8)],
                    if m.name.is_empty() { "-" } else { &m.name },
                    if m.ek.is_some() { "yes" } else { "no" },
                    m.bot
                );
            }

            let channels = settings::channels_from_log_with(&state.secret, &meta, |row| {
                state.open(state.secret.meta_room(), row)
            })?;

            println!();
            for c in &channels {
                let rows = rest.recent(&c.room, 50).await?;
                let keyed = hive_core::session::channel_is_keyed(&rows);
                let restricted = hive_core::chankeys::is_restricted(&meta, &state, &c.id);
                let held = state.ring.channel_current(&c.id).map(|(v, _)| v);

                println!(
                    "#{}: channel-keyed={keyed} held={} restricted={restricted}",
                    c.name,
                    match held {
                        Some(v) => format!("v{v}"),
                        None => "-".into(),
                    }
                );
            }
        }

        "grant" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, "grant");
            let selector = args.get(2).cloned().unwrap_or_else(|| "general".into());
            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;
            let meta = rest.oldest(state.secret.meta_room(), 500).await?;
            let channel = channel_for(&rest, &state, &selector).await?;

            let Some((version, key)) = state.ring.channel_current(&channel.id) else {
                anyhow::bail!(
                    "this device does not hold a channel key for #{}, so it has nothing to grant",
                    channel.name
                );
            };

            let members = hive_core::chankeys::roster(&meta, &state);
            let restricted = hive_core::chankeys::is_restricted(&meta, &state, &channel.id);
            let recipients: Vec<_> = hive_core::chankeys::recipients(&members, restricted)?
                .into_iter()
                .filter(|(uid, _)| uid != &identity.uid())
                .collect();

            if recipients.is_empty() {
                println!("nobody to grant v{version} of #{} to", channel.name);
                return Ok(());
            }

            let events = hive_core::chankeys::issue_grant(
                &state,
                &identity,
                &channel.id,
                version,
                &key,
                &recipients,
                chrono::Utc::now().timestamp_millis(),
            )?;

            for event in &events {
                state.post(&rest, state.secret.meta_room(), event).await?;
            }

            println!(
                "granted #{} key v{version} to {} member(s) in {} row(s)",
                channel.name,
                recipients.len(),
                events.len()
            );
        }

        "watch" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, "watch");
            let selector = args.get(2).cloned().unwrap_or_else(|| "general".into());
            let seconds: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(20);

            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;
            let channel = channel_for(&rest, &state, &selector).await?;

            let ids = vec![
                state.secret.keys.pid.clone(),
                state.secret.id().to_string(),
            ];
            let presence_key = identity.uid();
            let mut realtime =
                hive_core::realtime::subscribe(supabase_config()?, ids, presence_key).await?;

            println!(
                "watching #{} for {seconds}s (post something to see it arrive)",
                channel.name
            );

            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(seconds);
            let mut seen = 0usize;

            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => break,
                    event = realtime.events.recv() => {
                        let Some(event) = event else { break };
                        match event {
                            hive_core::realtime::RealtimeEvent::Joined => {
                                println!("  joined the realtime channel");
                            }
                            hive_core::realtime::RealtimeEvent::Error(e) => {
                                println!("  error: {e}");
                            }
                            hive_core::realtime::RealtimeEvent::PresenceState(_)
                            | hive_core::realtime::RealtimeEvent::PresenceDiff { .. }
                            | hive_core::realtime::RealtimeEvent::Typing { .. } => {}
                            hive_core::realtime::RealtimeEvent::Row(row) => {
                                if row.room != channel.room {
                                    continue;
                                }
                                seen += 1;
                                match state.open_in(Some(&channel.id), &channel.room, &row) {
                                    Ok(value) => {
                                        let text = value
                                            .get("t")
                                            .and_then(|t| t.as_str())
                                            .unwrap_or("<no text>");
                                        println!(
                                            "  live row #{} {}: {text}",
                                            row.id,
                                            row.created_at.format("%H:%M:%S")
                                        );
                                    }
                                    Err(e) => println!("  live row #{} unreadable: {e}", row.id),
                                }
                            }
                        }
                    }
                }
            }

            println!("{seen} live row(s)");
        }

        "protect" => {
            // Irreversible: the invite link stops being the key and anyone not
            // reachable loses access. Never on a bare command.
            if !args.iter().any(|a| a == "--yes") {
                println!(
                    "protecting a server changes its key permanently and cannot be undone.\n\
                     re-run with --yes to proceed."
                );
                return Ok(());
            }

            let rest = api()?;
            let fragment = secret_arg(&args, 1, "protect");
            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;

            if state.is_protected() {
                anyhow::bail!("this server is already protected (key version {})", state.epoch());
            }

            let meta = rest.oldest(state.secret.meta_room(), 500).await?;
            let members = roster_pairs(&meta, &state);

            let protection =
                hive_core::protect::protect_existing(&rest, &state.secret, &identity, &members)
                    .await?;

            println!("protected at key version {}", protection.epoch);
            println!("manage     {}", protection.manage);
            println!("owner      {}", protection.owner);
            println!();
            println!("Keep those two tokens: they rotate the key and revoke invites.");
        }

        "rotate" => {
            // Irreversible: everyone not reached stops reading new messages.
            if !args.iter().any(|a| a == "--yes") {
                println!(
                    "rotating changes the server key permanently and cannot be undone.\n\
                     re-run with --yes to proceed."
                );
                return Ok(());
            }

            let rest = api()?;
            let fragment = secret_arg(&args, 1, "rotate");
            // Anything after the secret is a uid to leave out of the new key.
            let exclude: Vec<String> = args.iter().skip(2).cloned().collect();

            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;

            if !state.is_protected() {
                anyhow::bail!("this server is not protected, so it has no key to rotate");
            }

            let meta = rest.oldest(state.secret.meta_room(), 500).await?;
            let members = roster_pairs(&meta, &state);

            let next = hive_core::protect::rotate(
                &rest,
                &state.secret,
                &identity,
                &state.ring,
                &members,
                &exclude,
                Some(&journal_path()),
            )
            .await?;

            println!(
                "rotated to key version {next}; {} member(s) got the new key{}",
                members.len(),
                if exclude.is_empty() {
                    String::new()
                } else {
                    format!(", {} left out", exclude.len())
                }
            );
        }

        "peek" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, "peek");
            let room = args
                .get(2)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("peek needs a room id"))?;
            let from: i64 = args
                .get(3)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| anyhow::anyhow!("peek needs a first row id"))?;
            let to: i64 = args
                .get(4)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| anyhow::anyhow!("peek needs a last row id"))?;

            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;

            let rows: Vec<hive_core::model::Row> = rest
                .recent(&room, 400)
                .await?
                .into_iter()
                .filter(|row| row.id >= from && row.id <= to)
                .collect();
            if rows.is_empty() {
                println!("no rows in {from}..={to} for that room");
            }

            for row in &rows {
                match state.open(&room, row) {
                    Ok(event) => {
                        let kind = event.get("k").and_then(|k| k.as_str()).unwrap_or("-");
                        let keys: Vec<&str> = event
                            .as_object()
                            .map(|o| o.keys().map(String::as_str).collect())
                            .unwrap_or_default();
                        println!(
                            "#{}  kind={kind}  iv={}  fields={}  {}",
                            row.id,
                            &row.iv[..row.iv.len().min(10)],
                            keys.join(","),
                            serde_json::to_string(&event)
                                .unwrap_or_default()
                                .chars()
                                .take(220)
                                .collect::<String>()
                        );
                    }
                    Err(e) => println!("#{}  unreadable: {e}", row.id),
                }
            }
        }

        "send-file" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, "send-file");
            let selector = args.get(2).cloned().unwrap_or_default();
            let file_path = args
                .get(3)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("usage: hive send-file <secret> <channel> <path> [caption]"))?;
            let caption = args.iter().skip(4).cloned().collect::<Vec<_>>().join(" ");

            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;
            let channel = channel_for(&rest, &state, &selector).await?;

            let bytes = std::fs::read(&file_path)?;
            let size = bytes.len() as u64;

            if hive_core::files::needs_big(size) {
                anyhow::bail!(
                    "{} is {} — over the {} this client uploads. Big files need the trusted \
                     tier, which is not implemented yet.",
                    file_path,
                    hive_core::files::human_size(size),
                    hive_core::files::human_size(hive_core::files::MAX_FILE)
                );
            }

            let name = std::path::Path::new(&file_path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".into());
            let mime = guess_mime(&name);

            let recent = rest.recent(&channel.room, 20).await?;
            let keyed = hive_core::session::channel_is_keyed(&recent);

            // A file is encrypted exactly when its message row would be: a protected
            // server (epoch above 0) or a channel with its own key. Otherwise the
            // server itself is not protected and bytes are stored as-is.
            let encrypted = state.epoch() > 0 || keyed;

            let path = hive_core::files::random_path(state.secret.id());

            let (iv, payload, content_type) = if encrypted {
                let (iv, ciphertext) =
                    hive_core::files::seal_file(&state, Some(&channel.id), &path, &bytes)?;
                (Some(iv), ciphertext, "application/octet-stream")
            } else {
                (None, bytes.clone(), mime.as_str())
            };

            rest.upload_object(hive_core::files::BUCKET, &path, payload, content_type)
                .await?;

            let reference = hive_core::files::FileRef {
                p: path,
                name,
                mime,
                size,
                iv,
                b: None,
            };

            let mut payload = hive_core::actions::message_payload(caption.trim(), None);
            payload.insert("f".into(), serde_json::json!([reference]));

            let sealed = state.seal_action(
                &identity,
                &channel,
                payload,
                chrono::Utc::now().timestamp_millis(),
            )?;
            let row = state.post(&rest, &channel.room, &sealed).await?;

            println!(
                "uploaded {} ({}) and posted row {}",
                hive_core::files::human_size(size),
                if encrypted { "sealed" } else { "plaintext channel" },
                row.id
            );
        }

        "get-file" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, "get-file");
            let selector = args.get(2).cloned().unwrap_or_default();
            let row_id: i64 = args
                .get(3)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| anyhow::anyhow!("usage: hive get-file <secret> <channel> <row id> [dir]"))?;
            let out_dir = args.get(4).cloned().unwrap_or_else(|| ".".to_string());

            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;
            let channel = channel_for(&rest, &state, &selector).await?;

            let rows = rest.recent(&channel.room, 200).await?;
            let row = rows
                .iter()
                .find(|r| r.id == row_id)
                .ok_or_else(|| anyhow::anyhow!("no row {row_id} in #{}", channel.name))?;

            let event = state.open_in(Some(&channel.id), &channel.room, row)?;
            let list = event
                .get("f")
                .and_then(|f| f.as_array())
                .ok_or_else(|| anyhow::anyhow!("row {row_id} has no attachments"))?;

            for entry in list {
                let reference: hive_core::files::FileRef = serde_json::from_value(entry.clone())?;

                let bytes = rest
                    .download_object(reference.bucket(), &reference.p)
                    .await?;

                let plain = match &reference.iv {
                    Some(iv) => hive_core::files::open_file(
                        &state,
                        Some(&channel.id),
                        &reference.p,
                        iv,
                        &bytes,
                    )?,
                    None => bytes,
                };

                let safe = std::path::Path::new(&reference.name)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "attachment".into());
                let target = std::path::Path::new(&out_dir).join(format!("{row_id}-{safe}"));

                std::fs::write(&target, &plain)?;
                println!("wrote {} ({})", target.display(), hive_core::files::human_size(plain.len() as u64));
            }
        }

        "kick" | "ban" | "unban" => {
            // Destructive: a kick/ban rotates the server key without that member.
            if !args.iter().any(|a| a == "--yes") {
                println!(
                    "{} changes who can read this server from now on and cannot be undone.\n\
                     re-run with --yes to proceed.",
                    cmd
                );
                return Ok(());
            }

            let rest = api()?;
            let fragment = secret_arg(&args, 1, cmd);
            let target = args
                .get(2)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("usage: hive {cmd} <secret> <uid> [reason]"))?;
            let reason = args.iter().skip(3).cloned().collect::<Vec<_>>().join(" ");

            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;
            let meta = rest.oldest(state.secret.meta_room(), 500).await?;

            let mut gov = hive_core::roles::Gov::default();
            for row in &meta {
                if let Ok(event) = state.open(state.secret.meta_room(), row) {
                    gov.apply(&event);
                }
            }

            let members = roster_pairs(&meta, &state);

            let action = match cmd.as_str() {
                "kick" => hive_core::moderation::Action::Kick,
                "ban" => hive_core::moderation::Action::Ban,
                _ => hive_core::moderation::Action::Unban,
            };

            let version = hive_core::moderation::moderate(
                &rest,
                &state,
                &identity,
                &gov,
                &target,
                action,
                if reason.trim().is_empty() {
                    None
                } else {
                    Some(reason.trim())
                },
                &members,
                Some(&journal_path()),
            )
            .await?;

            let name = hive_core::chankeys::roster(&meta, &state)
                .into_iter()
                .find(|member| member.uid == target)
                .map(|member| member.name)
                .unwrap_or_else(|| target.clone());

            println!("{}", hive_core::moderation::describe(action, &name, version));
        }

        "say" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, "say");
            let selector = args.get(2).cloned().unwrap_or_default();
            let text = args
                .iter()
                .skip(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");

            if selector.is_empty() || text.trim().is_empty() {
                eprintln!("usage: hive say <secret> <channel name or id> <text>");
                usage();
            }

            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;

            if !state.unlocked() {
                anyhow::bail!(
                    "this device does not have server key version {}, so it cannot post",
                    state.epoch()
                );
            }

            let meta = rest.oldest(state.secret.meta_room(), 500).await?;
            let channels = settings::channels_from_log_with(&state.secret, &meta, |row| {
                state.open(state.secret.meta_room(), row)
            })?;

            let wanted = selector.trim_start_matches('#').to_lowercase();
            let channel = channels
                .into_iter()
                .find(|c| c.id == selector || c.name.to_lowercase() == wanted)
                .ok_or_else(|| anyhow::anyhow!("no channel called {selector:?} in this server"))?;

            let recent = rest.recent(&channel.room, 20).await?;
            let keyed = hive_core::session::channel_is_keyed(&recent);

            let sealed = state.seal_message(
                &identity,
                &channel,
                text.trim(),
                chrono::Utc::now().timestamp_millis(),
                keyed,
            )?;

            let row = state.post(&rest, &channel.room, &sealed).await?;

            println!(
                "posted row {} to #{} ({}){}",
                row.id,
                channel.name,
                if state.is_protected() {
                    format!("protected, key version {}", state.epoch())
                } else {
                    "unprotected".to_string()
                },
                if sealed.zipped { ", deflated" } else { "" }
            );
        }

        "meta" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, "meta");
            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let state = ServerState::load(&rest, server, &identity).await?;
            let meta = rest.oldest(state.secret.meta_room(), 500).await?;
            let uid = identity.uid();

            println!("{} settings row(s) as {uid}", meta.len());

            for row in &meta {
                let layer = hive_core::layer::parse(&row.iv);

                match layer {
                    hive_core::layer::Layer::KeyExchange { iv } => {
                        let opened = hive_core::crypto::unseal(
                            &state.secret.keys.kx,
                            state.secret.meta_room(),
                            &iv,
                            &row.ct,
                        )
                        .and_then(|bytes| {
                            serde_json::from_slice::<serde_json::Value>(&bytes).map_err(|e| {
                                hive_core::Error::Crypto(format!("not JSON: {e}"))
                            })
                        });

                        match opened {
                            Ok(event) => {
                                let kind = event
                                    .get("k")
                                    .and_then(|k| k.as_str())
                                    .unwrap_or("?");
                                let for_me = event
                                    .get("w")
                                    .and_then(|w| w.as_array())
                                    .map(|ws| {
                                        ws.iter().any(|w| {
                                            w.get("u").and_then(|u| u.as_str()) == Some(uid.as_str())
                                        })
                                    })
                                    .unwrap_or(false);
                                let extra = match kind {
                                    "chan-keys" => format!(
                                        "channel {} v{}",
                                        event.get("id").and_then(|v| v.as_str()).unwrap_or("?"),
                                        event.get("cv").and_then(|v| v.as_u64()).unwrap_or(0)
                                    ),
                                    "keys" | "protect" => format!(
                                        "epoch {}",
                                        event.get("e").and_then(|v| v.as_u64()).unwrap_or(0)
                                    ),
                                    _ => String::new(),
                                };
                                println!(
                                    "  #{:<5} x:  {:<10} {:<26} wrap_for_me={}",
                                    row.id, kind, extra, for_me
                                );
                            }
                            Err(e) => println!("  #{:<5} x:  <unreadable: {e}>", row.id),
                        }
                    }
                    hive_core::layer::Layer::Epoch { epoch, .. } => {
                        println!("  #{:<5} e{epoch}: plain settings row", row.id)
                    }
                    hive_core::layer::Layer::Channel { version, .. } => {
                        println!("  #{:<5} c{version}: <-- surprising in the meta log", row.id)
                    }
                    hive_core::layer::Layer::Plaintext => {
                        println!("  #{:<5} plaintext", row.id)
                    }
                }
            }
        }

        "signup" => {
            let rest = api()?;
            let username = args.get(1).cloned().unwrap_or_else(|| {
                eprintln!("signup needs a username and a password");
                usage()
            });
            let password = args.get(2).cloned().unwrap_or_else(|| {
                eprintln!("signup needs a password");
                usage()
            });

            let pw = hive_core::account::derive(&username, &password)?;
            let code = hive_core::account::new_recovery_code();
            let rc = hive_core::account::derive_recovery(&pw.username, &code)?;

            let vault_key = hive_core::account::new_vault_key();
            let record = hive_core::account::wrap_vault(&vault_key, &pw.vault_key, &rc.vault_key)?;

            let session = hive_core::account::signup_v2(&rest, &pw, &rc, &record).await?;
            let identity = device_identity();

            hive_core::account_store::save_identity(&rest, &session.token, &vault_key, &identity)
                .await?;
            let _ = identity_store::save_session(&session.token);

            println!("account    {}", session.username);
            println!("uid        {}", identity.uid());
            println!();
            println!("RECOVERY CODE  {code}");
            println!();
            println!("Write that down. It is the only way back into this account if the");
            println!("password is lost, and it is shown once.");
        }

        "login" => {
            let rest = api()?;
            let username = args.get(1).cloned().unwrap_or_else(|| {
                eprintln!("login needs a username and a password");
                usage()
            });
            let password = args.get(2).cloned().unwrap_or_else(|| {
                eprintln!("login needs a password");
                usage()
            });

            let creds = hive_core::account::derive(&username, &password)?;

            let version = hive_core::account::kdf_version(&rest, &creds.username).await?;
            if version != 2 {
                anyhow::bail!(
                    "this account uses the old kdf (version {version}); signing in with a raw \
                     password is not implemented yet"
                );
            }

            let session = hive_core::account::login(&rest, &creds).await?;

            // The vault record is fetched, not derived: it is what stores the vault
            // key wrapped under this password.
            let Some(record_value) =
                hive_core::account_store::get_data(&rest, &session.token, "vault").await?
            else {
                anyhow::bail!("this account has no vault record stored");
            };
            let record: hive_core::account::VaultRecord =
                serde_json::from_value(record_value)
                    .map_err(|e| anyhow::anyhow!("stored vault record is malformed: {e}"))?;

            let vault_key = hive_core::account::unwrap_vault(
                &record,
                &creds.vault_key,
                hive_core::account::VaultHalf::Password,
            )
            .ok_or_else(|| {
                anyhow::anyhow!("the password does not open this account's vault record")
            })?;

            match hive_core::account_store::load_identity(&rest, &session.token, &vault_key).await? {
                Some(identity) => {
                    identity_store::save(&identity_store::default_path(), &identity)?;
                    println!("account    {}", session.username);
                    println!("identity   restored (uid {})", identity.uid());
                }
                None => {
                    println!("account    {}", session.username);
                    println!("identity   this account has no stored identity yet");
                }
            }

            let _ = identity_store::save_session(&session.token);
            println!("session    saved");
        }

        "channels" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, "channels");
            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();

            let state = ServerState::load(&rest, server, &identity).await?;
            let meta_rows = rest.oldest(state.secret.meta_room(), 500).await?;

            let channels = settings::channels_from_log_with(&state.secret, &meta_rows, |row| {
                state.open(state.secret.meta_room(), row)
            })?;

            println!(
                "{} settings row(s), {} channel(s){}",
                meta_rows.len(),
                channels.len(),
                if state.is_protected() {
                    format!(" · protected, key version {}", state.epoch())
                } else {
                    String::new()
                }
            );
            for c in &channels {
                println!("  #{}  id={}  room={}", c.name, c.id, c.room);
            }
        }

        "tail" => {
            let rest = api()?;
            let fragment = secret_arg(&args, 1, "tail");
            let server = ServerSecret::from_link(&fragment)?;
            let identity = device_identity();
            let limit = limit_arg(args.get(3), 20);

            let state = ServerState::load(&rest, server, &identity).await?;

            if !state.unlocked() {
                println!(
                    "this server is protected at key version {}, which this device does not \
                     have: rows sealed with it cannot be read. Join through an invite to be \
                     let in.",
                    state.epoch()
                );
            }

            // Resolve the channel: an id or a name, or whatever the settings log says.
            let channel: Channel = match args.get(2).filter(|s| !s.is_empty()) {
                Some(selector) => channel_for(&rest, &state, selector).await.unwrap_or_else(|_| {
                    // Not in the settings log: treat it as a raw channel id.
                    Channel {
                        id: selector.clone(),
                        name: selector.clone(),
                        room: state.secret.room_for(selector),
                    }
                }),
                None => {
                    let meta_rows = rest.oldest(state.secret.meta_room(), 500).await?;
                    settings::channels_from_log_with(&state.secret, &meta_rows, |row| {
                        state.open(state.secret.meta_room(), row)
                    })?
                    .into_iter()
                    .next()
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "the settings log declares no channels — is this a Hive server?"
                        )
                    })?
                }
            };

            let rows = rest.recent(&channel.room, limit).await?;
            if rows.is_empty() {
                println!("no rows in #{} yet", channel.name);
                return Ok(());
            }

            println!(
                "{} row(s) in #{} — oldest first, verified:",
                rows.len(),
                channel.name
            );

            let mut bad = 0;
            for row in rows.iter().rev() {
                let stamp = row.created_at.format("%Y-%m-%d %H:%M:%S");
                match state.open_in(Some(&channel.id), &channel.room, row) {
                    Ok(event) => {
                        match hive_core::event::verify_event(
                            &event,
                            state.secret.id(),
                            &channel.room,
                            row.created_at,
                        ) {
                            Ok(v) => {
                                let text = event
                                    .get("t")
                                    .and_then(|t| t.as_str())
                                    .unwrap_or("<no text>");
                                println!("  {stamp}  {:<8}  {text}", &v.uid[..v.uid.len().min(8)]);
                            }
                            Err(e) => {
                                bad += 1;
                                println!("  {stamp}  [NOT VERIFIED: {e}]");
                            }
                        }
                    }
                    Err(e) => {
                        bad += 1;
                        println!("  {stamp}  [unreadable: {e}]");
                    }
                }
            }

            if bad > 0 {
                anyhow::bail!("{bad} of {} rows did not verify", rows.len());
            }
        }

        "recent" => {
            let rest = api()?;
            let Some(room) = args.get(1) else {
                eprintln!("recent needs a room id");
                usage()
            };
            let limit = limit_arg(args.get(2), 20);
            let rows = rest.recent(room, limit).await?;

            println!("{} row(s) in room {}..", rows.len(), &room[..room.len().min(8)]);
            for row in &rows {
                println!(
                    "  #{:<12} {:>6}B  {}  iv={}",
                    row.id,
                    row.payload_len(),
                    row.created_at.format("%Y-%m-%d %H:%M:%S"),
                    if row.is_plaintext() { "plaintext" } else { "sealed" }
                );
            }
        }

        "bench" => {
            use std::time::Instant;

            let n = limit_arg(args.get(1), 1000);
            let server = ServerSecret::generate()?;
            let identity = Identity::generate();
            let room = server.room_for("bench");
            let now = chrono::Utc::now().timestamp_millis();

            // Sealing: sign, encrypt.
            let t0 = Instant::now();
            let mut sealed = Vec::with_capacity(n as usize);
            for i in 0..n {
                sealed.push(new_message(
                    &server,
                    &identity,
                    &room,
                    &format!("message {i} with a little bit of text"),
                    now,
                )?);
            }
            let seal = t0.elapsed();

            let rows: Vec<hive_core::model::Row> = sealed
                .iter()
                .enumerate()
                .map(|(i, s)| hive_core::model::Row {
                    id: i as i64 + 1,
                    server: server.id().to_string(),
                    room: room.clone(),
                    iv: s.iv.clone(),
                    ct: s.ct.clone(),
                    created_at: chrono::Utc::now(),
                })
                .collect();

            // Opening: decrypt, parse, verify the signature, check freshness.
            let t1 = Instant::now();
            let mut ok = 0usize;
            for row in &rows {
                let event = hive_core::event::open_row(&server, &room, row)?;
                hive_core::event::verify_event(&event, server.id(), &room, row.created_at)?;
                ok += 1;
            }
            let open = t1.elapsed();

            let per = |d: std::time::Duration| d.as_secs_f64() * 1000.0 / f64::from(n);
            let rate = |d: std::time::Duration| f64::from(n) / d.as_secs_f64();

            println!("rust, {n} messages");
            println!(
                "  seal (sign+encrypt)  {:>8.2} ms total  {:>7.3} ms/msg  {:>8.0}/s",
                seal.as_secs_f64() * 1000.0,
                per(seal),
                rate(seal)
            );
            println!(
                "  open (decrypt+verify) {:>7.2} ms total  {:>7.3} ms/msg  {:>8.0}/s",
                open.as_secs_f64() * 1000.0,
                per(open),
                rate(open)
            );
            println!("  verified {ok}/{n}");
        }

        "-h" | "--help" | "help" => usage(),

        other => {
            eprintln!("unknown command {other:?}");
            usage()
        }
    }

    Ok(())
}
