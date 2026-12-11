//! `hive` — the command line over the core crate.
//!
//! This is the honest answer to "does it actually work yet?": it speaks the real
//! protocol to the real backend, so the core is proven without a single pixel.
//! Anything that works here works for the GUI, because the GUI will drive the
//! same crate.
//!
//! Usage:
//!   hive probe                     can we reach the backend and read a row?
//!   hive create [text] [channel]   make a server, sign a message, post it
//!   hive tail [secret] [limit]     read, decrypt and verify a room
//!   hive recent <room> [limit]     raw rows in a room (no key needed)
//!
//! Config comes from HIVE_SUPABASE_URL and HIVE_SUPABASE_KEY.

use hive_core::{
    config::SupabaseConfig,
    crypto::ServerSecret,
    event::{new_message, open_row, verify_event},
    identity::Identity,
    rest::Rest,
};

fn usage() -> ! {
    eprintln!(
        "hive {}\n\
         \n\
         usage:\n  \
         hive probe\n  \
         hive create [text] [channel]   post to a brand new server, print its secret\n  \
         hive tail [secret] [limit]     decrypt and verify a room (or use HIVE_SECRET)\n  \
         hive recent <room> [limit]     raw rows, no decryption\n\
         \n\
         env:\n  \
         HIVE_SUPABASE_URL   project url, https://<ref>.supabase.co\n  \
         HIVE_SUPABASE_KEY   the public anon/publishable key\n  \
         HIVE_SECRET         server secret (the #fragment), for tail\n",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2);
}

fn limit_arg(raw: Option<&String>, fallback: u32) -> u32 {
    match raw {
        None => fallback,
        Some(v) => v.parse::<u32>().unwrap_or_else(|_| {
            eprintln!("limit must be a number, got {v:?}");
            std::process::exit(2)
        }),
    }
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

    let cfg = SupabaseConfig::from_env()?;
    let rest = Rest::new(cfg)?;

    match cmd.as_str() {
        "probe" => {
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
            let text = args.get(1).cloned().unwrap_or_else(|| "hello from rust".into());
            let channel = args.get(2).cloned().unwrap_or_else(|| "general".into());

            let server = ServerSecret::generate()?;
            let identity = Identity::generate();
            let room = server.room_for(&channel);
            let now = chrono::Utc::now();

            let sealed = new_message(&server, &identity, &room, &text, now.timestamp_millis())?;
            let row = rest
                .insert(server.id(), &room, &sealed.iv, &sealed.ct)
                .await?;

            println!("server id  {}", server.id());
            println!("channel    {channel}  (room {room})");
            println!("you        {}", identity.uid());
            println!("posted     row {} ({} B{})", row.id, row.ct.len(), if sealed.zipped { ", deflated" } else { "" });
            println!();
            println!("secret     {}", server.fragment());
            println!("invite     #{}", server.fragment());
            println!();
            println!("Keep the secret: it is the only key to this server.");
            println!("Read it back with:  hive tail {}", server.fragment());
        }

        "tail" => {
            let fragment: String = args
                .get(1)
                .cloned()
                .or_else(|| std::env::var("HIVE_SECRET").ok())
                .unwrap_or_else(|| usage_hint("tail needs a server secret (or set HIVE_SECRET)"));

            let channel = std::env::var("HIVE_CHANNEL").unwrap_or_else(|_| "general".into());
            let limit = limit_arg(args.get(2), 20);

            let server = ServerSecret::from_fragment(&fragment)?;
            let room = server.room_for(&channel);

            let rows = rest.recent(&room, limit).await?;
            if rows.is_empty() {
                println!("no rows in #{channel} yet");
                return Ok(());
            }

            println!(
                "{} row(s) in #{} — oldest first, verified:",
                rows.len(),
                channel
            );

            let mut bad = 0;
            for row in rows.iter().rev() {
                let stamp = row.created_at.format("%Y-%m-%d %H:%M:%S");
                match open_row(&server, &room, row) {
                    Ok(event) => match verify_event(&event, server.id(), &room, row.created_at) {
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
                    },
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

        "-h" | "--help" | "help" => usage(),

        other => {
            eprintln!("unknown command {other:?}");
            usage()
        }
    }

    Ok(())
}

fn usage_hint(msg: &str) -> ! {
    eprintln!("{msg}");
    usage()
}
