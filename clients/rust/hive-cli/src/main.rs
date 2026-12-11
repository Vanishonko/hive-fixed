//! `hive` — a thin command line over the core crate.
//!
//! This exists to be the honest answer to "does it actually work yet?": it
//! touches the real backend with the real auth path, so the core can be verified
//! without a single pixel being drawn. The desktop client will be built on the
//! same crate, so anything proven here is proven for the GUI too.
//!
//! Usage:
//!   hive probe                     can we reach the backend and read a row?
//!   hive recent <room> [limit]     newest rows in a room
//!   hive oldest <room> [limit]     oldest rows in a room
//!
//! Config comes from HIVE_SUPABASE_URL and HIVE_SUPABASE_KEY.

use hive_core::{config::SupabaseConfig, rest::Rest};

fn usage() -> ! {
    eprintln!(
        "hive {}\n\
         \n\
         usage:\n  \
         hive probe\n  \
         hive recent <room> [limit]\n  \
         hive oldest <room> [limit]\n\
         \n\
         env:\n  \
         HIVE_SUPABASE_URL   project url, https://<ref>.supabase.co\n  \
         HIVE_SUPABASE_KEY   the public anon/publishable key\n",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2);
}

fn limit_arg(raw: Option<&String>) -> u32 {
    match raw {
        None => 20,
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
                    "ok: 1 row readable, id={} server={}.. room={}.. ct={}B at {}",
                    row.id,
                    &row.server[..row.server.len().min(8)],
                    &row.room[..row.room.len().min(8)],
                    row.payload_len(),
                    row.created_at
                ),
            }
        }

        "recent" | "oldest" => {
            let Some(room) = args.get(1) else {
                eprintln!("{cmd} needs a room id");
                usage()
            };
            let limit = limit_arg(args.get(2));

            let rows = if cmd == "recent" {
                rest.recent(room, limit).await?
            } else {
                rest.oldest(room, limit).await?
            };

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
