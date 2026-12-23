//! NoiseIRC: a mobile-first IRC web app plus the IRC bouncer server that backs it.

mod api;
mod auth;
mod bouncer;
mod config;
mod db;
mod http;
mod irc;
mod server;
mod static_files;
mod tls;
mod ws;

use std::path::PathBuf;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

/// Log a line to stderr with a UTC timestamp.  Never log message contents or passwords.
#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => {
        eprintln!("{} {}", $crate::now_rfc3339(), format!($($arg)*))
    };
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Current UTC time as `YYYY-MM-DDTHH:MM:SSZ`, without pulling in a date crate.
pub fn now_rfc3339() -> String {
    let secs = now_ms() / 1000;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

#[derive(Default)]
struct Args {
    config: bool,
    db: Option<PathBuf>,
    listen: Option<String>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
}

const USAGE: &str = "\
Usage: noiseirc [OPTIONS]

  -c, --config         Create or update the database interactively (first
                       administrator account, TLS certificate paths), then exit
      --db PATH        SQLite database file (default: noiseirc.sqlite next to
                       the executable, else in the user data directory)
      --cert PATH      TLS certificate chain PEM file (overrides the database)
      --key PATH       TLS private key PEM file (overrides the database)
      --listen ADDR    Address to listen on (default: [::]:443)
  -h, --help           Show this help
  -V, --version        Show the version
";

fn parse_args() -> std::result::Result<Args, String> {
    let mut args = Args::default();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = |n: &str| {
            inline
                .clone()
                .or_else(|| it.next())
                .ok_or_else(|| format!("{n} needs a value"))
        };
        match name.as_str() {
            "-c" | "--config" => args.config = true,
            "--db" => args.db = Some(value("--db")?.into()),
            "--cert" => args.cert = Some(value("--cert")?.into()),
            "--key" => args.key = Some(value("--key")?.into()),
            "--listen" => args.listen = Some(value("--listen")?),
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("noiseirc {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}\n\n{USAGE}")),
        }
    }
    Ok(args)
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("noiseirc: {e}");
            std::process::exit(2);
        }
    };
    if let Err(e) = run(args) {
        eprintln!("noiseirc: {e}");
        std::process::exit(1);
    }
}

fn run(args: Args) -> Result<()> {
    if args.config {
        return config::interactive(args.db);
    }

    let db_path = match args.db {
        Some(p) => p,
        None => config::find_existing_db()?,
    };
    let conn = db::open(&db_path)?;
    if db::user_count(&conn)? == 0 {
        return Err(format!(
            "database {} has no users; run `noiseirc --config` first",
            db_path.display()
        )
        .into());
    }
    let cert = args
        .cert
        .or(db::get_setting(&conn, "tls_cert")?.map(PathBuf::from))
        .ok_or("no TLS certificate configured; run `noiseirc --config` or pass --cert")?;
    let key = args
        .key
        .or(db::get_setting(&conn, "tls_key")?.map(PathBuf::from))
        .ok_or("no TLS private key configured; run `noiseirc --config` or pass --key")?;
    let tls = tls::server_config(&cert, &key)?;
    db::prune_sessions(&conn)?;
    let listen = args.listen.unwrap_or_else(|| "[::]:443".to_string());

    log!("noiseirc {} using database {}", env!("CARGO_PKG_VERSION"), db_path.display());
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(server::serve(db::Db::new(conn), tls, listen))
}
