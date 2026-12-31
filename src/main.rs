//! NoiseIRC: a mobile-first IRC web app plus the IRC bouncer server that backs it.

mod acme;
mod api;
mod auth;
mod bouncer;
mod config;
mod db;
mod der;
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

pub fn now_rfc3339() -> String {
    rfc3339(now_ms())
}

/// A UTC time as `YYYY-MM-DDTHH:MM:SSZ`, without pulling in a date crate.
pub fn rfc3339(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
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
    config_batch: bool,
    config_names: bool,
    make_admin: Option<String>,
    db: Option<PathBuf>,
    listen: Option<String>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    acme_directory: Option<String>,
    acme_ca: Option<PathBuf>,
}

const USAGE: &str = "\
Usage: noiseirc [OPTIONS]

  -c, --config         Create or update the database interactively (first
                       administrator account, domain name), then exit
      --config-batch   Like --config, but read the answers from standard input,
                       as lines of username=, password=, names= and agree=true
                       (to Let's Encrypt's Subscriber Agreement); needs --db
      --config-names   Print the configured domain names; needs --db
      --make-admin USERNAME
                       Make an existing user an administrator, then exit, for
                       when no administrator can log in (to also reset the
                       password, use --config); the server can be running
      --db PATH        SQLite database file (default: noiseirc.sqlite next to
                       the executable, else in the user data directory)
      --cert PATH      TLS certificate chain PEM file, instead of using
                       Let's Encrypt
      --key PATH       TLS private key PEM file, to go with --cert
      --acme-directory URL
                       Get the certificate from this ACME server, instead of
                       Let's Encrypt's production server
      --acme-ca PATH   PEM file of CA certificates to trust for the ACME server
                       itself (for testing)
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
            "--config-batch" => args.config_batch = true,
            "--config-names" => args.config_names = true,
            "--make-admin" => args.make_admin = Some(value("--make-admin")?),
            "--db" => args.db = Some(value("--db")?.into()),
            "--cert" => args.cert = Some(value("--cert")?.into()),
            "--key" => args.key = Some(value("--key")?.into()),
            "--acme-directory" => args.acme_directory = Some(value("--acme-directory")?),
            "--acme-ca" => args.acme_ca = Some(value("--acme-ca")?.into()),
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
    if args.config_batch || args.config_names {
        let path = args.db.ok_or("--db is needed with --config-batch and --config-names")?;
        return if args.config_batch { config::batch(&path) } else { config::print_names(&path) };
    }

    let db_path = match args.db {
        Some(p) => p,
        None => config::find_existing_db()?,
    };
    if let Some(username) = args.make_admin {
        return config::make_admin(&db_path, &username);
    }
    let conn = db::open(&db_path)?;
    if db::user_count(&conn)? == 0 {
        return Err(format!(
            "database {} has no users; run `noiseirc --config` first",
            db_path.display()
        )
        .into());
    }
    let names = db::get_setting(&conn, "tls_names")?;
    let (tls, acme) = match names {
        Some(names) if args.cert.is_none() && args.key.is_none() => {
            let names = acme::parse_names(&names)?;
            let directory = args.acme_directory.unwrap_or_else(|| acme::LETS_ENCRYPT.to_string());
            let manager = acme::Manager::new(&conn, names, directory, args.acme_ca.as_deref())?;
            (tls::acme_server_config(manager.resolver.clone())?, Some(manager))
        }
        _ => {
            let file = |arg: Option<PathBuf>, setting: &str, option: &str| -> Result<PathBuf> {
                arg.or(db::get_setting(&conn, setting)?.map(PathBuf::from)).ok_or_else(|| {
                    format!("no TLS certificate configured; run `noiseirc --config`, or pass {option}").into()
                })
            };
            let cert = file(args.cert, "tls_cert", "--cert")?;
            let key = file(args.key, "tls_key", "--key")?;
            (tls::server_config(&cert, &key)?, None)
        }
    };
    db::prune_sessions(&conn)?;
    let listen = args.listen.unwrap_or_else(|| "[::]:443".to_string());

    log!("noiseirc {} using database {}", env!("CARGO_PKG_VERSION"), db_path.display());
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(server::serve(db::Db::new(conn), tls, listen, acme))
}
