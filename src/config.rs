//! Locating the database file, and the interactive `--config` setup.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use crate::{auth, db};

const DB_FILE: &str = "noiseirc.sqlite";

fn exe_dir_db() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join(DB_FILE))
}

/// The per-user data directory for this platform.
fn data_dir_db() -> Option<PathBuf> {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let base = if cfg!(target_os = "macos") {
        env("HOME").map(|h| h.join("Library/Application Support"))
    } else if cfg!(windows) {
        env("APPDATA")
    } else {
        env("XDG_DATA_HOME").or_else(|| env("HOME").map(|h| h.join(".local/share")))
    }?;
    Some(base.join("noiseirc").join(DB_FILE))
}

/// The database to run the server with: next to the executable if it is there, else in the
/// user data directory.
pub fn find_existing_db() -> crate::Result<PathBuf> {
    let candidates: Vec<PathBuf> = [exe_dir_db(), data_dir_db()].into_iter().flatten().collect();
    for p in &candidates {
        if p.is_file() {
            return Ok(p.clone());
        }
    }
    let list: Vec<String> = candidates.iter().map(|p| format!("  {}", p.display())).collect();
    Err(format!(
        "no database found at:\n{}\nCreate one with `noiseirc --config` (or pass --db PATH)",
        list.join("\n")
    )
    .into())
}

fn dir_writable(dir: &Path) -> bool {
    let probe = dir.join(".noiseirc-write-test");
    let ok = std::fs::File::create(&probe).is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// Where `--config` should use or create the database.
fn config_db_path() -> crate::Result<PathBuf> {
    if let Ok(p) = find_existing_db() {
        return Ok(p);
    }
    if let Some(p) = exe_dir_db() {
        if p.parent().is_some_and(dir_writable) {
            return Ok(p);
        }
    }
    data_dir_db().ok_or_else(|| "cannot determine a directory for the database; pass --db PATH".into())
}

fn prompt(label: &str) -> crate::Result<String> {
    print!("{label}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line)? == 0 {
        return Err("unexpected end of input".into());
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn prompt_default(label: &str, current: Option<&str>) -> crate::Result<String> {
    let v = match current {
        Some(c) => prompt(&format!("{label} [{c}]: "))?,
        None => prompt(&format!("{label}: "))?,
    };
    Ok(if v.trim().is_empty() { current.unwrap_or("").to_string() } else { v.trim().to_string() })
}

/// Reads a line with terminal echo turned off, where possible.
fn prompt_hidden(label: &str) -> crate::Result<String> {
    #[cfg(unix)]
    {
        // SAFETY: plain termios calls on stdin; the original settings are restored below.
        unsafe {
            let mut term: libc::termios = std::mem::zeroed();
            if libc::isatty(0) == 1 && libc::tcgetattr(0, &mut term) == 0 {
                let orig = term;
                term.c_lflag &= !libc::ECHO;
                term.c_lflag |= libc::ECHONL;
                libc::tcsetattr(0, libc::TCSANOW, &term);
                let r = prompt(label);
                libc::tcsetattr(0, libc::TCSANOW, &orig);
                return r;
            }
        }
    }
    prompt(label)
}

pub fn valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 32
        && u.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

pub const MIN_PASSWORD_LEN: usize = 8;

/// `noiseirc --config`: create the database if needed, set up an administrator account and the
/// TLS certificate paths.
pub fn interactive(db_path: Option<PathBuf>) -> crate::Result<()> {
    let path = match db_path {
        Some(p) => p,
        None => config_db_path()?,
    };
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let existed = path.is_file();
    let c = db::open(&path)?;
    println!(
        "{} database {}",
        if existed { "Using existing" } else { "Created new" },
        path.display()
    );

    // Administrator account.
    let has_users = db::user_count(&c)? > 0;
    let username = loop {
        let label = if has_users {
            "Administrator username to create or reset (empty to skip): "
        } else {
            "First administrator username: "
        };
        let u = prompt(label)?.trim().to_string();
        if u.is_empty() && has_users {
            break None;
        }
        if valid_username(&u) {
            break Some(u);
        }
        println!("Usernames are 1-32 characters: letters, digits, '.', '_' or '-'.");
    };
    if let Some(username) = username {
        let password = loop {
            let p = prompt_hidden("Password: ")?;
            if p.chars().count() < MIN_PASSWORD_LEN {
                println!("Use at least {MIN_PASSWORD_LEN} characters.");
                continue;
            }
            if prompt_hidden("Password again: ")? != p {
                println!("Passwords did not match.");
                continue;
            }
            break p;
        };
        let hash = auth::hash_password(&password);
        match db::user_login(&c, &username)? {
            Some((user, _)) => {
                db::update_user(&c, user.id, None, Some(&hash), Some(true))?;
                db::delete_user_sessions(&c, user.id, "")?;
                println!("Updated user {} as an administrator.", user.username);
            }
            None => {
                db::create_user(&c, &username, &hash, true)?;
                println!("Created administrator {username}.");
            }
        }
    }

    // TLS certificate.
    println!("The server only listens with TLS (HTTPS on port 443).  Give PEM files, such as");
    println!("Let's Encrypt's fullchain.pem and privkey.pem.");
    for (key, label) in [("tls_cert", "TLS certificate chain file"), ("tls_key", "TLS private key file")] {
        let current = db::get_setting(&c, key)?;
        let v = prompt_default(label, current.as_deref())?;
        if v.is_empty() {
            continue;
        }
        let abs = std::path::absolute(&v).unwrap_or_else(|_| PathBuf::from(&v));
        if !abs.is_file() {
            println!("Warning: {} does not exist (yet).", abs.display());
        }
        db::set_setting(&c, key, &abs.to_string_lossy())?;
    }
    println!("Done.  Start the server with: noiseirc{}", {
        if find_existing_db().ok().as_deref() == Some(path.as_path()) {
            String::new()
        } else {
            format!(" --db {}", path.display())
        }
    });
    Ok(())
}
