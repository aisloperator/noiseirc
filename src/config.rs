//! Locating the database file, and the interactive `--config` setup.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use crate::{acme, auth, db};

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

/// Creates an administrator, or resets the password of an existing user and makes them one.
/// Returns whether the user is new.
fn set_admin(c: &rusqlite::Connection, username: &str, password: &str) -> crate::Result<bool> {
    let hash = auth::hash_password(password);
    match db::user_login(c, username)? {
        Some((user, _)) => {
            db::update_user(c, user.id, None, Some(&hash), Some(true))?;
            db::delete_user_sessions(c, user.id, "")?;
            Ok(false)
        }
        None => {
            db::create_user(c, username, &hash, true)?;
            Ok(true)
        }
    }
}

/// Uses Let's Encrypt for `names` (as `parse_names` gives them, separated by spaces), instead of
/// any certificate files configured before.
fn set_tls_names(c: &rusqlite::Connection, names: &str) -> crate::Result<()> {
    db::set_setting(c, "tls_names", names)?;
    db::delete_setting(c, "tls_cert")?;
    db::delete_setting(c, "tls_key")?;
    Ok(())
}

/// Asks for the server's public names, for its Let's Encrypt certificate.
fn configure_tls(c: &rusqlite::Connection) -> crate::Result<()> {
    println!("The server gets and renews its HTTPS certificate from Let's Encrypt automatically.");
    println!("Give the domain name or public IP address that people will use to reach it.  To use");
    println!("several, separate them with commas.  All of them must lead to this server's port 443.");
    let current = db::get_setting(c, "tls_names")?;
    let files = db::get_setting(c, "tls_cert")?;
    if let (None, Some(f)) = (&current, &files) {
        println!("(Now using the certificate file {f}; leave this empty to keep it.)");
    }
    let names = loop {
        match acme::parse_names(&prompt_default("Domain name or IP address", current.as_deref())?) {
            Ok(n) if n.is_empty() && files.is_none() => println!("A domain name or IP address is needed."),
            Ok(n) => break n.join(" "),
            Err(e) => println!("{e}"),
        }
    };
    if names.is_empty() || Some(&names) == current.as_ref() {
        return Ok(());
    }
    println!("Using Let's Encrypt means agreeing to its Subscriber Agreement, which is at");
    println!("https://letsencrypt.org/repository/");
    loop {
        match prompt("Do you agree to it? (yes/no): ")?.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => break,
            "n" | "no" => {
                println!("The HTTPS certificate settings were not changed.");
                return Ok(());
            }
            _ => {}
        }
    }
    set_tls_names(c, &names)?;
    println!("If the server is running, restart it to use the new names.");
    Ok(())
}

/// `noiseirc --config`: create the database if needed, set up an administrator account and the
/// names for the TLS certificate.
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
        if set_admin(&c, &username, &password)? {
            println!("Created administrator {username}.");
        } else {
            println!("Updated user {username} as an administrator.");
        }
    }

    configure_tls(&c)?;
    println!("Done.  Start the server with: noiseirc{}", {
        if find_existing_db().ok().as_deref() == Some(path.as_path()) {
            String::new()
        } else {
            format!(" --db {}", path.display())
        }
    });
    Ok(())
}

/// Settings given to `--config-batch`.
#[derive(Debug, Default, PartialEq)]
struct Batch {
    username: String,
    password: String,
    names: String,
    agree: bool,
}

/// Parses and checks `key=value` lines.  Error messages never include the password.
fn parse_batch(input: &str) -> crate::Result<Batch> {
    let mut b = Batch::default();
    for line in input.lines() {
        match line.split_once('=') {
            Some(("username", v)) => b.username = v.to_string(),
            Some(("password", v)) => b.password = v.to_string(),
            Some(("names", v)) => b.names = acme::parse_names(v)?.join(" "),
            Some(("agree", v)) => b.agree = v == "true",
            _ => return Err("expected lines of username=, password=, names= or agree=".into()),
        }
    }
    if !b.username.is_empty() {
        if !valid_username(&b.username) {
            return Err("usernames are 1-32 characters: letters, digits, '.', '_' or '-'".into());
        }
        if b.password.chars().count() < MIN_PASSWORD_LEN {
            return Err(format!("the password needs at least {MIN_PASSWORD_LEN} characters").into());
        }
    }
    Ok(b)
}

/// `noiseirc --config-batch`: what `--config` does, with the answers read from standard input,
/// for the Debian package.  Everything is checked before anything is changed.
pub fn batch(path: &Path) -> crate::Result<()> {
    let b = parse_batch(&std::io::read_to_string(std::io::stdin())?)?;
    if b.username.is_empty() && !path.is_file() {
        return Err("a new database needs an administrator".into());
    }
    let c = db::open(path)?;
    if b.username.is_empty() && db::user_count(&c)? == 0 {
        return Err("the database needs an administrator".into());
    }
    if !b.username.is_empty() {
        set_admin(&c, &b.username, &b.password)?;
    }
    if !b.names.is_empty() && db::get_setting(&c, "tls_names")?.as_ref() != Some(&b.names) {
        if b.agree {
            set_tls_names(&c, &b.names)?;
        } else {
            println!("The HTTPS certificate settings were not changed, because Let's Encrypt's Subscriber Agreement was not agreed to.");
        }
    }
    Ok(())
}

/// `noiseirc --make-admin`: gives an existing user administrator privileges.
pub fn make_admin(path: &Path, username: &str) -> crate::Result<()> {
    // Opening it would create it.
    if !path.is_file() {
        return Err(format!("there is no database {}", path.display()).into());
    }
    let c = db::open(path)?;
    let Some((user, _)) = db::user_login(&c, username)? else {
        let names: Vec<String> = db::list_users(&c)?.into_iter().map(|u| u.username).collect();
        return Err(format!("there is no user {username:?} in {}; the users are: {}", path.display(), names.join(", ")).into());
    };
    if user.is_admin {
        println!("{} is already an administrator in {}.", user.username, path.display());
        return Ok(());
    }
    db::update_user(&c, user.id, None, None, Some(true))?;
    println!("{} is now an administrator in {}.", user.username, path.display());
    println!("If the app is open, close it and open it again to see the administrator's menu items.");
    Ok(())
}

/// `noiseirc --config-names`: prints the configured names, if any, for the Debian package.
pub fn print_names(path: &Path) -> crate::Result<()> {
    if path.is_file() {
        if let Some(names) = db::get_setting(&db::open(path)?, "tls_names")? {
            println!("{names}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makes_an_existing_user_an_administrator() {
        let path = std::env::temp_dir().join(format!("noiseirc-test-{}.sqlite", auth::hex(&auth::random_bytes::<8>())));
        assert!(make_admin(&path, "bob").is_err());
        assert!(!path.exists(), "a mistyped path doesn't create a database");
        let c = db::open(&path).unwrap();
        let id = db::create_user(&c, "Bob", "hash", false).unwrap();
        db::create_user(&c, "carol", "hash", false).unwrap();
        db::create_session(&c, "token", id).unwrap();
        let results = [make_admin(&path, "alice").is_err(), make_admin(&path, "bob").is_ok(), make_admin(&path, "bob").is_ok()];
        let admins: Vec<bool> = db::list_users(&c).unwrap().iter().map(|u| u.is_admin).collect();
        let login = db::user_login(&c, "Bob").unwrap().unwrap().1;
        let session = db::session_user(&c, "token").unwrap();
        drop(c);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(results, [true; 3]);
        assert_eq!(admins, [true, false]);
        assert_eq!(login, "hash", "the password stays");
        assert!(session.is_some_and(|u| u.is_admin), "and so do sessions");
    }

    #[test]
    fn batch_input() {
        let b = parse_batch("username=admin\npassword= a=b\\c %s \nnames=B.example.com, a.example.com\nagree=true\n").unwrap();
        assert_eq!(b.password, " a=b\\c %s ");
        assert_eq!(b.names, "a.example.com b.example.com");
        assert!(b.agree);
        assert_eq!(parse_batch("username=\npassword=\nnames=\nagree=false\n").unwrap(), Batch::default());
        for bad in ["username=a b\npassword=longenough", "username=a\npassword=short", "names=localhost", "nonsense"] {
            assert!(parse_batch(bad).is_err(), "{bad}");
        }
    }
}
