//! The single SQLite database holding all persistent server state, and its schema migrations.

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::bouncer::Limits;
use crate::now_ms;

/// Schema migrations.  Entry `i` upgrades a database from `user_version` `i` to `i + 1`.
/// Never edit an entry once released; append a new one instead.
const MIGRATIONS: &[&str] = &[r#"
CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    is_admin      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);
CREATE TABLE sessions (
    token_hash   TEXT PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL
);
CREATE TABLE networks (
    id        INTEGER PRIMARY KEY,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name      TEXT NOT NULL,
    nick      TEXT NOT NULL,
    username  TEXT NOT NULL,
    realname  TEXT NOT NULL,
    password  TEXT NOT NULL DEFAULT '',
    connected INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE servers (
    id         INTEGER PRIMARY KEY,
    network_id INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    host       TEXT NOT NULL,
    port       INTEGER NOT NULL,
    tls        INTEGER NOT NULL DEFAULT 1,
    position   INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE channels (
    id         INTEGER PRIMARY KEY,
    network_id INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    name       TEXT NOT NULL COLLATE NOCASE,
    key        TEXT NOT NULL DEFAULT '',
    UNIQUE (network_id, name)
);
CREATE TABLE queries (
    id         INTEGER PRIMARY KEY,
    network_id INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    nick       TEXT NOT NULL COLLATE NOCASE,
    UNIQUE (network_id, nick)
);
"#,
r#"
CREATE TABLE acme_accounts (
    directory TEXT PRIMARY KEY,
    key       BLOB NOT NULL
);
CREATE TABLE certificates (
    directory  TEXT NOT NULL,
    names      TEXT NOT NULL,
    chain      TEXT NOT NULL,
    key        BLOB NOT NULL,
    not_before INTEGER NOT NULL,
    not_after  INTEGER NOT NULL,
    PRIMARY KEY (directory, names)
);
"#,
// When the tab was opened, in milliseconds; 0 if that was before this was recorded.
r#"
ALTER TABLE channels ADD COLUMN opened_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE queries ADD COLUMN opened_at INTEGER NOT NULL DEFAULT 0;
"#,
// When the network's own tab was last cleared, in milliseconds; 0 if never.  For other tabs,
// clearing sets opened_at.
r#"
ALTER TABLE networks ADD COLUMN cleared_at INTEGER NOT NULL DEFAULT 0;
"#,
// The account to log in to with SASL when connecting; empty to not use SASL.
r#"
ALTER TABLE networks ADD COLUMN sasl_account TEXT NOT NULL DEFAULT '';
ALTER TABLE networks ADD COLUMN sasl_password TEXT NOT NULL DEFAULT '';
"#];

/// Sessions unused for this long are deleted at startup.
const SESSION_MAX_IDLE_MS: i64 = 180 * 24 * 3600 * 1000;

pub fn open(path: &Path) -> crate::Result<Connection> {
    let mut c = Connection::open(path)?;
    keep_private(path);
    // The default rollback journal keeps the database a single file when the server is not running.
    c.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")?;
    migrate(&mut c)?;
    Ok(c)
}

/// The database holds private keys and IRC passwords, so take away access by other users.  A new
/// file is only for its owner; an existing one keeps any access its group was given.
fn keep_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let Ok(meta) = std::fs::metadata(path) else { return };
        let mode = meta.permissions().mode();
        let allowed = if meta.len() == 0 { 0o700 } else { 0o770 };
        if mode & 0o777 & !allowed != 0 {
            let private = std::fs::Permissions::from_mode(mode & allowed);
            if let Err(e) = std::fs::set_permissions(path, private) {
                crate::log!("warning: {} is accessible to other users, and that can't be changed: {e}", path.display());
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn migrate(c: &mut Connection) -> crate::Result<()> {
    let version: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let latest = MIGRATIONS.len() as i64;
    if version > latest {
        return Err(format!(
            "database schema version {version} is newer than this server supports ({latest})"
        )
        .into());
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(version as usize) {
        let tx = c.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", i as i64 + 1)?;
        tx.commit()?;
        if version > 0 {
            crate::log!("migrated database schema to version {}", i + 1);
        }
    }
    Ok(())
}

/// Shared handle to the database.  Queries run on tokio's blocking thread pool.
#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);

impl Db {
    pub fn new(c: Connection) -> Db {
        Db(Arc::new(Mutex::new(c)))
    }

    pub async fn call<F, R>(&self, f: F) -> crate::Result<R>
    where
        F: FnOnce(&mut Connection) -> rusqlite::Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let conn = self.0.clone();
        let r = tokio::task::spawn_blocking(move || {
            let mut g = conn.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut g)
        })
        .await?;
        Ok(r?)
    }
}

// ---------------------------------------------------------------------------------------------
// Settings

pub fn get_setting(c: &Connection, key: &str) -> rusqlite::Result<Option<String>> {
    c.query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0))
        .optional()
}

pub fn set_setting(c: &Connection, key: &str, value: &str) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        [key, value],
    )?;
    Ok(())
}

pub fn delete_setting(c: &Connection, key: &str) -> rusqlite::Result<()> {
    c.execute("DELETE FROM settings WHERE key = ?1", [key])?;
    Ok(())
}

const MESSAGE_MAX_DAYS: &str = "message_max_days";
const TAB_MAX_MESSAGES: &str = "tab_max_messages";

/// The message buffer limits, with defaults for those not set.
pub fn load_limits(c: &Connection) -> rusqlite::Result<Limits> {
    let get = |key, default| Ok::<u32, rusqlite::Error>(get_setting(c, key)?.and_then(|v| v.parse().ok()).unwrap_or(default));
    let d = Limits::default();
    let limits = Limits {
        message_max_days: get(MESSAGE_MAX_DAYS, d.message_max_days)?,
        tab_max_messages: get(TAB_MAX_MESSAGES, d.tab_max_messages)?,
    };
    Ok(if limits.validate().is_ok() { limits } else { d })
}

pub fn save_limits(c: &mut Connection, limits: &Limits) -> rusqlite::Result<()> {
    let tx = c.transaction()?;
    set_setting(&tx, MESSAGE_MAX_DAYS, &limits.message_max_days.to_string())?;
    set_setting(&tx, TAB_MAX_MESSAGES, &limits.tab_max_messages.to_string())?;
    tx.commit()
}

// ---------------------------------------------------------------------------------------------
// TLS certificates from Let's Encrypt, or another ACME server, identified by its directory URL

#[derive(Clone)]
pub struct Certificate {
    /// PEM certificate chain.
    pub chain: String,
    /// PKCS#8 DER private key.
    pub key: Vec<u8>,
    pub not_before: i64,
    pub not_after: i64,
}

/// The account key for an ACME server, storing `new_key` as the key if there is none yet.
pub fn acme_account_key(c: &Connection, directory: &str, new_key: &[u8]) -> rusqlite::Result<Vec<u8>> {
    c.execute(
        "INSERT INTO acme_accounts (directory, key) VALUES (?1, ?2) ON CONFLICT DO NOTHING",
        params![directory, new_key],
    )?;
    c.query_row("SELECT key FROM acme_accounts WHERE directory = ?1", [directory], |r| r.get(0))
}

pub fn get_certificate(c: &Connection, directory: &str, names: &str) -> rusqlite::Result<Option<Certificate>> {
    c.query_row(
        "SELECT chain, key, not_before, not_after FROM certificates WHERE directory = ?1 AND names = ?2",
        [directory, names],
        |r| Ok(Certificate { chain: r.get(0)?, key: r.get(1)?, not_before: r.get(2)?, not_after: r.get(3)? }),
    )
    .optional()
}

/// Stores a certificate, replacing the previous one for the same names, and any expired ones.
pub fn save_certificate(c: &Connection, directory: &str, names: &str, cert: &Certificate) -> rusqlite::Result<()> {
    c.execute(
        "INSERT OR REPLACE INTO certificates (directory, names, chain, key, not_before, not_after)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![directory, names, cert.chain, cert.key, cert.not_before, cert.not_after],
    )?;
    c.execute("DELETE FROM certificates WHERE not_after < ?1", [now_ms()])?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Users and sessions

#[derive(Serialize, Clone, Debug)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub is_admin: bool,
}

fn row_user(r: &rusqlite::Row) -> rusqlite::Result<User> {
    Ok(User { id: r.get(0)?, username: r.get(1)?, is_admin: r.get(2)? })
}

pub fn user_count(c: &Connection) -> rusqlite::Result<i64> {
    c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
}

pub fn admin_count(c: &Connection) -> rusqlite::Result<i64> {
    c.query_row("SELECT COUNT(*) FROM users WHERE is_admin", [], |r| r.get(0))
}

pub fn list_users(c: &Connection) -> rusqlite::Result<Vec<User>> {
    let mut st = c.prepare("SELECT id, username, is_admin FROM users ORDER BY username")?;
    st.query_map([], row_user)?.collect()
}

pub fn get_user(c: &Connection, id: i64) -> rusqlite::Result<Option<User>> {
    c.query_row("SELECT id, username, is_admin FROM users WHERE id = ?1", [id], row_user)
        .optional()
}

pub fn user_created_at(c: &Connection, id: i64) -> rusqlite::Result<i64> {
    c.query_row("SELECT created_at FROM users WHERE id = ?1", [id], |r| r.get(0))
}

/// Returns the user and stored password hash for a username.
pub fn user_login(c: &Connection, username: &str) -> rusqlite::Result<Option<(User, String)>> {
    c.query_row(
        "SELECT id, username, is_admin, password_hash FROM users WHERE username = ?1",
        [username],
        |r| Ok((row_user(r)?, r.get(3)?)),
    )
    .optional()
}

pub fn password_hash(c: &Connection, user_id: i64) -> rusqlite::Result<Option<String>> {
    c.query_row("SELECT password_hash FROM users WHERE id = ?1", [user_id], |r| r.get(0))
        .optional()
}

pub fn create_user(
    c: &Connection,
    username: &str,
    password_hash: &str,
    is_admin: bool,
) -> rusqlite::Result<i64> {
    c.execute(
        "INSERT INTO users (username, password_hash, is_admin, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![username, password_hash, is_admin, now_ms()],
    )?;
    Ok(c.last_insert_rowid())
}

pub fn update_user(
    c: &Connection,
    id: i64,
    username: Option<&str>,
    password_hash: Option<&str>,
    is_admin: Option<bool>,
) -> rusqlite::Result<()> {
    if let Some(u) = username {
        c.execute("UPDATE users SET username = ?1 WHERE id = ?2", params![u, id])?;
    }
    if let Some(h) = password_hash {
        c.execute("UPDATE users SET password_hash = ?1 WHERE id = ?2", params![h, id])?;
    }
    if let Some(a) = is_admin {
        c.execute("UPDATE users SET is_admin = ?1 WHERE id = ?2", params![a, id])?;
    }
    Ok(())
}

pub fn delete_user(c: &Connection, id: i64) -> rusqlite::Result<bool> {
    Ok(c.execute("DELETE FROM users WHERE id = ?1", [id])? > 0)
}

pub fn create_session(c: &Connection, token_hash: &str, user_id: i64) -> rusqlite::Result<()> {
    let now = now_ms();
    c.execute(
        "INSERT INTO sessions (token_hash, user_id, created_at, last_used_at) VALUES (?1, ?2, ?3, ?3)",
        params![token_hash, user_id, now],
    )?;
    Ok(())
}

/// Looks up a session's user, and records that the session was used.
pub fn session_user(c: &Connection, token_hash: &str) -> rusqlite::Result<Option<User>> {
    let user = c
        .query_row(
            "SELECT u.id, u.username, u.is_admin FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = ?1",
            [token_hash],
            row_user,
        )
        .optional()?;
    if user.is_some() {
        // Only write when the timestamp is stale, to avoid a disk write on every request.
        c.execute(
            "UPDATE sessions SET last_used_at = ?1 WHERE token_hash = ?2 AND last_used_at < ?1 - 3600000",
            params![now_ms(), token_hash],
        )?;
    }
    Ok(user)
}

pub struct Session {
    pub created_at: i64,
    pub last_used_at: i64,
    /// Whether this is the session that is asking.
    pub current: bool,
}

pub fn list_sessions(c: &Connection, user_id: i64, current: &str) -> rusqlite::Result<Vec<Session>> {
    let mut st = c.prepare(
        "SELECT created_at, last_used_at, token_hash = ?2 FROM sessions WHERE user_id = ?1 ORDER BY created_at",
    )?;
    st.query_map(params![user_id, current], |r| {
        Ok(Session { created_at: r.get(0)?, last_used_at: r.get(1)?, current: r.get(2)? })
    })?
    .collect()
}

pub fn delete_session(c: &Connection, token_hash: &str) -> rusqlite::Result<()> {
    c.execute("DELETE FROM sessions WHERE token_hash = ?1", [token_hash])?;
    Ok(())
}

/// Deletes a user's sessions, except optionally one to keep.
pub fn delete_user_sessions(c: &Connection, user_id: i64, keep: &str) -> rusqlite::Result<()> {
    c.execute(
        "DELETE FROM sessions WHERE user_id = ?1 AND token_hash <> ?2",
        params![user_id, keep],
    )?;
    Ok(())
}

pub fn prune_sessions(c: &Connection) -> rusqlite::Result<()> {
    c.execute(
        "DELETE FROM sessions WHERE last_used_at < ?1",
        [now_ms() - SESSION_MAX_IDLE_MS],
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Networks and servers

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Server {
    #[serde(default)]
    pub id: i64,
    pub host: String,
    pub port: u16,
    #[serde(default = "default_true")]
    pub tls: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, Clone, Debug)]
pub struct Network {
    pub id: i64,
    #[serde(skip)]
    pub user_id: i64,
    pub name: String,
    pub nick: String,
    pub username: String,
    pub realname: String,
    /// The IRC server password, stored so the bouncer can reconnect.  Never sent to the app.
    #[serde(skip)]
    pub password: String,
    pub has_password: bool,
    /// The account to log in to with SASL when connecting; empty to not use SASL.
    pub sasl_account: String,
    /// Never sent to the app, like `password`.
    #[serde(skip)]
    pub sasl_password: String,
    pub has_sasl_password: bool,
    /// Whether the user wants this network connected (it is reconnected at server startup).
    pub connected: bool,
    /// When the network's own tab was last cleared; 0 if never.
    #[serde(skip)]
    pub cleared_at: i64,
    pub servers: Vec<Server>,
}

/// A network as created or edited by the app.
#[derive(Deserialize, Clone, Debug)]
pub struct NetworkInput {
    pub name: String,
    pub nick: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub realname: String,
    /// `None` keeps the current password; `Some("")` clears it.
    #[serde(default)]
    pub password: Option<String>,
    /// `None` keeps the current account; `Some("")` turns SASL off and forgets its password.
    #[serde(default)]
    pub sasl_account: Option<String>,
    /// `None` keeps the current password.
    #[serde(default)]
    pub sasl_password: Option<String>,
    pub servers: Vec<Server>,
}

fn load_servers(c: &Connection, network_id: i64) -> rusqlite::Result<Vec<Server>> {
    let mut st = c.prepare(
        "SELECT id, host, port, tls FROM servers WHERE network_id = ?1 ORDER BY position, id",
    )?;
    st.query_map([network_id], |r| {
        Ok(Server { id: r.get(0)?, host: r.get(1)?, port: r.get(2)?, tls: r.get(3)? })
    })?
    .collect()
}

const NETWORK_COLS: &str = "id, user_id, name, nick, username, realname, password, connected, cleared_at, sasl_account, sasl_password";

fn row_network(r: &rusqlite::Row) -> rusqlite::Result<Network> {
    let password: String = r.get(6)?;
    let sasl_password: String = r.get(10)?;
    Ok(Network {
        id: r.get(0)?,
        user_id: r.get(1)?,
        name: r.get(2)?,
        nick: r.get(3)?,
        username: r.get(4)?,
        realname: r.get(5)?,
        has_password: !password.is_empty(),
        password,
        sasl_account: r.get(9)?,
        has_sasl_password: !sasl_password.is_empty(),
        sasl_password,
        connected: r.get(7)?,
        cleared_at: r.get(8)?,
        servers: Vec::new(),
    })
}

pub fn list_networks(c: &Connection, user_id: i64) -> rusqlite::Result<Vec<Network>> {
    let mut st = c.prepare(&format!(
        "SELECT {NETWORK_COLS} FROM networks WHERE user_id = ?1 ORDER BY id"
    ))?;
    let mut nets: Vec<Network> = st.query_map([user_id], row_network)?.collect::<Result<_, _>>()?;
    for n in &mut nets {
        n.servers = load_servers(c, n.id)?;
    }
    Ok(nets)
}

pub fn get_network(c: &Connection, id: i64) -> rusqlite::Result<Option<Network>> {
    let net = c
        .query_row(
            &format!("SELECT {NETWORK_COLS} FROM networks WHERE id = ?1"),
            [id],
            row_network,
        )
        .optional()?;
    match net {
        Some(mut n) => {
            n.servers = load_servers(c, n.id)?;
            Ok(Some(n))
        }
        None => Ok(None),
    }
}

fn replace_servers(c: &Connection, network_id: i64, servers: &[Server]) -> rusqlite::Result<()> {
    c.execute("DELETE FROM servers WHERE network_id = ?1", [network_id])?;
    for (i, s) in servers.iter().enumerate() {
        c.execute(
            "INSERT INTO servers (network_id, host, port, tls, position) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![network_id, s.host, s.port, s.tls, i as i64],
        )?;
    }
    Ok(())
}

fn set_sasl(c: &Connection, network_id: i64, n: &NetworkInput) -> rusqlite::Result<()> {
    if let Some(pw) = &n.sasl_password {
        c.execute("UPDATE networks SET sasl_password = ?1 WHERE id = ?2", params![pw, network_id])?;
    }
    if let Some(account) = &n.sasl_account {
        c.execute(
            "UPDATE networks SET sasl_account = ?1, sasl_password = CASE WHEN ?1 = '' THEN '' ELSE sasl_password END
             WHERE id = ?2",
            params![account, network_id],
        )?;
    }
    Ok(())
}

pub fn create_network(c: &mut Connection, user_id: i64, n: &NetworkInput) -> rusqlite::Result<i64> {
    let tx = c.transaction()?;
    tx.execute(
        "INSERT INTO networks (user_id, name, nick, username, realname, password)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            user_id,
            n.name,
            n.nick,
            n.username,
            n.realname,
            n.password.as_deref().unwrap_or("")
        ],
    )?;
    let id = tx.last_insert_rowid();
    set_sasl(&tx, id, n)?;
    replace_servers(&tx, id, &n.servers)?;
    tx.commit()?;
    Ok(id)
}

pub fn update_network(c: &mut Connection, id: i64, n: &NetworkInput) -> rusqlite::Result<()> {
    let tx = c.transaction()?;
    tx.execute(
        "UPDATE networks SET name = ?1, nick = ?2, username = ?3, realname = ?4 WHERE id = ?5",
        params![n.name, n.nick, n.username, n.realname, id],
    )?;
    if let Some(pw) = &n.password {
        tx.execute("UPDATE networks SET password = ?1 WHERE id = ?2", params![pw, id])?;
    }
    set_sasl(&tx, id, n)?;
    replace_servers(&tx, id, &n.servers)?;
    tx.commit()
}

pub fn delete_network(c: &Connection, id: i64) -> rusqlite::Result<()> {
    c.execute("DELETE FROM networks WHERE id = ?1", [id])?;
    Ok(())
}

pub fn set_network_connected(c: &Connection, id: i64, connected: bool) -> rusqlite::Result<()> {
    c.execute("UPDATE networks SET connected = ?1 WHERE id = ?2", params![connected, id])?;
    Ok(())
}

/// All networks that should be connected, as `(user_id, network_id)`.
pub fn connected_networks(c: &Connection) -> rusqlite::Result<Vec<(i64, i64)>> {
    let mut st = c.prepare("SELECT user_id, id FROM networks WHERE connected ORDER BY id")?;
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
}

// ---------------------------------------------------------------------------------------------
// Joined channels and open private chats

/// Channels to join on connect, as `(name, key)`.
/// Each channel's name, key, and when its tab was opened.
pub fn list_channels(c: &Connection, network_id: i64) -> rusqlite::Result<Vec<(String, String, i64)>> {
    let mut st = c.prepare("SELECT name, key, opened_at FROM channels WHERE network_id = ?1 ORDER BY id")?;
    st.query_map([network_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect()
}

/// Adds a channel; an existing one keeps its key unless a new non-empty key is given, and stays
/// opened when it was.
pub fn add_channel(c: &Connection, network_id: i64, name: &str, key: &str) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO channels (network_id, name, key, opened_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (network_id, name) DO UPDATE SET
           key = CASE WHEN excluded.key <> '' THEN excluded.key ELSE key END",
        params![network_id, name, key, now_ms()],
    )?;
    Ok(())
}

pub fn remove_channel(c: &Connection, network_id: i64, name: &str) -> rusqlite::Result<()> {
    c.execute(
        "DELETE FROM channels WHERE network_id = ?1 AND name = ?2",
        params![network_id, name],
    )?;
    Ok(())
}

/// Records that a tab was cleared.  An empty `target` means the network's own tab.
pub fn set_tab_cleared(c: &Connection, network_id: i64, target: &str, at: i64) -> rusqlite::Result<()> {
    if target.is_empty() {
        c.execute("UPDATE networks SET cleared_at = max(cleared_at, ?2) WHERE id = ?1", params![network_id, at])?;
        return Ok(());
    }
    for sql in [
        "UPDATE channels SET opened_at = max(opened_at, ?3) WHERE network_id = ?1 AND name = ?2",
        "UPDATE queries SET opened_at = max(opened_at, ?3) WHERE network_id = ?1 AND nick = ?2",
    ] {
        c.execute(sql, params![network_id, target, at])?;
    }
    Ok(())
}

/// Each private chat's nick, and when its tab was opened.
pub fn list_queries(c: &Connection, network_id: i64) -> rusqlite::Result<Vec<(String, i64)>> {
    let mut st = c.prepare("SELECT nick, opened_at FROM queries WHERE network_id = ?1 ORDER BY id")?;
    st.query_map([network_id], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
}

pub fn add_query(c: &Connection, network_id: i64, nick: &str) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO queries (network_id, nick, opened_at) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
        params![network_id, nick, now_ms()],
    )?;
    Ok(())
}

pub fn remove_query(c: &Connection, network_id: i64, nick: &str) -> rusqlite::Result<()> {
    c.execute(
        "DELETE FROM queries WHERE network_id = ?1 AND nick = ?2",
        params![network_id, nick],
    )?;
    Ok(())
}
