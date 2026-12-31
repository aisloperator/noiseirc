//! IRC protocol parsing, and the task that keeps one network connected for one user.

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until, timeout};

use crate::bouncer::{EventKind, MsgKind, NetCmd, Status, UserHub};
use crate::db;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Send a PING after this long without hearing from the server...
const IDLE_PING: Duration = Duration::from_secs(150);
/// ...and give up if there is still nothing after this much longer.
const PING_TIMEOUT: Duration = Duration::from_secs(60);
const RETRY_MIN_SECS: u64 = 5;
const RETRY_MAX_SECS: u64 = 300;
/// How long logging in with SASL can take, from when the connection is open.
const SASL_TIMEOUT: Duration = Duration::from_secs(60);
/// Stop trying to connect after the SASL login was refused this many times in a row.  More than once,
/// because the server also refuses it when something is wrong on its side.
const SASL_MAX_REFUSED: u32 = 3;
/// Bytes of message text per PRIVMSG line, leaving room for the prefix the server adds.
const MAX_TEXT: usize = 400;

#[derive(Debug, PartialEq)]
pub struct Msg {
    pub prefix: String,
    pub command: String,
    pub params: Vec<String>,
}

impl Msg {
    fn param(&self, i: usize) -> &str {
        self.params.get(i).map_or("", |s| s.as_str())
    }

    fn nick(&self) -> &str {
        self.prefix.split('!').next().unwrap_or("")
    }

    /// Whether the message came from a user (`nick!user@host`) rather than a server.
    fn from_user(&self) -> bool {
        self.prefix.contains('!')
    }
}

pub fn parse(line: &str) -> Option<Msg> {
    let mut s = line.trim_end_matches(['\r', '\n']);
    if s.starts_with('@') {
        s = s.split_once(' ')?.1; // IRCv3 message tags are ignored.
    }
    s = s.trim_start_matches(' ');
    let mut prefix = String::new();
    if let Some(r) = s.strip_prefix(':') {
        let (p, rest) = r.split_once(' ')?;
        prefix = p.to_string();
        s = rest.trim_start_matches(' ');
    }
    let (command, mut rest) = s.split_once(' ').unwrap_or((s, ""));
    if command.is_empty() {
        return None;
    }
    let mut params = Vec::new();
    loop {
        rest = rest.trim_start_matches(' ');
        if rest.is_empty() {
            break;
        }
        if let Some(trailing) = rest.strip_prefix(':') {
            params.push(trailing.to_string());
            break;
        }
        match rest.split_once(' ') {
            Some((p, r)) => {
                params.push(p.to_string());
                rest = r;
            }
            None => {
                params.push(rest.to_string());
                break;
            }
        }
    }
    Some(Msg { prefix, command: command.to_ascii_uppercase(), params })
}

/// IRC (RFC 1459) case folding.
pub fn lower(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '[' => '{',
            ']' => '}',
            '\\' => '|',
            '~' => '^',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

pub fn is_channel(s: &str) -> bool {
    s.starts_with(['#', '&', '+', '!'])
}

/// Removes characters that would let text break out of one IRC line.
fn clean(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, '\r' | '\n' | '\0')).collect()
}

/// Splits text into pieces of at most `max` bytes, preferring to break at spaces.
fn split_text(text: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while rest.len() > max {
        let mut cut = max;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if let Some(sp) = rest[..cut].rfind(' ').filter(|&sp| sp > max / 2) {
            cut = sp;
        }
        out.push(rest[..cut].to_string());
        rest = rest[cut..].trim_start_matches(' ');
    }
    if !rest.is_empty() {
        out.push(rest.to_string());
    }
    out
}

/// The lines that answer the server's `AUTHENTICATE +`, for the PLAIN mechanism.
fn sasl_plain(account: &str, password: &str) -> Vec<String> {
    let data = crate::ws::base64(format!("{account}\0{account}\0{password}").as_bytes());
    let mut lines: Vec<String> = data.as_bytes().chunks(400).map(|c| format!("AUTHENTICATE {}", String::from_utf8_lossy(c))).collect();
    if data.len() % 400 == 0 {
        lines.push("AUTHENTICATE +".into()); // Only a shorter piece ends it.
    }
    lines
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

async fn open(server: &db::Server) -> io::Result<Box<dyn Io>> {
    let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "connection timed out");
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect((server.host.as_str(), server.port)))
        .await
        .map_err(|_| timed_out())??;
    tcp.set_nodelay(true)?;
    if !server.tls {
        return Ok(Box::new(tcp));
    }
    let name = rustls::pki_types::ServerName::try_from(server.host.clone())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let connector = tokio_rustls::TlsConnector::from(crate::tls::client_config());
    let tls = timeout(CONNECT_TIMEOUT, connector.connect(name, tcp)).await.map_err(|_| timed_out())??;
    Ok(Box::new(tls))
}

enum End {
    /// The user asked to disconnect (or the network went away).
    Quit,
    /// `refused` is whether that was because the server refused the SASL login.
    Lost { registered: bool, refused: bool, error: String },
}

/// Keeps one network connected, cycling through its servers and retrying with backoff, until
/// told to quit.
pub async fn run(hub: Arc<UserHub>, net: i64, gen_id: u64, mut cmds: mpsc::UnboundedReceiver<NetCmd>) {
    let mut server_index = 0usize;
    let mut failures = 0u32;
    let mut refusals = 0u32;
    loop {
        let cfg = match hub.db.call(move |c| db::get_network(c, net)).await {
            Ok(Some(n)) if n.user_id == hub.user_id => n,
            Ok(_) => break,
            Err(e) => {
                crate::log!("loading network {net}: {e}");
                break;
            }
        };
        if cfg.servers.is_empty() {
            let error = "No servers configured".to_string();
            hub.emit(net, EventKind::Status { status: Status::Disconnected, nick: String::new(), error });
            break;
        }
        let server = cfg.servers[server_index % cfg.servers.len()].clone();
        hub.emit(net, EventKind::Status { status: Status::Connecting, nick: String::new(), error: String::new() });
        let tls = if server.tls { "TLS" } else { "plain text" };
        hub.emit(net, EventKind::Info { text: format!("Connecting to {}:{} ({tls})…", server.host, server.port), target: String::new() });

        match session(&hub, net, &cfg, &server, &mut cmds).await {
            End::Quit => break,
            End::Lost { registered, refused, error } => {
                hub.emit(net, EventKind::Status { status: Status::Disconnected, nick: String::new(), error: error.clone() });
                hub.emit(net, EventKind::Info { text: format!("Disconnected: {error}"), target: String::new() });
                failures = if registered { 0 } else { failures + 1 };
                if !registered {
                    server_index += 1;
                }
                refusals = if refused { refusals + 1 } else { 0 };
                if refusals >= SASL_MAX_REFUSED {
                    let text = "Not trying again.  Check the SASL account and password in the network's settings, and then connect.";
                    hub.emit(net, EventKind::Info { text: text.into(), target: String::new() });
                    break;
                }
            }
        }

        let delay = (RETRY_MIN_SECS << failures.min(6)).min(RETRY_MAX_SECS);
        hub.emit(net, EventKind::Info { text: format!("Reconnecting in {delay} seconds."), target: String::new() });
        let deadline = Instant::now() + Duration::from_secs(delay);
        loop {
            tokio::select! {
                _ = sleep_until(deadline) => break,
                cmd = cmds.recv() => match cmd {
                    None | Some(NetCmd::Quit { .. }) => {
                        finish(&hub, net, gen_id);
                        return;
                    }
                    Some(_) => {} // Refused by the hub while not connected; nothing to do.
                },
            }
        }
    }
    finish(&hub, net, gen_id);
}

fn finish(hub: &UserHub, net: i64, gen_id: u64) {
    hub.task_ended(net, gen_id);
    if hub.status(net) != Some(Status::Disconnected) {
        hub.emit(net, EventKind::Status { status: Status::Disconnected, nick: String::new(), error: String::new() });
    }
}

/// Logging in with SASL, which happens before the server lets us in.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Sasl {
    /// Not used, or done.
    No,
    /// Waiting for the server to agree to SASL, or for the login's result.
    Pending,
    Refused,
}

struct Conn<W> {
    hub: Arc<UserHub>,
    net: i64,
    wr: W,
    nick: String,
    registered: bool,
    names: HashMap<String, Vec<String>>,
    /// Keys given in `/join`, saved once the server confirms the join.
    keys: HashMap<String, String>,
    sasl: Sasl,
    sasl_account: String,
    sasl_password: String,
    /// What the server said in an `ERROR`, which is why it closes the connection.
    server_error: Option<String>,
}

async fn session(
    hub: &Arc<UserHub>,
    net: i64,
    cfg: &db::Network,
    server: &db::Server,
    cmds: &mut mpsc::UnboundedReceiver<NetCmd>,
) -> End {
    match open(server).await {
        Ok(s) => talk(hub, net, cfg, s, cmds).await,
        Err(e) => End::Lost { registered: false, refused: false, error: e.to_string() },
    }
}

/// The session on an open connection.
async fn talk(
    hub: &Arc<UserHub>,
    net: i64,
    cfg: &db::Network,
    stream: impl Io,
    cmds: &mut mpsc::UnboundedReceiver<NetCmd>,
) -> End {
    let (rd, wr) = tokio::io::split(stream);
    let mut lines = BufReader::new(rd).split(b'\n');
    let mut c = Conn {
        hub: hub.clone(),
        net,
        wr,
        nick: cfg.nick.clone(),
        registered: false,
        names: HashMap::new(),
        keys: HashMap::new(),
        sasl: if cfg.sasl_account.is_empty() { Sasl::No } else { Sasl::Pending },
        sasl_account: cfg.sasl_account.clone(),
        sasl_password: cfg.sasl_password.clone(),
        server_error: None,
    };

    let username = if cfg.username.is_empty() { &cfg.nick } else { &cfg.username };
    let realname = if cfg.realname.is_empty() { &cfg.nick } else { &cfg.realname };
    let mut hello = String::new();
    if c.sasl == Sasl::Pending {
        // The server doesn't let us in until CAP END, which is only sent once we are logged in.
        hello.push_str("CAP REQ :sasl\r\n");
    }
    if !cfg.password.is_empty() {
        hello.push_str(&format!("PASS :{}\r\n", clean(&cfg.password)));
    }
    hello.push_str(&format!("NICK {}\r\nUSER {} 0 * :{}", clean(&cfg.nick), clean(username), clean(realname)));
    if let Err(e) = c.send(&hello).await {
        return c.lost(&e);
    }

    let sasl_deadline = Instant::now() + SASL_TIMEOUT;
    let mut deadline = Instant::now() + IDLE_PING;
    let mut pinged = false;
    loop {
        tokio::select! {
            seg = lines.next_segment() => {
                let line = match seg {
                    Ok(Some(l)) => l,
                    Ok(None) => return c.lost(&"connection closed by server"),
                    Err(e) => return c.lost(&e),
                };
                deadline = Instant::now() + IDLE_PING;
                pinged = false;
                if let Some(m) = parse(&String::from_utf8_lossy(&line)) {
                    if let Err(e) = c.on_message(m).await {
                        return c.lost(&e);
                    }
                }
            }
            _ = sleep_until(sasl_deadline), if c.sasl == Sasl::Pending => {
                return c.lost(&"logging in with SASL took too long");
            }
            _ = sleep_until(deadline) => {
                if pinged {
                    return c.lost(&"ping timeout");
                }
                pinged = true;
                deadline = Instant::now() + PING_TIMEOUT;
                if let Err(e) = c.send("PING :noiseirc").await {
                    return c.lost(&e);
                }
            }
            cmd = cmds.recv() => {
                let r = match cmd {
                    None => {
                        let _ = c.send("QUIT").await;
                        return End::Quit;
                    }
                    Some(NetCmd::Quit { reason }) => {
                        let _ = timeout(Duration::from_secs(3), c.send(&format!("QUIT :{}", clean(&reason)))).await;
                        return End::Quit;
                    }
                    Some(cmd) => c.on_command(cmd).await,
                };
                if let Err(e) = r {
                    return c.lost(&e);
                }
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> Conn<W> {
    async fn send(&mut self, line: &str) -> io::Result<()> {
        self.wr.write_all(line.as_bytes()).await?;
        self.wr.write_all(b"\r\n").await?;
        self.wr.flush().await
    }

    fn emit(&self, kind: EventKind) {
        self.hub.emit(self.net, kind);
    }

    fn info(&self, text: impl Into<String>) {
        self.emit(EventKind::Info { text: text.into(), target: String::new() });
    }

    /// The end of the connection.  The server's own reason, if it gave one, says more than `e`.
    fn lost(&self, e: &dyn std::fmt::Display) -> End {
        let mut error = e.to_string();
        if let Some(reason) = self.server_error.as_ref().filter(|_| self.sasl != Sasl::Refused) {
            error = reason.clone();
            if self.sasl_account.is_empty() && !self.registered && reason.to_ascii_uppercase().contains("SASL") {
                error.push_str(" - set a SASL account in the network's settings");
            }
        }
        End::Lost { registered: self.registered, refused: self.sasl == Sasl::Refused, error }
    }

    /// Handles a message about logging in with SASL, while that is pending.  An error means to
    /// disconnect: going on without being logged in could show the user's address, or lose their nick.
    async fn on_sasl(&mut self, m: &Msg) -> io::Result<()> {
        let text = m.params.last().map_or("", |s| s.as_str());
        match m.command.as_str() {
            "CAP" if m.param(1) == "ACK" && text.split_whitespace().any(|c| c == "sasl") => self.send("AUTHENTICATE PLAIN").await?,
            // Networks also do this while their account service is down.
            "CAP" if m.param(1) == "NAK" => return Err(io::Error::other("the server doesn't offer SASL now")),
            "001" => return Err(io::Error::other("the server doesn't support SASL")),
            "AUTHENTICATE" if m.param(0) == "+" => {
                for line in sasl_plain(&self.sasl_account, &self.sasl_password) {
                    self.send(&line).await?;
                }
            }
            "903" | "907" => {
                self.sasl = Sasl::No;
                self.info(format!("Logged in to the account {} with SASL.", self.sasl_account));
                self.send("CAP END").await?;
            }
            "902" | "904" | "905" | "906" => {
                self.sasl = Sasl::Refused;
                return Err(io::Error::other(format!("SASL login refused: {text}")));
            }
            _ => {}
        }
        Ok(())
    }

    fn is_me(&self, nick: &str) -> bool {
        lower(nick) == lower(&self.nick)
    }

    async fn on_command(&mut self, cmd: NetCmd) -> io::Result<()> {
        match cmd {
            NetCmd::Privmsg { target, text, kind } => {
                let target = clean(&target);
                let verb = if kind == MsgKind::Notice { "NOTICE" } else { "PRIVMSG" };
                // Before the message, so that the message goes in its tab.
                if kind != MsgKind::Notice && !is_channel(&target) {
                    self.hub.open_query(self.net, &target).await;
                }
                for piece in split_text(&clean(&text), MAX_TEXT.saturating_sub(target.len()).max(100)) {
                    let body = if kind == MsgKind::Action { format!("\x01ACTION {piece}\x01") } else { piece.clone() };
                    self.send(&format!("{verb} {target} :{body}")).await?;
                    let from = self.nick.clone();
                    self.emit(EventKind::Message { target: target.clone(), from, text: piece, kind, own: true });
                }
            }
            NetCmd::Join { channel, key } => {
                let (channel, key) = (clean(&channel), clean(&key));
                if key.is_empty() {
                    self.send(&format!("JOIN {channel}")).await?;
                } else {
                    self.keys.insert(lower(&channel), key.clone());
                    self.send(&format!("JOIN {channel} {key}")).await?;
                }
            }
            NetCmd::Part { channel, reason } => {
                let channel = clean(&channel);
                if reason.is_empty() {
                    self.send(&format!("PART {channel}")).await?;
                } else {
                    self.send(&format!("PART {channel} :{}", clean(&reason))).await?;
                }
            }
            NetCmd::Raw(line) => {
                let line = clean(&line);
                if !line.trim().is_empty() {
                    self.send(&line).await?;
                }
            }
            NetCmd::Quit { .. } => {} // Handled by the session loop.
        }
        Ok(())
    }

    async fn on_message(&mut self, m: Msg) -> io::Result<()> {
        let net = self.net;
        if self.sasl == Sasl::Pending {
            self.on_sasl(&m).await?;
        }
        match m.command.as_str() {
            "PING" => self.send(&format!("PONG :{}", m.param(0))).await?,
            "PONG" => {}
            "001" => {
                self.registered = true;
                self.nick = m.param(0).to_string();
                self.emit(EventKind::Status { status: Status::Connected, nick: self.nick.clone(), error: String::new() });
                self.info(m.params.last().cloned().unwrap_or_default());
                let chans = self.hub.db.call(move |c| db::list_channels(c, net)).await.unwrap_or_default();
                for (name, key, _) in chans {
                    let line = if key.is_empty() { format!("JOIN {name}") } else { format!("JOIN {name} {key}") };
                    self.send(&clean(&line)).await?;
                }
            }
            "432" | "433" | "436" if !self.registered => {
                let mut next = format!("{}_", self.nick);
                if next.len() > 16 {
                    next = format!("{}{}", &self.nick[..self.nick.len().min(12)], crate::now_ms() % 1000);
                }
                self.info(format!("Nickname {} is unavailable, trying {next}", self.nick));
                self.nick = next.clone();
                self.send(&format!("NICK {next}")).await?;
            }
            "PRIVMSG" | "NOTICE" => self.on_privmsg(&m).await?,
            "JOIN" => {
                let channel = m.param(0).to_string();
                let own = self.is_me(m.nick());
                if own {
                    let key = self.keys.remove(&lower(&channel)).unwrap_or_default();
                    let ch = channel.clone();
                    if let Err(e) = self.hub.db.call(move |c| db::add_channel(c, net, &ch, &key)).await {
                        crate::log!("saving channel: {e}");
                    }
                }
                self.emit(EventKind::Join { channel, nick: m.nick().to_string(), own });
            }
            "PART" => {
                let channel = m.param(0).to_string();
                let own = self.is_me(m.nick());
                if own {
                    let ch = channel.clone();
                    if let Err(e) = self.hub.db.call(move |c| db::remove_channel(c, net, &ch)).await {
                        crate::log!("removing channel: {e}");
                    }
                }
                self.emit(EventKind::Part { channel, nick: m.nick().to_string(), reason: m.param(1).to_string(), own });
            }
            "KICK" => {
                let own = self.is_me(m.param(1));
                self.emit(EventKind::Kick {
                    channel: m.param(0).to_string(),
                    nick: m.param(1).to_string(),
                    by: m.nick().to_string(),
                    reason: m.param(2).to_string(),
                    own,
                });
            }
            "QUIT" => self.emit(EventKind::Quit { nick: m.nick().to_string(), reason: m.param(0).to_string(), channels: Vec::new() }),
            "NICK" => {
                let own = self.is_me(m.nick());
                let new = m.param(0).to_string();
                if own {
                    self.nick = new.clone();
                }
                self.emit(EventKind::Nick { old: m.nick().to_string(), new, own, channels: Vec::new() });
            }
            "TOPIC" => self.emit(EventKind::Topic { channel: m.param(0).to_string(), topic: m.param(1).to_string(), by: m.nick().to_string() }),
            "332" => self.emit(EventKind::Topic { channel: m.param(1).to_string(), topic: m.param(2).to_string(), by: String::new() }),
            "333" => {}
            "353" => {
                let entry = self.names.entry(lower(m.param(2))).or_default();
                entry.extend(m.param(3).split_whitespace().map(String::from));
            }
            "366" => {
                let members = self.names.remove(&lower(m.param(1))).unwrap_or_default();
                self.emit(EventKind::Names { channel: m.param(1).to_string(), members });
            }
            "MODE" => {
                let target = m.param(0);
                let text = format!("{} sets mode {}", m.nick(), m.params[1..].join(" "));
                if is_channel(target) {
                    self.emit(EventKind::Info { text, target: target.to_string() });
                    // Refresh member prefixes (such as @ and +) the simple way.
                    self.send(&format!("NAMES {target}")).await?;
                } else {
                    self.info(text);
                }
            }
            "INVITE" => self.info(format!("{} invites you to {}", m.nick(), m.param(1))),
            "ERROR" => {
                self.info(format!("Error: {}", m.param(0)));
                self.server_error = Some(m.param(0).to_string()).filter(|e| !e.is_empty());
            }
            "903" | "907" => {} // on_sasl() told the user.
            "900" | "901" => self.info(m.params.last().cloned().unwrap_or_default()),
            cmd if cmd.len() == 3 && cmd.bytes().all(|b| b.is_ascii_digit()) => {
                // Other numerics: show the text after our own nick.
                let text = m.params.iter().skip(1).cloned().collect::<Vec<_>>().join(" ");
                if !text.is_empty() {
                    self.info(text);
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn on_privmsg(&mut self, m: &Msg) -> io::Result<()> {
        let notice = m.command == "NOTICE";
        let target = m.param(0);
        let mut text = m.param(1).to_string();
        if !m.from_user() || !self.registered {
            self.info(text);
            return Ok(());
        }
        let from = m.nick().to_string();
        let mut kind = if notice { MsgKind::Notice } else { MsgKind::Privmsg };
        if let Some(ctcp) = text.strip_prefix('\x01') {
            let ctcp = ctcp.trim_end_matches('\x01');
            let (verb, arg) = ctcp.split_once(' ').unwrap_or((ctcp, ""));
            match (verb.to_ascii_uppercase().as_str(), notice) {
                ("ACTION", _) => {
                    kind = MsgKind::Action;
                    text = arg.to_string();
                }
                ("VERSION", false) => {
                    self.send(&format!("NOTICE {} :\x01VERSION NoiseIRC {}\x01", from, env!("CARGO_PKG_VERSION"))).await?;
                    return Ok(());
                }
                ("PING", false) => {
                    self.send(&format!("NOTICE {} :\x01PING {}\x01", from, clean(arg))).await?;
                    return Ok(());
                }
                (verb, true) => {
                    self.info(format!("CTCP {verb} reply from {from}: {arg}"));
                    return Ok(());
                }
                _ => return Ok(()),
            }
        }
        // Messages to us belong to a private chat with the sender.
        let tab = if self.is_me(target) {
            from.clone()
        } else {
            // A message to channel operators only ("@#chan") goes in the channel's tab.
            let bare = target.trim_start_matches(['@', '%']);
            if is_channel(bare) { bare.to_string() } else { target.to_string() }
        };
        if !notice && !is_channel(&tab) {
            self.hub.open_query(self.net, &tab).await;
        }
        let own = self.is_me(&from);
        self.emit(EventKind::Message { target: tab, from, text, kind, own });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_messages() {
        let m = parse(":nick!u@h PRIVMSG #chan :hello there\r\n").unwrap();
        assert_eq!(m.nick(), "nick");
        assert_eq!(m.command, "PRIVMSG");
        assert_eq!(m.params, vec!["#chan", "hello there"]);
        let m = parse("@time=x :srv 001 me :Welcome").unwrap();
        assert_eq!(m.prefix, "srv");
        assert_eq!(m.params, vec!["me", "Welcome"]);
        let m = parse("PING :abc").unwrap();
        assert_eq!(m.params, vec!["abc"]);
        let m = parse(":srv 353 me = #c :@a +b c").unwrap();
        assert_eq!(m.params[3], "@a +b c");
        assert!(parse("").is_none());
    }

    #[test]
    fn folds_case() {
        assert_eq!(lower("Nick[A]\\~"), "nick{a}|^");
    }

    #[test]
    fn splits_long_text() {
        let text = "word ".repeat(200);
        let parts = split_text(text.trim(), 100);
        assert!(parts.iter().all(|p| p.len() <= 100 && !p.starts_with(' ')));
        assert_eq!(parts.join(" "), text.trim());
        let parts = split_text(&"é".repeat(100), 51);
        assert!(parts.iter().all(|p| p.len() <= 51));
    }

    #[test]
    fn cleans_injection() {
        assert_eq!(clean("hi\r\nQUIT"), "hiQUIT");
    }

    #[test]
    fn sasl_plain_lines() {
        // The example in the IRCv3 specification.
        assert_eq!(sasl_plain("jilles", "sesame"), ["AUTHENTICATE amlsbGVzAGppbGxlcwBzZXNhbWU="]);
        let lens = |n: usize| sasl_plain("a", &"p".repeat(n)).iter().map(|l| l.len() - "AUTHENTICATE ".len()).collect::<Vec<_>>();
        assert_eq!(lens(296), [400, 1], "exactly 400 is followed by a +");
        assert_eq!(lens(297), [400, 4]);
        assert_eq!(lens(293), [396]);
    }

    /// Runs a session with a server that answers each line it is sent that starts with one of the
    /// given ones.  Returns how it ended, and what the server was sent.
    async fn converse(account: &str, script: &[(&str, &str)]) -> (End, String) {
        let mut c = db::open(std::path::Path::new(":memory:")).unwrap();
        let uid = db::create_user(&c, "alice", "", false).unwrap();
        let n = serde_json::from_value(serde_json::json!({
            "name": "n", "nick": "me", "servers": [], "sasl_account": account, "sasl_password": "sesame",
        }));
        let net = db::create_network(&mut c, uid, &n.unwrap()).unwrap();
        let cfg = db::get_network(&c, net).unwrap().unwrap();
        let hub = crate::bouncer::Bouncer::new(db::Db::new(c), Default::default()).hub(uid).await.unwrap();
        let (client, server) = tokio::io::duplex(4096);
        let (_tx, mut rx) = mpsc::unbounded_channel();
        let serve = async {
            let (rd, mut wr) = tokio::io::split(server);
            let mut lines = BufReader::new(rd).lines();
            let mut got = String::new();
            while let Ok(Some(line)) = lines.next_line().await {
                got += &format!("{line}\n");
                for (_, answer) in script.iter().filter(|(start, _)| line.starts_with(start)) {
                    if answer.is_empty() {
                        return got;
                    }
                    let _ = wr.write_all(format!("{answer}\r\n").as_bytes()).await;
                }
            }
            got
        };
        tokio::join!(talk(&hub, net, &cfg, client, &mut rx), serve)
    }

    #[tokio::test]
    async fn sasl_login() {
        const ACK: (&str, &str) = ("CAP REQ :sasl", ":srv CAP * ACK :sasl ");
        const GO: (&str, &str) = ("AUTHENTICATE PLAIN", "AUTHENTICATE +");
        let hello = "CAP REQ :sasl\nNICK me\nUSER me 0 * :me\n";
        let auth = format!("{hello}AUTHENTICATE PLAIN\nAUTHENTICATE amlsbGVzAGppbGxlcwBzZXNhbWU=\n");
        let ended = |end| match end {
            End::Lost { registered, refused, error } => (registered, refused, error),
            End::Quit => panic!("quit"),
        };

        let ok = [ACK, GO, ("AUTHENTICATE aml", ":srv 900 me me!me@h jilles :You are now logged in as jilles\r\n:srv 903 me :OK"), ("CAP END", ":srv 001 me :hi\r\nPING :x"), ("PONG", "")];
        let (end, sent) = converse("jilles", &ok).await;
        assert_eq!(sent, format!("{auth}CAP END\nPONG :x\n"));
        assert_eq!(ended(end), (true, false, "connection closed by server".into()));

        let (end, sent) = converse("jilles", &[ACK, GO, ("AUTHENTICATE aml", ":srv 904 me :SASL authentication failed")]).await;
        assert_eq!(sent, auth, "doesn't go on without being logged in");
        assert_eq!(ended(end), (false, true, "SASL login refused: SASL authentication failed".into()));

        let (end, sent) = converse("jilles", &[("CAP REQ", ":srv CAP * NAK :sasl")]).await;
        assert_eq!(sent, hello);
        assert_eq!(ended(end), (false, false, "the server doesn't offer SASL now".into()));

        let (end, _) = converse("jilles", &[("CAP REQ", ":srv 421 * CAP :Unknown command"), ("USER", ":srv 001 me :hi")]).await;
        assert_eq!(ended(end), (false, false, "the server doesn't support SASL".into()));

        let (end, sent) = converse("", &[("USER", "ERROR :Closing Link: (SASL access only)"), ("USER", "")]).await;
        assert_eq!(sent, "NICK me\nUSER me 0 * :me\n", "SASL isn't used without an account");
        assert_eq!(ended(end), (false, false, "Closing Link: (SASL access only) - set a SASL account in the network's settings".into()));
    }
}
