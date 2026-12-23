//! The bouncer: per-user live IRC state, and the in-RAM buffer of events the app hasn't received.
//!
//! Every IRC happening is an [`EventKind`] emitted to the user's [`UserHub`].  The hub applies it
//! to its live state (channels, members, nick), numbers it with a sequence number, keeps it in a
//! bounded buffer, and broadcasts it to the user's connected app instances.  An app that
//! reconnects says the last sequence number it saw and gets the rest replayed.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use serde_json::json;
use tokio::sync::{broadcast, mpsc};

use crate::db::{self, Db};
use crate::irc::{self, is_channel, lower};
use crate::now_ms;

/// Per-user buffer limits.  Events already acknowledged by every recently seen app instance are
/// dropped sooner.
const BUFFER_MAX_EVENTS: usize = 10_000;
const BUFFER_MAX_BYTES: usize = 4 * 1024 * 1024;
/// App instances not seen for this long no longer hold events in the buffer.
const CLIENT_STALE_MS: i64 = 7 * 24 * 3600 * 1000;
const MAX_CLIENTS: usize = 32;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Disconnected,
    Connecting,
    Connected,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum MsgKind {
    Privmsg,
    Action,
    Notice,
}

#[derive(Serialize, Clone, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    /// `target` is the tab: a channel, or the other party's nick for a private chat.
    Message { target: String, from: String, text: String, kind: MsgKind, own: bool },
    Join { channel: String, nick: String, own: bool },
    Part { channel: String, nick: String, reason: String, own: bool },
    Kick { channel: String, nick: String, by: String, reason: String, own: bool },
    /// `channels` lists the channels the nick was in (filled in by the hub).
    Quit { nick: String, reason: String, channels: Vec<String> },
    Nick { old: String, new: String, own: bool, channels: Vec<String> },
    Topic { channel: String, topic: String, by: String },
    Names { channel: String, members: Vec<String> },
    Status { status: Status, nick: String, error: String },
    /// Server text.  An empty `target` means the network's own tab.
    Info { text: String, target: String },
    QueryOpen { nick: String },
    QueryClose { nick: String },
    NetworkUpdated { name: String },
    NetworkRemoved {},
}

#[derive(Serialize)]
struct EventOut<'a> {
    seq: u64,
    ts: i64,
    net: i64,
    #[serde(flatten)]
    kind: &'a EventKind,
}

/// A numbered, already-serialized event.
pub struct Ev {
    pub seq: u64,
    pub json: Arc<str>,
}

/// Commands to a network's IRC connection task.
#[derive(Debug)]
pub enum NetCmd {
    Privmsg { target: String, text: String, kind: MsgKind },
    Join { channel: String, key: String },
    Part { channel: String, reason: String },
    Raw(String),
    Quit { reason: String },
}

#[derive(Serialize, Clone)]
pub struct ChanState {
    pub name: String,
    pub topic: String,
    /// Nicks, each with its status prefix (such as `@`) if any.
    pub members: Vec<String>,
}

pub struct NetState {
    pub name: String,
    pub status: Status,
    pub nick: String,
    pub error: String,
    /// Channels currently joined, by lowercased name.
    pub channels: BTreeMap<String, ChanState>,
    /// Channels to rejoin on connect (mirrors the database).
    pub saved: Vec<String>,
    /// Open private chats (mirrors the database).
    pub queries: Vec<String>,
    task: Option<(u64, mpsc::UnboundedSender<NetCmd>)>,
}

fn strip_prefix(member: &str) -> &str {
    member.trim_start_matches(['~', '&', '@', '%', '+'])
}

fn remove_ci(list: &mut Vec<String>, name: &str) {
    let l = lower(name);
    list.retain(|x| lower(x) != l);
}

fn contains_ci(list: &[String], name: &str) -> bool {
    let l = lower(name);
    list.iter().any(|x| lower(x) == l)
}

/// Updates live network state for an event.
fn apply(net: &mut NetState, kind: &mut EventKind) {
    match kind {
        EventKind::Join { channel, nick, own } => {
            if *own {
                net.channels.insert(
                    lower(channel),
                    ChanState { name: channel.clone(), topic: String::new(), members: Vec::new() },
                );
                if !contains_ci(&net.saved, channel) {
                    net.saved.push(channel.clone());
                }
            } else if let Some(c) = net.channels.get_mut(&lower(channel)) {
                c.members.push(nick.clone());
            }
        }
        EventKind::Part { channel, nick, own, .. } => {
            if *own {
                net.channels.remove(&lower(channel));
                remove_ci(&mut net.saved, channel);
            } else if let Some(c) = net.channels.get_mut(&lower(channel)) {
                let l = lower(nick);
                c.members.retain(|m| lower(strip_prefix(m)) != l);
            }
        }
        EventKind::Kick { channel, nick, own, .. } => {
            if *own {
                net.channels.remove(&lower(channel));
            } else if let Some(c) = net.channels.get_mut(&lower(channel)) {
                let l = lower(nick);
                c.members.retain(|m| lower(strip_prefix(m)) != l);
            }
        }
        EventKind::Quit { nick, channels, .. } => {
            let l = lower(nick);
            for c in net.channels.values_mut() {
                let before = c.members.len();
                c.members.retain(|m| lower(strip_prefix(m)) != l);
                if c.members.len() != before {
                    channels.push(c.name.clone());
                }
            }
        }
        EventKind::Nick { old, new, own, channels } => {
            if *own {
                net.nick = new.clone();
            }
            let l = lower(old);
            for c in net.channels.values_mut() {
                for m in c.members.iter_mut() {
                    let bare = strip_prefix(m);
                    if lower(bare) == l {
                        let prefix = &m[..m.len() - bare.len()];
                        *m = format!("{prefix}{new}");
                        channels.push(c.name.clone());
                    }
                }
            }
        }
        EventKind::Topic { channel, topic, .. } => {
            if let Some(c) = net.channels.get_mut(&lower(channel)) {
                c.topic = topic.clone();
            }
        }
        EventKind::Names { channel, members } => {
            if let Some(c) = net.channels.get_mut(&lower(channel)) {
                c.members = members.clone();
            }
        }
        EventKind::Status { status, nick, error } => {
            net.status = *status;
            net.error = error.clone();
            if !nick.is_empty() {
                net.nick = nick.clone();
            }
            if *status != Status::Connected {
                net.channels.clear();
            }
        }
        EventKind::QueryOpen { nick } => {
            if !contains_ci(&net.queries, nick) {
                net.queries.push(nick.clone());
            }
        }
        EventKind::QueryClose { nick } => remove_ci(&mut net.queries, nick),
        EventKind::NetworkUpdated { name } => net.name = name.clone(),
        _ => {}
    }
}

struct Inner {
    next_seq: u64,
    buffer: VecDeque<Arc<Ev>>,
    bytes: usize,
    /// Highest sequence number dropped because the buffer was full.
    evicted_upto: u64,
    /// App instance id → (last acknowledged sequence number, last seen time).
    clients: HashMap<String, (u64, i64)>,
    nets: BTreeMap<i64, NetState>,
    next_gen: u64,
}

impl Inner {
    fn push(&mut self, net: i64, kind: &EventKind, live: &broadcast::Sender<Arc<Ev>>) {
        let seq = self.next_seq;
        self.next_seq += 1;
        let json = serde_json::to_string(&EventOut { seq, ts: now_ms(), net, kind }).unwrap_or_default();
        let ev = Arc::new(Ev { seq, json: json.into() });
        self.bytes += ev.json.len();
        self.buffer.push_back(ev.clone());
        self.trim();
        let _ = live.send(ev);
    }

    fn trim(&mut self) {
        let now = now_ms();
        self.clients.retain(|_, (_, seen)| now - *seen < CLIENT_STALE_MS);
        let acked = self.clients.values().map(|c| c.0).min();
        while let Some(front) = self.buffer.front() {
            let full = self.buffer.len() > BUFFER_MAX_EVENTS || self.bytes > BUFFER_MAX_BYTES;
            let received = acked.is_some_and(|a| front.seq <= a);
            if !full && !received {
                break;
            }
            if full && !received {
                self.evicted_upto = front.seq;
            }
            self.bytes -= front.json.len();
            self.buffer.pop_front();
        }
    }

    fn since(&self, seq: u64) -> (Vec<Arc<Ev>>, bool) {
        let evs = self.buffer.iter().filter(|e| e.seq > seq).cloned().collect();
        (evs, seq < self.evicted_upto)
    }

    fn touch_client(&mut self, client: &str, acked: u64) {
        if !self.clients.contains_key(client) && self.clients.len() >= MAX_CLIENTS {
            // Forget the longest-unseen instance.
            if let Some(k) = self.clients.iter().min_by_key(|(_, c)| c.1).map(|(k, _)| k.clone()) {
                self.clients.remove(&k);
            }
        }
        let e = self.clients.entry(client.to_string()).or_insert((acked, 0));
        e.0 = e.0.max(acked);
        e.1 = now_ms();
    }
}

/// One user's bouncer state: networks, live IRC state, and the event buffer.
pub struct UserHub {
    pub user_id: i64,
    pub db: Db,
    /// Identifies this hub's sequence numbering, which restarts when the server does.
    pub epoch: String,
    inner: Mutex<Inner>,
    live: broadcast::Sender<Arc<Ev>>,
}

/// What an app instance gets when it attaches.
pub struct Attach {
    pub rx: broadcast::Receiver<Arc<Ev>>,
    pub state: String,
    pub replay: Vec<Arc<Ev>>,
    pub last_seq: u64,
}

impl UserHub {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn emit(&self, net: i64, mut kind: EventKind) {
        let mut g = self.lock();
        if let Some(ns) = g.nets.get_mut(&net) {
            apply(ns, &mut kind);
        }
        g.push(net, &kind, &self.live);
    }

    /// Subscribes an app instance, returning the current state and the events it missed.
    pub fn attach(&self, client: &str, since: u64, user: &db::User, gap: bool) -> Attach {
        let mut g = self.lock();
        let rx = self.live.subscribe();
        g.touch_client(client, since);
        let (replay, evicted) = g.since(since);
        let last_seq = g.next_seq - 1;
        let networks: Vec<_> = g
            .nets
            .iter()
            .map(|(id, n)| {
                let mut channels: Vec<_> = n
                    .saved
                    .iter()
                    .filter(|s| !n.channels.contains_key(&lower(s)))
                    .map(|s| json!({ "name": s, "topic": "", "members": [], "joined": false }))
                    .collect();
                channels.extend(n.channels.values().map(|c| {
                    json!({ "name": c.name, "topic": c.topic, "members": c.members, "joined": true })
                }));
                json!({
                    "id": id, "name": n.name, "status": n.status, "nick": n.nick, "error": n.error,
                    "channels": channels, "queries": n.queries,
                })
            })
            .collect();
        let state = json!({
            "type": "state", "epoch": self.epoch, "seq": last_seq, "gap": gap || evicted,
            "user": user, "networks": networks,
        });
        Attach { rx, state: state.to_string(), replay, last_seq }
    }

    pub fn events_since(&self, seq: u64) -> (Vec<Arc<Ev>>, bool) {
        self.lock().since(seq)
    }

    pub fn ack(&self, client: &str, seq: u64) {
        let mut g = self.lock();
        let seq = seq.min(g.next_seq - 1);
        g.touch_client(client, seq);
        g.trim();
    }

    pub fn status(&self, net: i64) -> Option<Status> {
        self.lock().nets.get(&net).map(|n| n.status)
    }

    pub fn nick(&self, net: i64) -> String {
        self.lock().nets.get(&net).map(|n| n.nick.clone()).unwrap_or_default()
    }

    pub fn has_query(&self, net: i64, nick: &str) -> bool {
        self.lock().nets.get(&net).is_some_and(|n| contains_ci(&n.queries, nick))
    }

    pub fn is_joined(&self, net: i64, channel: &str) -> bool {
        self.lock().nets.get(&net).is_some_and(|n| n.channels.contains_key(&lower(channel)))
    }

    pub fn send(&self, net: i64, cmd: NetCmd) -> Result<(), String> {
        let g = self.lock();
        let n = g.nets.get(&net).ok_or("No such network")?;
        match (&n.task, n.status) {
            (Some((_, tx)), Status::Connected) => tx.send(cmd).map_err(|_| "Not connected".to_string()),
            _ => Err(format!("Not connected to {}", n.name)),
        }
    }

    /// Starts the network's IRC connection task, if it is not already running.
    fn start(self: &Arc<Self>, net: i64) {
        let mut g = self.lock();
        let gen_id = g.next_gen;
        let Some(n) = g.nets.get_mut(&net) else { return };
        if n.task.is_some() {
            return;
        }
        let (tx, rx) = mpsc::unbounded_channel();
        n.task = Some((gen_id, tx));
        g.next_gen += 1;
        drop(g);
        tokio::spawn(irc::run(self.clone(), net, gen_id, rx));
    }

    fn stop(&self, net: i64, reason: &str) {
        if let Some(n) = self.lock().nets.get(&net) {
            if let Some((_, tx)) = &n.task {
                let _ = tx.send(NetCmd::Quit { reason: reason.to_string() });
            }
        }
    }

    fn stop_all(&self, reason: &str) {
        for n in self.lock().nets.values() {
            if let Some((_, tx)) = &n.task {
                let _ = tx.send(NetCmd::Quit { reason: reason.to_string() });
            }
        }
    }

    /// Called by a connection task when it exits.
    pub fn task_ended(&self, net: i64, gen_id: u64) {
        if let Some(n) = self.lock().nets.get_mut(&net) {
            if n.task.as_ref().is_some_and(|t| t.0 == gen_id) {
                n.task = None;
            }
        }
    }

    pub async fn open_query(&self, net: i64, nick: &str) {
        if self.has_query(net, nick) {
            return;
        }
        let n = nick.to_string();
        if let Err(e) = self.db.call(move |c| db::add_query(c, net, &n)).await {
            crate::log!("saving private chat: {e}");
        }
        self.emit(net, EventKind::QueryOpen { nick: nick.to_string() });
    }

    async fn close_query(&self, net: i64, nick: &str) {
        let n = nick.to_string();
        if let Err(e) = self.db.call(move |c| db::remove_query(c, net, &n)).await {
            crate::log!("removing private chat: {e}");
        }
        self.emit(net, EventKind::QueryClose { nick: nick.to_string() });
    }

    /// Forgets a saved channel while disconnected (when connected, parting does this).
    async fn forget_channel(&self, net: i64, channel: &str) {
        let ch = channel.to_string();
        if let Err(e) = self.db.call(move |c| db::remove_channel(c, net, &ch)).await {
            crate::log!("removing channel: {e}");
        }
        let nick = self.nick(net);
        self.emit(net, EventKind::Part { channel: channel.to_string(), nick, reason: String::new(), own: true });
    }
}

/// All users' hubs.
pub struct Bouncer {
    db: Db,
    hubs: tokio::sync::Mutex<HashMap<i64, Arc<UserHub>>>,
}

fn net_state(n: &db::Network, saved: Vec<String>, queries: Vec<String>) -> NetState {
    NetState {
        name: n.name.clone(),
        status: Status::Disconnected,
        nick: n.nick.clone(),
        error: String::new(),
        channels: BTreeMap::new(),
        saved,
        queries,
        task: None,
    }
}

impl Bouncer {
    pub fn new(db: Db) -> Arc<Bouncer> {
        Arc::new(Bouncer { db, hubs: tokio::sync::Mutex::new(HashMap::new()) })
    }

    pub async fn hub(&self, user_id: i64) -> crate::Result<Arc<UserHub>> {
        let mut hubs = self.hubs.lock().await;
        if let Some(h) = hubs.get(&user_id) {
            return Ok(h.clone());
        }
        let nets = self
            .db
            .call(move |c| {
                let mut out = Vec::new();
                for n in db::list_networks(c, user_id)? {
                    let saved = db::list_channels(c, n.id)?.into_iter().map(|(name, _)| name).collect();
                    let queries = db::list_queries(c, n.id)?;
                    out.push((n.id, net_state(&n, saved, queries)));
                }
                Ok(out)
            })
            .await?;
        let (live, _) = broadcast::channel(1024);
        let hub = Arc::new(UserHub {
            user_id,
            db: self.db.clone(),
            epoch: crate::auth::hex(&crate::auth::random_bytes::<8>()),
            inner: Mutex::new(Inner {
                next_seq: 1,
                buffer: VecDeque::new(),
                bytes: 0,
                evicted_upto: 0,
                clients: HashMap::new(),
                nets: nets.into_iter().collect(),
                next_gen: 1,
            }),
            live,
        });
        hubs.insert(user_id, hub.clone());
        Ok(hub)
    }

    /// Reconnects every network that was connected when the server last stopped.
    pub async fn start_saved(&self) -> crate::Result<()> {
        for (user_id, net) in self.db.call(|c| db::connected_networks(c)).await? {
            self.hub(user_id).await?.start(net);
        }
        Ok(())
    }

    pub async fn connect(&self, user_id: i64, net: i64) -> crate::Result<()> {
        self.db.call(move |c| db::set_network_connected(c, net, true)).await?;
        self.hub(user_id).await?.start(net);
        Ok(())
    }

    pub async fn disconnect(&self, user_id: i64, net: i64) -> crate::Result<()> {
        self.db.call(move |c| db::set_network_connected(c, net, false)).await?;
        self.hub(user_id).await?.stop(net, "Disconnected");
        Ok(())
    }

    /// After a network is created or edited.
    pub async fn network_changed(&self, user_id: i64, net: i64) -> crate::Result<()> {
        let hub = self.hub(user_id).await?;
        let Some(n) = self.db.call(move |c| db::get_network(c, net)).await? else { return Ok(()) };
        hub.lock().nets.entry(net).or_insert_with(|| net_state(&n, Vec::new(), Vec::new()));
        hub.emit(net, EventKind::NetworkUpdated { name: n.name });
        Ok(())
    }

    /// After a network is deleted from the database.
    pub async fn network_removed(&self, user_id: i64, net: i64) -> crate::Result<()> {
        let hub = self.hub(user_id).await?;
        hub.stop(net, "Network removed");
        hub.lock().nets.remove(&net);
        hub.emit(net, EventKind::NetworkRemoved {});
        Ok(())
    }

    /// After a user is deleted: disconnect everything and drop their state.
    pub async fn user_removed(&self, user_id: i64) {
        if let Some(h) = self.hubs.lock().await.remove(&user_id) {
            h.stop_all("Account removed");
            h.lock().nets.clear();
        }
    }

    pub async fn shutdown(&self) {
        for h in self.hubs.lock().await.values() {
            h.stop_all("Server shutting down");
        }
    }

    /// Handles a line typed in the app: a message, or a `/command`.
    pub async fn input(&self, hub: &Arc<UserHub>, net: i64, target: &str, text: &str) -> Result<(), String> {
        if hub.status(net).is_none() {
            return Err("No such network".into());
        }
        let text = text.replace(['\r', '\0'], "");
        let text = text.trim_end();
        if text.is_empty() {
            return Ok(());
        }
        let need_target = || if target.is_empty() { Err("Use this in a channel or private chat tab".to_string()) } else { Ok(target.to_string()) };
        let Some(cmdline) = text.strip_prefix('/').filter(|t| !t.starts_with('/')) else {
            // A plain message (a leading "//" sends a literal "/").
            let target = need_target()?;
            let text = text.strip_prefix('/').unwrap_or(text);
            for line in text.split('\n').filter(|l| !l.is_empty()) {
                hub.send(net, NetCmd::Privmsg { target: target.clone(), text: line.to_string(), kind: MsgKind::Privmsg })?;
            }
            return Ok(());
        };
        let cmdline = cmdline.replace('\n', " ");
        let (cmd, rest) = cmdline.split_once(' ').unwrap_or((&cmdline, ""));
        let rest = rest.trim();
        let mut args = rest.split_whitespace();
        let first_rest = |r: &str| r.split_once(' ').map(|(_, b)| b.trim().to_string()).unwrap_or_default();
        let as_channel = |c: &str| if is_channel(c) { c.to_string() } else { format!("#{c}") };
        match cmd.to_ascii_lowercase().as_str() {
            "join" | "j" => {
                let chan = args.next().ok_or("Usage: /join #channel [key]")?;
                let key = args.next().unwrap_or("").to_string();
                hub.send(net, NetCmd::Join { channel: as_channel(chan), key })
            }
            "part" | "leave" => {
                let (chan, reason) = match args.next() {
                    Some(c) if is_channel(c) => (c.to_string(), first_rest(rest)),
                    _ => (need_target()?, rest.to_string()),
                };
                if hub.is_joined(net, &chan) {
                    hub.send(net, NetCmd::Part { channel: chan, reason })
                } else {
                    hub.forget_channel(net, &chan).await;
                    Ok(())
                }
            }
            "close" => {
                let t = need_target()?;
                if is_channel(&t) {
                    if hub.is_joined(net, &t) {
                        hub.send(net, NetCmd::Part { channel: t, reason: rest.to_string() })
                    } else {
                        hub.forget_channel(net, &t).await;
                        Ok(())
                    }
                } else {
                    hub.close_query(net, &t).await;
                    Ok(())
                }
            }
            "me" => hub.send(net, NetCmd::Privmsg { target: need_target()?, text: rest.to_string(), kind: MsgKind::Action }),
            "msg" | "m" | "notice" => {
                let to = args.next().ok_or("Usage: /msg nick message")?.to_string();
                let body = first_rest(rest);
                if body.is_empty() {
                    return Err("Usage: /msg nick message".into());
                }
                let kind = if cmd.eq_ignore_ascii_case("notice") { MsgKind::Notice } else { MsgKind::Privmsg };
                hub.send(net, NetCmd::Privmsg { target: to.clone(), text: body, kind })?;
                if kind == MsgKind::Privmsg && !is_channel(&to) {
                    hub.open_query(net, &to).await;
                }
                Ok(())
            }
            "query" | "q" => {
                let to = args.next().ok_or("Usage: /query nick [message]")?.to_string();
                if is_channel(&to) {
                    return Err("Use /join for channels".into());
                }
                hub.open_query(net, &to).await;
                let body = first_rest(rest);
                if !body.is_empty() {
                    hub.send(net, NetCmd::Privmsg { target: to, text: body, kind: MsgKind::Privmsg })?;
                }
                Ok(())
            }
            "nick" => {
                let n = args.next().ok_or("Usage: /nick newnick")?;
                hub.send(net, NetCmd::Raw(format!("NICK {n}")))
            }
            "topic" => {
                let chan = need_target()?;
                if rest.is_empty() {
                    hub.send(net, NetCmd::Raw(format!("TOPIC {chan}")))
                } else {
                    hub.send(net, NetCmd::Raw(format!("TOPIC {chan} :{rest}")))
                }
            }
            "away" => hub.send(net, NetCmd::Raw(if rest.is_empty() { "AWAY".into() } else { format!("AWAY :{rest}") })),
            "quote" | "raw" => hub.send(net, NetCmd::Raw(rest.to_string())),
            "connect" => self.connect(hub.user_id, net).await.map_err(|e| e.to_string()),
            "disconnect" | "quit" => self.disconnect(hub.user_id, net).await.map_err(|e| e.to_string()),
            // Anything else goes to the server as-is, like most IRC clients do.
            other => hub.send(net, NetCmd::Raw(if rest.is_empty() { other.to_ascii_uppercase() } else { format!("{} {rest}", other.to_ascii_uppercase()) })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net() -> NetState {
        let n = db::Network {
            id: 1,
            user_id: 1,
            name: "n".into(),
            nick: "me".into(),
            username: "u".into(),
            realname: "r".into(),
            password: String::new(),
            has_password: false,
            connected: false,
            servers: vec![],
        };
        net_state(&n, vec![], vec![])
    }

    #[test]
    fn membership_tracking() {
        let mut n = net();
        apply(&mut n, &mut EventKind::Join { channel: "#Rust".into(), nick: "me".into(), own: true });
        apply(&mut n, &mut EventKind::Names { channel: "#rust".into(), members: vec!["@me".into(), "+bob".into()] });
        apply(&mut n, &mut EventKind::Join { channel: "#rust".into(), nick: "carol".into(), own: false });
        let mut nick = EventKind::Nick { old: "Bob".into(), new: "robert".into(), own: false, channels: vec![] };
        apply(&mut n, &mut nick);
        let EventKind::Nick { channels, .. } = nick else { unreachable!() };
        assert_eq!(channels, vec!["#Rust".to_string()]);
        assert_eq!(n.channels["#rust"].members, vec!["@me", "+robert", "carol"]);
        let mut quit = EventKind::Quit { nick: "carol".into(), reason: String::new(), channels: vec![] };
        apply(&mut n, &mut quit);
        assert_eq!(n.channels["#rust"].members.len(), 2);
        assert_eq!(n.saved, vec!["#Rust".to_string()]);
        apply(&mut n, &mut EventKind::Part { channel: "#rust".into(), nick: "me".into(), reason: String::new(), own: true });
        assert!(n.channels.is_empty() && n.saved.is_empty());
    }

    #[test]
    fn buffer_trims_acked_and_overflow() {
        let (live, _) = broadcast::channel(4);
        let mut inner = Inner {
            next_seq: 1,
            buffer: VecDeque::new(),
            bytes: 0,
            evicted_upto: 0,
            clients: HashMap::new(),
            nets: BTreeMap::new(),
            next_gen: 1,
        };
        let ev = EventKind::Info { text: "x".into(), target: String::new() };
        for _ in 0..5 {
            inner.push(1, &ev, &live);
        }
        inner.touch_client("a", 3);
        inner.trim();
        assert_eq!(inner.buffer.front().unwrap().seq, 4);
        assert_eq!(inner.since(3).0.len(), 2);
        assert!(!inner.since(0).1);
        for _ in 0..BUFFER_MAX_EVENTS + 10 {
            inner.push(1, &ev, &live);
        }
        assert_eq!(inner.buffer.len(), BUFFER_MAX_EVENTS);
        assert!(inner.since(3).1, "a client behind the evicted events sees a gap");
    }
}
