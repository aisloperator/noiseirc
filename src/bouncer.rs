//! The bouncer: per-user live IRC state, and the in-RAM buffer of events the app hasn't received.
//!
//! Every IRC happening is an [`EventKind`] emitted to the user's [`UserHub`].  The hub applies it
//! to its live state (channels, members, nick), numbers it with a sequence number, and broadcasts it
//! to the user's connected app instances.  Events that show up as lines in the app are also kept in
//! a buffer for a limited time (see [`Limits`]).  An app that reconnects says the last sequence
//! number it saw, and gets the live state and the buffered events after that.

mod debug;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{broadcast, mpsc};

use crate::db::{self, Db};
use crate::irc::{self, is_channel, lower};
use crate::now_ms;

const HOUR_MS: i64 = 3600 * 1000;
/// How often expired messages are deleted from the buffers.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(3600);
/// How long a message is kept after it was stored, even though an app instance has received it, so
/// that the user's other app instances can get it too.
const SEEN_KEEP_MS: i64 = 24 * HOUR_MS;
/// Overall limits for one user, whatever the number of tabs.
const BUFFER_MAX_EVENTS: usize = 10_000;
const BUFFER_MAX_BYTES: usize = 4 * 1024 * 1024;

/// The administrators' settings for how much is buffered, and for how long.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    /// Days until a message is deleted even if no app instance has received it.
    pub message_max_days: u32,
    /// Messages stored for each tab of each user.  Other events, such as joins, are limited to the
    /// same number separately, so that they don't push out messages.
    pub tab_max_messages: u32,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { message_max_days: 30, tab_max_messages: 100 }
    }
}

impl Limits {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !(1..=365).contains(&self.message_max_days) {
            return Err("days to keep messages must be 1 to 365");
        }
        if !(1..=1000).contains(&self.tab_max_messages) {
            return Err("messages to keep for each tab must be 1 to 1000");
        }
        Ok(())
    }
}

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
    /// `target` is the tab: a channel, or the other party's nick for a private chat.  Empty for
    /// the network's own tab, such as for a notice from someone without an open private chat.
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
    /// The user cleared a tab.  An empty `target` means the network's own tab.
    Clear { target: String },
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
    /// When each channel's or private chat's tab was opened or last cleared, by lowercase target
    /// (mirrors the database).  The network's own tab, with an empty target, is only here if it was
    /// cleared.  An app deletes what it has from before then.
    opened: HashMap<String, i64>,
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

/// Whether there is a tab for a channel or private chat.
fn has_tab(net: &NetState, target: &str) -> bool {
    net.channels.contains_key(&lower(target)) || contains_ci(&net.saved, target) || contains_ci(&net.queries, target)
}

/// Updates live network state for an event.  Text for a tab that doesn't exist is redirected to the
/// network's own tab.  That is decided here, once, because an app that gets the event later can't
/// tell whether the tab didn't exist then, or has been closed since.
fn apply(net: &mut NetState, kind: &mut EventKind) {
    if let EventKind::Message { target: tab, .. }
    | EventKind::Info { target: tab, .. }
    | EventKind::Topic { channel: tab, .. } = kind
    {
        if !has_tab(net, tab) {
            tab.clear();
        }
    }
    match kind {
        EventKind::Join { channel, nick, own } => {
            if *own {
                net.channels.insert(
                    lower(channel),
                    ChanState { name: channel.clone(), topic: String::new(), members: Vec::new() },
                );
                if !contains_ci(&net.saved, channel) {
                    net.saved.push(channel.clone());
                    net.opened.insert(lower(channel), now_ms());
                }
            } else if let Some(c) = net.channels.get_mut(&lower(channel)) {
                c.members.push(nick.clone());
            }
        }
        EventKind::Part { channel, nick, own, .. } => {
            if *own {
                net.channels.remove(&lower(channel));
                remove_ci(&mut net.saved, channel);
                net.opened.remove(&lower(channel));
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
                net.opened.insert(lower(nick), now_ms());
            }
        }
        EventKind::QueryClose { nick } => {
            remove_ci(&mut net.queries, nick);
            net.opened.remove(&lower(nick));
        }
        EventKind::Clear { target } => {
            net.opened.insert(lower(target), now_ms());
        }
        EventKind::NetworkUpdated { name } => net.name = name.clone(),
        _ => {}
    }
}

/// What the per-tab limit applies to: the messages of a tab, or its other events.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Group {
    net: i64,
    /// The tab's target in lowercase; empty for the network's own tab.  `None` for events that can
    /// be about several tabs, which stay when one of those is closed or cleared.
    tab: Option<String>,
    message: bool,
}

/// The tab that an event closes or clears, if any.
fn empties(kind: &EventKind) -> Option<&str> {
    match kind {
        EventKind::Part { channel, own: true, .. } => Some(channel),
        EventKind::QueryClose { nick } => Some(nick),
        EventKind::Clear { target } => Some(target),
        _ => None,
    }
}

/// The group to buffer an event in.  `None` for events that only change the live state, which an app
/// gets whole when it connects.
fn group(net: i64, kind: &EventKind) -> Option<Group> {
    if empties(kind).is_some() {
        return None;
    }
    let (tab, message) = match kind {
        EventKind::Message { target, .. } => (lower(target), true),
        EventKind::Info { target, .. } => (lower(target), false),
        EventKind::Join { channel, .. }
        | EventKind::Part { channel, .. }
        | EventKind::Kick { channel, .. }
        | EventKind::Topic { channel, .. } => (lower(channel), false),
        EventKind::Nick { own: true, .. } => (String::new(), false),
        EventKind::Quit { .. } | EventKind::Nick { .. } => return Some(Group { net, tab: None, message: false }),
        EventKind::Names { .. }
        | EventKind::Status { .. }
        | EventKind::QueryOpen { .. }
        | EventKind::QueryClose { .. }
        | EventKind::Clear { .. }
        | EventKind::NetworkUpdated { .. }
        | EventKind::NetworkRemoved {} => return None,
    };
    Some(Group { net, tab: Some(tab), message })
}

struct Stored {
    ev: Arc<Ev>,
    ts: i64,
    group: Group,
}

struct Inner {
    next_seq: u64,
    limits: Limits,
    /// Buffered events, by sequence number.
    buffer: BTreeMap<u64, Stored>,
    /// Sequence numbers of the buffered events in each group, oldest first.
    groups: HashMap<Group, VecDeque<u64>>,
    bytes: usize,
    /// Highest sequence number that any app instance has received.
    seen: u64,
    /// The last message deleted from each tab, as its sequence number and time, by network and
    /// lowercase target.  Shows which app instances missed messages.
    deleted: HashMap<(i64, String), (u64, i64)>,
    nets: BTreeMap<i64, NetState>,
    next_gen: u64,
}

impl Inner {
    fn new(nets: BTreeMap<i64, NetState>, limits: Limits) -> Inner {
        Inner {
            next_seq: 1,
            limits,
            buffer: BTreeMap::new(),
            groups: HashMap::new(),
            bytes: 0,
            seen: 0,
            deleted: HashMap::new(),
            nets,
            next_gen: 1,
        }
    }

    fn push(&mut self, net: i64, kind: &EventKind, now: i64) -> Arc<Ev> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let json = serde_json::to_string(&EventOut { seq, ts: now, net, kind }).unwrap_or_default();
        let ev = Arc::new(Ev { seq, json: json.into() });
        if let Some(target) = empties(kind) {
            self.forget_tab(net, &lower(target));
        }
        // A removed network can still have some last events, which aren't worth keeping.
        if let Some(group) = group(net, kind).filter(|_| self.nets.contains_key(&net)) {
            self.bytes += ev.json.len();
            self.groups.entry(group.clone()).or_default().push_back(seq);
            self.buffer.insert(seq, Stored { ev: ev.clone(), ts: now, group: group.clone() });
            self.trim_group(&group);
            while self.buffer.len() > BUFFER_MAX_EVENTS || self.bytes > BUFFER_MAX_BYTES {
                let Some((&oldest, _)) = self.buffer.first_key_value() else { break };
                self.delete(oldest);
            }
        }
        ev
    }

    fn delete(&mut self, seq: u64) {
        let Some(Stored { ev, ts, group }) = self.buffer.remove(&seq) else { return };
        self.bytes -= ev.json.len();
        if let Some(seqs) = self.groups.get_mut(&group) {
            seqs.retain(|s| *s != seq);
            if seqs.is_empty() {
                self.groups.remove(&group);
            }
        }
        if let Group { net, tab: Some(tab), message: true } = group {
            let last = self.deleted.entry((net, tab)).or_insert((seq, ts));
            *last = (*last).max((seq, ts));
        }
    }

    /// Deletes a group's oldest events beyond the per-tab limit.
    fn trim_group(&mut self, group: &Group) {
        while let Some(seqs) = self.groups.get(group) {
            if seqs.len() <= self.limits.tab_max_messages as usize {
                break;
            }
            self.delete(seqs[0]);
        }
    }

    /// Deletes everything that has expired or is beyond the limits.
    fn cleanup(&mut self, now: i64) {
        let max_age = i64::from(self.limits.message_max_days) * 24 * HOUR_MS;
        let expired: Vec<u64> = self
            .buffer
            .iter()
            .filter(|(seq, s)| {
                let age = now - s.ts;
                age >= max_age || (age >= SEEN_KEEP_MS && **seq <= self.seen)
            })
            .map(|(seq, _)| *seq)
            .collect();
        for seq in expired {
            self.delete(seq);
        }
        let groups: Vec<Group> = self.groups.keys().cloned().collect();
        for g in &groups {
            self.trim_group(g);
        }
        // Closed tabs have nowhere to say that messages were missed.
        let nets = &self.nets;
        self.deleted.retain(|(net, tab), _| {
            nets.get(net).is_some_and(|n| {
                tab.is_empty() || n.channels.contains_key(tab) || contains_ci(&n.saved, tab) || contains_ci(&n.queries, tab)
            })
        });
    }

    /// Deletes everything buffered for a closed or cleared tab, given its lowercase target.
    fn forget_tab(&mut self, net: i64, tab: &str) {
        for message in [true, false] {
            let group = Group { net, tab: Some(tab.to_string()), message };
            for seq in self.groups.get(&group).cloned().unwrap_or_default() {
                self.delete(seq);
            }
        }
        self.deleted.remove(&(net, tab.to_string()));
    }

    fn remove_network(&mut self, net: i64) {
        self.nets.remove(&net);
        let seqs: Vec<u64> = self.buffer.iter().filter(|(_, s)| s.group.net == net).map(|(seq, _)| *seq).collect();
        for seq in seqs {
            self.delete(seq);
        }
        self.deleted.retain(|(n, _), _| *n != net);
    }

    fn since(&self, seq: u64) -> Vec<Arc<Ev>> {
        self.buffer.range(seq.saturating_add(1)..).map(|(_, s)| s.ev.clone()).collect()
    }

    /// Tabs with deleted messages after `seq`, with the time of the last one.
    fn missed(&self, seq: u64) -> Vec<(i64, &str, i64)> {
        self.deleted
            .iter()
            .filter(|(_, (last, _))| *last > seq)
            .map(|((net, tab), (_, ts))| (*net, tab.as_str(), *ts))
            .collect()
    }

    fn ack(&mut self, seq: u64) {
        self.seen = self.seen.max(seq.min(self.next_seq - 1));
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
        let ev = g.push(net, &kind, now_ms());
        let _ = self.live.send(ev);
    }

    /// Subscribes an app instance, returning the current state and the buffered events after
    /// `since`.  An app that is `new` isn't told about messages from before it that are gone.
    pub fn attach(&self, since: u64, user: &db::User, gap: bool, new: bool) -> Attach {
        let g = self.lock();
        let rx = self.live.subscribe();
        let replay = g.since(since);
        let missed: Vec<_> = if new { Vec::new() } else { g.missed(since) }
            .into_iter()
            .map(|(net, target, ts)| json!({ "net": net, "target": target, "ts": ts }))
            .collect();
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
                    "channels": channels, "queries": n.queries, "opened": n.opened,
                })
            })
            .collect();
        let state = json!({
            "type": "state", "epoch": self.epoch, "seq": last_seq, "gap": gap, "missed": missed,
            "user": user, "networks": networks, "client_version": crate::static_files::client_version(),
        });
        Attach { rx, state: state.to_string(), replay, last_seq }
    }

    /// An app instance has received everything up to `seq`.
    pub fn ack(&self, seq: u64) {
        self.lock().ack(seq);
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

    /// Deletes a tab's messages, here and in all of the user's apps.  Those that aren't connected do
    /// it when they next are, because of the time in [`NetState::opened`].
    async fn clear_tab(&self, net: i64, target: &str) -> Result<(), String> {
        if !target.is_empty() && !self.lock().nets.get(&net).is_some_and(|n| has_tab(n, target)) {
            return Err("No such tab".into());
        }
        self.emit(net, EventKind::Clear { target: target.to_string() });
        let at = self.lock().nets.get(&net).and_then(|n| n.opened.get(&lower(target)).copied());
        let (Some(at), t) = (at, target.to_string()) else { return Ok(()) };
        self.db.call(move |c| db::set_tab_cleared(c, net, &t, at)).await.map_err(|e| {
            crate::log!("saving that a tab was cleared: {e}");
            "Could not save that the tab was cleared, so it might not be cleared on your other devices".into()
        })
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
    limits: RwLock<Limits>,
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
        opened: HashMap::new(),
        task: None,
    }
}

impl Bouncer {
    pub fn new(db: Db, limits: Limits) -> Arc<Bouncer> {
        Arc::new(Bouncer { db, limits: RwLock::new(limits), hubs: tokio::sync::Mutex::new(HashMap::new()) })
    }

    pub fn limits(&self) -> Limits {
        *self.limits.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Saves new limits and applies them right away.
    pub async fn set_limits(&self, limits: Limits) -> crate::Result<()> {
        // Holding this keeps hubs from being created with the old limits, and changes in order.
        let hubs = self.hubs.lock().await;
        self.db.call(move |c| db::save_limits(c, &limits)).await?;
        *self.limits.write().unwrap_or_else(|e| e.into_inner()) = limits;
        for h in hubs.values() {
            let mut g = h.lock();
            g.limits = limits;
            g.cleanup(now_ms());
        }
        Ok(())
    }

    /// Deletes expired messages every [`CLEANUP_INTERVAL`], forever.
    pub async fn run_cleanup(self: Arc<Self>) {
        let mut tick = tokio::time::interval(CLEANUP_INTERVAL);
        loop {
            tick.tick().await;
            for h in self.hubs.lock().await.values() {
                h.lock().cleanup(now_ms());
            }
        }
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
                    let mut opened = HashMap::new();
                    if n.cleared_at > 0 {
                        opened.insert(String::new(), n.cleared_at);
                    }
                    let mut tab = |target: String, at| {
                        opened.insert(lower(&target), at);
                        target
                    };
                    let saved = db::list_channels(c, n.id)?.into_iter().map(|(name, _, at)| tab(name, at)).collect();
                    let queries = db::list_queries(c, n.id)?.into_iter().map(|(nick, at)| tab(nick, at)).collect();
                    out.push((n.id, NetState { opened, ..net_state(&n, saved, queries) }));
                }
                Ok(out)
            })
            .await?;
        let (live, _) = broadcast::channel(1024);
        let hub = Arc::new(UserHub {
            user_id,
            db: self.db.clone(),
            epoch: crate::auth::hex(&crate::auth::random_bytes::<8>()),
            inner: Mutex::new(Inner::new(nets.into_iter().collect(), self.limits())),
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
        hub.lock().remove_network(net);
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
            "clear" | "c" => {
                if !rest.is_empty() {
                    return Err("Use /clear by itself, in the tab to clear".into());
                }
                hub.clear_tab(net, target).await
            }
            "me" => hub.send(net, NetCmd::Privmsg { target: need_target()?, text: rest.to_string(), kind: MsgKind::Action }),
            "msg" | "m" | "notice" => {
                let to = args.next().ok_or("Usage: /msg nick message")?.to_string();
                let body = first_rest(rest);
                if body.is_empty() {
                    return Err("Usage: /msg nick message".into());
                }
                let kind = if cmd.eq_ignore_ascii_case("notice") { MsgKind::Notice } else { MsgKind::Privmsg };
                hub.send(net, NetCmd::Privmsg { target: to, text: body, kind })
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

    #[tokio::test]
    async fn debug_dump_is_only_about_the_user_and_has_no_secrets() {
        let mut c = db::open(std::path::Path::new(":memory:")).unwrap();
        let mut ids = Vec::new();
        for name in ["alice", "mallory"] {
            let uid = db::create_user(&c, name, &format!("{name}-login-hash"), true).unwrap();
            db::create_session(&c, &format!("{name}-token-hash"), uid).unwrap();
            let n: db::NetworkInput = serde_json::from_value(json!({
                "name": format!("{name}-net"), "nick": name, "password": format!("{name}-irc-secret"),
                "sasl_account": format!("{name}-account"), "sasl_password": format!("{name}-sasl-secret"),
                "servers": [{ "host": "irc.example.com", "port": 6697 }],
            }))
            .unwrap();
            let net = db::create_network(&mut c, uid, &n).unwrap();
            db::add_channel(&c, net, &format!("#{name}-chan"), &format!("{name}-key-secret")).unwrap();
            ids.push((uid, net));
        }
        let user = db::get_user(&c, ids[0].0).unwrap().unwrap();
        let b = Bouncer::new(Db::new(c), Limits::default());
        for (i, (uid, net)) in ids.iter().enumerate() {
            let hub = b.hub(*uid).await.unwrap();
            hub.emit(*net, EventKind::QueryOpen { nick: "bob".into() });
            hub.emit(*net, EventKind::Message { target: "bob".into(), from: "bob".into(), text: format!("text-{i}\u{1b}"), kind: MsgKind::Privmsg, own: false });
        }
        let dump = b.debug_dump(&user, "alice-token-hash".into()).await.unwrap();
        for s in ["\"alice\"", "alice-net", "alice-account", "#alice-chan", "irc.example.com", "text-0\\u001b", "<- this one", "key: set (not shown)", "(not received) message"] {
            assert!(dump.contains(s), "{s} should be in: {dump}");
        }
        for s in ["mallory", "text-1", "secret", "hash"] {
            assert!(!dump.contains(s), "{s} should not be in: {dump}");
        }
    }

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
            sasl_account: String::new(),
            sasl_password: String::new(),
            has_sasl_password: false,
            connected: false,
            cleared_at: 0,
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
    fn text_without_a_tab_goes_to_the_network_tab() {
        let target = |n: &mut NetState, mut kind: EventKind| {
            apply(n, &mut kind);
            match kind {
                EventKind::Message { target, .. } | EventKind::Info { target, .. } => target,
                EventKind::Topic { channel, .. } => channel,
                _ => unreachable!(),
            }
        };
        let mut n = net();
        assert_eq!(target(&mut n, msg("bob")), "");
        assert_eq!(target(&mut n, EventKind::Info { text: "x".into(), target: "#a".into() }), "");
        assert_eq!(target(&mut n, EventKind::Topic { channel: "#a".into(), topic: "x".into(), by: String::new() }), "");
        apply(&mut n, &mut EventKind::QueryOpen { nick: "Bob".into() });
        assert_eq!(target(&mut n, msg("bob")), "bob");
        apply(&mut n, &mut EventKind::Join { channel: "#A".into(), nick: "me".into(), own: true });
        assert_eq!(target(&mut n, msg("#a")), "#a");
        // The tab stays after being kicked or disconnected, but not after leaving.
        n.channels.clear();
        assert_eq!(target(&mut n, msg("#a")), "#a");
        apply(&mut n, &mut EventKind::Part { channel: "#a".into(), nick: "me".into(), reason: String::new(), own: true });
        assert_eq!(target(&mut n, msg("#a")), "");
    }

    const DAY: i64 = 24 * HOUR_MS;

    fn inner(limits: Limits) -> Inner {
        let mut n = net();
        n.saved = vec!["#a".into(), "#b".into()];
        Inner::new(BTreeMap::from([(1, n)]), limits)
    }

    fn msg(target: &str) -> EventKind {
        EventKind::Message { target: target.into(), from: "bob".into(), text: "x".into(), kind: MsgKind::Privmsg, own: false }
    }

    fn seqs(i: &Inner) -> Vec<u64> {
        i.since(0).iter().map(|e| e.seq).collect()
    }

    #[test]
    fn expires_seen_and_old_messages() {
        let mut i = inner(Limits::default());
        i.push(1, &msg("#a"), 0);
        i.push(1, &msg("#a"), 0);
        i.push(1, &msg("#a"), DAY);
        i.ack(1);
        i.cleanup(DAY - 1);
        assert_eq!(seqs(&i), [1, 2, 3], "seen messages stay for a day");
        i.cleanup(DAY);
        assert_eq!(seqs(&i), [2, 3], "unseen messages stay longer");
        i.cleanup(30 * DAY - 1);
        assert_eq!(seqs(&i), [2, 3]);
        i.cleanup(30 * DAY);
        assert_eq!(seqs(&i), [3]);
        assert_eq!(i.missed(1), [(1, "#a", 0)]);
        assert!(i.missed(2).is_empty());
        i.cleanup(31 * DAY);
        assert!(i.buffer.is_empty() && i.groups.is_empty() && i.bytes == 0);
    }

    #[test]
    fn limits_each_tab() {
        let mut i = inner(Limits { tab_max_messages: 3, ..Limits::default() });
        i.push(1, &msg("#b"), 0);
        for _ in 0..5 {
            i.push(1, &msg("#A"), 0);
        }
        for _ in 0..5 {
            i.push(1, &EventKind::Join { channel: "#b".into(), nick: "carol".into(), own: false }, 0);
        }
        assert_eq!(seqs(&i), [1, 4, 5, 6, 9, 10, 11], "joins don't push out messages");
        assert_eq!(i.missed(0), [(1, "#a", 0)]);
        assert!(i.missed(3).is_empty(), "this app instance had the deleted messages");
        i.limits.tab_max_messages = 1;
        i.cleanup(0);
        assert_eq!(seqs(&i), [1, 6, 11]);
        i.nets.get_mut(&1).unwrap().saved.clear();
        i.cleanup(0);
        assert!(i.deleted.is_empty(), "closed tabs are forgotten");
    }

    #[test]
    fn closing_a_tab_deletes_its_events() {
        let part = |own| EventKind::Part { channel: "#A".into(), nick: "x".into(), reason: String::new(), own };
        let mut i = inner(Limits { tab_max_messages: 1, ..Limits::default() });
        i.push(1, &msg("#a"), 0);
        i.push(1, &msg("#a"), 0);
        i.push(1, &msg("#b"), 0);
        i.push(1, &msg("Bob"), 0);
        i.push(1, &part(false), 0);
        assert_eq!(seqs(&i), [2, 3, 4, 5]);
        i.push(1, &part(true), 0);
        assert_eq!(seqs(&i), [3, 4]);
        assert!(i.missed(0).is_empty(), "nothing was missed in a closed tab");
        i.push(1, &EventKind::QueryClose { nick: "bob".into() }, 0);
        assert_eq!(seqs(&i), [3]);
        i.push(1, &msg("#a"), 0);
        assert_eq!(seqs(&i), [3, 8], "a tab opened again starts empty");
    }

    #[test]
    fn clearing_a_tab_deletes_its_events() {
        let clear = |t: &str| EventKind::Clear { target: t.into() };
        let nick = |own| EventKind::Nick { old: "x".into(), new: "y".into(), own, channels: vec!["#a".into()] };
        let mut i = inner(Limits { tab_max_messages: 1, ..Limits::default() });
        i.push(1, &msg("#a"), 0);
        i.push(1, &msg("#a"), 0);
        i.push(1, &msg("#b"), 0);
        i.push(1, &msg(""), 0);
        i.push(1, &EventKind::Info { text: "x".into(), target: "#a".into() }, 0);
        i.push(1, &nick(true), 0);
        i.push(1, &nick(false), 0);
        assert_eq!(seqs(&i), [2, 3, 4, 5, 6, 7]);
        i.push(1, &clear("#A"), 0);
        assert_eq!(seqs(&i), [3, 4, 6, 7]);
        assert!(i.missed(0).is_empty(), "nothing was missed in a cleared tab");
        i.push(1, &clear(""), 0);
        assert_eq!(seqs(&i), [3, 7], "what other tabs also show stays");
        i.push(1, &msg("#a"), 0);
        assert_eq!(seqs(&i), [3, 7, 10]);
    }

    #[tokio::test]
    async fn clearing_is_remembered_after_a_restart() {
        let mut c = db::open(std::path::Path::new(":memory:")).unwrap();
        let uid = db::create_user(&c, "alice", "", false).unwrap();
        let n = serde_json::from_value(json!({ "name": "n", "nick": "alice", "servers": [] })).unwrap();
        let net = db::create_network(&mut c, uid, &n).unwrap();
        db::add_channel(&c, net, "#A", "").unwrap();
        db::add_query(&c, net, "Bob").unwrap();
        c.execute_batch("UPDATE channels SET opened_at = 5; UPDATE queries SET opened_at = 5;").unwrap();
        let db = Db::new(c);
        let b = Bouncer::new(db.clone(), Limits::default());
        let hub = b.hub(uid).await.unwrap();
        for bad in [("#none", "/clear"), ("#a", "/clear #b")] {
            assert!(b.input(&hub, net, bad.0, bad.1).await.is_err());
        }
        b.input(&hub, net, "#a", "/clear").await.unwrap();
        b.input(&hub, net, "", "/C").await.unwrap();
        let opened = hub.lock().nets[&net].opened.clone();
        assert!(opened["#a"] > 5 && opened[""] > 5 && opened["bob"] == 5, "{opened:?}");
        let restarted = Bouncer::new(db, Limits::default()).hub(uid).await.unwrap();
        assert_eq!(restarted.lock().nets[&net].opened, opened);
    }

    #[test]
    fn remembers_when_tabs_were_opened() {
        let join = || EventKind::Join { channel: "#A".into(), nick: "me".into(), own: true };
        let mut n = net();
        apply(&mut n, &mut join());
        assert!(n.opened["#a"] > 0);
        n.opened.insert("#a".into(), 5);
        apply(&mut n, &mut join());
        assert_eq!(n.opened["#a"], 5, "rejoining after a disconnection keeps the tab");
        apply(&mut n, &mut EventKind::Part { channel: "#a".into(), nick: "me".into(), reason: String::new(), own: true });
        assert!(n.opened.is_empty());
        apply(&mut n, &mut EventKind::QueryOpen { nick: "Bob".into() });
        assert!(n.opened["bob"] > 0);
        apply(&mut n, &mut EventKind::QueryClose { nick: "bob".into() });
        assert!(n.opened.is_empty());
    }

    #[test]
    fn limits_the_whole_buffer() {
        let mut i = inner(Limits::default());
        for n in 0..BUFFER_MAX_EVENTS + 10 {
            i.push(1, &msg(&format!("nick{n}")), 0);
        }
        assert_eq!(i.buffer.len(), BUFFER_MAX_EVENTS);
        assert_eq!(i.groups.len(), BUFFER_MAX_EVENTS);
        i.remove_network(1);
        assert!(i.buffer.is_empty() && i.groups.is_empty() && i.deleted.is_empty() && i.bytes == 0);
        i.push(1, &msg("#a"), 0);
        assert!(i.buffer.is_empty(), "nothing is kept for a removed network");
    }

    #[test]
    fn state_only_events_are_not_buffered() {
        let mut i = inner(Limits::default());
        i.push(1, &EventKind::Names { channel: "#a".into(), members: vec![] }, 0);
        assert!(i.buffer.is_empty());
        i.ack(99);
        assert_eq!(i.seen, 1, "an app can't acknowledge the future");
    }
}
