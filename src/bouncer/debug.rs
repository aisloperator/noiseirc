//! A human-readable dump of everything the server has about one user, for administrators to look
//! into problems with syncing and message retention.  Passwords, channel keys and session tokens
//! are left out; it only says whether they are set.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Arc;

use serde_json::Value;

use super::{BUFFER_MAX_BYTES, BUFFER_MAX_EVENTS, Bouncer, Ev, HOUR_MS, SEEN_KEEP_MS, UserHub};
use crate::db::{self, User};
use crate::now_ms;

/// Adds a line to a `String`, which can't fail.
macro_rules! line {
    ($out:expr, $($arg:tt)*) => {{ let _ = writeln!($out, $($arg)*); }};
}

fn time(ms: i64) -> String {
    format!("{}.{:03}Z", crate::rfc3339(ms).trim_end_matches('Z'), ms.rem_euclid(1000))
}

fn opened(ms: i64) -> String {
    if ms == 0 { "before this was recorded".into() } else { time(ms) }
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn secret(set: bool) -> &'static str {
    if set { "set (not shown)" } else { "none" }
}

/// An event's type and fields.  Strings are quoted, with special characters escaped.
fn describe(ev: &Ev) -> String {
    let Ok(Value::Object(mut fields)) = serde_json::from_str(&ev.json) else { return ev.json.to_string() };
    for shown_already in ["seq", "ts", "net"] {
        fields.remove(shown_already);
    }
    let mut out = fields.remove("type").and_then(|t| t.as_str().map(String::from)).unwrap_or_default();
    for (name, value) in fields {
        let _ = write!(out, " {name}={value}");
    }
    out
}

impl Bouncer {
    /// Everything about the user.  `token_hash` identifies the session that is asking.
    pub async fn debug_dump(&self, user: &User, token_hash: String) -> crate::Result<String> {
        let hub = self.hub(user.id).await?;
        let uid = user.id;
        let (created, sessions, nets) = self
            .db
            .call(move |c| {
                let mut nets = Vec::new();
                for n in db::list_networks(c, uid)? {
                    let (channels, queries) = (db::list_channels(c, n.id)?, db::list_queries(c, n.id)?);
                    nets.push((n, channels, queries));
                }
                Ok((db::user_created_at(c, uid)?, db::list_sessions(c, uid, &token_hash)?, nets))
            })
            .await?;

        let mut out = String::new();
        let o = &mut out;
        line!(o, "NoiseIRC {} debug information", env!("CARGO_PKG_VERSION"));
        line!(o, "Server time: {} (all times are UTC)", time(now_ms()));
        line!(o, "\n=== DATABASE ===\n");
        line!(o, "User {}: {:?}, administrator: {}, created {}", user.id, user.username, yes(user.is_admin), time(created));
        line!(o, "\nSessions: {}", sessions.len());
        for s in &sessions {
            line!(
                o,
                "  logged in {}, last used {} (within an hour){}",
                time(s.created_at),
                time(s.last_used_at),
                if s.current { " <- this one" } else { "" }
            );
        }
        for (n, channels, queries) in &nets {
            line!(o, "\nNetwork {}: {:?}", n.id, n.name);
            line!(o, "  nick {:?}, username {:?}, real name {:?}", n.nick, n.username, n.realname);
            line!(o, "  password: {}", secret(n.has_password));
            line!(o, "  SASL account: {:?}, password: {}", n.sasl_account, secret(n.has_sasl_password));
            line!(o, "  stay connected: {}", yes(n.connected));
            line!(o, "  network's tab cleared: {}", if n.cleared_at == 0 { "never".into() } else { time(n.cleared_at) });
            for s in &n.servers {
                line!(o, "  server {}: {} port {}, TLS: {}", s.id, s.host, s.port, yes(s.tls));
            }
            line!(o, "  channels: {}", channels.len());
            for (name, key, at) in channels {
                line!(o, "    {name:?}, tab opened or cleared {}, key: {}", opened(*at), secret(!key.is_empty()));
            }
            line!(o, "  private chats: {}", queries.len());
            for (nick, at) in queries {
                line!(o, "    {nick:?}, tab opened or cleared {}", opened(*at));
            }
        }
        hub.debug_dump(o);
        Ok(out)
    }
}

impl UserHub {
    /// What is in RAM.
    fn debug_dump(&self, o: &mut String) {
        let g = self.lock();
        line!(o, "\n=== LIVE STATE (in RAM) ===\n");
        line!(o, "Connected apps: {}", self.live.receiver_count());
        line!(o, "Epoch: {} (changes when the server restarts)", self.epoch);
        line!(o, "Last event number: {}", g.next_seq - 1);
        line!(o, "Highest event number that any app received: {}", g.seen);
        for (id, n) in &g.nets {
            line!(o, "\nNetwork {id}: {:?}", n.name);
            line!(o, "  status: {:?}, connection task: {}", n.status, if n.task.is_some() { "running" } else { "none" });
            line!(o, "  nick: {:?}, last error: {:?}", n.nick, n.error);
            line!(o, "  channels to be in: {:?}", n.saved);
            line!(o, "  channels joined: {}", n.channels.len());
            for c in n.channels.values() {
                line!(o, "    {:?}, topic {:?}", c.name, c.topic);
                line!(o, "      {} members: {}", c.members.len(), c.members.join(" "));
            }
            line!(o, "  private chats: {:?}", n.queries);
            line!(o, "  tabs opened or last cleared:");
            for (tab, at) in n.opened.iter().collect::<BTreeMap<_, _>>() {
                line!(o, "    {tab:?}: {}", opened(*at));
            }
        }

        line!(o, "\n=== BUFFERED EVENTS (in RAM) ===\n");
        line!(o, "Total: {} of at most {BUFFER_MAX_EVENTS} events, {} of at most {BUFFER_MAX_BYTES} bytes", g.buffer.len(), g.bytes);
        line!(
            o,
            "Limits: {} messages and {} other events for each tab; kept {} days, or {} hours once received by any app",
            g.limits.tab_max_messages,
            g.limits.tab_max_messages,
            g.limits.message_max_days,
            SEEN_KEEP_MS / HOUR_MS
        );
        line!(o, "Tabs with deleted messages: {}", g.deleted.len());
        for ((net, tab), (seq, ts)) in g.deleted.iter().collect::<BTreeMap<_, _>>() {
            line!(o, "  network {net}, tab {tab:?}: the last one was #{seq}, from {}", time(*ts));
        }
        let mut groups: BTreeMap<(i64, Option<String>, bool), Vec<(u64, i64, Arc<Ev>)>> = BTreeMap::new();
        for (seq, s) in &g.buffer {
            let key = (s.group.net, s.group.tab.clone(), !s.group.message);
            groups.entry(key).or_default().push((*seq, s.ts, s.ev.clone()));
        }
        let seen = g.seen;
        drop(g); // The rest can take a while.

        for ((net, tab, other), events) in groups {
            let tab = match tab.as_deref() {
                None => "about several tabs".into(),
                Some("") => "the network's tab".into(),
                Some(tab) => format!("tab {tab:?}"),
            };
            line!(o, "\nNetwork {net}, {tab}, {}: {}", if other { "other events" } else { "messages" }, events.len());
            for (seq, ts, ev) in events {
                let received = if seq <= seen { "received" } else { "not received" };
                line!(o, "  #{seq} {} ({received}) {}", time(ts), describe(&ev));
            }
        }
    }
}
