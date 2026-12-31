// NoiseIRC web app.  Plain JavaScript with no build step; kept simple on purpose, since the UI
// will be iterated on heavily.
'use strict';

// The server version in which the app last changed.  Set this to the next release's version when
// changing any of the app's files (everything in web/ except the greeting page).  The server reads
// it from here, and tells apps that are still running another version.
const CLIENT_VERSION = '0.10.0';

const MAX_LINES = 1000;      // per tab, in memory
const SAVED_LINES = 200;     // per tab, kept in localStorage for offline viewing

// ---------------------------------------------------------------------------------------------
// Storage and small helpers

const store = {
  get(k, d) { try { const v = localStorage.getItem('noiseirc.' + k); return v === null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('noiseirc.' + k, JSON.stringify(v)); } catch { /* full or unavailable */ } },
  del(k) { localStorage.removeItem('noiseirc.' + k); },
};

const $ = s => document.querySelector(s);

// h('div', {class: 'x', onclick: f}, 'text', child, ...)
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
  return el;
}

// IRC (RFC 1459) case folding, matching the server.
const lower = s => s.toLowerCase().replace(/[[\]\\~]/g, c => ({ '[': '{', ']': '}', '\\': '|', '~': '^' })[c]);
const isChannel = s => /^[#&+!]/.test(s);
const bare = m => m.replace(/^[~&@%+]+/, '');
const tabKey = (net, target) => target ? `${net}/${lower(target)}` : `${net}`;
const fmtTime = ts => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

// ---------------------------------------------------------------------------------------------
// State

const S = {
  token: store.get('token', null),
  user: store.get('user', null),
  epoch: store.get('epoch', ''),
  seq: store.get('seq', 0),
  stateSeq: 0,                      // the state snapshot includes events up to this one
  liveSeq: 0,                       // the last event applied to the state
  nets: store.get('nets', {}),      // id -> {id, name, status, nick, error, channels: {lc: {...}}, queries: []}
  logs: store.get('logs', {}),      // tab key -> [{t, k, f, x, o, m}]
  unread: {},                       // tab key -> {n, mention}
  active: store.get('active', null),
  ws: null, online: false, retry: 0, retryAt: 0, heardAt: 0, askedAt: 0, ackTimer: null, saveTimer: null,
};

function netFromState(n) {
  const channels = {};
  for (const c of n.channels) channels[lower(c.name)] = c;
  return { id: n.id, name: n.name, status: n.status, nick: n.nick, error: n.error, channels, queries: n.queries, opened: n.opened };
}

/** All tabs, in display order: each network, then its channels, then its private chats. */
function tabs() {
  const out = [];
  for (const net of Object.values(S.nets).sort((a, b) => a.id - b.id)) {
    out.push({ key: tabKey(net.id), net: net.id, target: '', label: net.name, kind: 'net', off: net.status !== 'connected' });
    for (const c of Object.values(net.channels).sort((a, b) => lower(a.name) < lower(b.name) ? -1 : 1)) {
      out.push({ key: tabKey(net.id, c.name), net: net.id, target: c.name, label: c.name, kind: 'chan', off: !c.joined });
    }
    for (const q of net.queries) {
      out.push({ key: tabKey(net.id, q), net: net.id, target: q, label: q, kind: 'query', off: net.status !== 'connected' });
    }
  }
  return out;
}

const activeTab = () => tabs().find(t => t.key === S.active) || tabs()[0] || null;

function saveNow() {
  clearTimeout(S.saveTimer);
  const logs = {};
  for (const [k, v] of Object.entries(S.logs)) logs[k] = v.slice(-SAVED_LINES);
  store.set('logs', logs);
  store.set('nets', S.nets);
  store.set('seq', S.seq);
  store.set('epoch', S.epoch);
  store.set('active', S.active);
}

function saveSoon() {
  clearTimeout(S.saveTimer);
  S.saveTimer = setTimeout(saveNow, 1000);
}

// ---------------------------------------------------------------------------------------------
// Message log

function addLine(key, line, ts) {
  line.t = ts || Date.now();
  const log = S.logs[key] || (S.logs[key] = []);
  log.push(line);
  if (log.length > MAX_LINES) log.splice(0, log.length - MAX_LINES);
  const a = activeTab();
  if (a && a.key === key && !document.hidden) {
    appendLine(line);
  } else if (line.k !== 'event' && line.k !== 'info') {
    const u = S.unread[key] || (S.unread[key] = { n: 0, mention: false });
    u.n++;
    u.mention = u.mention || !!line.m || (!isChannel(key.split('/')[1] || '#') && line.k !== 'error');
    renderTabs();
  }
  saveSoon();
}

/**
 * Logs to the target's tab, or to the network's tab if the target is empty.  If there is no such tab,
 * it was closed after this happened (maybe by another device), so the line doesn't belong anywhere.
 */
function addToTarget(net, target, line, ts) {
  const key = tabKey(net, target);
  if (tabs().some(t => t.key === key)) addLine(key, line, ts);
}

const URL_RE = /\bhttps?:\/\/[^\s<>"']+[^\s<>"'.,;:!?)\]]/g;

function linkify(text) {
  const out = [];
  let last = 0;
  for (const m of text.matchAll(URL_RE)) {
    out.push(text.slice(last, m.index), h('a', { href: m[0], target: '_blank', rel: 'noopener noreferrer' }, m[0]));
    last = m.index + m[0].length;
  }
  out.push(text.slice(last));
  return out;
}

function lineEl(l) {
  const cls = ['line', l.k, l.o ? 'own' : '', l.m ? 'mention' : ''].filter(Boolean).join(' ');
  const time = h('span', { class: 'time' }, fmtTime(l.t));
  if (l.k === 'privmsg') return h('div', { class: cls }, time, h('span', { class: 'from' }, l.f), ' ', linkify(l.x));
  if (l.k === 'action') return h('div', { class: cls }, time, '* ', h('span', { class: 'from' }, l.f), ' ', linkify(l.x));
  if (l.k === 'notice') return h('div', { class: cls }, time, h('span', { class: 'from' }, l.f), ' ', linkify(l.x));
  return h('div', { class: cls }, time, linkify(l.x));
}

function nearBottom() {
  const m = $('#messages');
  return m.scrollHeight - m.scrollTop - m.clientHeight < 80;
}

function appendLine(l) {
  const m = $('#messages');
  const stick = nearBottom();
  m.querySelector('.empty')?.remove();
  m.append(lineEl(l));
  while (m.childElementCount > MAX_LINES) m.firstElementChild.remove();
  if (stick) m.scrollTop = m.scrollHeight;
}

// ---------------------------------------------------------------------------------------------
// Rendering

function renderTabs() {
  const nav = $('#tabs');
  const a = activeTab();
  nav.replaceChildren(...tabs().map(t => {
    const u = S.unread[t.key];
    const isActive = a && a.key === t.key;
    return h('button', {
      class: ['tab', t.kind === 'net' ? 'net' : '', isActive ? 'active' : '', t.off ? 'off' : '', u && u.mention ? 'mention' : ''].filter(Boolean).join(' '),
      role: 'tab', 'aria-selected': isActive ? 'true' : 'false',
      onclick: () => selectTab(t.key),
    }, t.label,
    u && u.n ? h('span', { class: 'badge' }, String(u.n)) : null,
    isActive && t.kind !== 'net' ? h('span', {
      class: 'close', title: t.kind === 'chan' ? 'Leave channel' : 'Close chat',
      onclick: e => { e.stopPropagation(); closeTab(t); },
    }, '×') : null);
  }));
  nav.querySelector('.active')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
}

function renderTopic() {
  const a = activeTab();
  const el = $('#topic');
  const net = a && S.nets[a.net];
  if (!a || !net) { el.hidden = true; return; }
  if (a.kind === 'chan') {
    const c = net.channels[lower(a.target)];
    el.textContent = c && c.joined ? (c.topic || 'No topic') + ` · ${c.members.length} members` : 'Not joined';
    el.hidden = false;
  } else if (a.kind === 'net') {
    el.textContent = net.status === 'connected' ? `Connected as ${net.nick}`
      : net.status === 'connecting' ? 'Connecting…'
      : 'Disconnected' + (net.error ? `: ${net.error}` : '');
    el.hidden = false;
  } else {
    el.hidden = true;
  }
}

function renderMessages() {
  const a = activeTab();
  const m = $('#messages');
  if (!a) {
    m.replaceChildren(h('div', { class: 'empty' },
      S.token ? 'No networks yet. Open the ☰ menu and choose “Add network”.' : ''));
    return;
  }
  const log = S.logs[a.key] || [];
  m.replaceChildren(...(log.length ? log.map(lineEl) : [h('div', { class: 'empty' }, 'No messages yet.')]));
  m.scrollTop = m.scrollHeight;
}

function renderEntry() {
  const a = activeTab();
  const net = a && S.nets[a.net];
  $('#nick-btn').textContent = net ? (net.nick || '—') : '—';
  $('#input').placeholder = !a ? '' : a.kind === 'net' ? 'Command, such as /join #channel' : `Message ${a.label}`;
}

function render() {
  if (S.active === null && tabs().length) S.active = tabs()[0].key;
  renderTabs();
  renderTopic();
  renderMessages();
  renderEntry();
  $('#conn').classList.toggle('on', S.online);
}

function selectTab(key) {
  S.active = key;
  delete S.unread[key];
  saveSoon();
  render();
}

function closeTab(t) {
  send({ type: 'input', net: t.net, target: t.target, text: '/close' });
}

/** Has the server clear the tab.  It then tells all of the user's apps, including this one. */
function clearTab(t) {
  if (!send({ type: 'input', net: t.net, target: t.target, text: '/clear' })) alert('Not connected to the server.');
}

// ---------------------------------------------------------------------------------------------
// Server events

function memberList(net, channel) {
  const c = S.nets[net]?.channels[lower(channel)];
  return c ? c.members : null;
}

/** Deletes what is stored about tabs that are gone, maybe closed on another device. */
function forgetClosedTabs() {
  const open = new Set(tabs().map(t => t.key));
  for (const o of [S.logs, S.unread]) for (const k of Object.keys(o)) if (!open.has(k)) delete o[k];
}

/** Deletes the lines from before each tab was last cleared, or was closed and opened again. */
function forgetEarlierTabs() {
  for (const net of Object.values(S.nets)) {
    for (const [target, at] of Object.entries(net.opened)) {
      const key = tabKey(net.id, target);
      const log = S.logs[key];
      if (!log || !log.some(l => l.t < at)) continue;
      S.logs[key] = log.filter(l => l.t >= at);
      delete S.unread[key];
    }
  }
}

/**
 * The state (topics, members, nicks and so on) may be wrong: reconnects, which gets all of it again,
 * and the events after S.seq.  The delay before reconnecting keeps a repeated problem from
 * overloading anything.
 */
function resync(why) {
  console.warn(`Getting the state again: ${why}`);
  disconnected();
}

/** Applies a bouncer event.  Replayed events (already reflected in the state snapshot) only log. */
function onEvent(ev) {
  const live = ev.seq > S.stateSeq;
  if (live && ev.seq > S.liveSeq + 1) { resync(`event ${ev.seq} came after ${S.liveSeq}`); return; }
  if (ev.seq <= S.seq) return; // already seen
  S.seq = ev.seq;
  if (live) S.liveSeq = ev.seq;
  const net = S.nets[ev.net];
  const me = net ? net.nick : '';
  // A replayed event about several channels can be from before one of their tabs was opened or cleared.
  const inTab = target => live || !(ev.ts < net?.opened[lower(target)]);
  switch (ev.type) {
    case 'message': {
      const mention = !ev.own && me && lower(ev.text).includes(lower(me));
      addToTarget(ev.net, ev.target, { k: ev.kind, f: ev.from, x: ev.text, o: ev.own, m: mention }, ev.ts);
      break;
    }
    case 'join':
      if (live && net) {
        if (ev.own) net.channels[lower(ev.channel)] = { name: ev.channel, topic: '', members: [], joined: true };
        else memberList(ev.net, ev.channel)?.push(ev.nick);
      }
      addToTarget(ev.net, ev.channel, { k: 'event', x: `${ev.nick} joined` }, ev.ts);
      if (live && ev.own && S.pendingJoin === lower(ev.channel)) { S.pendingJoin = null; selectTab(tabKey(ev.net, ev.channel)); }
      break;
    case 'part':
    case 'kick': {
      const who = ev.type === 'kick' ? `${ev.nick} was kicked by ${ev.by}` : `${ev.nick} left`;
      addToTarget(ev.net, ev.channel, { k: 'event', x: who + (ev.reason ? ` (${ev.reason})` : '') }, ev.ts);
      if (live && net) {
        if (ev.own && ev.type === 'part') { delete net.channels[lower(ev.channel)]; forgetClosedTabs(); }
        else if (ev.own) { const c = net.channels[lower(ev.channel)]; if (c) { c.joined = false; c.members = []; } }
        else { const ms = memberList(ev.net, ev.channel); if (ms) net.channels[lower(ev.channel)].members = ms.filter(m => lower(bare(m)) !== lower(ev.nick)); }
      }
      break;
    }
    case 'quit':
      for (const ch of ev.channels) {
        if (inTab(ch)) addToTarget(ev.net, ch, { k: 'event', x: `${ev.nick} quit` + (ev.reason ? ` (${ev.reason})` : '') }, ev.ts);
        if (live) { const c = net?.channels[lower(ch)]; if (c) c.members = c.members.filter(m => lower(bare(m)) !== lower(ev.nick)); }
      }
      break;
    case 'nick': {
      const text = ev.own ? `You are now known as ${ev.new}` : `${ev.old} is now known as ${ev.new}`;
      const targets = ev.own ? [''] : [...ev.channels];
      if (net && net.queries.some(q => lower(q) === lower(ev.old))) targets.push(ev.old);
      for (const t of targets) if (inTab(t)) addToTarget(ev.net, t, { k: 'event', x: text }, ev.ts);
      if (live && net) {
        if (ev.own) net.nick = ev.new;
        for (const ch of ev.channels) {
          const c = net.channels[lower(ch)];
          if (c) c.members = c.members.map(m => lower(bare(m)) === lower(ev.old) ? m.slice(0, m.length - bare(m).length) + ev.new : m);
        }
      }
      break;
    }
    case 'topic':
      if (live) { const c = net?.channels[lower(ev.channel)]; if (c) c.topic = ev.topic; }
      addToTarget(ev.net, ev.channel, { k: 'event', x: ev.by ? `${ev.by} changed the topic to: ${ev.topic}` : `Topic: ${ev.topic}` }, ev.ts);
      break;
    case 'names':
      if (live) { const c = net?.channels[lower(ev.channel)]; if (c) c.members = ev.members; }
      break;
    case 'status':
      if (live && net) {
        net.status = ev.status;
        net.error = ev.error;
        if (ev.nick) net.nick = ev.nick;
        if (ev.status !== 'connected') for (const c of Object.values(net.channels)) { c.joined = false; c.members = []; }
      }
      break;
    case 'info':
      addToTarget(ev.net, ev.target, { k: 'info', x: ev.text }, ev.ts);
      break;
    case 'query_open':
      if (live && net && !net.queries.some(q => lower(q) === lower(ev.nick))) net.queries.push(ev.nick);
      if (live && S.pendingQuery === lower(ev.nick)) { S.pendingQuery = null; selectTab(tabKey(ev.net, ev.nick)); }
      break;
    case 'query_close':
      if (live && net) { net.queries = net.queries.filter(q => lower(q) !== lower(ev.nick)); forgetClosedTabs(); }
      break;
    case 'clear':
      if (live) {
        const key = tabKey(ev.net, ev.target);
        delete S.logs[key];
        delete S.unread[key];
        if (net) net.opened[lower(ev.target)] = ev.ts;
        if (activeTab()?.key === key) renderMessages();
        saveNow();
      }
      break;
    case 'network_updated':
      if (live) {
        if (net) net.name = ev.name;
        else S.nets[ev.net] = { id: ev.net, name: ev.name, status: 'disconnected', nick: '', error: '', channels: {}, queries: [], opened: {} };
      }
      break;
    case 'network_removed':
      if (live) {
        delete S.nets[ev.net];
        forgetClosedTabs();
      }
      break;
  }
  if (live) {
    const closed = !tabs().some(t => t.key === S.active);
    if (closed) S.active = tabs()[0]?.key ?? null;
    renderTabs(); renderTopic(); renderEntry();
    if (closed) renderMessages(); // Else the closed tab's messages would stay on the screen.
    refreshPanel();
  }
  ackSoon();
  saveSoon();
}

function onServerMessage(m) {
  switch (m.type) {
    case 'state':
      S.online = true;
      S.retry = 0;
      if (m.epoch !== S.epoch) { S.epoch = m.epoch; S.seq = 0; }
      S.stateSeq = S.liveSeq = m.seq;
      S.user = m.user;
      store.set('user', m.user);
      S.nets = {};
      for (const n of m.networks) S.nets[n.id] = netFromState(n);
      forgetClosedTabs();
      forgetEarlierTabs();
      saveSoon();
      offerUpdate(m.client_version);
      if (m.gap) for (const id of Object.keys(S.nets)) addLine(tabKey(id), { k: 'info', x: 'Some messages from while you were away may be missing.' });
      for (const t of m.missed) addToTarget(t.net, t.target, { k: 'info', x: '…some messages were missed…' }, t.ts);
      if (!tabs().some(t => t.key === S.active)) S.active = tabs()[0]?.key ?? null;
      render();
      refreshPanel();
      // Events up to m.seq are replayed next and only logged; S.seq catches up as they arrive.
      if (S.seq > m.seq) S.seq = 0;
      break;
    case 'auth_failed':
      logout();
      break;
    case 'replayed':
      // The server doesn't keep every event, so the last one replayed can be from before this.
      if (m.seq > S.seq) { S.seq = m.seq; ackSoon(); saveSoon(); }
      break;
    case 'error': {
      const a = activeTab();
      const key = a && a.net === m.net ? a.key : tabKey(m.net);
      addLine(key, { k: 'error', x: m.message });
      break;
    }
    default:
      if (typeof m.seq === 'number') {
        try { onEvent(m); } catch (err) { console.error(err); resync(`event ${m.seq} failed`); }
      }
  }
}

// ---------------------------------------------------------------------------------------------
// Updating the app

/** Shows or hides the update bar, given the version of the app that the server has. */
function offerUpdate(version) {
  $('#update').hidden = version === CLIENT_VERSION || version === S.updateDismissed;
  $('#update-text').textContent = 'A new version of the app is available.';
  S.updateVersion = version;
}

/** Has the service worker store the server's current app files.  False if that didn't work. */
function fetchNewVersion() {
  const sw = navigator.serviceWorker?.controller;
  if (!sw) return Promise.resolve(true); // Nothing is stored, so reloading gets them.
  return new Promise(resolve => {
    const ch = new MessageChannel();
    ch.port1.onmessage = e => resolve(e.data);
    sw.postMessage('update', [ch.port2]);
    setTimeout(() => resolve(false), 30000);
  });
}

$('#update-btn').addEventListener('click', async () => {
  const btn = $('#update-btn');
  btn.disabled = true;
  $('#update-text').textContent = 'Updating…';
  const ok = await fetchNewVersion();
  btn.disabled = false;
  if (!ok) { $('#update-text').textContent = 'Could not get the new version.'; return; }
  saveNow();
  try { sessionStorage.setItem('noiseirc.draft', $('#input').value); } catch { /* unavailable */ }
  location.reload();
});

$('#update-close').addEventListener('click', () => {
  S.updateDismissed = S.updateVersion; // Until the app is opened again.
  $('#update').hidden = true;
});

/** Brings back what was being typed when the app was updated. */
function restoreDraft() {
  try {
    $('#input').value = sessionStorage.getItem('noiseirc.draft') || '';
    sessionStorage.removeItem('noiseirc.draft');
  } catch { /* unavailable */ }
}

// ---------------------------------------------------------------------------------------------
// Connection to the server (WebSocket)

// A connection can die without the browser noticing: after airplane mode, for example, a WebSocket
// can look open forever.  So checkConnection() runs every second, and asks the server for an answer
// when nothing has arrived for a while.  It uses clock times, because timers stop while a phone
// has the app suspended.

const QUIET_MS = 20000;      // ask for an answer after hearing nothing for this long
const ANSWER_MS = 8000;      // give up on the connection if no answer comes in this time

function connect() {
  if (!S.token || S.ws) return;
  const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/ws`);
  S.ws = ws;
  S.heardAt = Date.now();
  S.askedAt = 0;
  ws.onopen = () => ws.send(JSON.stringify({ type: 'hello', token: S.token, since: S.seq, epoch: S.epoch }));
  ws.onmessage = e => {
    if (S.ws !== ws) return;
    S.heardAt = Date.now();
    S.askedAt = 0;
    try { onServerMessage(JSON.parse(e.data)); } catch (err) { console.error(err); }
  };
  ws.onclose = () => { if (S.ws === ws) disconnected(); };
}

/** Drops the current connection, if any, and schedules the next try. */
function disconnected() {
  const ws = S.ws;
  S.ws = null;
  S.online = false;
  ws?.close();
  $('#conn').classList.remove('on');
  if (S.menuOpen) renderMenu();
  // Someone looking at the app shouldn't have to wait long once the network is back.
  S.retryAt = Date.now() + Math.min(document.hidden ? 30000 : 5000, 1000 * 2 ** S.retry++);
}

/** Asks the server for an answer, to find out whether the connection still works. */
function askServer() {
  if (!S.askedAt && send({ type: 'ping' })) S.askedAt = Date.now();
}

function checkConnection() {
  if (!S.token) return;
  const now = Date.now();
  if (!S.ws) {
    if (now >= S.retryAt) connect();
  } else if (!S.online) {
    // Still connecting.  Allow more time after each failure, in case the network is just slow.
    if (now - S.heardAt > Math.min(30000, 8000 + 2000 * S.retry)) disconnected();
  } else if (S.askedAt) {
    if (now - S.askedAt > ANSWER_MS) { S.retry = 0; disconnected(); connect(); }
  } else if (now - S.heardAt > QUIET_MS) {
    askServer();
  }
}

/** The network or the app may have just come back: connect, or check the connection, right away. */
function reconnectNow() {
  // An attempt from before the network came back may be stuck, so start again.
  if (S.ws && !S.online && Date.now() - S.heardAt > 2000) disconnected();
  S.retry = 0;
  if (S.ws) askServer();
  else connect();
}

function send(msg) {
  if (S.ws && S.ws.readyState === 1 && S.online) { S.ws.send(JSON.stringify(msg)); return true; }
  return false;
}

function ackSoon() {
  if (S.ackTimer) return;
  S.ackTimer = setTimeout(() => { S.ackTimer = null; send({ type: 'ack', seq: S.seq }); }, 500);
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden) return;
  reconnectNow();
  const a = activeTab();
  if (a) delete S.unread[a.key];
  render();
});
setInterval(checkConnection, 1000);
window.addEventListener('offline', () => { if (S.ws) disconnected(); });
window.addEventListener('online', reconnectNow);
window.addEventListener('pageshow', reconnectNow);

// ---------------------------------------------------------------------------------------------
// HTTP API

async function api(method, path, body) {
  const r = await fetch('/api/' + path, {
    method,
    headers: { Authorization: 'Bearer ' + S.token, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const isText = r.headers.get('Content-Type')?.startsWith('text/plain');
  const j = isText ? await r.text() : await r.json().catch(() => ({}));
  if (r.status === 401 && path !== 'login') { logout(); throw new Error('Please log in again.'); }
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}

function logout() {
  if (S.token) fetch('/api/logout', { method: 'POST', headers: { Authorization: 'Bearer ' + S.token } }).catch(() => {});
  for (const k of ['token', 'user', 'logs', 'nets', 'seq', 'epoch', 'active']) store.del(k);
  Object.assign(S, { token: null, user: null, nets: {}, logs: {}, unread: {}, seq: 0, epoch: '', active: null, online: false });
  const ws = S.ws;
  S.ws = null;
  ws?.close();
  render();
  showLogin();
}

// ---------------------------------------------------------------------------------------------
// Panels: login, menu, forms

function openPanel(content, { center = false } = {}) {
  const ov = $('#overlay');
  ov.classList.toggle('center', center);
  S.membersOpen = false;
  $('#panel').replaceChildren(...[content].flat(Infinity).filter(x => x !== null && x !== undefined && x !== false));
  ov.hidden = false;
}

function closePanel() {
  $('#overlay').hidden = true;
  S.menuOpen = false;
  S.membersOpen = false;
}

/** Shows the current state in the open panel, if it is one that shows state. */
function refreshPanel() {
  if (S.menuOpen) {
    renderMenu();
  } else if (S.membersOpen) {
    const top = $('#panel').scrollTop;
    showMembers();
    $('#panel').scrollTop = top;
  }
}

$('#overlay').addEventListener('click', e => { if (e.target.id === 'overlay' && S.token) closePanel(); });
document.addEventListener('keydown', e => { if (e.key === 'Escape' && S.token) closePanel(); });

function formError() { return h('div', { class: 'msg-error', hidden: true }); }
function showError(el, err) { el.textContent = err.message || String(err); el.hidden = false; }

function showLogin() {
  const user = h('input', { class: 'field', autocomplete: 'username', autocapitalize: 'none', required: true });
  const pass = h('input', { class: 'field', type: 'password', autocomplete: 'current-password', required: true });
  const error = formError();
  const form = h('form', {
    onsubmit: async e => {
      e.preventDefault();
      try {
        const r = await fetch('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: user.value.trim(), password: pass.value }) });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(j.error || 'Could not log in');
        S.token = j.token; S.user = j.user;
        store.set('token', j.token); store.set('user', j.user);
        closePanel();
        connect();
        render();
      } catch (err) { showError(error, err.message === 'Failed to fetch' ? new Error('Cannot reach the server.') : err); }
    },
  }, h('h2', {}, 'Log in to NoiseIRC'),
  h('label', {}, 'Username'), user, h('label', {}, 'Password'), pass, error,
  h('button', { class: 'btn primary wide' }, 'Log in'));
  openPanel(form, { center: true });
  user.focus();
}

function renderMenu() {
  const nets = Object.values(S.nets).sort((a, b) => a.id - b.id);
  const tab = activeTab();
  const statusText = n => n.status === 'connected' ? `connected as ${n.nick}` : n.status;
  openPanel([
    h('h2', {}, 'NoiseIRC'),
    h('div', { class: 'row' }, h('div', { class: 'grow' }, S.user ? S.user.username : '', h('small', {}, S.online ? 'Connected to server' : 'Offline — reconnecting…'))),
    tab ? [
      h('h3', {}, `Tab: ${tab.label}`),
      h('button', { class: 'btn wide', title: 'Delete this tab’s messages, on all your devices', onclick: () => { closePanel(); clearTab(tab); } }, 'Clear'),
    ] : null,
    h('h3', {}, 'Networks'),
    nets.map(n => h('div', { class: 'row' },
      h('div', { class: 'grow' }, n.name, h('small', {}, statusText(n))),
      h('button', { class: 'btn', onclick: () => toggleNetwork(n) }, n.status === 'disconnected' ? 'Connect' : 'Disconnect'),
      h('button', { class: 'btn', onclick: () => editNetwork(n.id) }, 'Edit'))),
    h('button', { class: 'btn wide', onclick: () => editNetwork(null) }, '+ Add network'),
    h('h3', {}, 'Theme'),
    h('div', { class: 'choices', role: 'group', 'aria-label': 'Theme' }, Object.entries(theme.CHOICES).map(([k, name]) =>
      h('button', {
        'aria-pressed': String(theme.choice === k),
        onclick: e => {
          theme.set(k);
          for (const b of e.target.parentElement.children) b.setAttribute('aria-pressed', String(b === e.target));
        },
      }, name))),
    h('h3', {}, 'Account'),
    S.user && S.user.is_admin ? h('button', { class: 'btn wide', onclick: showUsers }, 'Users') : null,
    S.user && S.user.is_admin ? h('button', { class: 'btn wide', onclick: showSettings }, 'Server settings') : null,
    S.user && S.user.is_admin ? h('button', { class: 'btn wide', onclick: showDebug }, 'Debug information') : null,
    h('button', { class: 'btn wide', onclick: changePassword }, 'Change password'),
    h('button', { class: 'btn wide danger', onclick: () => { closePanel(); logout(); } }, 'Log out'),
  ]);
  S.menuOpen = true;
}

async function toggleNetwork(n) {
  try { await api('POST', `networks/${n.id}/${n.status === 'disconnected' ? 'connect' : 'disconnect'}`); }
  catch (err) { alert(err.message); }
}

async function editNetwork(id) {
  S.menuOpen = false;
  let net = { name: '', nick: S.user?.username || '', username: '', realname: '', has_password: false, sasl_account: '', has_sasl_password: false, servers: [{ host: '', port: 6697, tls: true }] };
  if (id !== null) {
    try { net = await api('GET', `networks/${id}`); } catch (err) { alert(err.message); return; }
  }
  const f = {
    name: h('input', { class: 'field', value: net.name, required: true, placeholder: 'Libera' }),
    nick: h('input', { class: 'field', value: net.nick, required: true, autocapitalize: 'none' }),
    username: h('input', { class: 'field', value: net.username, autocapitalize: 'none', placeholder: 'same as nick' }),
    realname: h('input', { class: 'field', value: net.realname, placeholder: 'same as nick' }),
    password: h('input', { class: 'field', type: 'password', autocomplete: 'off', placeholder: net.has_password ? '(unchanged)' : '(none)' }),
    saslAccount: h('input', { class: 'field', value: net.sasl_account, autocapitalize: 'none', autocomplete: 'off', placeholder: '(none)' }),
    // Browsers don't fill in a saved password (such as the one for this app) when it is a new one.
    saslPassword: h('input', { class: 'field', type: 'password', autocomplete: 'new-password', placeholder: net.has_sasl_password ? '(unchanged)' : '(none)' }),
    connect: h('input', { type: 'checkbox', checked: true }),
  };
  const servers = h('div');
  const addServer = s => {
    const row = h('div', { class: 'server-row' },
      h('input', { class: 'field host', value: s.host, placeholder: 'irc.libera.chat', autocapitalize: 'none', required: true }),
      h('input', { class: 'field port', value: String(s.port), inputmode: 'numeric', required: true }),
      h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: s.tls }), 'TLS'),
      h('button', { type: 'button', class: 'btn', onclick: () => row.remove(), title: 'Remove server' }, '×'));
    servers.append(row);
  };
  net.servers.forEach(addServer);
  const error = formError();
  const form = h('form', {
    onsubmit: async e => {
      e.preventDefault();
      const body = {
        name: f.name.value, nick: f.nick.value, username: f.username.value, realname: f.realname.value,
        sasl_account: f.saslAccount.value,
        servers: [...servers.children].map(r => {
          const [host, port, tls] = r.querySelectorAll('input');
          return { host: host.value.trim(), port: parseInt(port.value, 10) || 0, tls: tls.checked };
        }),
      };
      if (f.password.value) body.password = f.password.value;
      if (f.saslPassword.value) body.sasl_password = f.saslPassword.value;
      try {
        if (id === null) { body.connect = f.connect.checked; await api('POST', 'networks', body); }
        else await api('PUT', `networks/${id}`, body);
        renderMenu();
      } catch (err) { showError(error, err); }
    },
  },
  h('h2', {}, id === null ? 'Add network' : 'Edit network'),
  h('label', {}, 'Network name'), f.name,
  h('label', {}, 'Nickname'), f.nick,
  h('label', {}, 'Username'), f.username,
  h('label', {}, 'Real name'), f.realname,
  h('label', {}, 'Server password'), f.password,
  h('label', {}, 'Servers (tried in order)'), servers,
  h('button', { type: 'button', class: 'btn', onclick: () => addServer({ host: '', port: 6697, tls: true }) }, '+ Server'),
  h('h3', {}, 'SASL login'),
  h('small', {}, 'If you have an account on this network, such as with NickServ, log in to it when connecting.  Libera.Chat requires this from many cloud servers.'),
  h('label', {}, 'SASL account'), f.saslAccount,
  h('label', {}, 'SASL password'), f.saslPassword,
  id === null ? h('label', { class: 'check' }, f.connect, 'Connect now') : null,
  error,
  h('div', { class: 'actions' },
    h('button', { class: 'btn primary' }, 'Save'),
    h('button', { type: 'button', class: 'btn', onclick: renderMenu }, 'Cancel'),
    id !== null ? h('button', {
      type: 'button', class: 'btn danger',
      onclick: async () => {
        if (!confirm(`Delete network ${net.name}?`)) return;
        try { await api('DELETE', `networks/${id}`); renderMenu(); } catch (err) { showError(error, err); }
      },
    }, 'Delete') : null));
  openPanel(form);
}

function changePassword() {
  S.menuOpen = false;
  const old = h('input', { class: 'field', type: 'password', autocomplete: 'current-password', required: true });
  const nw = h('input', { class: 'field', type: 'password', autocomplete: 'new-password', required: true, minlength: '8' });
  const error = formError();
  openPanel(h('form', {
    onsubmit: async e => {
      e.preventDefault();
      try { await api('PUT', 'me/password', { old: old.value, new: nw.value }); renderMenu(); } catch (err) { showError(error, err); }
    },
  }, h('h2', {}, 'Change password'), h('label', {}, 'Current password'), old, h('label', {}, 'New password'), nw, error,
  h('div', { class: 'actions' }, h('button', { class: 'btn primary' }, 'Change'), h('button', { type: 'button', class: 'btn', onclick: renderMenu }, 'Cancel'))));
}

async function showUsers() {
  S.menuOpen = false;
  let users;
  try { users = await api('GET', 'users'); } catch (err) { alert(err.message); return; }
  const error = formError();
  const name = h('input', { class: 'field', autocapitalize: 'none', required: true });
  const pass = h('input', { class: 'field', type: 'password', autocomplete: 'new-password', required: true, minlength: '8' });
  const admin = h('input', { type: 'checkbox' });
  const act = async (fn) => { try { await fn(); if (S.user.is_admin) showUsers(); else renderMenu(); } catch (err) { showError(error, err); } };
  const setAdmin = async (u, on) => {
    const self = u.id === S.user.id;
    if (!on && !confirm(`Remove administrator privileges from ${self ? 'your own account' : u.username}?\n\n`
      + 'WARNING: If there is no other administrator who can log in, this locks everyone out of administering this server: '
      + 'managing users, and changing server settings.  Only someone with access to the server itself can undo that, '
      + 'with the command: noiseirc --make-admin USERNAME')) return;
    await api('PUT', `users/${u.id}`, { is_admin: on });
    if (self) { S.user.is_admin = on; store.set('user', S.user); }
  };
  openPanel([
    h('h2', {}, 'Users'),
    users.map(u => h('div', { class: 'row user' },
      h('div', { class: 'grow' }, u.username, h('small', {}, u.is_admin ? 'administrator' : 'user')),
      h('button', { class: 'btn', onclick: () => act(() => setAdmin(u, !u.is_admin)) }, u.is_admin ? 'Remove admin' : 'Make admin'),
      h('button', {
        class: 'btn', onclick: () => {
          const p = prompt(`New password for ${u.username}:`);
          if (p) act(() => api('PUT', `users/${u.id}`, { password: p }));
        },
      }, 'Password'),
      u.id !== S.user.id ? h('button', { class: 'btn danger', onclick: () => confirm(`Delete user ${u.username} and their networks?`) && act(() => api('DELETE', `users/${u.id}`)) }, 'Delete') : null)),
    error,
    h('h3', {}, 'Add user'),
    h('form', { onsubmit: e => { e.preventDefault(); act(() => api('POST', 'users', { username: name.value.trim(), password: pass.value, is_admin: admin.checked })); } },
      h('label', {}, 'Username'), name, h('label', {}, 'Password'), pass,
      h('label', { class: 'check' }, admin, 'Administrator'),
      h('button', { class: 'btn primary wide' }, 'Add user')),
    h('button', { class: 'btn wide', onclick: renderMenu }, 'Back'),
  ]);
}

async function showSettings() {
  S.menuOpen = false;
  let cur;
  try { cur = await api('GET', 'settings'); } catch (err) { alert(err.message); return; }
  const number = (value, max) => h('input', { class: 'field', type: 'number', min: '1', max: String(max), required: true, value: String(value) });
  const days = number(cur.message_max_days, 365);
  const count = number(cur.tab_max_messages, 1000);
  const error = formError();
  openPanel(h('form', {
    onsubmit: async e => {
      e.preventDefault();
      try {
        await api('PUT', 'settings', { message_max_days: Number(days.value), tab_max_messages: Number(count.value) });
        renderMenu();
      } catch (err) { showError(error, err); }
    },
  }, h('h2', {}, 'Server settings'),
  h('p', {}, 'The server keeps messages in memory only until your devices have had time to get them: one day, once any device has a message.'),
  h('label', {}, 'Days to keep messages that no device has received'), days,
  h('label', {}, 'Messages to keep for each tab of each user'), count,
  error,
  h('div', { class: 'actions' }, h('button', { class: 'btn primary' }, 'Save'), h('button', { type: 'button', class: 'btn', onclick: renderMenu }, 'Cancel'))));
}

async function showDebug() {
  S.menuOpen = false;
  let text;
  try { text = await api('GET', 'debug'); } catch (err) { alert(err.message); return; }
  const copy = h('button', {
    class: 'btn primary',
    onclick: async () => {
      try { await navigator.clipboard.writeText(text); copy.textContent = 'Copied'; } catch { alert('Could not copy.'); }
    },
  }, 'Copy');
  openPanel([
    h('h2', {}, 'Debug information'),
    h('p', {}, 'Everything the server has about your account, except passwords. It includes private messages, so be careful where you share it.'),
    h('div', { class: 'actions' }, copy,
      h('button', { class: 'btn', onclick: showDebug }, 'Refresh'),
      h('button', { class: 'btn', onclick: renderMenu }, 'Back')),
    h('pre', { class: 'debug' }, text),
  ]);
}

function showMembers() {
  const a = activeTab();
  const c = a && a.kind === 'chan' && S.nets[a.net]?.channels[lower(a.target)];
  if (!c) { if (S.membersOpen) closePanel(); return; }
  const rank = m => '~&@%+'.indexOf(m[0]) + 1 || 9;
  const members = [...c.members].sort((x, y) => rank(x) - rank(y) || (lower(bare(x)) < lower(bare(y)) ? -1 : 1));
  openPanel([
    h('h2', {}, c.name),
    c.topic ? h('p', {}, linkify(c.topic)) : null,
    h('h3', {}, `${members.length} members`),
    h('div', { class: 'members' }, members.map(m => h('div', {}, m))),
    h('button', { class: 'btn wide', onclick: closePanel }, 'Close'),
  ]);
  S.membersOpen = true;
}

// ---------------------------------------------------------------------------------------------
// Input

$('#menu-btn').addEventListener('click', () => { if (S.token) renderMenu(); else showLogin(); });
$('#topic').addEventListener('click', showMembers);

$('#nick-btn').addEventListener('click', () => {
  const a = activeTab();
  const net = a && S.nets[a.net];
  if (!net) return;
  const n = prompt('New nickname:', net.nick);
  if (n && n.trim() && !send({ type: 'input', net: net.id, target: '', text: `/nick ${n.trim()}` })) alert('Not connected to the server.');
});

$('#entry').addEventListener('submit', e => {
  e.preventDefault();
  const input = $('#input');
  const text = input.value;
  const a = activeTab();
  if (!text.trim() || !a) return;
  const m = /^\/(j|join|q|query|msg)\s+(\S+)/i.exec(text);
  if (m) {
    // Switch to the new tab once the server confirms it.
    if (/^(j|join)$/i.test(m[1])) S.pendingJoin = lower(isChannel(m[2]) ? m[2] : '#' + m[2]);
    else if (!isChannel(m[2])) S.pendingQuery = lower(m[2]);
  }
  if (send({ type: 'input', net: a.net, target: a.target, text })) input.value = '';
  else addLine(a.key, { k: 'error', x: 'Not connected to the server; your message was not sent.' });
});

// ---------------------------------------------------------------------------------------------
// Start

if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js', { scope: '/app' }).catch(() => {});
restoreDraft();
render();
if (S.token) connect(); else showLogin();
