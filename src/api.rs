//! Request routing, the JSON API used by the app, and the bouncer WebSocket session.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{broadcast, mpsc};
use tokio::time::timeout;

use crate::bouncer::{Bouncer, Ev, Limits, UserHub};
use crate::config::{MIN_PASSWORD_LEN, valid_username};
use crate::db::{self, Db, NetworkInput, User};
use crate::http::{Request, Response};
use crate::{auth, log, static_files, ws};

pub struct Ctx {
    pub db: Db,
    pub bouncer: Arc<Bouncer>,
}

pub struct ApiError(u16, String);

impl From<crate::Error> for ApiError {
    fn from(e: crate::Error) -> Self {
        log!("internal error: {e}");
        ApiError(500, "internal error".into())
    }
}

fn err(status: u16, msg: impl Into<String>) -> ApiError {
    ApiError(status, msg.into())
}

type ApiResult = Result<Response, ApiError>;

pub async fn route(ctx: &Arc<Ctx>, req: &Request) -> Response {
    if req.method == "GET" || req.method == "HEAD" {
        if let Some(r) = static_files::serve(&req.path, req.header("if-none-match")) {
            return r;
        }
    }
    if !req.path.starts_with("/api/") {
        return Response::new(404, "text/plain; charset=utf-8", "Not found\n");
    }
    match api(ctx, req).await {
        Ok(r) => r,
        Err(ApiError(status, msg)) => Response::error(status, &msg),
    }
}

fn body<T: DeserializeOwned>(req: &Request) -> Result<T, ApiError> {
    serde_json::from_slice(&req.body).map_err(|e| err(400, format!("bad request body: {e}")))
}

fn ok() -> ApiResult {
    Ok(Response::json(200, &json!({ "ok": true })))
}

fn bearer(req: &Request) -> Option<&str> {
    req.header("authorization")?.strip_prefix("Bearer ").map(str::trim)
}

async fn session_user(db: &Db, token: &str) -> crate::Result<Option<User>> {
    let h = auth::token_hash(token);
    db.call(move |c| db::session_user(c, &h)).await
}

async fn api(ctx: &Arc<Ctx>, req: &Request) -> ApiResult {
    let path = &req.path["/api/".len()..];
    let segs: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    let method = req.method.as_str();
    if (method, segs.as_slice()) == ("POST", &["login"][..]) {
        return login(ctx, req).await;
    }

    let token = bearer(req).ok_or_else(|| err(401, "not logged in"))?;
    let user = session_user(&ctx.db, token).await?.ok_or_else(|| err(401, "not logged in"))?;
    let token_hash = auth::token_hash(token);
    let id = |s: &str| s.parse::<i64>().map_err(|_| err(404, "not found"));

    match (method, segs.as_slice()) {
        ("POST", ["logout"]) => {
            ctx.db.call(move |c| db::delete_session(c, &token_hash)).await?;
            ok()
        }
        ("GET", ["me"]) => Ok(Response::json(200, &user)),
        ("PUT", ["me", "password"]) => change_password(ctx, req, &user, token_hash).await,
        ("GET", ["networks"]) => {
            let uid = user.id;
            Ok(Response::json(200, &ctx.db.call(move |c| db::list_networks(c, uid)).await?))
        }
        ("POST", ["networks"]) => create_network(ctx, req, &user).await,
        ("GET", ["networks", n]) => Ok(Response::json(200, &own_network(ctx, &user, id(n)?).await?)),
        ("PUT", ["networks", n]) => update_network(ctx, req, &user, id(n)?).await,
        ("DELETE", ["networks", n]) => {
            let net = own_network(ctx, &user, id(n)?).await?;
            ctx.db.call(move |c| db::delete_network(c, net.id)).await?;
            ctx.bouncer.network_removed(user.id, net.id).await?;
            ok()
        }
        ("POST", ["networks", n, "connect"]) => {
            let net = own_network(ctx, &user, id(n)?).await?;
            ctx.bouncer.connect(user.id, net.id).await?;
            ok()
        }
        ("POST", ["networks", n, "disconnect"]) => {
            let net = own_network(ctx, &user, id(n)?).await?;
            ctx.bouncer.disconnect(user.id, net.id).await?;
            ok()
        }
        (_, ["users", ..]) if !user.is_admin => Err(err(403, "administrators only")),
        ("GET", ["users"]) => Ok(Response::json(200, &ctx.db.call(|c| db::list_users(c)).await?)),
        ("POST", ["users"]) => create_user(ctx, req).await,
        ("PUT", ["users", u]) => update_user(ctx, req, &user, id(u)?).await,
        ("DELETE", ["users", u]) => delete_user(ctx, &user, id(u)?).await,
        (_, ["debug"]) if !user.is_admin => Err(err(403, "administrators only")),
        ("GET", ["debug"]) => {
            let dump = ctx.bouncer.debug_dump(&user, token_hash).await?;
            Ok(Response::new(200, "text/plain; charset=utf-8", dump).header("Cache-Control", "no-store"))
        }
        (_, ["settings"]) if !user.is_admin => Err(err(403, "administrators only")),
        ("GET", ["settings"]) => Ok(Response::json(200, &ctx.bouncer.limits())),
        ("PUT", ["settings"]) => {
            let limits: Limits = body(req)?;
            limits.validate().map_err(|e| err(400, e))?;
            ctx.bouncer.set_limits(limits).await?;
            Ok(Response::json(200, &limits))
        }
        _ => Err(err(404, "not found")),
    }
}

#[derive(Deserialize)]
struct Login {
    username: String,
    password: String,
}

async fn login(ctx: &Arc<Ctx>, req: &Request) -> ApiResult {
    let Login { username, password } = body(req)?;
    let found = ctx.db.call(move |c| db::user_login(c, &username)).await?;
    let user = tokio::task::spawn_blocking(move || match found {
        Some((user, hash)) if auth::verify_password(&password, &hash) => Some(user),
        Some(_) => None,
        None => {
            auth::dummy_verify(&password);
            None
        }
    })
    .await
    .map_err(|e| crate::Error::from(e.to_string()))?;
    let Some(user) = user else {
        // Slow down password guessing a little.
        tokio::time::sleep(Duration::from_millis(500)).await;
        return Err(err(401, "wrong username or password"));
    };
    let token = auth::new_token();
    let (h, uid) = (auth::token_hash(&token), user.id);
    ctx.db.call(move |c| db::create_session(c, &h, uid)).await?;
    Ok(Response::json(200, &json!({ "token": token, "user": user })))
}

#[derive(Deserialize)]
struct PasswordChange {
    old: String,
    new: String,
}

async fn change_password(ctx: &Arc<Ctx>, req: &Request, user: &User, keep: String) -> ApiResult {
    let PasswordChange { old, new } = body(req)?;
    if new.chars().count() < MIN_PASSWORD_LEN {
        return Err(err(400, format!("use at least {MIN_PASSWORD_LEN} characters")));
    }
    let uid = user.id;
    let stored = ctx.db.call(move |c| db::password_hash(c, uid)).await?.unwrap_or_default();
    let hash = tokio::task::spawn_blocking(move || auth::verify_password(&old, &stored).then(|| auth::hash_password(&new)))
        .await
        .map_err(|e| crate::Error::from(e.to_string()))?
        .ok_or_else(|| err(403, "current password is wrong"))?;
    ctx.db
        .call(move |c| {
            db::update_user(c, uid, None, Some(&hash), None)?;
            db::delete_user_sessions(c, uid, &keep)
        })
        .await?;
    ok()
}

async fn own_network(ctx: &Arc<Ctx>, user: &User, id: i64) -> Result<db::Network, ApiError> {
    match ctx.db.call(move |c| db::get_network(c, id)).await? {
        Some(n) if n.user_id == user.id => Ok(n),
        _ => Err(err(404, "no such network")),
    }
}

fn validate_network(n: &mut NetworkInput) -> Result<(), ApiError> {
    n.name = n.name.trim().to_string();
    n.nick = n.nick.trim().to_string();
    n.username = n.username.trim().to_string();
    n.realname = n.realname.trim().to_string();
    let no_space = |s: &str| !s.is_empty() && !s.contains(|c: char| c.is_whitespace() || c.is_control());
    if n.name.is_empty() || n.name.len() > 64 {
        return Err(err(400, "network name must be 1-64 characters"));
    }
    if !no_space(&n.nick) || n.nick.len() > 32 || n.nick.starts_with(['#', '&', ':', '+', '!']) {
        return Err(err(400, "invalid nickname"));
    }
    if !n.username.is_empty() && !no_space(&n.username) {
        return Err(err(400, "invalid username"));
    }
    if n.realname.contains(|c: char| c.is_control()) || n.password.as_deref().is_some_and(|p| p.contains(['\r', '\n'])) {
        return Err(err(400, "invalid characters"));
    }
    if n.servers.is_empty() {
        return Err(err(400, "add at least one server"));
    }
    for s in &mut n.servers {
        s.host = s.host.trim().to_string();
        if !no_space(&s.host) || s.port == 0 {
            return Err(err(400, "each server needs a host name and port"));
        }
    }
    Ok(())
}

/// Checks the SASL settings that the network will have, given what it has now if it exists.
fn validate_sasl(n: &mut NetworkInput, now: Option<&db::Network>) -> Result<(), ApiError> {
    if let Some(a) = &mut n.sasl_account {
        *a = a.trim().to_string();
    }
    let account = n.sasl_account.as_deref().or(now.map(|n| n.sasl_account.as_str())).unwrap_or("");
    if account.is_empty() {
        n.sasl_password = None;
        return Ok(());
    }
    if account.len() > 64 || account.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err(err(400, "invalid SASL account"));
    }
    match &n.sasl_password {
        Some(p) if p.is_empty() || p.len() > 512 || p.contains(|c: char| c.is_control()) => {
            return Err(err(400, "invalid SASL password"));
        }
        None if !now.is_some_and(|n| n.has_sasl_password) => return Err(err(400, "the SASL account needs its password")),
        _ => {}
    }
    if n.servers.iter().any(|s| !s.tls) {
        return Err(err(400, "with a SASL account, every server needs TLS, to protect the password"));
    }
    Ok(())
}

async fn create_network(ctx: &Arc<Ctx>, req: &Request, user: &User) -> ApiResult {
    #[derive(Deserialize)]
    struct Create {
        #[serde(flatten)]
        net: NetworkInput,
        #[serde(default)]
        connect: bool,
    }
    let Create { mut net, connect } = body(req)?;
    validate_network(&mut net)?;
    validate_sasl(&mut net, None)?;
    let uid = user.id;
    let id = ctx.db.call(move |c| db::create_network(c, uid, &net)).await?;
    ctx.bouncer.network_changed(uid, id).await?;
    if connect {
        ctx.bouncer.connect(uid, id).await?;
    }
    Ok(Response::json(201, &own_network(ctx, user, id).await?))
}

async fn update_network(ctx: &Arc<Ctx>, req: &Request, user: &User, id: i64) -> ApiResult {
    let now = own_network(ctx, user, id).await?;
    let mut net: NetworkInput = body(req)?;
    validate_network(&mut net)?;
    validate_sasl(&mut net, Some(&now))?;
    ctx.db.call(move |c| db::update_network(c, id, &net)).await?;
    ctx.bouncer.network_changed(user.id, id).await?;
    Ok(Response::json(200, &own_network(ctx, user, id).await?))
}

#[derive(Deserialize)]
struct UserInput {
    username: Option<String>,
    password: Option<String>,
    is_admin: Option<bool>,
}

fn check_user_input(u: &UserInput) -> Result<(), ApiError> {
    if u.username.as_deref().is_some_and(|n| !valid_username(n)) {
        return Err(err(400, "usernames are 1-32 letters, digits, '.', '_' or '-'"));
    }
    if u.password.as_deref().is_some_and(|p| p.chars().count() < MIN_PASSWORD_LEN) {
        return Err(err(400, format!("passwords need at least {MIN_PASSWORD_LEN} characters")));
    }
    Ok(())
}

async fn hash(password: Option<String>) -> Result<Option<String>, ApiError> {
    match password {
        None => Ok(None),
        Some(p) => Ok(Some(
            tokio::task::spawn_blocking(move || auth::hash_password(&p))
                .await
                .map_err(|e| crate::Error::from(e.to_string()))?,
        )),
    }
}

async fn create_user(ctx: &Arc<Ctx>, req: &Request) -> ApiResult {
    let u: UserInput = body(req)?;
    check_user_input(&u)?;
    let (Some(username), Some(_)) = (u.username.clone(), u.password.as_ref()) else {
        return Err(err(400, "username and password are required"));
    };
    let hash = hash(u.password).await?.unwrap_or_default();
    let admin = u.is_admin.unwrap_or(false);
    let created = ctx
        .db
        .call(move |c| {
            if db::user_login(c, &username)?.is_some() {
                return Ok(None);
            }
            let id = db::create_user(c, &username, &hash, admin)?;
            db::get_user(c, id)
        })
        .await?;
    match created {
        Some(user) => Ok(Response::json(201, &user)),
        None => Err(err(409, "that username is taken")),
    }
}

async fn update_user(ctx: &Arc<Ctx>, req: &Request, me: &User, id: i64) -> ApiResult {
    let u: UserInput = body(req)?;
    check_user_input(&u)?;
    let password_changed = u.password.is_some();
    let hash = hash(u.password).await?;
    let (username, is_admin, my_id) = (u.username, u.is_admin, me.id);
    let result = ctx
        .db
        .call(move |c| {
            let Some(target) = db::get_user(c, id)? else { return Ok(Err(err(404, "no such user"))) };
            if is_admin == Some(false) && target.is_admin && db::admin_count(c)? <= 1 {
                return Ok(Err(err(409, "cannot remove the last administrator")));
            }
            if let Some(n) = &username {
                if db::user_login(c, n)?.is_some_and(|(other, _)| other.id != id) {
                    return Ok(Err(err(409, "that username is taken")));
                }
            }
            db::update_user(c, id, username.as_deref(), hash.as_deref(), is_admin)?;
            if password_changed && id != my_id {
                db::delete_user_sessions(c, id, "")?;
            }
            Ok(Ok(db::get_user(c, id)?))
        })
        .await??;
    Ok(Response::json(200, &result))
}

async fn delete_user(ctx: &Arc<Ctx>, me: &User, id: i64) -> ApiResult {
    if id == me.id {
        return Err(err(409, "you cannot delete your own account"));
    }
    let deleted = ctx
        .db
        .call(move |c| {
            if db::get_user(c, id)?.is_some_and(|u| u.is_admin) && db::admin_count(c)? <= 1 {
                return Ok(false);
            }
            db::delete_user(c, id)
        })
        .await?;
    if !deleted {
        return Err(err(404, "no such user (or it is the last administrator)"));
    }
    ctx.bouncer.user_removed(id).await;
    ok()
}

// ---------------------------------------------------------------------------------------------
// The bouncer WebSocket.
//
// The app sends `{"type":"hello","token":…,"since":<last seq seen>,"epoch":…}` first.  The server
// answers with `{"type":"state",…}` (everything currently known), then every buffered event after
// `since`, then `{"type":"replayed","seq":…}`, then live events.  The app sends
// `{"type":"ack","seq":…}` as it stores events, which lets the server delete them sooner, and
// `{"type":"input","net":…,"target":…,"text":…}` for what the user types.  It sends
// `{"type":"ping"}` to check that the connection still works, which the server answers with
// `{"type":"pong"}`.

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientMsg {
    Hello {
        token: String,
        #[serde(default)]
        since: u64,
        #[serde(default)]
        epoch: String,
    },
    Ack {
        seq: u64,
    },
    Input {
        net: i64,
        #[serde(default)]
        target: String,
        text: String,
    },
    Ping,
}

enum Out {
    Text(Arc<str>),
    Ping,
    Pong(Vec<u8>),
    Close,
}

const WS_PING_INTERVAL: Duration = Duration::from_secs(30);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

pub async fn ws_session<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(ctx: Arc<Ctx>, stream: S) {
    let (rd, mut wr) = tokio::io::split(stream);
    let (out_tx, mut out_rx) = mpsc::channel::<Out>(256);
    let writer = tokio::spawn(async move {
        while let Some(m) = out_rx.recv().await {
            let r = match m {
                Out::Text(t) => ws::write_frame(&mut wr, ws::OP_TEXT, t.as_bytes()).await,
                Out::Ping => ws::write_frame(&mut wr, ws::OP_PING, b"").await,
                Out::Pong(p) => ws::write_frame(&mut wr, ws::OP_PONG, &p).await,
                Out::Close => {
                    let _ = ws::write_frame(&mut wr, ws::OP_CLOSE, &1000u16.to_be_bytes()).await;
                    break;
                }
            };
            if r.is_err() {
                break;
            }
        }
    });
    let (in_tx, mut in_rx) = mpsc::channel::<String>(64);
    let pong_tx = out_tx.clone();
    let reader = tokio::spawn(async move {
        let mut r = ws::Reader::new(rd);
        loop {
            match timeout(WS_IDLE_TIMEOUT, r.read()).await {
                Ok(Ok(ws::Message::Text(t))) => {
                    if in_tx.send(t).await.is_err() {
                        break;
                    }
                }
                Ok(Ok(ws::Message::Ping(p))) => {
                    let _ = pong_tx.send(Out::Pong(p)).await;
                }
                Ok(Ok(ws::Message::Pong | ws::Message::Binary)) => {}
                Ok(Ok(ws::Message::Close)) => {
                    let _ = pong_tx.send(Out::Close).await;
                    break;
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
    });

    session_loop(&ctx, &out_tx, &mut in_rx).await;

    reader.abort();
    let _ = out_tx.send(Out::Close).await;
    drop(out_tx);
    let _ = timeout(Duration::from_secs(5), writer).await;
}

fn text(s: impl Into<Arc<str>>) -> Out {
    Out::Text(s.into())
}

/// Sends the current state and the buffered events after `since`.  Returns the feed of live events
/// and the sequence number it starts after, or `None` if the connection is closed.
async fn sync(
    hub: &UserHub,
    out: &mpsc::Sender<Out>,
    since: u64,
    user: &User,
    gap: bool,
    new: bool,
) -> Option<(broadcast::Receiver<Arc<Ev>>, u64)> {
    let a = hub.attach(since, user, gap, new);
    out.send(text(a.state)).await.ok()?;
    for ev in a.replay {
        out.send(Out::Text(ev.json.clone())).await.ok()?;
    }
    // Not every event is buffered, so say how far this got.
    out.send(text(json!({ "type": "replayed", "seq": a.last_seq }).to_string())).await.ok()?;
    Some((a.rx, a.last_seq))
}

async fn session_loop(ctx: &Arc<Ctx>, out: &mpsc::Sender<Out>, input: &mut mpsc::Receiver<String>) {
    let Ok(Some(first)) = timeout(Duration::from_secs(20), input.recv()).await else { return };
    let Ok(ClientMsg::Hello { token, since, epoch }) = serde_json::from_str(&first) else {
        let _ = out.send(text(r#"{"type":"error","message":"expected hello"}"#)).await;
        return;
    };
    let user = match session_user(&ctx.db, &token).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            let _ = out.send(text(r#"{"type":"auth_failed"}"#)).await;
            return;
        }
        Err(e) => {
            log!("websocket session lookup: {e}");
            return;
        }
    };
    let hub = match ctx.bouncer.hub(user.id).await {
        Ok(h) => h,
        Err(e) => {
            log!("loading user {}: {e}", user.id);
            return;
        }
    };
    // Sequence numbers from an earlier server run mean nothing now: replay everything buffered.
    let same_epoch = epoch == hub.epoch;
    let since = if same_epoch { since } else { 0 };
    let new = epoch.is_empty();
    hub.ack(since);
    let Some((mut rx, mut last)) = sync(&hub, out, since, &user, !same_epoch && !new, new).await else { return };

    let mut ping = tokio::time::interval(WS_PING_INTERVAL);
    ping.tick().await;
    loop {
        tokio::select! {
            m = input.recv() => {
                let Some(m) = m else { break };
                match serde_json::from_str::<ClientMsg>(&m) {
                    Ok(ClientMsg::Ack { seq }) => hub.ack(seq),
                    Ok(ClientMsg::Input { net, target, text: t }) => {
                        if let Err(e) = ctx.bouncer.input(&hub, net, &target, &t).await {
                            let msg = json!({ "type": "error", "net": net, "target": target, "message": e });
                            if out.send(text(msg.to_string())).await.is_err() {
                                break;
                            }
                        }
                    }
                    // Browsers hide WebSocket pings from the app, so it has its own.
                    Ok(ClientMsg::Ping) => {
                        if out.send(text(r#"{"type":"pong"}"#)).await.is_err() {
                            break;
                        }
                    }
                    Ok(ClientMsg::Hello { .. }) | Err(_) => {}
                }
            }
            ev = rx.recv() => match ev {
                Ok(ev) => {
                    if ev.seq > last {
                        last = ev.seq;
                        if out.send(Out::Text(ev.json.clone())).await.is_err() {
                            break;
                        }
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    // Fell behind the live feed, and not everything is buffered: start over from the
                    // current state.
                    match sync(&hub, out, last, &user, false, false).await {
                        Some(r) => (rx, last) = r,
                        None => return,
                    }
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
            _ = ping.tick() => {
                if out.send(Out::Ping).await.is_err() {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sasl_settings() {
        let input = |v: serde_json::Value, tls: bool| {
            let mut n = json!({ "name": "n", "nick": "me", "servers": [{ "host": "irc.example.com", "port": 6697, "tls": tls }] });
            n.as_object_mut().unwrap().extend(v.as_object().unwrap().clone());
            serde_json::from_value::<NetworkInput>(n).unwrap()
        };
        let mut c = db::open(std::path::Path::new(":memory:")).unwrap();
        let uid = db::create_user(&c, "alice", "", false).unwrap();
        for bad in [json!({ "sasl_account": "me" }), json!({ "sasl_account": "a b", "sasl_password": "x" }), json!({ "sasl_account": "me", "sasl_password": "a\0b" })] {
            assert!(validate_sasl(&mut input(bad, true), None).is_err());
        }
        let good = json!({ "sasl_account": " me ", "sasl_password": "pw" });
        assert!(validate_sasl(&mut input(good.clone(), false), None).is_err(), "needs TLS");
        let mut n = input(good, true);
        assert!(validate_sasl(&mut n, None).is_ok());
        let id = db::create_network(&mut c, uid, &n).unwrap();
        let mut update = |v, tls| {
            let now = db::get_network(&c, id).unwrap().unwrap();
            let mut n = input(v, tls);
            let ok = validate_sasl(&mut n, Some(&now)).is_ok();
            if ok {
                db::update_network(&mut c, id, &n).unwrap();
            }
            let n = db::get_network(&c, id).unwrap().unwrap();
            assert!(!serde_json::to_string(&n).unwrap().contains(":\"pw"), "the password isn't sent to the app");
            (ok, n.sasl_account, n.sasl_password)
        };
        let is = |ok, a: &str, p: &str| (ok, a.to_string(), p.to_string());
        assert_eq!(update(json!({}), true), is(true, "me", "pw"), "apps from before SASL keep it");
        assert_eq!(update(json!({}), false), is(false, "me", "pw"));
        assert_eq!(update(json!({ "sasl_account": "you" }), true), is(true, "you", "pw"));
        assert_eq!(update(json!({ "sasl_account": "you", "sasl_password": "pw2" }), true), is(true, "you", "pw2"));
        assert_eq!(update(json!({ "sasl_account": "" }), false), is(true, "", ""));
    }
}
