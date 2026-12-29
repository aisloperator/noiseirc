//! The HTTPS listener: accepts TLS connections and serves HTTP requests and WebSockets on them.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::api::{self, Ctx};
use crate::bouncer::Bouncer;
use crate::db::{self, Db};
use crate::http::{self, ReadError, Response};
use crate::{acme, log, tls, ws};

const MAX_CONNECTIONS: usize = 4096;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(75);

async fn bind(listen: &str) -> crate::Result<TcpListener> {
    match TcpListener::bind(listen).await {
        Ok(l) => Ok(l),
        // No IPv6 on this host: fall back to IPv4 on the same port.
        Err(e) if listen.starts_with("[::]:") => {
            let v4 = listen.replacen("[::]", "0.0.0.0", 1);
            TcpListener::bind(&v4).await.map_err(|e2| format!("binding {listen}: {e}; binding {v4}: {e2}").into())
        }
        Err(e) => Err(format!("binding {listen}: {e}").into()),
    }
}

pub async fn serve(
    db: Db,
    tls: Arc<rustls::ServerConfig>,
    listen: String,
    acme: Option<acme::Manager>,
) -> crate::Result<()> {
    let listener = bind(&listen).await?;
    log!("listening on {} (HTTPS)", listener.local_addr()?);

    if let Some(manager) = acme {
        if listener.local_addr()?.port() != 443 {
            log!("warning: Let's Encrypt connects to port 443, so that must be forwarded to this port");
        }
        // Validation connections wait in the listen queue until the accept loop below starts.
        tokio::spawn(manager.run(db.clone()));
    }

    let bouncer = Bouncer::new(db.clone(), db.call(|c| db::load_limits(c)).await?);
    tokio::spawn(bouncer.clone().run_cleanup());
    bouncer.start_saved().await?;
    let ctx = Arc::new(Ctx { db, bouncer: bouncer.clone() });
    let acceptor = tokio_rustls::TlsAcceptor::from(tls);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));

    let shutdown = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut term = signal(SignalKind::terminate()).expect("installing SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
    };
    tokio::pin!(shutdown);

    loop {
        let (tcp, _peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    log!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue; // Too many connections: drop this one.
        };
        let (acceptor, ctx) = (acceptor.clone(), ctx.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tcp.set_nodelay(true);
            if let Ok(Ok(stream)) = timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                if stream.get_ref().1.alpn_protocol() == Some(tls::ACME_ALPN) {
                    return; // The handshake was the whole point.
                }
                handle_connection(ctx, stream).await;
            }
        });
    }

    log!("shutting down: disconnecting from IRC networks");
    bouncer.shutdown().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    Ok(())
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(ctx: Arc<Ctx>, stream: S) {
    let mut conn = BufReader::new(stream);
    loop {
        let req = match timeout(KEEP_ALIVE_TIMEOUT, http::read_request(&mut conn)).await {
            Err(_) | Ok(Ok(None)) | Ok(Err(ReadError::Io)) => return,
            Ok(Err(e)) => {
                let resp = match e {
                    ReadError::TooLarge => Response::error(413, "request too large"),
                    ReadError::Bad(m) => Response::error(400, m),
                    ReadError::Io => unreachable!(),
                };
                let _ = http::write_response(&mut conn, &resp, false, false).await;
                return;
            }
            Ok(Ok(Some(r))) => r,
        };

        if req.path == "/api/ws" {
            if !req.is_websocket_upgrade() || req.method != "GET" {
                let resp = Response::error(426, "WebSocket upgrade required");
                let _ = http::write_response(&mut conn, &resp, false, false).await;
                return;
            }
            let Some(key) = req.header("sec-websocket-key") else {
                let _ = http::write_response(&mut conn, &Response::error(400, "missing key"), false, false).await;
                return;
            };
            // Only the app's own pages may open the socket.
            if let (Some(origin), Some(host)) = (req.header("origin"), req.header("host")) {
                if origin != format!("https://{host}") {
                    let _ = http::write_response(&mut conn, &Response::error(403, "bad origin"), false, false).await;
                    return;
                }
            }
            let resp = Response { status: 101, headers: Vec::new(), body: Vec::new() }
                .header("Upgrade", "websocket")
                .header("Connection", "Upgrade")
                .header("Sec-WebSocket-Accept", ws::accept_key(key));
            if http::write_response(&mut conn, &resp, true, false).await.is_ok() {
                api::ws_session(ctx, conn).await;
            }
            return;
        }

        let keep_alive = req.keep_alive();
        let resp = api::route(&ctx, &req).await;
        if http::write_response(&mut conn, &resp, keep_alive, req.method == "HEAD").await.is_err() || !keep_alive {
            return;
        }
    }
}
