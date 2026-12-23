//! The web app's static files, compiled into the binary.

use std::sync::OnceLock;

use crate::http::Response;

struct File {
    paths: &'static [&'static str],
    content_type: &'static str,
    body: &'static [u8],
}

macro_rules! file {
    ($paths:expr, $ct:expr, $name:literal) => {
        File { paths: $paths, content_type: $ct, body: include_bytes!(concat!("../web/", $name)) }
    };
}

const HTML: &str = "text/html; charset=utf-8";
const FILES: &[File] = &[
    file!(&["/", "/index.html"], HTML, "index.html"),
    file!(&["/site.css"], "text/css; charset=utf-8", "site.css"),
    file!(&["/app", "/app/"], HTML, "app.html"),
    file!(&["/app/app.css"], "text/css; charset=utf-8", "app.css"),
    file!(&["/app/app.js"], "text/javascript; charset=utf-8", "app.js"),
    file!(&["/sw.js"], "text/javascript; charset=utf-8", "sw.js"),
    file!(&["/manifest.webmanifest"], "application/manifest+json", "manifest.webmanifest"),
    file!(&["/icons/icon.svg", "/favicon.svg"], "image/svg+xml", "icons/icon.svg"),
    file!(&["/icons/icon-192.png"], "image/png", "icons/icon-192.png"),
    file!(&["/icons/icon-512.png"], "image/png", "icons/icon-512.png"),
    file!(&["/icons/apple-touch-icon.png", "/apple-touch-icon.png"], "image/png", "icons/apple-touch-icon.png"),
];

const CSP: &str = "default-src 'self'; img-src 'self' data:; connect-src 'self' wss:; \
                   object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

fn etags() -> &'static Vec<String> {
    static ETAGS: OnceLock<Vec<String>> = OnceLock::new();
    ETAGS.get_or_init(|| {
        FILES
            .iter()
            .map(|f| {
                let d = ring::digest::digest(&ring::digest::SHA256, f.body);
                format!("\"{}\"", crate::auth::hex(&d.as_ref()[..12]))
            })
            .collect()
    })
}

/// Serves a static file for a GET or HEAD request, if `path` names one.
pub fn serve(path: &str, if_none_match: Option<&str>) -> Option<Response> {
    let i = FILES.iter().position(|f| f.paths.contains(&path))?;
    let f = &FILES[i];
    let etag = &etags()[i];
    let status = if if_none_match.is_some_and(|v| v.split(',').any(|t| t.trim() == etag)) { 304 } else { 200 };
    let mut r = Response::new(status, f.content_type, f.body)
        .header("ETag", etag.clone())
        // Always revalidate (cheap, thanks to the ETag); the service worker covers offline use.
        .header("Cache-Control", "no-cache");
    if f.content_type == HTML {
        r = r.header("Content-Security-Policy", CSP);
    }
    Some(r)
}
