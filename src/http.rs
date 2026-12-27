//! A small HTTP/1.1 implementation: enough for the app's static files and JSON API.

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 256 * 1024;

pub struct Request {
    pub method: String,
    pub path: String,
    http11: bool,
    /// Header names are lowercased.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    fn header_has_token(&self, name: &str, token: &str) -> bool {
        self.headers
            .iter()
            .filter(|(k, _)| k == name)
            .flat_map(|(_, v)| v.split(','))
            .any(|t| t.trim().eq_ignore_ascii_case(token))
    }

    pub fn keep_alive(&self) -> bool {
        if self.header_has_token("connection", "close") {
            false
        } else {
            self.http11 || self.header_has_token("connection", "keep-alive")
        }
    }

    pub fn is_websocket_upgrade(&self) -> bool {
        self.header_has_token("upgrade", "websocket") && self.header_has_token("connection", "upgrade")
    }
}

#[derive(Debug)]
pub enum ReadError {
    Bad(&'static str),
    TooLarge,
    Io,
}

async fn read_line<R: AsyncBufRead + Unpin>(r: &mut R, budget: &mut usize) -> Result<Option<String>, ReadError> {
    let mut line = Vec::new();
    loop {
        let buf = r.fill_buf().await.map_err(|_| ReadError::Io)?;
        if buf.is_empty() {
            return if line.is_empty() { Ok(None) } else { Err(ReadError::Bad("truncated request")) };
        }
        let (take, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        line.extend_from_slice(&buf[..take]);
        r.consume(take);
        if line.len() > *budget {
            return Err(ReadError::TooLarge);
        }
        if done {
            *budget -= line.len();
            while matches!(line.last(), Some(b'\n' | b'\r')) {
                line.pop();
            }
            return String::from_utf8(line).map(Some).map_err(|_| ReadError::Bad("non-UTF-8 header"));
        }
    }
}

/// Reads one request.  `Ok(None)` means the client closed the connection cleanly.
pub async fn read_request<R: AsyncBufRead + Unpin>(r: &mut R) -> Result<Option<Request>, ReadError> {
    let mut budget = MAX_HEAD;
    let first = loop {
        match read_line(r, &mut budget).await? {
            None => return Ok(None),
            Some(l) if l.is_empty() => continue,
            Some(l) => break l,
        }
    };
    let mut parts = first.split(' ');
    let (Some(method), Some(target), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ReadError::Bad("malformed request line"));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(ReadError::Bad("unsupported HTTP version"));
    }
    let path = target.split_once('?').map_or(target, |(p, _)| p).to_string();
    let mut headers = Vec::new();
    loop {
        let Some(line) = read_line(r, &mut budget).await? else {
            return Err(ReadError::Bad("truncated headers"));
        };
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(ReadError::Bad("malformed header"));
        };
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    let mut req = Request { method: method.to_string(), path, http11: version == "HTTP/1.1", headers, body: Vec::new() };
    if req.header("transfer-encoding").is_some() {
        return Err(ReadError::Bad("chunked request bodies are not supported"));
    }
    if let Some(len) = req.header("content-length") {
        let len: usize = len.parse().map_err(|_| ReadError::Bad("bad Content-Length"))?;
        if len > MAX_BODY {
            return Err(ReadError::TooLarge);
        }
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await.map_err(|_| ReadError::Io)?;
        req.body = body;
    }
    Ok(Some(req))
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Response {
        Response { status, headers: vec![("Content-Type", content_type.to_string())], body: body.into() }
    }

    pub fn json(status: u16, v: &impl serde::Serialize) -> Response {
        let body = serde_json::to_vec(v).unwrap_or_else(|_| b"{}".to_vec());
        Response::new(status, "application/json", body).header("Cache-Control", "no-store")
    }

    pub fn error(status: u16, message: &str) -> Response {
        Response::json(status, &serde_json::json!({ "error": message }))
    }

    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Response {
        self.headers.push((name, value.into()));
        self
    }
}

/// A response received from another server.
pub struct ClientResponse {
    pub status: u16,
    /// Header names are lowercased.
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ClientResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// The `Retry-After` header, if it is given in seconds.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        self.header("retry-after")?.parse().ok().map(std::time::Duration::from_secs)
    }
}

/// Reads the response to a request sent with `Connection: close`.
pub async fn read_response<R: AsyncBufRead + Unpin>(r: &mut R, head_only: bool) -> Result<ClientResponse, ReadError> {
    let mut budget = MAX_HEAD;
    let first = read_line(r, &mut budget).await?.ok_or(ReadError::Io)?;
    let status = first
        .strip_prefix("HTTP/1.")
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or(ReadError::Bad("malformed status line"))?;
    let mut headers = Vec::new();
    loop {
        let line = read_line(r, &mut budget).await?.ok_or(ReadError::Bad("truncated headers"))?;
        if line.is_empty() {
            break;
        }
        let (k, v) = line.split_once(':').ok_or(ReadError::Bad("malformed header"))?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    let mut resp = ClientResponse { status, headers, body: Vec::new() };
    if head_only || status == 204 {
        return Ok(resp);
    }
    if resp.header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        loop {
            let mut budget = MAX_HEAD;
            let line = read_line(r, &mut budget).await?.ok_or(ReadError::Bad("truncated body"))?;
            let size = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size, 16).map_err(|_| ReadError::Bad("bad chunk size"))?;
            if size == 0 {
                break; // The connection is not reused, so trailers can be left unread.
            }
            read_body(r, &mut resp.body, size).await?;
            read_line(r, &mut budget).await?;
        }
    } else if let Some(len) = resp.header("content-length") {
        let len = len.parse().map_err(|_| ReadError::Bad("bad Content-Length"))?;
        read_body(r, &mut resp.body, len).await?;
    } else {
        r.take(MAX_BODY as u64 + 1).read_to_end(&mut resp.body).await.map_err(|_| ReadError::Io)?;
        if resp.body.len() > MAX_BODY {
            return Err(ReadError::TooLarge);
        }
    }
    Ok(resp)
}

/// Appends exactly `len` bytes to `body`.
async fn read_body<R: AsyncBufRead + Unpin>(r: &mut R, body: &mut Vec<u8>, len: usize) -> Result<(), ReadError> {
    let start = body.len();
    if len > MAX_BODY - start {
        return Err(ReadError::TooLarge);
    }
    body.resize(start + len, 0);
    r.read_exact(&mut body[start..]).await.map_err(|_| ReadError::Io)?;
    Ok(())
}

fn reason(status: u16) -> &'static str {
    match status {
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Content Too Large",
        426 => "Upgrade Required",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

pub async fn write_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    resp: &Response,
    keep_alive: bool,
    head_only: bool,
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, reason(resp.status));
    for (k, v) in &resp.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if resp.status != 101 {
        head.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
        head.push_str("Strict-Transport-Security: max-age=31536000\r\n");
        head.push_str("X-Content-Type-Options: nosniff\r\n");
        head.push_str("Referrer-Policy: no-referrer\r\n");
        head.push_str(if keep_alive { "Connection: keep-alive\r\n" } else { "Connection: close\r\n" });
    }
    head.push_str("\r\n");
    w.write_all(head.as_bytes()).await?;
    if !head_only && resp.status != 304 {
        w.write_all(&resp.body).await?;
    }
    w.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn responses() {
        let mut r = &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nRetry-After: 7\r\n\r\n3\r\nabc\r\n2;x\r\nde\r\n0\r\n\r\n"[..];
        let resp = read_response(&mut r, false).await.unwrap();
        assert_eq!((resp.status, &resp.body[..]), (200, &b"abcde"[..]));
        assert_eq!(resp.retry_after(), Some(std::time::Duration::from_secs(7)));

        let mut r = &b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nhi"[..];
        assert_eq!(read_response(&mut r, false).await.unwrap().body, b"hi");

        let mut r = &b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999\r\n\r\n"[..];
        assert!(matches!(read_response(&mut r, false).await, Err(ReadError::TooLarge)));
        let mut r = &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\nffffffffffffffff\r\n"[..];
        assert!(matches!(read_response(&mut r, false).await, Err(ReadError::TooLarge)));
    }
}
