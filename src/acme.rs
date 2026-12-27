//! Getting and renewing the HTTPS certificate from Let's Encrypt, with the ACME protocol
//! (RFC 8555).
//!
//! Control of each name is proven with the TLS-ALPN-01 challenge (RFC 8737, and RFC 8738 for IP
//! addresses), which is answered on the HTTPS port itself, so nothing listens on port 80.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, EcdsaSigningAlgorithm, KeyPair,
};
use rusqlite::Connection;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep, timeout};

use crate::db::{self, Certificate, Db};
use crate::http::{self, ClientResponse};
use crate::tls::{self, CertResolver};
use crate::{der, log, now_ms, rfc3339, ws};

pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// How long to wait for the CA to validate a name, or to issue the certificate.
const POLL_TIMEOUT: Duration = Duration::from_secs(180);
const HOUR: Duration = Duration::from_secs(3600);

// ---------------------------------------------------------------------------------------------
// Names

/// Checks and normalizes the server's public name: a domain name or an IP address.
pub fn parse_name(input: &str) -> Result<String, String> {
    let s = input.trim();
    let bare = s.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(s);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        let private = match ip {
            IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
        };
        if private || ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return Err(format!("{ip} is not a public IP address"));
        }
        return Ok(ip.to_string());
    }
    let name = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let numeric_tld = name.rsplit('.').next().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    if name.len() > 253 || !name.contains('.') || numeric_tld || !name.split('.').all(label_ok) {
        return Err(format!(
            "{s:?} is not a full domain name (such as chat.example.com) or an IP address"
        ));
    }
    Ok(name)
}

/// Parses a list of names separated by commas or spaces, sorted and without duplicates.
pub fn parse_names(input: &str) -> Result<Vec<String>, String> {
    let mut names = input
        .split([',', ' ', '\t'])
        .filter(|s| !s.is_empty())
        .map(parse_name)
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    names.dedup();
    Ok(names)
}

fn is_ip(name: &str) -> bool {
    name.parse::<IpAddr>().is_ok()
}

/// The TLS server name the CA sends when validating `name`: for an IP address, its reverse DNS
/// name.
fn challenge_sni(name: &str) -> String {
    match name.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        Ok(IpAddr::V6(ip)) => {
            let nibbles: String =
                ip.octets().iter().rev().map(|b| format!("{:x}.{:x}.", b & 15, b >> 4)).collect();
            format!("{nibbles}ip6.arpa")
        }
        Err(_) => name.to_string(),
    }
}

// ---------------------------------------------------------------------------------------------
// Protocol client

/// An error response from the ACME server.
#[derive(Debug)]
struct Problem {
    status: u16,
    kind: String,
    detail: String,
    retry_after: Option<Duration>,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "HTTP {} {}: {}", self.status, self.kind, self.detail)
    }
}

impl std::error::Error for Problem {}

/// Describes an ACME problem document, including per-name subproblems, as `(type, detail)`.
fn describe_problem(v: &Value) -> (String, String) {
    let text = |v: &Value, k: &str| v[k].as_str().unwrap_or("").to_string();
    let mut detail = text(v, "detail");
    for sub in v["subproblems"].as_array().into_iter().flatten() {
        detail.push_str(&format!("; {}: {}", text(&sub["identifier"], "value"), text(sub, "detail")));
    }
    // The text is from the network, and goes to the log.
    let clean = |s: String| s.chars().filter(|c| !c.is_control()).take(1000).collect::<String>();
    (clean(text(v, "type").replace("urn:ietf:params:acme:error:", "")), clean(detail))
}

fn b64url(data: &[u8]) -> String {
    ws::base64(data).trim_end_matches('=').replace('+', "-").replace('/', "_")
}

fn generate_key() -> crate::Result<Vec<u8>> {
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .map_err(|_| "generating a key failed")?;
    Ok(doc.as_ref().to_vec())
}

fn load_key(alg: &'static EcdsaSigningAlgorithm, pkcs8: &[u8]) -> crate::Result<EcdsaKeyPair> {
    EcdsaKeyPair::from_pkcs8(alg, pkcs8, &SystemRandom::new()).map_err(|e| format!("loading key: {e}").into())
}

/// Splits an `https://` URL into host, port, and path with query.
fn split_url(url: &str) -> Option<(&str, u16, &str)> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.ends_with(']') => (h, p.parse().ok()?),
        _ => (authority, 443),
    };
    let ok = !host.is_empty() && url.bytes().all(|b| b.is_ascii_graphic());
    ok.then_some((host, port, if path.is_empty() { "/" } else { path }))
}

async fn connect(host: &str, port: u16) -> crate::Result<TcpStream> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let mut last: crate::Error = "no addresses found".into();
    for addr in tokio::net::lookup_host((bare, port)).await? {
        match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = e.into(),
            Err(_) => last = "connection timed out".into(),
        }
    }
    Err(last)
}

struct Client {
    tls: Arc<rustls::ClientConfig>,
    directory: Value,
    key: EcdsaKeyPair,
    /// The account URL, once registered.
    account: Option<String>,
    nonce: Option<String>,
}

impl Client {
    async fn new(tls: Arc<rustls::ClientConfig>, directory_url: &str, account_key: &[u8]) -> crate::Result<Client> {
        let mut c = Client {
            tls,
            directory: Value::Null,
            key: load_key(&ECDSA_P256_SHA256_FIXED_SIGNING, account_key)?,
            account: None,
            nonce: None,
        };
        let resp = c.request("GET", directory_url, None).await?;
        if resp.status != 200 {
            return Err(format!("{directory_url}: HTTP {}", resp.status).into());
        }
        c.directory = serde_json::from_slice(&resp.body)?;
        Ok(c)
    }

    /// One HTTPS request, on its own connection.
    async fn request(&self, method: &str, url: &str, body: Option<&str>) -> crate::Result<ClientResponse> {
        let exchange = async {
            let (host, port, path) = split_url(url).ok_or("not a valid https URL")?;
            let name = ServerName::try_from(host.trim_matches(['[', ']']).to_string())?;
            let tcp = connect(host, port).await?;
            let stream = tokio_rustls::TlsConnector::from(self.tls.clone()).connect(name, tcp).await?;
            let mut conn = BufReader::new(stream);
            let authority = if port == 443 { host.to_string() } else { format!("{host}:{port}") };
            let mut req = format!(
                "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: noiseirc/{}\r\nConnection: close\r\n",
                env!("CARGO_PKG_VERSION")
            );
            if let Some(b) = body {
                req.push_str(&format!("Content-Type: application/jose+json\r\nContent-Length: {}\r\n", b.len()));
            }
            req.push_str("\r\n");
            req.push_str(body.unwrap_or(""));
            conn.write_all(req.as_bytes()).await?;
            conn.flush().await?;
            http::read_response(&mut conn, method == "HEAD")
                .await
                .map_err(|e| crate::Error::from(format!("bad HTTP response: {e:?}")))
        };
        match timeout(REQUEST_TIMEOUT, exchange).await {
            Ok(r) => r.map_err(|e| format!("{url}: {e}").into()),
            Err(_) => Err(format!("{url}: timed out").into()),
        }
    }

    fn endpoint(&self, name: &str) -> crate::Result<String> {
        Ok(self.directory[name].as_str().ok_or_else(|| format!("ACME directory has no {name}"))?.to_string())
    }

    /// The account public key as a JWK, with members in the order its thumbprint needs.
    fn jwk(&self) -> String {
        let point = self.key.public_key().as_ref(); // 0x04, then x and y.
        format!(r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#, b64url(&point[1..33]), b64url(&point[33..65]))
    }

    fn sign(&self, url: &str, nonce: &str, payload: &str) -> crate::Result<String> {
        let mut protected = json!({ "alg": "ES256", "nonce": nonce, "url": url });
        match &self.account {
            Some(kid) => protected["kid"] = json!(kid),
            None => protected["jwk"] = serde_json::from_str(&self.jwk())?,
        }
        let (protected, payload) = (b64url(protected.to_string().as_bytes()), b64url(payload.as_bytes()));
        let sig = self
            .key
            .sign(&SystemRandom::new(), format!("{protected}.{payload}").as_bytes())
            .map_err(|_| "signing failed")?;
        Ok(json!({ "protected": protected, "payload": payload, "signature": b64url(sig.as_ref()) }).to_string())
    }

    /// A signed request.  No payload means "POST-as-GET", for reading a resource.
    async fn post(&mut self, url: &str, payload: Option<Value>) -> crate::Result<ClientResponse> {
        let payload = payload.map(|p| p.to_string()).unwrap_or_default();
        let mut attempt = 0;
        loop {
            attempt += 1;
            let nonce = match self.nonce.take() {
                Some(n) => n,
                None => {
                    let resp = self.request("HEAD", &self.endpoint("newNonce")?, None).await?;
                    resp.header("replay-nonce").ok_or("ACME server gave no nonce")?.to_string()
                }
            };
            let body = self.sign(url, &nonce, &payload)?;
            let resp = self.request("POST", url, Some(&body)).await?;
            self.nonce = resp.header("replay-nonce").map(str::to_string);
            if resp.status < 400 {
                return Ok(resp);
            }
            let v: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
            let (kind, detail) = describe_problem(&v);
            if kind == "badNonce" && attempt < 4 {
                continue;
            }
            return Err(Problem { status: resp.status, kind, detail, retry_after: resp.retry_after() }.into());
        }
    }

    /// Registers the account key, or finds its existing account.
    async fn register(&mut self) -> crate::Result<()> {
        let url = self.endpoint("newAccount")?;
        let resp = self.post(&url, Some(json!({ "termsOfServiceAgreed": true }))).await?;
        self.account = Some(resp.header("location").ok_or("ACME server gave no account URL")?.to_string());
        Ok(())
    }

    /// Reads `url` until its status is no longer one of `waiting`.
    async fn poll(&mut self, url: &str, waiting: &[&str]) -> crate::Result<Value> {
        let deadline = Instant::now() + POLL_TIMEOUT;
        loop {
            let resp = self.post(url, None).await?;
            let v: Value = serde_json::from_slice(&resp.body)?;
            if !waiting.contains(&v["status"].as_str().unwrap_or("")) {
                return Ok(v);
            }
            let delay = resp.retry_after().unwrap_or(Duration::from_secs(2));
            let delay = delay.clamp(Duration::from_secs(1), Duration::from_secs(30));
            if Instant::now() + delay > deadline {
                return Err("timed out waiting for the ACME server".into());
            }
            sleep(delay).await;
        }
    }

    /// Proves control of one name, if the CA doesn't already accept that we have it.
    async fn authorize(&mut self, url: &str, resolver: &CertResolver) -> crate::Result<()> {
        let resp = self.post(url, None).await?;
        let authz: Value = serde_json::from_slice(&resp.body)?;
        let name = authz["identifier"]["value"].as_str().ok_or("authorization has no name")?.to_string();
        if authz["status"] == "valid" {
            return Ok(());
        }
        let challenge = authz["challenges"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|c| c["type"] == "tls-alpn-01")
            .ok_or_else(|| format!("the ACME server offers no tls-alpn-01 challenge for {name}"))?;
        let token = challenge["token"].as_str().ok_or("challenge has no token")?;
        let challenge_url = challenge["url"].as_str().ok_or("challenge has no URL")?;

        let thumbprint = b64url(digest(&SHA256, self.jwk().as_bytes()).as_ref());
        let authorization = digest(&SHA256, format!("{token}.{thumbprint}").as_bytes());
        let key = generate_key()?;
        let signer = load_key(&ECDSA_P256_SHA256_ASN1_SIGNING, &key)?;
        let cert = der::challenge_certificate(&name, authorization.as_ref(), &signer, now_ms())?;
        resolver.set_challenge(challenge_sni(&name), tls::challenge_key(cert, key)?);

        self.post(challenge_url, Some(json!({}))).await?;
        let done = self.poll(url, &["pending", "processing"]).await?;
        if done["status"] == "valid" {
            return Ok(());
        }
        let reason = done["challenges"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|c| c["error"].is_object())
            .map(|c| describe_problem(&c["error"]))
            .map_or(format!("status {}", done["status"]), |(kind, detail)| format!("{kind}: {detail}"));
        Err(format!("could not validate {name}: {reason}").into())
    }

    /// Orders a certificate for `names`.
    async fn order(&mut self, names: &[String], resolver: &CertResolver) -> crate::Result<Certificate> {
        let identifiers: Vec<Value> = names
            .iter()
            .map(|n| json!({ "type": if is_ip(n) { "ip" } else { "dns" }, "value": n }))
            .collect();
        let mut request = json!({ "identifiers": identifiers });
        // Let's Encrypt only certifies IP addresses with its six-day profile.
        if names.iter().any(|n| is_ip(n)) && self.directory["meta"]["profiles"]["shortlived"].is_string() {
            request["profile"] = json!("shortlived");
        }
        let resp = self.post(&self.endpoint("newOrder")?, Some(request)).await?;
        let order_url = resp.header("location").ok_or("ACME server gave no order URL")?.to_string();
        let order: Value = serde_json::from_slice(&resp.body)?;

        for url in order["authorizations"].as_array().into_iter().flatten() {
            self.authorize(url.as_str().ok_or("bad authorization URL")?, resolver).await?;
        }
        let ready = self.poll(&order_url, &["pending"]).await?;
        if ready["status"] != "ready" {
            return Err(format!("order is {} instead of ready", ready["status"]).into());
        }

        let key = generate_key()?;
        let csr = der::signing_request(names, &load_key(&ECDSA_P256_SHA256_ASN1_SIGNING, &key)?)?;
        let finalize = ready["finalize"].as_str().ok_or("order has no finalize URL")?;
        self.post(finalize, Some(json!({ "csr": b64url(&csr) }))).await?;
        let done = self.poll(&order_url, &["ready", "processing"]).await?;
        let Some(cert_url) = done["certificate"].as_str().filter(|_| done["status"] == "valid") else {
            let (kind, detail) = describe_problem(&done["error"]);
            return Err(format!("order is {}: {kind} {detail}", done["status"]).into());
        };
        let chain = String::from_utf8(self.post(cert_url, None).await?.body)?;
        let (not_before, not_after) = tls::pem_validity(&chain)?;
        Ok(Certificate { chain, key, not_before, not_after })
    }
}

// ---------------------------------------------------------------------------------------------
// Keeping the certificate current

/// When to renew: with a third of the lifetime left, or half for lifetimes under ten days, as
/// Let's Encrypt recommends.
fn renew_at(c: &Certificate) -> i64 {
    let lifetime = c.not_after - c.not_before;
    let left = if lifetime < 10 * 24 * 3600 * 1000 { lifetime / 2 } else { lifetime / 3 };
    c.not_after - left
}

/// How long to wait after the `n`th failure in a row.
fn retry_delay(n: u32) -> Duration {
    Duration::from_secs(60 * match n {
        0 | 1 => 1,
        2 => 10,
        3 => 100,
        _ => 12 * 60,
    })
}

/// Keeps a certificate for `names` in the database and in the HTTPS server's `resolver`.
pub struct Manager {
    names: Vec<String>,
    directory: String,
    client_tls: Arc<rustls::ClientConfig>,
    pub resolver: Arc<CertResolver>,
    current: Option<Certificate>,
}

impl Manager {
    /// Loads any stored certificate.  `ca` is a PEM file of CA certificates to trust for the ACME
    /// server's own HTTPS, instead of the public ones.
    pub fn new(c: &Connection, names: Vec<String>, directory: String, ca: Option<&Path>) -> crate::Result<Manager> {
        let client_tls = match ca {
            Some(p) => tls::client_config_with_ca(p)?,
            None => tls::client_config(),
        };
        let resolver = Arc::new(CertResolver::default());
        let mut current = db::get_certificate(c, &directory, &names.join(" "))?;
        if let Some(cert) = &current {
            match tls::certified_key(&cert.chain, &cert.key) {
                Ok(k) => resolver.set_certificate(k),
                Err(e) => {
                    log!("ignoring the stored certificate: {e}");
                    current = None;
                }
            }
        }
        Ok(Manager { names, directory, client_tls, resolver, current })
    }

    async fn issue(&self, db: &Db) -> crate::Result<Certificate> {
        let (directory, new_key) = (self.directory.clone(), generate_key()?);
        let account_key = db.call(move |c| db::acme_account_key(c, &directory, &new_key)).await?;
        let mut client = Client::new(self.client_tls.clone(), &self.directory, &account_key).await?;
        client.register().await?;
        let result = client.order(&self.names, &self.resolver).await;
        self.resolver.clear_challenges();
        let cert = result?;
        let key = tls::certified_key(&cert.chain, &cert.key)?;
        let (directory, names, saved) = (self.directory.clone(), self.names.join(" "), cert.clone());
        // Use the certificate even if it can't be saved.
        if let Err(e) = db.call(move |c| db::save_certificate(c, &directory, &names, &saved)).await {
            log!("saving the TLS certificate: {e}");
        }
        self.resolver.set_certificate(key);
        Ok(cert)
    }

    /// Gets and renews the certificate, forever.  The HTTPS server must already be listening.
    pub async fn run(mut self, db: Db) {
        let names = self.names.join(", ");
        match &self.current {
            Some(c) => log!("TLS certificate for {names} is valid until {}", rfc3339(c.not_after)),
            None => log!("no TLS certificate yet: HTTPS will work once one is issued"),
        }
        let mut failures = 0;
        loop {
            if let Some(c) = &self.current {
                let wait = renew_at(c) - now_ms();
                if wait > 0 {
                    // In short steps, so that clock changes and suspends don't matter.
                    sleep(Duration::from_millis(wait as u64).min(HOUR)).await;
                    continue;
                }
            }
            log!("requesting a TLS certificate for {names} from {}", self.directory);
            match self.issue(&db).await {
                Ok(c) => {
                    log!("got a TLS certificate for {names}, valid until {}", rfc3339(c.not_after));
                    self.current = Some(c);
                    failures = 0;
                    // Never loop quickly, even if the clock is wrong and it looks expired already.
                    sleep(HOUR).await;
                }
                Err(e) => {
                    failures += 1;
                    let asked = e.downcast_ref::<Problem>().and_then(|p| p.retry_after).unwrap_or_default();
                    let delay = retry_delay(failures).max(asked.min(24 * HOUR));
                    log!("getting a TLS certificate failed: {e}; trying again in {} minutes", delay.as_secs().div_ceil(60));
                    sleep(delay).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(parse_names(" Chat.Example.com., 8.8.8.8 [2600::0:1],chat.example.com").unwrap(), [
            "2600::1",
            "8.8.8.8",
            "chat.example.com"
        ]);
        assert!(parse_names("").unwrap().is_empty());
        for bad in ["localhost", "https://a.com", "a..com", "*.a.com", "-a.com", "10.0.0.1", "127.0.0.1", "1.2.3", "::1", "a.com/x"] {
            assert!(parse_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sni() {
        assert_eq!(challenge_sni("a.example"), "a.example");
        assert_eq!(challenge_sni("192.0.2.1"), "1.2.0.192.in-addr.arpa");
        assert_eq!(
            challenge_sni("2001:db8::1"),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }

    #[test]
    fn urls() {
        assert_eq!(split_url("https://a.b/c?d"), Some(("a.b", 443, "/c?d")));
        assert_eq!(split_url("https://a.b:14000"), Some(("a.b", 14000, "/")));
        assert_eq!(split_url("https://[::1]:9/x"), Some(("[::1]", 9, "/x")));
        assert_eq!(split_url("http://a.b/"), None);
        assert_eq!(split_url("https://a.b/\r\nX: y"), None);
    }

    #[test]
    fn renewal_time() {
        const DAY: i64 = 24 * 3600 * 1000;
        let cert = |days| Certificate { chain: String::new(), key: Vec::new(), not_before: 0, not_after: days * DAY };
        assert_eq!(renew_at(&cert(90)), 60 * DAY);
        assert_eq!(renew_at(&cert(6)), 3 * DAY);
    }

    /// Checks request signing against Let's Encrypt's staging server, without creating an account:
    /// it only says that there is no such account if it accepted the signature.
    #[tokio::test]
    #[ignore = "needs the Internet"]
    async fn staging_accepts_signature() {
        let url = "https://acme-staging-v02.api.letsencrypt.org/directory";
        let mut c = Client::new(tls::client_config(), url, &generate_key().unwrap()).await.unwrap();
        let new_account = c.endpoint("newAccount").unwrap();
        let e = c.post(&new_account, Some(json!({ "onlyReturnExisting": true }))).await.err().unwrap();
        assert_eq!(e.downcast_ref::<Problem>().unwrap().kind, "accountDoesNotExist", "{e}");
    }
}
