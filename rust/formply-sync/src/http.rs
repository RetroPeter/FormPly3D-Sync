//! A small HTTP/1.1 client over rustls for the sync API: one connection per request, request
//! bodies with a known length, responses with Content-Length or chunked transfer encoding.
//! TLS checks the server either against the public CA roots or, for a self-signed server,
//! against a pinned key (SHA-256 of its SubjectPublicKeyInfo, as the server prints it).

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

/// The crypto the TLS connections use. ring builds everywhere without a C toolchain; it has no
/// post-quantum key exchange yet, which is what the deprecation says.
#[allow(deprecated)]
fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Longest status or header line, and most header lines, a response may have.
const MAX_LINE: u64 = 8 * 1024;
const MAX_HEADERS: usize = 100;

/// Reads one line of at most [`MAX_LINE`] bytes.
fn read_line(r: &mut impl BufRead, line: &mut String) -> std::io::Result<usize> {
    let n = r.by_ref().take(MAX_LINE).read_line(line)?;
    if n as u64 == MAX_LINE && !line.ends_with('\n') {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "Zeile zu lang"));
    }
    Ok(n)
}

#[derive(Debug)]
pub enum HttpError {
    Url(String),
    Connect(String),
    Tls(String),
    Protocol(String),
    Io(std::io::Error),
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpError::Url(m) => write!(f, "Ungültige Server-Adresse: {m}"),
            HttpError::Connect(m) => write!(f, "Server nicht erreichbar: {m}"),
            HttpError::Tls(m) => write!(f, "Sichere Verbindung fehlgeschlagen: {m}"),
            HttpError::Protocol(m) => write!(f, "Unerwartete Antwort vom Server: {m}"),
            HttpError::Io(e) => write!(f, "Verbindungsfehler: {e}"),
        }
    }
}

impl std::error::Error for HttpError {}

impl From<std::io::Error> for HttpError {
    fn from(e: std::io::Error) -> Self {
        if let Some(inner) = e.get_ref()
            && let Some(tls) = inner.downcast_ref::<rustls::Error>()
        {
            return HttpError::Tls(tls.to_string());
        }
        HttpError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, HttpError>;

/// The SHA-256 pin of a certificate's public key: `sha256:<hex>`.
pub fn spki_pin(cert_der: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    Some(format!("sha256:{}", hex::encode(Sha256::digest(cert.tbs_certificate.subject_pki.raw))))
}

#[derive(Debug)]
struct Pinned {
    pin: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> std::result::Result<ServerCertVerified, rustls::Error> {
        match spki_pin(end_entity) {
            Some(p) if p == self.pin => Ok(ServerCertVerified::assertion()),
            Some(p) => Err(rustls::Error::General(format!("Server-Schlüssel {p} passt nicht zum hinterlegten {}", self.pin))),
            None => Err(rustls::Error::General("Zertifikat nicht lesbar".into())),
        }
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Only looks at the server's certificate: it remembers its pin and ends the handshake, so
/// nothing is sent to a server that is not trusted yet.
#[derive(Debug)]
struct Probe {
    seen: std::sync::Mutex<Option<String>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for Probe {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let Ok(mut seen) = self.seen.lock() {
            *seen = spki_pin(end_entity);
        }
        Err(rustls::Error::General("nur angesehen".into()))
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("nur angesehen".into()))
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("nur angesehen".into()))
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// How long [`server_pin`] waits for a server that does not answer.
const PROBE_WAIT: Duration = Duration::from_secs(4);

/// The pin (`sha256:…`) of the certificate a server at `url` (https) presents, to show the
/// user before trusting it.
pub fn server_pin(url: &str) -> Result<String> {
    let mut ep = Endpoint::new(url, None)?;
    if !ep.is_https() {
        return Err(HttpError::Url("ein Fingerabdruck braucht eine https://-Adresse".into()));
    }
    let provider = crypto();
    let probe = Arc::new(Probe { seen: std::sync::Mutex::new(None), provider: provider.clone() });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| HttpError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(probe.clone())
        .with_no_client_auth();
    ep.tls = Some(Arc::new(config));
    let mut stream = ep.connect_within(PROBE_WAIT, PROBE_WAIT)?;
    let _ = stream.write_all(b""); // drives the handshake, which the probe ends
    let _ = stream.flush();
    let mut byte = [0u8; 1];
    let _ = stream.read(&mut byte);
    let seen = probe.seen.lock().ok().and_then(|s| s.clone());
    seen.ok_or_else(|| HttpError::Tls("kein Zertifikat erhalten".into()))
}

/// Where and how to reach the server.
#[derive(Clone, Debug)]
pub struct Endpoint {
    tls: Option<Arc<ClientConfig>>,
    host: String,
    port: u16,
    /// Path prefix of the server (usually empty).
    base_path: String,
}

impl Endpoint {
    /// `url` like `https://nas.local:9090` (or `http://…` for LAN mode, see [`is_local`]);
    /// `pin` like `sha256:…`.
    pub fn new(url: &str, pin: Option<&str>) -> Result<Endpoint> {
        let url = url.trim().trim_end_matches('/');
        let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(HttpError::Url("muss mit https:// oder http:// beginnen".into()));
        };
        let (hostport, base_path) = match rest.find('/') {
            Some(i) => (rest.get(..i).unwrap_or_default(), rest.get(i..).unwrap_or_default().to_string()),
            None => (rest, String::new()),
        };
        let (host, port) = split_host_port(hostport, if https { 443 } else { 80 })?;
        if !https && !is_local(&host) {
            return Err(HttpError::Url("http geht nur im eigenen Netz oder im VPN, sonst bitte https://".into()));
        }
        let pin = pin.map(str::trim).filter(|p| !p.is_empty()).map(str::to_lowercase);
        if let Some(p) = &pin
            && (!p.starts_with("sha256:") || p.len() != 7 + 64 || !p[7..].chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Err(HttpError::Url("Fingerabdruck muss so aussehen: sha256:<64 Hex-Zeichen>".into()));
        }
        let tls = if https {
            let provider = crypto();
            let builder = ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| HttpError::Tls(e.to_string()))?;
            let config = match pin {
                Some(pin) => builder.dangerous().with_custom_certificate_verifier(Arc::new(Pinned { pin, provider })).with_no_client_auth(),
                None => {
                    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
                    builder.with_root_certificates(roots).with_no_client_auth()
                }
            };
            Some(Arc::new(config))
        } else {
            if pin.is_some() {
                return Err(HttpError::Url("ein Fingerabdruck braucht eine https://-Adresse".into()));
            }
            None
        };
        Ok(Endpoint { tls, host, port, base_path })
    }

    pub fn is_https(&self) -> bool {
        self.tls.is_some()
    }

    /// `connect` for each address of the host, `answer` for each read and write afterwards.
    fn connect_within(&self, connect: Duration, answer: Duration) -> Result<Box<dyn ReadWrite>> {
        // every address in turn: a name with IPv6 and IPv4 may answer on only one of them
        let mut last = None;
        let mut tcp = None;
        for addr in (self.host.as_str(), self.port).to_socket_addrs().map_err(|e| HttpError::Connect(format!("{}: {e}", self.host)))? {
            match TcpStream::connect_timeout(&addr, connect) {
                Ok(t) => {
                    tcp = Some(t);
                    break;
                }
                Err(e) => last = Some(e),
            }
        }
        let tcp = tcp.ok_or_else(|| HttpError::Connect(format!("{}:{}: {}", self.host, self.port, last.map_or_else(|| "keine Adresse".to_string(), |e| e.to_string()))))?;
        tcp.set_read_timeout(Some(answer))?;
        tcp.set_write_timeout(Some(answer))?;
        tcp.set_nodelay(true)?;
        match &self.tls {
            None => Ok(Box::new(tcp)),
            Some(cfg) => {
                let name = ServerName::try_from(self.host.clone()).map_err(|e| HttpError::Url(e.to_string()))?;
                let conn = ClientConnection::new(cfg.clone(), name).map_err(|e| HttpError::Tls(e.to_string()))?;
                Ok(Box::new(StreamOwned::new(conn, tcp)))
            }
        }
    }

    /// Sends one request. `body` is (reader, exact length, content type); `answer`: see
    /// [`Endpoint::connect_within`].
    pub fn request(&self, method: &str, path: &str, headers: &[(&str, String)], body: Option<(&mut dyn Read, u64, &str)>, answer: Duration) -> Result<Response> {
        let mut stream = self.connect_within(Duration::from_secs(10), answer)?;
        let mut head = format!("{method} {}{path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: FormPly3D\r\n", self.base_path, self.host_header());
        for (k, v) in headers {
            if v.contains(['\r', '\n']) {
                return Err(HttpError::Protocol("ungültiger Header".into()));
            }
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        match &body {
            Some((_, len, ctype)) => head.push_str(&format!("Content-Type: {ctype}\r\nContent-Length: {len}\r\n\r\n")),
            None if method == "POST" || method == "PUT" => head.push_str("Content-Length: 0\r\n\r\n"),
            None => head.push_str("\r\n"),
        }
        stream.write_all(head.as_bytes())?;
        if let Some((reader, len, _)) = body {
            match std::io::copy(&mut reader.take(len), &mut stream) {
                Ok(copied) if copied != len => return Err(HttpError::Protocol("Upload kürzer als angekündigt".into())),
                Ok(_) => {}
                // the server may have answered early (file too large, not allowed …) and
                // closed: its answer says more than "connection aborted"
                Err(e) => return Response::read(stream).map_err(|_| HttpError::from(e)),
            }
        }
        stream.flush()?;
        Response::read(stream)
    }

    fn host_header(&self) -> String {
        let default = if self.is_https() { 443 } else { 80 };
        if self.port == default { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }
}

/// The host is in the own network or a VPN: the only place for http, as account name and
/// password cross the network readable. By the spelling alone, never by asking DNS. The rule
/// and its cases are shared by all apps (`testdata/server-addresses.json`).
pub(crate) fn is_local(host: &str) -> bool {
    let host = host.trim().to_ascii_lowercase();
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(&host).trim_end_matches('.');
    if host.contains(':') {
        // IPv6: ::1, fc00::/7 and fe80::/10. An IPv4 address wrapped in one (::ffff:10.0.0.1) is not local.
        let first = u16::from_str_radix(host.split(':').next().unwrap_or_default(), 16);
        return host == "::1" || first.is_ok_and(|f| f & 0xfe00 == 0xfc00 || f & 0xffc0 == 0xfe80);
    }
    if host.rsplit('.').next().is_some_and(|last| last.starts_with(|c: char| c.is_ascii_digit())) {
        // four decimal parts without leading zeros, as the parser takes them. Anything else
        // ending in a number is an address in disguise (134744072 is 8.8.8.8).
        return host.parse().is_ok_and(local_v4);
    }
    match host.contains('.') {
        // not ".fritz.box": ".box" is a real internet domain
        true => [".local", ".lan", ".home.arpa", ".internal"].iter().any(|s| host.ends_with(s)),
        false => host.starts_with(|c: char| c.is_ascii_alphabetic()),
    }
}

fn local_v4(a: Ipv4Addr) -> bool {
    let [x, y, ..] = a.octets();
    // 100.64.0.0/10: VPNs such as Tailscale
    a.is_private() || a.is_loopback() || a.is_link_local() || (x == 100 && (64..128).contains(&y))
}

fn split_host_port(s: &str, default: u16) -> Result<(String, u16)> {
    if s.is_empty() {
        return Err(HttpError::Url("Hostname fehlt".into()));
    }
    if let Some(rest) = s.strip_prefix('[') {
        // [IPv6]:port
        let end = rest.find(']').ok_or_else(|| HttpError::Url(s.into()))?;
        let host = rest.get(..end).unwrap_or_default().to_string();
        let port = match rest.get(end + 1..).and_then(|p| p.strip_prefix(':')) {
            Some(p) => p.parse().map_err(|_| HttpError::Url(s.into()))?,
            None => default,
        };
        return Ok((host, port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) => Ok((h.to_string(), p.parse().map_err(|_| HttpError::Url(format!("Port {p}")))?)),
        None => Ok((s.to_string(), default)),
    }
}

trait ReadWrite: Read + Write + Send {}
impl<T: Read + Write + Send> ReadWrite for T {}

/// A response: status, headers (lower-case names) and the body as a reader.
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    body: Box<dyn Read + Send>,
}

impl Response {
    fn read(stream: Box<dyn ReadWrite>) -> Result<Response> {
        let mut r = BufReader::new(stream);
        let mut line = String::new();
        if read_line(&mut r, &mut line)? == 0 {
            return Err(HttpError::Io(std::io::ErrorKind::UnexpectedEof.into())); // hung up: no answer at all
        }
        let status: u16 = line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| HttpError::Protocol(line.trim().to_string()))?;
        let mut headers = Vec::new();
        loop {
            line.clear();
            if read_line(&mut r, &mut line)? == 0 {
                return Err(HttpError::Protocol("Verbindung vorzeitig beendet".into()));
            }
            if headers.len() == MAX_HEADERS {
                return Err(HttpError::Protocol("zu viele Kopfzeilen".into()));
            }
            let l = line.trim_end();
            if l.is_empty() {
                break;
            }
            if let Some((k, v)) = l.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
            }
        }
        let get = |k: &str| headers.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        let body: Box<dyn Read + Send> = if get("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
            Box::new(Chunked { r, left: 0, done: false })
        } else if let Some(len) = get("content-length").and_then(|v| v.parse::<u64>().ok()) {
            Box::new(r.take(len))
        } else {
            Box::new(r)
        };
        Ok(Response { status, headers, body })
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    pub fn body(&mut self) -> &mut (dyn Read + Send) {
        &mut *self.body
    }

    /// The whole body (at most `limit` bytes).
    pub fn bytes(mut self, limit: u64) -> Result<Vec<u8>> {
        let mut v = Vec::new();
        (&mut self.body).take(limit).read_to_end(&mut v)?;
        Ok(v)
    }

    /// Lines of the body as they arrive (for Server-Sent Events).
    pub fn into_lines(self) -> std::io::Lines<BufReader<Box<dyn Read + Send>>> {
        BufReader::new(self.body).lines()
    }
}

/// Decodes `Transfer-Encoding: chunked`.
struct Chunked<R: BufRead> {
    r: R,
    left: u64,
    done: bool,
}

impl<R: BufRead> Read for Chunked<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.done || buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            let mut line = String::new();
            read_line(&mut self.r, &mut line)?;
            let size = line.trim().split(';').next().unwrap_or("");
            self.left = u64::from_str_radix(size, 16).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "chunk size"))?;
            if self.left == 0 {
                self.done = true;
                // trailers until the empty line
                loop {
                    line.clear();
                    if read_line(&mut self.r, &mut line)? == 0 || line.trim().is_empty() {
                        break;
                    }
                }
                return Ok(0);
            }
        }
        let want = buf.len().min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.r.read(buf.get_mut(..want).unwrap_or_default())?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "chunk cut short"));
        }
        self.left -= n as u64;
        if self.left == 0 {
            let mut crlf = [0u8; 2];
            self.r.read_exact(&mut crlf)?;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The same file lies in every project: all apps decide alike where http may go.
    #[test]
    fn shared_server_addresses() {
        let list: serde_json::Value = serde_json::from_str(include_str!("../../../testdata/server-addresses.json")).unwrap();
        for case in list["hosts"].as_array().unwrap() {
            let host = case["host"].as_str().unwrap();
            assert_eq!(is_local(host), case["local"].as_bool().unwrap(), "{host:?}");
        }
        for case in list["urls"].as_array().unwrap() {
            let url = case["url"].as_str().unwrap();
            assert_eq!(Endpoint::new(url, None).is_ok(), case["allowed"].as_bool().unwrap(), "{url}");
        }
    }

    #[test]
    fn http_only_in_the_own_network() {
        let http = |host: &str| Endpoint::new(&format!("http://{host}"), None).is_ok();
        for ok in ["192.168.178.30:9090", "10.0.0.2", "172.16.0.1", "127.0.0.1:1", "100.64.0.1", "100.127.9.9", "[::1]:9090", "[fd00::1]", "[fe80::1]", "nas", "NAS:9090", "nas.local", "nas.lan", "nas.home.arpa", "nas.internal."] {
            assert!(http(ok), "{ok}");
        }
        for bad in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "100.63.0.1", "[2001:db8::1]", "[::ffff:8.8.8.8]", "example.org:9090", "nas.fritz.box", "nas.local.example.org", "134744072", "0x08080808", "127.1"] {
            assert!(!http(bad), "{bad}");
            assert!(Endpoint::new(&format!("https://{bad}"), None).is_ok(), "{bad}");
        }
    }

    #[test]
    fn lines_are_bounded() {
        let mut line = String::new();
        assert_eq!(read_line(&mut "HTTP/1.1 200 OK\r\nX: 1\r\n".as_bytes(), &mut line).unwrap(), 17);
        let long = format!("X: {}\r\n", "a".repeat(MAX_LINE as usize));
        assert!(read_line(&mut long.as_bytes(), &mut String::new()).is_err());
    }
}
