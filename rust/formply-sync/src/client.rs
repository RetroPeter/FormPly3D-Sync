//! The FormPly3D sync API (docs/PROTOCOL.md in FormPly3D-Sync).

use crate::http::{Endpoint, HttpError, Response};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::time::Duration;

#[derive(Debug)]
pub enum ApiError {
    Http(HttpError),
    /// The server answered with an error (status, code, message, current item on a conflict).
    Server { status: u16, code: String, message: String, current: Option<Box<Item>> },
    Decode(String),
    /// Whatever answers at the address, it is no FormPly3D Sync server (see [`Client::info`]).
    NotOurs,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::Http(e) => write!(f, "{e}"),
            ApiError::Server { status: 401, code, .. } if code == "bad_login" => write!(f, "Benutzername oder Passwort falsch"),
            ApiError::Server { status: 401, .. } => write!(f, "Dieses Gerät ist nicht mehr angemeldet"),
            ApiError::Server { status: 403, message, .. } => write!(f, "Vom Server abgelehnt: {message}"),
            ApiError::Server { status: 429, .. } => write!(f, "Zu viele Fehlversuche, bitte später erneut versuchen"),
            ApiError::Server { status, message, .. } => write!(f, "Server: {status} {message}"),
            ApiError::Decode(m) => write!(f, "Unerwartete Antwort: {m}"),
            ApiError::NotOurs => write!(f, "Dies ist kein {SERVER_NAME} Server."),
        }
    }
}

impl std::error::Error for ApiError {}

impl From<HttpError> for ApiError {
    fn from(e: HttpError) -> Self {
        ApiError::Http(e)
    }
}

impl ApiError {
    /// The current item when the server refused a write because the item changed (412).
    pub fn conflict(&self) -> Option<Option<&Item>> {
        match self {
            ApiError::Server { status: 412, current, .. } => Some(current.as_deref()),
            _ => None,
        }
    }
    pub fn is_not_found(&self) -> bool {
        matches!(self, ApiError::Server { status: 404 | 410, .. })
    }

    /// For the answer to `/info`: an error that is not one of our server (or of a proxy in
    /// front of it that does not reach it right now) comes from something else.
    fn or_not_ours(self) -> ApiError {
        let ours = match &self {
            ApiError::Http(HttpError::Protocol(_)) | ApiError::Decode(_) => false,
            ApiError::Http(HttpError::Io(e)) => e.kind() != std::io::ErrorKind::InvalidData,
            ApiError::Server { status, code, message, .. } => match status {
                429 | 502..=504 => true,
                403 => code == "forbidden",                 // the server's network guard
                400 => message.contains("to an HTTPS server"), // http:// typed for its https port
                _ => false,
            },
            ApiError::Http(_) | ApiError::NotOurs => true,
        };
        if ours { self } else { ApiError::NotOurs }
    }
}

pub type Result<T> = std::result::Result<T, ApiError>;

/// What the server calls itself in `/api/v1/info`.
pub const SERVER_NAME: &str = "FormPly3D Sync";

/// The channel of FormPly3D: its designs. Other apps on the same account (FormPly3D Vault:
/// "vault") keep theirs apart on the server (Sync 1.0).
pub const DESIGN: &str = "design";

/// A channel name as the server accepts it: `[a-z][a-z0-9-]{0,31}`.
pub fn valid_channel(c: &str) -> bool {
    let b = c.as_bytes();
    b.len() <= 32 && b.first().is_some_and(u8::is_ascii_lowercase) && b.iter().all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || *x == b'-')
}

/// Whether a server's `/api/v1/info` announces channels (Sync 1.0 and newer). Older servers
/// ignore the channel parameters; they can only hold design items.
pub fn info_has_channels(info: &serde_json::Value) -> bool {
    info["features"].as_array().is_some_and(|f| f.iter().any(|x| x == "channels"))
}

/// Storage of the account, from `/api/v1/account`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Usage {
    pub items: i64,
    pub bytes: i64,
    /// The client's own channel: its items and what they take (servers from Sync 1.0 on), else `None`.
    pub channel_items: Option<i64>,
    pub channel_bytes: Option<i64>,
}

impl Usage {
    /// What the channel takes; on a server before 1.0 the whole account (it holds only designs).
    pub fn channel_or_total(&self) -> i64 {
        self.channel_bytes.unwrap_or(self.bytes)
    }

    fn from_json(v: &serde_json::Value, channel: &str) -> Usage {
        // `usage_by_channel.<name>`: the channel's current items (servers before 1.0: none)
        let c = &v["usage_by_channel"][channel];
        Usage { items: v["items"].as_i64().unwrap_or(0), bytes: v["bytes"].as_i64().unwrap_or(0), channel_items: c["items"].as_i64(), channel_bytes: c["bytes"].as_i64() }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Item {
    pub id: String,
    pub rev: i64,
    #[serde(default)]
    pub seq: i64,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub meta: String,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub device_id: String,
    /// The channel the item belongs to; empty from servers before Sync 1.0 (= "design").
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub channel: String,
}

impl Item {
    /// The item's channel, "design" when the server does not say.
    pub fn channel(&self) -> &str {
        if self.channel.is_empty() { DESIGN } else { &self.channel }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Account {
    pub user_id: String,
    pub username: String,
    pub e2e_salt: String,
    #[serde(default)]
    pub key_check: String,
}

/// A connection to one server, signed in or not.
#[derive(Clone, Debug)]
pub struct Client {
    ep: Endpoint,
    pub token: Option<String>,
    /// The channel this client reads and writes: "design" (FormPly3D) or "vault" (FormPly3D Vault).
    pub channel: String,
    /// The app's name, sent at sign-in (the server lists it with the device): "FormPly3D" or
    /// "FormPly3D Vault".
    pub app: String,
    /// The server's `/info`, asked before anything else (see [`Client::info`]).
    info: std::sync::OnceLock<serde_json::Value>,
}

#[derive(Deserialize)]
struct ErrBody {
    #[serde(default)]
    error: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    current: Option<Item>,
}

impl Client {
    pub fn new(url: &str, pin: Option<&str>) -> Result<Client> {
        Ok(Client { ep: Endpoint::new(url, pin)?, token: None, channel: DESIGN.into(), app: "FormPly3D".into(), info: std::sync::OnceLock::new() })
    }

    pub fn is_https(&self) -> bool {
        self.ep.is_https()
    }

    fn headers(&self, extra: &[(&str, String)]) -> Vec<(&'static str, String)> {
        let mut h: Vec<(&'static str, String)> = Vec::new();
        if let Some(t) = &self.token {
            h.push(("Authorization", format!("Bearer {t}")));
        }
        for (k, v) in extra {
            let k: &'static str = match *k {
                "If-Match" => "If-Match",
                "If-None-Match" => "If-None-Match",
                "X-FormPly-Meta" => "X-FormPly-Meta",
                "Accept" => "Accept",
                "X-FormPly-Channel" => "X-FormPly-Channel",
                _ => continue,
            };
            h.push((k, v.clone()));
        }
        h
    }

    fn send(&self, method: &str, path: &str, extra: &[(&str, String)], body: Option<(&mut dyn Read, u64, &str)>) -> Result<Response> {
        self.info()?; // password and token only go to a server that is ours
        Self::checked(self.ep.request(method, path, &self.headers(extra), body, Duration::from_secs(120))?)
    }

    /// The response, or the error it reports.
    fn checked(resp: Response) -> Result<Response> {
        if resp.status >= 300 {
            let status = resp.status;
            let raw = resp.bytes(64 * 1024)?;
            let e: ErrBody = serde_json::from_slice(&raw).unwrap_or(ErrBody { error: String::new(), message: String::from_utf8_lossy(&raw).trim().to_string(), current: None });
            return Err(ApiError::Server { status, code: e.error, message: e.message, current: e.current.map(Box::new) });
        }
        Ok(resp)
    }

    fn json<T: for<'de> Deserialize<'de>>(&self, method: &str, path: &str, body: Option<serde_json::Value>) -> Result<T> {
        let resp = match body {
            Some(v) => {
                let bytes = serde_json::to_vec(&v).map_err(|e| ApiError::Decode(e.to_string()))?;
                self.send(method, path, &[], Some((&mut bytes.as_slice(), bytes.len() as u64, "application/json")))?
            }
            None => self.send(method, path, &[], None)?,
        };
        let raw = resp.bytes(64 * 1024 * 1024)?;
        serde_json::from_slice(&raw).map_err(|e| ApiError::Decode(e.to_string()))
    }

    /// What the server says about itself, asked once and without the token. Anything but a
    /// FormPly3D Sync server is [`ApiError::NotOurs`]; every other request asks this first.
    pub fn info(&self) -> Result<serde_json::Value> {
        if let Some(v) = self.info.get() {
            return Ok(v.clone());
        }
        let v = self.ask_info().map_err(ApiError::or_not_ours)?;
        Ok(self.info.get_or_init(|| v).clone())
    }

    fn ask_info(&self) -> Result<serde_json::Value> {
        let resp = Self::checked(self.ep.request("GET", "/api/v1/info", &[], None, Duration::from_secs(20))?)?;
        let v: serde_json::Value = serde_json::from_slice(&resp.bytes(1024 * 1024)?).map_err(|e| ApiError::Decode(e.to_string()))?;
        if v["name"] == SERVER_NAME { Ok(v) } else { Err(ApiError::NotOurs) }
    }

    /// The next request checks again who answers: another server may have taken the address.
    pub fn check_again(&mut self) {
        self.info.take();
    }

    /// The largest blob the server takes (encrypted size), if it says.
    pub fn max_blob_bytes(&self) -> Option<u64> {
        self.info().ok()?.get("max_blob_bytes")?.as_u64()
    }

    /// How many days the server keeps this channel's deleted items in its trash (0: none).
    pub fn trash_days(&self) -> Option<i64> {
        let info = self.info().ok()?;
        info.get("channels")?.as_array()?.iter().find(|c| c["name"] == self.channel.as_str())?.get("trash_days")?.as_i64()
    }

    /// The server turned the upload down as too large.
    pub fn is_too_large(e: &ApiError) -> bool {
        matches!(e, ApiError::Server { status: 413, .. })
    }

    /// Whether the server keeps channels apart (Sync 1.0 and newer).
    pub fn supports_channels(&self) -> Result<bool> {
        Ok(info_has_channels(&self.info()?))
    }

    /// The channel, checked: it goes into URLs and headers.
    fn chan(&self) -> Result<&str> {
        if valid_channel(&self.channel) { Ok(&self.channel) } else { Err(ApiError::Decode(format!("ungültiger Kanal: {}", self.channel))) }
    }

    /// Signs this device in; keeps the token. Returns the account.
    pub fn login(&mut self, user: &str, password: &str, device: &str) -> Result<Account> {
        #[derive(Deserialize)]
        struct R {
            token: String,
            account: Account,
        }
        self.info()?;
        let mut body = serde_json::json!({"username": user, "password": password, "device_name": device});
        // servers without "device_app" reject unknown fields
        if self.features().iter().any(|f| f == "device_app") {
            body["app"] = serde_json::Value::String(self.app.clone());
        }
        let r: R = self.json("POST", "/api/v1/auth/login", Some(body))?;
        self.token = Some(r.token);
        Ok(r.account)
    }

    /// The server's features ("channels", "trash", "device_app" …); empty for old servers.
    pub fn features(&self) -> Vec<String> {
        self.info()
            .ok()
            .and_then(|v| v.get("features").and_then(|f| f.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()))
            .unwrap_or_default()
    }

    pub fn logout(&self) -> Result<()> {
        self.send("POST", "/api/v1/auth/logout", &[], None).map(|_| ())
    }

    pub fn account(&self) -> Result<Account> {
        #[derive(Deserialize)]
        struct R {
            account: Account,
        }
        Ok(self.json::<R>("GET", "/api/v1/account", None)?.account)
    }

    /// The storage the account takes, and (servers from Sync 1.0 on) its share of this channel.
    pub fn usage(&self) -> Result<Usage> {
        Ok(Usage::from_json(&self.json::<serde_json::Value>("GET", "/api/v1/account", None)?, self.chan()?))
    }

    pub fn set_key_check(&self, kc: &str) -> Result<()> {
        let bytes = serde_json::to_vec(&serde_json::json!({"key_check": kc})).map_err(|e| ApiError::Decode(e.to_string()))?;
        self.send("PUT", "/api/v1/account/key-check", &[], Some((&mut bytes.as_slice(), bytes.len() as u64, "application/json"))).map(|_| ())
    }

    /// Everything of the channel changed after `since`, and the newest sequence number (it
    /// counts for the whole account, so it may skip numbers).
    pub fn changes(&self, mut since: i64) -> Result<(Vec<Item>, i64)> {
        #[derive(Deserialize)]
        struct R {
            items: Vec<Item>,
            seq: i64,
            next: i64,
            more: bool,
        }
        let mut all = Vec::new();
        loop {
            let r: R = self.json("GET", &format!("/api/v1/changes?since={since}&channel={}", self.chan()?), None)?;
            all.extend(r.items);
            if !r.more {
                return Ok((all, r.seq));
            }
            since = r.next;
        }
    }

    /// Opens an item's encrypted blob.
    pub fn get(&self, id: &str) -> Result<(Item, Response)> {
        let resp = self.send("GET", &format!("/api/v1/items/{id}?channel={}", self.chan()?), &[], None)?;
        let num = |k: &str| resp.header(k).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
        let item = Item {
            id: id.to_string(),
            rev: num("x-formply-rev"),
            seq: num("x-formply-seq"),
            size: num("content-length"),
            sha256: resp.header("x-formply-sha256").unwrap_or_default().to_string(),
            meta: resp.header("x-formply-meta").unwrap_or_default().to_string(),
            channel: resp.header("x-formply-channel").unwrap_or_default().to_string(),
            ..Item::default()
        };
        Ok((item, resp))
    }

    /// Stores a new revision. `base_rev` 0 creates the item.
    pub fn put(&self, id: &str, base_rev: i64, meta: &str, blob: &mut dyn Read, len: u64) -> Result<Item> {
        #[derive(Deserialize)]
        struct R {
            item: Item,
        }
        let pre = if base_rev == 0 { ("If-None-Match", "*".to_string()) } else { ("If-Match", format!("\"{base_rev}\"")) };
        let resp = self.send("PUT", &format!("/api/v1/items/{id}"), &[pre, ("X-FormPly-Meta", meta.to_string()), ("X-FormPly-Channel", self.chan()?.to_string())], Some((blob, len, "application/octet-stream")))?;
        let raw = resp.bytes(1024 * 1024)?;
        Ok(serde_json::from_slice::<R>(&raw).map_err(|e| ApiError::Decode(e.to_string()))?.item)
    }

    pub fn delete(&self, id: &str, rev: i64) -> Result<Item> {
        #[derive(Deserialize)]
        struct R {
            item: Item,
        }
        let resp = self.send("DELETE", &format!("/api/v1/items/{id}"), &[("If-Match", format!("\"{rev}\"")), ("X-FormPly-Channel", self.chan()?.to_string())], None)?;
        let raw = resp.bytes(1024 * 1024)?;
        Ok(serde_json::from_slice::<R>(&raw).map_err(|e| ApiError::Decode(e.to_string()))?.item)
    }

    /// Waits for live change notifications and calls `on_change` for each, until the server
    /// closes the stream or `keep_going` says stop. Returns when the stream ends.
    pub fn events(&self, mut on_change: impl FnMut(i64), keep_going: impl Fn() -> bool) -> Result<()> {
        let resp = self.send("GET", &format!("/api/v1/events?channel={}", self.chan()?), &[("Accept", "text/event-stream".into())], None)?;
        let mut event = String::new();
        for line in resp.into_lines() {
            if !keep_going() {
                break;
            }
            let line = line.map_err(HttpError::Io)?;
            if let Some(e) = line.strip_prefix("event: ") {
                event = e.to_string();
            } else if let Some(data) = line.strip_prefix("data: ")
                && event == "change"
            {
                let v = serde_json::from_str::<serde_json::Value>(data).unwrap_or_default();
                // an old server sends every change; one of another channel is not ours
                if v["channel"].as_str().unwrap_or(DESIGN) == self.channel {
                    on_change(v["seq"].as_i64().unwrap_or(0));
                }
            }
        }
        Ok(())
    }
}

/// A tiny HTTP server for tests: answers one request per connection, in order, and hands over
/// each request it got (head and body).
#[cfg(test)]
pub(crate) mod fake {
    #![allow(clippy::unwrap_used)]
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc::{Receiver, channel};

    /// What a server with this name answers to `/info`.
    pub fn info(name: &str) -> String {
        serde_json::json!({"name": name, "version": "1.0.9", "features": ["channels", "device_app"]}).to_string()
    }

    /// The server was asked for `/info` once, without a token, and got nothing else.
    pub fn only_info(rx: &Receiver<String>) {
        let got = rx.recv().unwrap();
        assert!(got.starts_with("GET /api/v1/info HTTP/1.1") && !got.contains("Authorization"), "{got}");
        assert!(rx.recv_timeout(std::time::Duration::from_millis(200)).is_err(), "asked for more than /info");
    }

    pub fn serve(answers: Vec<(u16, String)>) -> (String, Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for (status, body) in answers {
                let Ok((s, _)) = l.accept() else { return };
                let mut r = BufReader::new(s);
                let (mut got, mut len) = (String::new(), 0usize);
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                    got.push_str(&line);
                }
                let mut b = vec![0; len];
                let _ = r.read_exact(&mut b);
                got.push_str(&String::from_utf8_lossy(&b));
                let _ = tx.send(got);
                let mut s = r.into_inner();
                let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        (url, rx)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use serde_json::json;

    #[test]
    fn channel_names() {
        for ok in ["design", "vault", "a", "x-2", "abcdefghijklmnopqrstuvwxyz012345"] {
            assert!(valid_channel(ok), "{ok}");
        }
        for bad in ["", "Design", "2d", "-a", "a b", "a_b", "a/b", "abcdefghijklmnopqrstuvwxyz0123456", "design\r\n"] {
            assert!(!valid_channel(bad), "{bad}");
        }
    }

    #[test]
    fn info_and_usage() {
        assert!(info_has_channels(&json!({"version": "0.3.0", "features": ["channels"], "channels": ["design", "vault"]})));
        assert!(!info_has_channels(&json!({"version": "0.2.1"})));
        assert!(!info_has_channels(&json!({"features": ["other"]})));
        let old = Usage::from_json(&json!({"items": 4, "bytes": 1000}), DESIGN);
        assert_eq!(old, Usage { items: 4, bytes: 1000, channel_items: None, channel_bytes: None });
        assert_eq!(old.channel_or_total(), 1000);
        // as Sync 1.0 sends it: the totals over all channels, and each channel apart
        let new = Usage::from_json(
            &json!({"items": 15, "bytes": 2048, "revisions": 40, "stored_bytes": 6144, "usage_by_channel": {
                "design": {"items": 12, "bytes": 600, "revisions": 30, "stored_bytes": 1800, "trash_items": 0, "trash_bytes": 0},
                "vault": {"items": 3, "bytes": 1448, "revisions": 10, "stored_bytes": 4344, "trash_items": 1, "trash_bytes": 512}}}),
            DESIGN,
        );
        assert_eq!(new, Usage { items: 15, bytes: 2048, channel_items: Some(12), channel_bytes: Some(600) });
        assert_eq!(new.channel_or_total(), 600);
    }

    #[test]
    fn requests_carry_the_channel() {
        let sse = "event: change\ndata: {\"seq\":7,\"channel\":\"vault\"}\n\nevent: change\ndata: {\"seq\":8,\"channel\":\"design\"}\n\nevent: change\ndata: {\"seq\":9}\n\n";
        let (url, rx) = fake::serve(vec![
            (200, fake::info(SERVER_NAME)),
            (200, json!({"items": [{"id": "a", "rev": 1, "seq": 3, "channel": "design"}, {"id": "b", "rev": 1, "seq": 5}], "seq": 5, "next": 5, "more": false}).to_string()),
            (200, "blob".into()),
            (200, json!({"item": {"id": "a", "rev": 2, "channel": "design"}}).to_string()),
            (200, json!({"item": {"id": "a", "rev": 3, "deleted": true}}).to_string()),
            (200, sse.into()),
            (200, json!({"token": "t", "account": {"user_id": "u", "username": "n", "e2e_salt": "s"}}).to_string()),
        ]);
        let mut c = Client::new(&url, None).unwrap();
        let (items, seq) = c.changes(0).unwrap();
        assert!(rx.recv().unwrap().starts_with("GET /api/v1/info HTTP/1.1"));
        assert_eq!((items.len(), seq), (2, 5));
        assert_eq!((items[0].channel(), items[1].channel()), ("design", "design"), "missing = design");
        assert!(rx.recv().unwrap().starts_with("GET /api/v1/changes?since=0&channel=design HTTP/1.1"));
        c.get("a").unwrap();
        assert!(rx.recv().unwrap().starts_with("GET /api/v1/items/a?channel=design HTTP/1.1"));
        c.put("a", 1, "m", &mut b"x".as_slice(), 1).unwrap();
        let put = rx.recv().unwrap();
        assert!(put.starts_with("PUT /api/v1/items/a HTTP/1.1") && put.contains("X-FormPly-Channel: design\r\n"), "{put}");
        c.delete("a", 2).unwrap();
        let del = rx.recv().unwrap();
        assert!(del.starts_with("DELETE /api/v1/items/a HTTP/1.1") && del.contains("X-FormPly-Channel: design\r\n"), "{del}");
        let mut seen = Vec::new();
        c.events(|s| seen.push(s), || true).unwrap();
        assert!(rx.recv().unwrap().starts_with("GET /api/v1/events?channel=design HTTP/1.1"));
        assert_eq!(seen, vec![8, 9], "another channel's change is not ours; an old server's is");
        c.login("n", "p", "Gerät").unwrap();
        let login = rx.recv().unwrap();
        let body: serde_json::Value = serde_json::from_str(login.rsplit("\r\n").next().unwrap()).unwrap();
        assert_eq!(body["app"], "FormPly3D");
        assert_eq!(c.features(), vec!["channels", "device_app"]);
        assert!(rx.try_recv().is_err(), "/info is asked once");
    }

    #[test]
    fn an_old_server_gets_no_app_field() {
        // servers before "device_app" reject unknown fields at sign-in
        let (url, rx) = fake::serve(vec![(200, json!({"name": SERVER_NAME, "version": "1.0.3"}).to_string()), (200, json!({"token": "t", "account": {"user_id": "u", "username": "n", "e2e_salt": "s"}}).to_string())]);
        Client::new(&url, None).unwrap().login("n", "p", "Gerät").unwrap();
        rx.recv().unwrap();
        let login = rx.recv().unwrap();
        let body: serde_json::Value = serde_json::from_str(login.rsplit("\r\n").next().unwrap()).unwrap();
        assert!(body.get("app").is_none(), "{body}");
    }

    #[test]
    fn only_our_server_gets_password_and_token() {
        for (status, body) in [
            (200, fake::info("Cartarium Server")),
            (200, json!({"features": ["channels"], "channels": []}).to_string()),
            (200, "[1, 2]".into()),
            (200, "<!doctype html><title>Router</title>".into()),
            (404, "404 page not found".into()),
            (404, json!({"error": "not_found"}).to_string()),
            (401, String::new()),
            (301, String::new()),
            (500, "<html>".into()),
        ] {
            let (url, rx) = fake::serve(vec![(status, body.clone()), (200, "{}".into())]);
            let mut c = Client::new(&url, None).unwrap();
            assert!(matches!(c.login("n", "geheim", "Gerät"), Err(ApiError::NotOurs)), "{status} {body}");
            fake::only_info(&rx);
            // a kept token stays here as well, also when signing out
            let (url, rx) = fake::serve(vec![(status, body.clone()), (200, "{}".into())]);
            let mut c = Client::new(&url, None).unwrap();
            c.token = Some("t".into());
            assert!(matches!(c.logout(), Err(ApiError::NotOurs)), "{status} {body}");
            fake::only_info(&rx);
        }
    }

    #[test]
    fn errors_of_our_own_server_keep_their_meaning() {
        for (status, body, says) in [
            (502, "Bad Gateway".to_string(), "502"),
            (403, json!({"error": "forbidden", "message": "nur im LAN"}).to_string(), "nur im LAN"),
            (400, "Client sent an HTTP request to an HTTPS server.".into(), "HTTPS"),
        ] {
            let (url, _rx) = fake::serve(vec![(status, body)]);
            let e = Client::new(&url, None).unwrap().info().unwrap_err();
            assert!(!matches!(e, ApiError::NotOurs) && e.to_string().contains(says), "{e}");
        }
        // nobody listens
        assert!(matches!(Client::new("http://127.0.0.1:1", None).unwrap().info(), Err(ApiError::Http(HttpError::Connect(_)))));
    }

    #[test]
    fn what_is_no_http_is_not_ours_and_silence_is_no_answer() {
        for (answer, ours) in [(&b"SSH-2.0-OpenSSH_9.9\r\n"[..], false), (b"\xff\xfe\x00\r\n", false), (b"", true)] {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", l.local_addr().unwrap());
            std::thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                let _ = s.read(&mut [0; 1024]);
                let _ = std::io::Write::write_all(&mut s, answer);
            });
            let e = Client::new(&url, None).unwrap().info().unwrap_err();
            assert_eq!(matches!(e, ApiError::NotOurs), !ours, "{e:?}");
        }
    }

    #[test]
    fn another_server_on_the_address_later_gets_nothing() {
        let (url, rx) = fake::serve(vec![(200, fake::info(SERVER_NAME)), (200, "{}".into()), (200, fake::info("GoodsList"))]);
        let mut c = Client::new(&url, None).unwrap();
        c.token = Some("t".into());
        c.logout().unwrap();
        c.check_again();
        assert!(matches!(c.changes(0), Err(ApiError::NotOurs)));
        assert!(rx.recv().unwrap().starts_with("GET /api/v1/info"));
        assert!(rx.recv().unwrap().contains("Authorization: Bearer t"));
        fake::only_info(&rx);
    }

    #[test]
    fn a_bad_channel_is_not_sent() {
        let mut c = Client::new("http://127.0.0.1:9", None).unwrap();
        c.channel = "design\r\nX-Evil: 1".into();
        assert!(matches!(c.changes(0), Err(ApiError::Decode(_))));
    }
}
