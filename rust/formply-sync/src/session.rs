//! What FormPly3D and FormPly3D Vault share around sync (feature "app"): the account with its
//! secrets in the system's credential store, and the background worker that signs in, unlocks
//! and keeps a folder in step. The windows stay in the apps.

use crate::client::{ApiError, Client, SERVER_NAME, Usage, info_has_channels};
use crate::e2ee::Keys;
use crate::http::{Endpoint, HttpError, server_pin};
use crate::syncer::{LOG_DOWN, LOG_UP, Report, Scope, SyncError, Syncer, unlock};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The app the worker runs for.
#[derive(Clone, Copy, Debug)]
pub struct App {
    /// Sent at sign-in; the server lists it with the device.
    pub name: &'static str,
    pub channel: &'static str,
    pub scope: Scope,
    /// Only a server that keeps channels apart will do (the Vault would end up in the designs).
    pub needs_channels: bool,
}

/// The sign-in to a sync server, kept between starts (never the password or the passphrase).
/// The token lives in the system's credential store; sync.json keeps it only where that store
/// does not work.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Account {
    pub server: String,
    pub pin: String,
    pub user: String,
    pub device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Keep the sync passphrase in the system's credential store.
    #[serde(default = "yes")]
    pub remember: bool,
    /// The account's salt for the keys (not secret): with the kept passphrase it unlocks what
    /// is sealed also while the server cannot be reached.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub salt: String,
}

fn yes() -> bool {
    true
}

impl Default for Account {
    fn default() -> Account {
        Account { server: String::new(), pin: String::new(), user: String::new(), device: String::new(), token: None, remember: true, salt: String::new() }
    }
}

/// This computer's name, for the device list on the server.
pub fn computer_name() -> String {
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "Windows-PC".into())
}

/// The secrets (passphrase, sign-in token) in the system's credential store.
#[cfg(not(target_os = "android"))]
mod secrets {
    fn entry(key: &str) -> Option<keyring::Entry> {
        keyring::Entry::new("FormPly 3D Sync", key).ok()
    }

    pub fn get(key: &str) -> Option<String> {
        entry(key)?.get_password().ok()
    }

    pub fn set(key: &str, value: &str) -> bool {
        entry(key).is_some_and(|e| e.set_password(value).is_ok())
    }

    pub fn forget(key: &str) {
        if let Some(e) = entry(key) {
            let _ = e.delete_credential();
        }
    }
}

/// Android has no credential store this app reaches without Java: the secrets are files in
/// the app's private storage, which only the app itself can read (see [`keep_secrets_in`]).
#[cfg(target_os = "android")]
mod secrets {
    use std::path::PathBuf;

    pub static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

    fn file(key: &str) -> Option<PathBuf> {
        Some(DIR.get()?.join(hex::encode(key)))
    }

    pub fn get(key: &str) -> Option<String> {
        std::fs::read_to_string(file(key)?).ok()
    }

    pub fn set(key: &str, value: &str) -> bool {
        use std::os::unix::fs::PermissionsExt;
        let Some(p) = file(key) else { return false };
        p.parent().is_some_and(|d| std::fs::create_dir_all(d).is_ok())
            && std::fs::write(&p, value).is_ok()
            && std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).is_ok()
    }

    pub fn forget(key: &str) {
        if let Some(p) = file(key) {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Android: the folder in the app's private storage for the secrets (set once at start).
#[cfg(target_os = "android")]
pub fn keep_secrets_in(dir: PathBuf) {
    let _ = secrets::DIR.set(dir);
}

impl Account {
    /// The passphrase's key: shared by both apps, as the account is.
    fn key(&self) -> String {
        format!("{}@{}", self.user.trim(), self.server.trim())
    }

    /// The token's key: each app is a device of its own.
    fn token_key(&self, app: App) -> String {
        format!("{} {}", app.name, self.key())
    }

    pub fn kept_passphrase(&self) -> Option<String> {
        secrets::get(&self.key())
    }

    /// Keeps the passphrase when `remember` is on (true: it is kept), else forgets it.
    pub fn keep_passphrase(&self, passphrase: &str) -> bool {
        if !self.remember {
            self.forget_passphrase();
            return false;
        }
        secrets::set(&self.key(), passphrase)
    }

    /// Keeps the full address a bare one was found at (see [`Status::server`]), so the next
    /// start does not guess again; the kept passphrase moves along.
    pub fn found_at(&mut self, server: String) {
        let kept = self.kept_passphrase();
        self.forget_passphrase();
        self.server = server;
        if let Some(p) = kept {
            self.keep_passphrase(&p);
        }
    }

    fn forget_passphrase(&self) {
        secrets::forget(&self.key());
    }

    /// After reading sync.json: the token from the credential store (older versions kept it in
    /// the file; the next save moves it).
    pub fn load_token(&mut self, app: App) {
        if self.token.is_none() {
            self.token = secrets::get(&self.token_key(app));
        }
    }

    /// What goes into sync.json: the token only when the credential store does not take it.
    pub fn for_disk(&self, app: App) -> Account {
        let mut disk = self.clone();
        if let Some(t) = &self.token
            && secrets::set(&self.token_key(app), t)
        {
            disk.token = None;
        }
        disk
    }

    /// Signs this device out and forgets its secrets here. The server is told on a thread of
    /// its own: it may not answer, and the window must not wait for it.
    pub fn sign_out(&mut self, app: App) {
        if let Some(token) = self.token.take() {
            // the scheme of a bare address is found over the network as well
            let (server, pin) = (self.server.clone(), opt(&self.pin).map(str::to_string));
            let _ = std::thread::Builder::new().name("sync-logout".into()).spawn(move || {
                if let Ok(mut c) = Client::new(&with_scheme(&server), pin.as_deref()) {
                    c.token = Some(token);
                    drop(c.logout());
                }
            });
        }
        self.forget_passphrase();
        secrets::forget(&self.token_key(app));
    }
}

/// Reads a settings file, if there is a readable one.
pub fn read_settings<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Writes a settings file only its owner may read: into a copy that then replaces the file, so
/// a crash while writing leaves the old settings and never half a file (which reads as "no
/// settings" and would sign the device out).
pub fn write_settings<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let json = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    // a leftover copy could have other rights than a new one gets
    let _ = std::fs::remove_file(&tmp);
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let mut file = open.open(&tmp)?;
    file.write_all(&json)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(tmp, path)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Off,
    Connecting,
    Syncing,
    Ok,
    Error,
}

/// What the worker reports, in German or English.
#[derive(Debug)]
pub enum Note {
    Connecting,
    CheckingPassphrase,
    /// The server shows a certificate this device does not trust yet (see [`Status::offer`]).
    CheckFingerprint,
    /// The address is right; nobody is signed in yet.
    Found { version: String },
    /// Something else answers at the address.
    Foreign,
    /// The same with a kept sign-in: another try follows after `secs` seconds.
    ForeignRetrying { secs: u64 },
    /// The same; the kept passphrase unlocked the keys anyway.
    ForeignOffline,
    /// The server keeps no channels apart, and the app needs it to.
    ServerTooOld,
    Syncing { up: usize, down: usize },
    Synced(Report),
    /// Only checked (a library on a network drive): account and passphrase are right.
    Checked,
    /// The server is not reachable; the kept passphrase unlocked the keys anyway.
    Offline(String),
    /// The server is not reachable yet; another try follows after `secs` seconds.
    Retrying { error: String, secs: u64 },
    /// See [`SyncError::MassDelete`] and [`Status::mass_delete`].
    MassDelete { gone: usize, tracked: usize },
    FolderMissing(PathBuf),
    Error(String),
}

impl Note {
    pub fn text(&self, english: bool) -> String {
        let t = |de: &str, en: &str| if english { en.to_string() } else { de.to_string() };
        match self {
            Note::Connecting => t("Verbinde …", "Connecting …"),
            Note::CheckingPassphrase => t("Prüfe Sync-Passphrase …", "Checking the sync passphrase …"),
            Note::CheckFingerprint => t("Bitte den Fingerabdruck des Servers prüfen", "Please check the server's fingerprint"),
            Note::Found { version } if english => format!("Server found: {SERVER_NAME} {version}"),
            Note::Found { version } => format!("Server gefunden: {SERVER_NAME} {version}"),
            Note::Foreign if english => format!("This is not a {SERVER_NAME} server."),
            Note::Foreign => ApiError::NotOurs.to_string(),
            Note::ForeignRetrying { secs } => format!("{} {}", Note::Foreign.text(english), if english { format!("Trying again in {secs} s") } else { format!("Neuer Versuch in {secs} s") }),
            Note::ForeignOffline => format!("{} {}", Note::Foreign.text(english), t("Mit der gemerkten Passphrase entsperrt", "Unlocked with the kept passphrase")),
            Note::ServerTooOld => t(
                "Der Sync-Server ist zu alt für den Vault. Bitte FormPly3D Sync auf Version 1.0 oder neuer aktualisieren.",
                "The sync server is too old for the Vault. Please update FormPly3D Sync to version 1.0 or later.",
            ),
            Note::Syncing { up, down } => {
                let mut parts = Vec::new();
                if *up > 0 {
                    parts.push(if english { format!("{up} uploaded") } else { format!("{up} hochgeladen") });
                }
                if *down > 0 {
                    parts.push(if english { format!("{down} downloaded") } else { format!("{down} heruntergeladen") });
                }
                let head = t("Gleiche ab …", "Syncing …");
                if parts.is_empty() { head } else { format!("{head} {}", parts.join(", ")) }
            }
            Note::Synced(r) if english => format!("Synced: {}", r.text(true)),
            Note::Synced(r) => format!("Synchronisiert: {}", r.text(false)),
            Note::Checked => t("Angemeldet: Konto und Sync-Passphrase stimmen", "Signed in: account and sync passphrase are right"),
            Note::Offline(e) if english => format!("Server not reachable ({e}), unlocked with the kept passphrase"),
            Note::Offline(e) => format!("Server nicht erreichbar ({e}), mit der gemerkten Passphrase entsperrt"),
            Note::Retrying { error, secs } if english => format!("Server not reachable ({error}), trying again in {secs} s"),
            Note::Retrying { error, secs } => format!("Server nicht erreichbar ({error}), neuer Versuch in {secs} s"),
            Note::MassDelete { gone, tracked } if english => format!("{gone} of {tracked} synced files are missing from the folder: waiting for your decision"),
            Note::MassDelete { gone, tracked } => format!("{gone} von {tracked} abgeglichenen Dateien fehlen im Ordner: wartet auf deine Entscheidung"),
            Note::FolderMissing(d) if english => format!("Folder not found: {}", d.display()),
            Note::FolderMissing(d) => format!("Ordner nicht gefunden: {}", d.display()),
            Note::Error(e) => e.clone(),
        }
    }
}

/// A certificate to trust after the user compared its fingerprint with the status page.
#[derive(Clone, Debug)]
pub struct PinOffer {
    pub pin: String,
    /// A pin was set before and the server now shows another one.
    pub changed: bool,
}

impl PinOffer {
    /// "sha256:2468dfd6ccc3…" as "sha256: 2468dfd6 ccc363f2 …": easier to compare, and it wraps.
    pub fn grouped(&self) -> String {
        let (head, hex) = self.pin.split_once(':').unwrap_or(("", &self.pin));
        let blocks: Vec<String> = hex.as_bytes().chunks(8).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
        format!("{head}: {}", blocks.join(" "))
    }
}

/// What the window shows; the worker writes it.
#[derive(Debug, Default)]
pub struct Status {
    pub phase: Phase,
    pub message: String,
    pub log: VecDeque<String>,
    /// The folder changed: the app reads it in again.
    pub changed: bool,
    /// The address with its scheme, to keep when the account names a bare one.
    pub server: Option<String>,
    /// A new sign-in token to keep.
    pub token: Option<String>,
    pub offer: Option<PinOffer>,
    /// The server keeps no channels apart (before Sync 1.0).
    pub old_server: bool,
    /// What the account keeps on the server, after the last run.
    pub usage: Option<Usage>,
    /// How long the server keeps deleted files of the app's channel (days; 0: not at all).
    pub trash_days: Option<i64>,
    /// The keys from the checked passphrase, and the account's salt, for the app to keep.
    pub keys: Option<Keys>,
    pub salt: Option<String>,
    /// A FormPly3D Sync server answers at the address: the window may ask for the account.
    pub reached: bool,
    /// Something else answers there: the address may be corrected, also when signed in.
    pub foreign: bool,
    /// (gone, synced): files are missing and wait for the user (see [`Worker::delete_many`]).
    pub mass_delete: Option<(usize, usize)>,
    up: usize,
    down: usize,
}

impl Status {
    pub fn new(message: impl Into<String>) -> Status {
        Status { message: message.into(), ..Status::default() }
    }

    pub fn set(&mut self, phase: Phase, message: impl Into<String>) {
        self.phase = phase;
        self.message = message.into();
    }

    /// The address or its fingerprint was edited, or the account signed out: look again first.
    pub fn address_changed(&mut self) {
        (self.reached, self.offer) = (false, None);
    }

    /// The window shows only the address: nobody has checked who answers there, or it was not
    /// our server. A kept sign-in needs no look, the worker checks before it uses it.
    pub fn asks_address(&self, signed_in: bool) -> bool {
        self.foreign || !(self.reached || signed_in)
    }

    fn push(&mut self, line: String) {
        self.log.push_back(line);
        while self.log.len() > 200 {
            self.log.pop_front();
        }
    }
}

/// What the worker is to do.
pub struct Job {
    pub app: App,
    pub account: Account,
    /// Only for the first sign-in; the token replaces it.
    pub password: String,
    pub passphrase: String,
    /// The folder to keep in step; None only checks account and passphrase.
    pub folder: Option<PathBuf>,
    /// The user started it: a missing folder is made (at a start of the app it is not: an
    /// unplugged drive's folder would be made on another one).
    pub create_folder: bool,
}

enum Cmd {
    Now,
    Stop,
    DeleteMany,
    RestoreGone,
}

/// The background worker: signs in, unlocks, then syncs on request, on live changes and every
/// 30 s. Dropping it stops it.
pub struct Worker {
    tx: Sender<Cmd>,
    alive: Arc<AtomicBool>,
}

impl Worker {
    /// `english`: whether the app shows English (asked for each message).
    pub fn start(job: Job, status: Arc<Mutex<Status>>, english: fn() -> bool) -> Worker {
        Self::spawn(job, status, english, Run::work)
    }

    /// Only looks who answers at the address, before the window asks for name and password:
    /// see [`Status::reached`], [`Status::foreign`] and [`Status::offer`].
    pub fn look(app: App, server: &str, pin: &str, status: Arc<Mutex<Status>>, english: fn() -> bool) -> Worker {
        let account = Account { server: server.into(), pin: pin.into(), ..Account::default() };
        let job = Job { app, account, password: String::new(), passphrase: String::new(), folder: None, create_folder: false };
        Self::spawn(job, status, english, |run, _| run.look())
    }

    fn spawn(job: Job, status: Arc<Mutex<Status>>, english: fn() -> bool, work: fn(Run, &Receiver<Cmd>)) -> Worker {
        let alive = Arc::new(AtomicBool::new(true));
        let (tx, rx) = channel();
        let run = Run { job, status, english, tx: tx.clone(), alive: alive.clone() };
        let _ = std::thread::Builder::new().name("sync".into()).spawn(move || work(run, &rx));
        Worker { tx, alive }
    }

    /// Still at work (a failed sign-in or a finished check ends it).
    pub fn running(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    pub fn sync_now(&self) {
        let _ = self.tx.send(Cmd::Now);
    }

    /// Answer to [`Status::mass_delete`]: delete them on the server too.
    pub fn delete_many(&self) {
        let _ = self.tx.send(Cmd::DeleteMany);
    }

    /// Answer to [`Status::mass_delete`]: download them again.
    pub fn restore_gone(&self) {
        let _ = self.tx.send(Cmd::RestoreGone);
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Relaxed);
        let _ = self.tx.send(Cmd::Stop);
    }
}

/// The address as typed, or for a bare address ("192.168.178.30:9090") the one that answers:
/// https where the server speaks TLS, even with a certificate not trusted yet, otherwise http,
/// which only the own network gets.
fn with_scheme(server: &str) -> String {
    let s = server.trim();
    if s.contains("://") {
        return s.to_string();
    }
    let https = format!("https://{s}");
    let http = format!("http://{s}");
    if server_pin(&https).is_err() && Endpoint::new(&http, None).is_ok() { http } else { https }
}

fn opt(s: &str) -> Option<&str> {
    let t = s.trim();
    (!t.is_empty()).then_some(t)
}

/// Why signing in did not work.
enum Failed {
    /// The server could not be reached (offline, NAS asleep).
    Unreachable(String),
    /// Something else answers at its address (another server on the port, a foreign network).
    Foreign,
    /// It answered no: wrong password or passphrase, untrusted certificate, too old.
    Refused(String),
}

impl Failed {
    fn note(self) -> Note {
        match self {
            Failed::Unreachable(e) | Failed::Refused(e) => Note::Error(e),
            Failed::Foreign => Note::Foreign,
        }
    }
}

struct Run {
    job: Job,
    status: Arc<Mutex<Status>>,
    english: fn() -> bool,
    tx: Sender<Cmd>,
    alive: Arc<AtomicBool>,
}

impl Run {
    fn set(&self, phase: Phase, note: &Note) {
        self.update(|s| s.set(phase, note.text((self.english)())));
    }

    /// Nothing once the worker was stopped: the status then belongs to the window or the next
    /// worker, and an answer that comes late must not sign in again or name another server.
    fn update(&self, f: impl FnOnce(&mut Status)) {
        if let Ok(mut s) = self.status.lock()
            && self.alive.load(Ordering::Relaxed)
        {
            f(&mut s);
        }
    }

    fn work(self, rx: &Receiver<Cmd>) {
        let Some(folder) = self.job.folder.clone() else {
            let connected = self.connect();
            self.check(connected);
            return self.alive.store(false, Ordering::Relaxed);
        };
        let Some((client, keys)) = self.connect_for_sync(rx) else {
            return self.alive.store(false, Ordering::Relaxed);
        };
        if self.job.create_folder
            && let Err(e) = std::fs::create_dir_all(&folder)
        {
            self.set(Phase::Error, &Note::Error(format!("{}: {e}", folder.display())));
            return self.alive.store(false, Ordering::Relaxed);
        }
        self.listen(&client);
        let (log_status, english) = (self.status.clone(), self.english);
        let mut syncer = Syncer {
            dir: folder,
            scope: self.job.app.scope,
            client,
            keys,
            log: Box::new(move |line| {
                if let Ok(mut s) = log_status.lock() {
                    // progress of a long first upload: how many files so far
                    if line.starts_with(LOG_UP) {
                        s.up += 1;
                    } else if line.starts_with(LOG_DOWN) {
                        s.down += 1;
                    }
                    if s.phase == Phase::Syncing {
                        s.message = Note::Syncing { up: s.up, down: s.down }.text(english());
                    }
                    s.push(line);
                }
            }),
            allow_mass_delete: false,
        };
        while self.alive.load(Ordering::Relaxed) {
            self.update(|s| (s.up, s.down) = (0, 0));
            self.set(Phase::Syncing, &Note::Syncing { up: 0, down: 0 });
            syncer.client.check_again();
            match syncer.sync() {
                Ok(r) => {
                    // asked before taking the lock: the window reads the status every frame
                    let usage = syncer.client.usage().ok();
                    self.update(|s| {
                        s.changed |= r.downloaded + r.deleted_local + r.conflicts > 0;
                        s.usage = usage.or(s.usage.take());
                        s.mass_delete = None;
                    });
                    self.set(Phase::Ok, &Note::Synced(r));
                }
                Err(SyncError::MassDelete { gone, tracked }) => {
                    self.update(|s| s.mass_delete = Some((gone, tracked)));
                    self.set(Phase::Error, &Note::MassDelete { gone, tracked });
                }
                Err(SyncError::Api(ApiError::NotOurs)) => self.set(Phase::Error, &Note::Foreign),
                Err(SyncError::FolderMissing(d)) => self.set(Phase::Error, &Note::FolderMissing(d)),
                Err(e) => self.set(Phase::Error, &Note::Error(e.to_string())),
            }
            let mut next = match rx.recv_timeout(Duration::from_secs(30)) {
                Ok(c) => Some(c),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            if next.is_some() {
                std::thread::sleep(Duration::from_millis(300)); // a burst of requests is one run
            }
            while let Some(cmd) = next {
                match cmd {
                    Cmd::Stop => return,
                    Cmd::Now => {}
                    Cmd::DeleteMany => syncer.allow_mass_delete = true,
                    Cmd::RestoreGone => {
                        if let Err(e) = syncer.restore_gone() {
                            self.set(Phase::Error, &Note::Error(e.to_string()));
                        }
                    }
                }
                next = rx.try_recv().ok();
            }
        }
    }

    /// Signs in for a folder that keeps syncing. An account that signed in before keeps
    /// trying while the server is not reachable (offline, the NAS still asleep, a network
    /// where something else has its address), with a
    /// growing pause, instead of giving up until the app restarts; "Sync now" tries at once.
    /// A first sign-in or a refusal (wrong password, untrusted certificate) ends here, so the
    /// form shows again. None when it ended or was stopped.
    fn connect_for_sync(&self, rx: &Receiver<Cmd>) -> Option<(Client, Keys)> {
        const FIRST: Duration = Duration::from_secs(5);
        const LONGEST: Duration = Duration::from_secs(300);
        let mut wait = FIRST;
        loop {
            let known = self.job.account.token.is_some();
            let secs = wait.as_secs();
            match self.connect() {
                Ok(c) => return Some(c),
                Err(Failed::Unreachable(error)) if known => self.set(Phase::Error, &Note::Retrying { error, secs }),
                Err(Failed::Foreign) if known => self.set(Phase::Error, &Note::ForeignRetrying { secs }),
                Err(e) => {
                    self.set(Phase::Error, &e.note());
                    return None;
                }
            }
            match rx.recv_timeout(wait) {
                Ok(Cmd::Stop) | Err(RecvTimeoutError::Disconnected) => return None,
                Ok(Cmd::Now) => wait = FIRST, // asked by hand: try now, then start over from short pauses
                Ok(_) | Err(RecvTimeoutError::Timeout) => wait = (wait * 2).min(LONGEST),
            }
            if !self.alive.load(Ordering::Relaxed) {
                return None;
            }
        }
    }

    /// Live notifications: a second connection that only listens.
    fn listen(&self, client: &Client) {
        let (mut client, tx, alive) = (client.clone(), self.tx.clone(), self.alive.clone());
        let _ = std::thread::Builder::new().name("sync-events".into()).spawn(move || {
            while alive.load(Ordering::Relaxed) {
                let _ = client.events(|_| drop(tx.send(Cmd::Now)), || alive.load(Ordering::Relaxed));
                std::thread::sleep(Duration::from_secs(5));
                client.check_again();
            }
        });
    }

    fn look(&self) {
        match self.reach() {
            Ok(client) => {
                let version = client.info().ok().and_then(|i| i["version"].as_str().map(str::to_string)).unwrap_or_default();
                self.set(Phase::Off, &Note::Found { version });
            }
            Err(e) => self.set(Phase::Error, &e.note()),
        }
        self.alive.store(false, Ordering::Relaxed);
    }

    /// Finds the server and makes sure it is one of ours; sends nothing of the account.
    fn reach(&self) -> Result<Client, Failed> {
        let (app, account) = (self.job.app, &self.job.account);
        self.set(Phase::Connecting, &Note::Connecting);
        let server = with_scheme(&account.server);
        let mut client = Client::new(&server, opt(&account.pin)).map_err(|e| Failed::Refused(e.to_string()))?;
        client.channel = app.channel.into();
        client.app = app.name.into();
        let info = match client.info() {
            Ok(info) => info,
            // a certificate this device does not trust yet: show its fingerprint to compare
            Err(ApiError::Http(HttpError::Tls(_))) => {
                if let Ok(pin) = server_pin(&server)
                    && Some(pin.as_str()) != opt(&account.pin).map(str::to_lowercase).as_deref()
                {
                    // no use in comparing the fingerprint of another server
                    if Client::new(&server, Some(&pin)).is_ok_and(|c| matches!(c.info(), Err(ApiError::NotOurs))) {
                        return Err(self.foreign());
                    }
                    self.update(|s| s.offer = Some(PinOffer { pin, changed: opt(&account.pin).is_some() }));
                }
                return Err(Failed::Refused(Note::CheckFingerprint.text((self.english)())));
            }
            Err(ApiError::NotOurs) => return Err(self.foreign()),
            Err(e) => return Err(Failed::Unreachable(e.to_string())),
        };
        let channels = info_has_channels(&info);
        if app.needs_channels && !channels {
            return Err(Failed::Refused(Note::ServerTooOld.text((self.english)())));
        }
        let trash_days = client.trash_days();
        self.update(|s| {
            (s.old_server, s.trash_days) = (!channels, trash_days);
            (s.reached, s.foreign) = (true, false);
            if server != account.server.trim() {
                s.server = Some(server);
            }
        });
        Ok(client)
    }

    fn foreign(&self) -> Failed {
        self.update(|s| (s.reached, s.foreign) = (false, true));
        Failed::Foreign
    }

    /// Signs in (or uses the kept token) and checks the passphrase; hands the keys and the
    /// account's salt to the app.
    fn connect(&self) -> Result<(Client, Keys), Failed> {
        let mut client = self.reach()?;
        let account = &self.job.account;
        match &account.token {
            Some(t) => client.token = Some(t.clone()),
            None => {
                client.login(account.user.trim(), &self.job.password, &account.device).map_err(|e| Failed::Refused(e.to_string()))?;
                let token = client.token.clone();
                self.update(|s| s.token = token);
            }
        }
        self.set(Phase::Connecting, &Note::CheckingPassphrase);
        let keys = unlock(&client, &self.job.passphrase).map_err(|e| Failed::Refused(e.to_string()))?;
        let salt = client.account().ok().map(|a| a.e2e_salt);
        self.update(|s| (s.keys, s.salt) = (Some(keys.clone()), salt));
        Ok((client, keys))
    }

    /// Only checks the account and the passphrase (the device then shows on the server, and
    /// the keys lock what the app seals). Without the server the kept passphrase still unlocks
    /// the keys, with the salt from an earlier sign-in.
    fn check(&self, connected: Result<(Client, Keys), Failed>) {
        let account = &self.job.account;
        match connected {
            Ok((client, _)) => {
                let usage = client.usage().ok();
                self.update(|s| s.usage = usage);
                self.set(Phase::Ok, &Note::Checked);
            }
            Err(e @ (Failed::Unreachable(_) | Failed::Foreign)) if account.token.is_some() && !account.salt.is_empty() => match Keys::derive(&self.job.passphrase, &account.salt) {
                Ok(keys) => {
                    self.update(|s| s.keys = Some(keys));
                    let note = if let Failed::Unreachable(e) = e { Note::Offline(e) } else { Note::ForeignOffline };
                    self.set(Phase::Ok, &note);
                }
                Err(e) => self.set(Phase::Error, &Note::Error(e.to_string())),
            },
            Err(e) => self.set(Phase::Error, &e.note()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::fake;

    /// A run against a port nobody listens on (the server is "off").
    fn unreachable_run(token: Option<&str>) -> (Run, Receiver<Cmd>) {
        let port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).unwrap_or(1);
        let account = Account { server: format!("https://127.0.0.1:{port}"), token: token.map(Into::into), ..Account::default() };
        let app = App { name: "test", channel: "design", scope: Scope::Designs, needs_channels: false };
        let job = Job { app, account, password: String::new(), passphrase: String::new(), folder: None, create_folder: false };
        let (tx, rx) = channel();
        let run = Run { job, status: Arc::new(Mutex::new(Status::default())), english: || false, tx, alive: Arc::new(AtomicBool::new(true)) };
        (run, rx)
    }

    #[test]
    fn a_first_sign_in_to_an_unreachable_server_ends_at_once() {
        let (run, rx) = unreachable_run(None);
        assert!(run.connect_for_sync(&rx).is_none());
        let s = run.status.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(s.phase, Phase::Error);
        assert!(!s.message.contains("neuer Versuch"), "{}", s.message);
    }

    #[test]
    fn a_known_account_waits_for_the_server_and_can_be_stopped() {
        let (run, rx) = unreachable_run(Some("t"));
        run.tx.send(Cmd::Stop).ok(); // stops during the first pause instead of after 5 s
        assert!(run.connect_for_sync(&rx).is_none());
        let s = run.status.lock().unwrap_or_else(|e| e.into_inner());
        assert!(s.message.contains("neuer Versuch in 5 s"), "{}", s.message);
    }

    #[test]
    fn a_bare_address_finds_its_scheme() {
        assert_eq!(with_scheme(" https://nas.local:9090 "), "https://nas.local:9090");
        assert_eq!(with_scheme("http://nas.local"), "http://nas.local");
        // an address outside the own network never falls back to http
        assert_eq!(with_scheme("0.0.0.1:9"), "https://0.0.0.1:9");
        // a server without TLS answers the handshake with plain HTTP: http it is
        let (url, _) = fake::serve(vec![(400, String::new())]);
        let bare = url.trim_start_matches("http://");
        assert_eq!(with_scheme(bare), url);
    }

    #[test]
    fn the_found_address_is_handed_over() {
        // the handshake that is no TLS, then /info
        let (url, _) = fake::serve(vec![(400, String::new()), (200, fake::info("FormPly3D Sync"))]);
        let (mut run, _rx) = unreachable_run(Some("t"));
        run.job.account.server = url.trim_start_matches("http://").into();
        assert!(run.connect().is_err()); // the account does not answer any more
        let s = run.status.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(s.server.as_deref(), Some(url.as_str()));
    }

    #[test]
    fn a_first_sign_in_to_another_server_sends_nothing_and_ends() {
        let (url, rx) = fake::serve(vec![(200, fake::info("Cartarium Server")), (200, "{}".into())]);
        let (mut run, cmds) = unreachable_run(None);
        run.job.account = Account { server: url, user: "peter".into(), ..Account::default() };
        run.job.password = "geheim".into();
        assert!(run.connect_for_sync(&cmds).is_none());
        let s = run.status.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!((s.phase, s.message.as_str()), (Phase::Error, "Dies ist kein FormPly3D Sync Server."));
        assert!(s.foreign && !s.reached && s.server.is_none() && s.token.is_none());
        assert!(s.asks_address(false) && s.asks_address(true), "no fields for name and password");
        fake::only_info(&rx);
    }

    #[test]
    fn a_wrong_kept_address_gets_no_token_and_recovers() {
        // another server has the address at first, later it is ours again
        let (url, rx) = fake::serve(vec![(404, "<html>".into()), (200, fake::info("FormPly3D Sync"))]);
        let (mut run, cmds) = unreachable_run(Some("t"));
        run.job.account.server = url;
        assert!(matches!(run.connect(), Err(Failed::Foreign)));
        fake::only_info(&rx);
        run.tx.send(Cmd::Stop).ok();
        let again = run.reach();
        assert!(again.is_ok_and(|c| c.token.is_none()));
        let s = run.status.lock().unwrap_or_else(|e| e.into_inner());
        assert!(s.reached && !s.foreign);
        drop(s);
        // while it lasts the worker keeps trying instead of giving the account up
        let (url, rx) = fake::serve(vec![(200, "[]".into())]);
        run.job.account.server = url;
        assert!(run.connect_for_sync(&cmds).is_none()); // stopped in the first pause
        let s = run.status.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(s.message, "Dies ist kein FormPly3D Sync Server. Neuer Versuch in 5 s");
        assert_eq!(run.job.account.token.as_deref(), Some("t"));
        fake::only_info(&rx);
    }

    #[test]
    fn a_stopped_worker_leaves_the_status_alone() {
        let (url, _rx) = fake::serve(vec![(200, fake::info("Cartarium Server"))]);
        let (mut run, _cmds) = unreachable_run(None);
        run.job.account.server = url;
        run.status.lock().unwrap_or_else(|e| e.into_inner()).set(Phase::Off, "Pausiert");
        run.alive.store(false, Ordering::Relaxed);
        assert!(run.connect().is_err());
        let s = run.status.lock().unwrap_or_else(|e| e.into_inner());
        assert!(s.message == "Pausiert" && s.phase == Phase::Off && !s.foreign);
    }

    #[test]
    fn looking_reports_who_answers() {
        let look = |url: &str| {
            let (mut run, _rx) = unreachable_run(None);
            run.job.account.server = url.into();
            run.look();
            assert!(!run.alive.load(Ordering::Relaxed));
            let s = run.status.lock().unwrap_or_else(|e| e.into_inner());
            (s.reached, s.foreign, s.message.clone())
        };
        let (url, rx) = fake::serve(vec![(200, fake::info("FormPly3D Sync"))]);
        assert_eq!(look(&url), (true, false, "Server gefunden: FormPly3D Sync 1.0.9".into()));
        fake::only_info(&rx);
        // nobody there: no connection, as before, and not "another server"
        let (reached, foreign, message) = look("http://127.0.0.1:1");
        assert!(!reached && !foreign && message.starts_with("Server nicht erreichbar"), "{message}");
        assert_eq!(Note::Foreign.text(true), "This is not a FormPly3D Sync server.");
    }

    #[test]
    fn fingerprints_are_grouped() {
        let offer = PinOffer { pin: "sha256:2468dfd6ccc363f2aa".into(), changed: false };
        assert_eq!(offer.grouped(), "sha256: 2468dfd6 ccc363f2 aa");
    }

    #[test]
    fn settings_are_replaced_not_overwritten() -> std::io::Result<()> {
        let dir = std::env::temp_dir().join(format!("formply-sync-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("sync.json");
        // a copy left by a crash, readable by everyone: it must not lend its rights
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("sync.json.tmp"), b"{")?;
        write_settings(&file, &vec!["eins"])?;
        write_settings(&file, &vec!["zwei"])?;
        assert_eq!(read_settings::<Vec<String>>(&file), Some(vec!["zwei".to_string()]));
        assert!(!dir.join("sync.json.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&file)?.permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir)
    }

    #[test]
    fn older_settings_files_still_read() {
        // sync.json of 1.0.4: the token in the file, no salt
        let a: Account = serde_json::from_str(r#"{"server":"https://nas:9090","pin":"","user":"peter","device":"PC","token":"t"}"#).unwrap_or_default();
        assert_eq!((a.token.as_deref(), a.remember, a.salt.as_str()), (Some("t"), true, ""));
        let none = serde_json::to_value(Account { token: None, ..a }).unwrap_or_default();
        assert!(none.get("token").is_none() && none.get("salt").is_none(), "{none}");
    }
}
