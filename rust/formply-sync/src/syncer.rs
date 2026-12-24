//! Keeps a local folder (FormPly3D's designs or a FormPly3D Vault library) in step with the
//! account, as the Go reference client does: pull remote changes, push local ones with
//! optimistic revisions, and keep both versions of anything changed on two devices at once (a
//! conflict copy).

use crate::client::{ApiError, Client, DESIGN, Item};
use crate::e2ee::{Keys, encrypted_size};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// How the log lines of an upload and a download start (the apps count them as progress).
pub const LOG_UP: &str = "Hochgeladen: ";
pub const LOG_DOWN: &str = "Heruntergeladen: ";

/// Folder inside the synced folder that holds the sync state.
pub const STATE_DIR: &str = ".formply-sync";

/// Encrypted per-item metadata (the server never sees it).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Meta {
    pub v: u32,
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub mtime: i64,
    #[serde(default)]
    pub kind: String,
    /// The channel the item was written for (sealed with it, so a server cannot move items
    /// between apps). Missing in items from before Sync 1.0: those are designs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
}

impl Meta {
    /// The sealed channel when it is not `ours` (the item belongs to another app). Items from
    /// before channels carry none: they are designs, so only FormPly3D takes them.
    pub fn foreign_channel(&self, ours: &str) -> Option<&str> {
        Some(self.channel.as_deref().unwrap_or(DESIGN)).filter(|c| *c != ours)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Entry {
    id: String,
    rev: i64,
    hash: String,
    /// Size and modification time (ns) when `hash` was taken: unchanged, the file is not read again.
    #[serde(default)]
    size: u64,
    #[serde(default)]
    mtime: i64,
}

/// A file's size and modification time (ns), the cheap sign that it changed.
fn stamp(p: &Path) -> Option<(u64, i64)> {
    let md = fs::metadata(p).ok()?;
    let ns = md.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos();
    Some((md.len(), i64::try_from(ns).unwrap_or(i64::MAX)))
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    seq: i64,
    files: BTreeMap<String, Entry>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub uploaded: usize,
    pub downloaded: usize,
    pub deleted_local: usize,
    pub deleted_remote: usize,
    pub conflicts: usize,
    /// Files the server does not take (larger than its limit); they stay only here.
    pub skipped: usize,
}

impl Report {
    /// "3 hochgeladen, 1 gelöscht" (or in English).
    pub fn text(&self, english: bool) -> String {
        if *self == Report::default() {
            return if english { "up to date" } else { "alles aktuell" }.into();
        }
        let words: [(usize, &str, &str); 5] = [
            (self.uploaded, "hochgeladen", "uploaded"),
            (self.downloaded, "heruntergeladen", "downloaded"),
            (self.deleted_local + self.deleted_remote, "gelöscht", "deleted"),
            (self.conflicts, "Konflikte", "conflicts"),
            (self.skipped, "zu groß für den Server", "too large for the server"),
        ];
        let parts: Vec<String> = words.iter().filter(|(n, ..)| *n > 0).map(|(n, de, en)| format!("{n} {}", if english { en } else { de })).collect();
        parts.join(", ")
    }
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text(false))
    }
}

#[derive(Debug)]
pub enum SyncError {
    /// More than half of the synced files (and at least ten) are gone from the folder. Deleting
    /// them on the server too waits for the user: see [`Syncer::allow_mass_delete`] and
    /// [`Syncer::restore_gone`].
    MassDelete { gone: usize, tracked: usize },
    /// The synced folder is not there (an unplugged drive, say): it is not taken as empty.
    FolderMissing(PathBuf),
    Api(ApiError),
    Io(std::io::Error),
    Crypto(crate::e2ee::CryptoError),
    Other(String),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncError::MassDelete { gone, tracked } => write!(f, "{gone} von {tracked} abgeglichenen Dateien fehlen im Ordner, Löschen auf dem Server angehalten"),
            SyncError::FolderMissing(d) => write!(f, "Ordner nicht gefunden: {}", d.display()),
            SyncError::Api(e) => write!(f, "{e}"),
            SyncError::Io(e) => write!(f, "{e}"),
            SyncError::Crypto(e) => write!(f, "{e}"),
            SyncError::Other(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SyncError {}

impl From<ApiError> for SyncError {
    fn from(e: ApiError) -> Self {
        SyncError::Api(e)
    }
}
impl From<std::io::Error> for SyncError {
    fn from(e: std::io::Error) -> Self {
        SyncError::Io(e)
    }
}
impl From<crate::e2ee::CryptoError> for SyncError {
    fn from(e: crate::e2ee::CryptoError) -> Self {
        SyncError::Crypto(e)
    }
}

pub type Result<T> = std::result::Result<T, SyncError>;

pub struct Syncer {
    pub dir: PathBuf,
    /// Which files take part: FormPly3D's own kinds, or (Vault) everything in the folder.
    pub scope: Scope,
    pub client: Client,
    pub keys: Keys,
    /// Called with a line for each change made (for a log in the UI).
    pub log: Box<dyn FnMut(String) + Send>,
    /// Lets the next run delete on the server however many files are gone here (the user
    /// confirmed it); cleared by that run.
    pub allow_mass_delete: bool,
}

/// Whether losing `gone` of `tracked` synced files waits for the user: at least 10, and more
/// than half.
pub fn too_many_gone(gone: usize, tracked: usize) -> bool {
    gone >= 10 && gone * 2 > tracked
}

/// Hashes what is read through it.
struct Hashing<R> {
    inner: R,
    hash: Sha256,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(buf.get(..n).unwrap_or_default());
        Ok(n)
    }
}

fn hash_file(p: &Path) -> Result<String> {
    let mut r = Hashing { inner: fs::File::open(p)?, hash: Sha256::new() };
    std::io::copy(&mut r, &mut std::io::sink())?;
    Ok(hex::encode(r.hash.finalize()))
}

/// A path from (decrypted) metadata, accepted only if it stays inside the folder.
fn clean_rel(p: &str) -> Option<String> {
    if p.is_empty() || p.contains('\\') || p.contains('\0') || p.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return None,
            s if s.len() >= 2 && s.as_bytes().get(1) == Some(&b':') => return None,
            s => parts.push(s),
        }
    }
    let c = parts.join("/");
    (!c.is_empty() && parts.first() != Some(&STATE_DIR)).then_some(c)
}

/// The error says this device cannot create that name at all (characters Windows forbids, a
/// name too long, a file where a folder would be): no later run can do better.
fn unusable_name(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{AlreadyExists, InvalidFilename, IsADirectory, NotADirectory};
    matches!(e.kind(), InvalidFilename | NotADirectory | IsADirectory | AlreadyExists)
}

/// File names up to this many bytes are taken everywhere, also on an encrypted Synology folder
/// (143); most systems take 255.
const SAFE_NAME: usize = 143;

/// `rel` with `mark` (ASCII) before its extension. Past [`SAFE_NAME`] the end of the name makes
/// room for the mark: the result is then no longer than `rel`, which this device already holds.
fn marked_name(rel: &str, mark: &str) -> String {
    let start = rel.rfind('/').map_or(0, |i| i + 1);
    let (folder, name) = rel.split_at(start);
    let (base, ext) = match name.rfind('.') {
        // what follows a dot far from the end is no extension but part of the name
        Some(dot) if dot > 0 && name.len() - dot <= 32 => name.split_at(dot),
        _ => (name, ""),
    };
    let mut base = base.to_string();
    // a character is at least as long as one of the mark's, in bytes and in UTF-16 (Windows)
    for _ in 0..mark.len() {
        if base.len() + mark.len() + ext.len() <= SAFE_NAME {
            break;
        }
        base.pop();
    }
    format!("{folder}{base}{mark}{ext}")
}

fn new_id() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| SyncError::Other(e.to_string()))?;
    Ok(format!("f{}", base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, b)))
}

/// What FormPly3D can open or make: designs, 3D models and DXF drawings. Only these are
/// synced; anything else in the folder (pictures, PDFs, archives …) stays where it is.
fn kind_of(rel: &str) -> Option<&'static str> {
    let lower = rel.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    match ext {
        "formply" => Some("design"),
        "step" | "stp" | "iges" | "igs" | "stl" | "3mf" | "obj" | "gltf" | "glb" => Some("model"),
        "dxf" => Some("drawing"),
        _ => None,
    }
}

/// Whether a file of the folder takes part in syncing (FormPly3D's kinds).
pub fn synced(rel: &str) -> bool {
    kind_of(rel).is_some()
}

/// Which files of the folder are synced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// What FormPly3D opens (designs, 3D models, DXF).
    Designs,
    /// Everything (FormPly3D Vault: models, pictures, instructions, archives), except hidden
    /// and system files.
    All,
}

impl Scope {
    pub fn takes(self, rel: &str) -> bool {
        match self {
            Scope::Designs => synced(rel),
            // the Vault's shared metadata (tags, notes …) of every device travels along
            Scope::All if is_vault_meta(rel) => true,
            Scope::All => rel.split('/').all(|seg| {
                let l = seg.to_ascii_lowercase();
                !seg.is_empty()
                    && !seg.starts_with('.')
                    && !seg.starts_with("~$")
                    && !matches!(
                        l.as_str(),
                        "thumbs.db"
                            | "desktop.ini"
                            | "__macosx"
                            | "$recycle.bin"
                            | "system volume information"
                            | "@eadir"
                            | "@recycle"
                            | "@tmp"
                            | "@sharebin"
                            | "#recycle"
                            | "#snapshot"
                            | "@recently-snapshot"
                    )
            }),
        }
    }
}

/// Where FormPly3D Vault keeps the metadata each device writes (one append-only file per
/// device), inside the library.
pub const VAULT_META_DIR: &str = ".formply-vault/meta";

fn is_vault_meta(rel: &str) -> bool {
    rel.strip_prefix(VAULT_META_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|n| !n.is_empty() && !n.contains('/') && !n.starts_with('.') && n.ends_with(".jsonl"))
}

/// "2026-11-20 14-05-09" (UTC): readable in a file name on every system.
fn now_stamp() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // days since 1970-01-01 to a civil date (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}-{:02}-{:02}", rem / 3600, rem / 60 % 60, rem % 60)
}

impl Syncer {
    fn abs(&self, rel: &str) -> PathBuf {
        rel.split('/').fold(self.dir.clone(), |p, s| p.join(s))
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join(STATE_DIR).join("state.json")
    }

    fn load(&self) -> Result<State> {
        match fs::read(self.state_path()) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| SyncError::Other(format!("Sync-Status beschädigt: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn save(&self, st: &State) -> Result<()> {
        let p = self.state_path();
        if let Some(d) = p.parent() {
            fs::create_dir_all(d)?;
        }
        let tmp = p.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(st).map_err(|e| SyncError::Other(e.to_string()))?)?;
        fs::rename(tmp, p)?;
        Ok(())
    }

    fn conflict_name(&self, rel: &str) -> String {
        let stamp = now_stamp();
        for i in 1.. {
            let suffix = if i > 1 { format!(" {i}") } else { String::new() };
            let cand = marked_name(rel, &format!(" (Konflikt {stamp}{suffix})"));
            if !self.abs(&cand).exists() {
                return cand;
            }
        }
        rel.to_string()
    }

    /// Opens an item's metadata.
    fn meta_of(&self, id: &str, sealed: &str) -> Result<Meta> {
        serde_json::from_slice(&self.keys.decrypt_meta(id, sealed)?).map_err(|e| SyncError::Other(e.to_string()))
    }

    fn download(&mut self, id: &str, rel: &str) -> Result<(Meta, Item)> {
        let (item, mut resp) = self.client.get(id)?;
        let meta = self.meta_of(id, &item.meta)?;
        if let Some(c) = meta.foreign_channel(&self.client.channel) {
            return Err(SyncError::Other(format!("{rel}: gehört zum Kanal „{c}“, nicht übernommen")));
        }
        let dst = self.abs(rel);
        let dir = dst.parent().map(Path::to_path_buf).unwrap_or_else(|| self.dir.clone());
        // a name that cannot exist here is the item's own fault, like content that does not
        // open: `sync` skips it and names the file, instead of stopping at it on every run
        let named = |e: std::io::Error| match unusable_name(&e) {
            true => SyncError::Other(format!("{rel}: dieser Name geht auf diesem Gerät nicht ({e})")),
            false => e.into(),
        };
        fs::create_dir_all(&dir).map_err(named)?;
        let tmp = dir.join(format!(".formply-dl-{}", new_id()?));
        let result = (|| -> Result<()> {
            let mut out = fs::File::create(&tmp)?;
            self.keys.decrypt_blob(resp.body(), &mut out, id)?;
            out.sync_all()?;
            drop(out);
            let h = hash_file(&tmp)?;
            if h != meta.sha256 {
                return Err(SyncError::Other(format!("{rel}: Prüfsumme stimmt nicht")));
            }
            fs::rename(&tmp, &dst).map_err(named)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result.map(|()| (meta, item))
    }

    /// Uploads a file whose hash was `hash`. None: it changed while being read (it is being
    /// written); the next run takes it.
    fn upload(&mut self, id: &str, rel: &str, base_rev: i64, hash: &str) -> Result<Option<Item>> {
        let p = self.abs(rel);
        let md = fs::metadata(&p)?;
        let mtime = md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0);
        let meta = Meta {
            v: 1,
            path: rel.to_string(),
            sha256: hash.to_string(),
            size: md.len(),
            mtime,
            kind: kind_of(rel).unwrap_or("file").to_string(),
            channel: Some(self.client.channel.clone()),
        };
        let sealed = self.keys.encrypt_meta(id, &serde_json::to_vec(&meta).map_err(|e| SyncError::Other(e.to_string()))?)?;
        // encrypt into memory-bounded temp file, then stream it up
        let tmp = self.dir.join(STATE_DIR).join(format!("upload-{}", new_id()?));
        if let Some(d) = tmp.parent() {
            fs::create_dir_all(d)?;
        }
        let result = (|| -> Result<Option<Item>> {
            let mut src = Hashing { inner: fs::File::open(&p)?.take(md.len()), hash: Sha256::new() };
            let mut enc = fs::File::create(&tmp)?;
            self.keys.encrypt_blob(&mut src, &mut enc, id)?;
            drop(enc);
            if hex::encode(src.hash.finalize()) != hash {
                return Ok(None);
            }
            let len = encrypted_size(md.len());
            let mut f = fs::File::open(&tmp)?;
            Ok(Some(self.client.put(id, base_rev, &sealed, &mut f, len)?))
        })();
        let _ = fs::remove_file(&tmp);
        result
    }

    fn local_files(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let mut stack = vec![self.dir.clone()];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d)? {
                let e = e?;
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with('.') {
                    // state folder, temp files, hidden files; the Vault's metadata folder goes along
                    let parent = d.strip_prefix(&self.dir).map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_default();
                    let wanted =
                        self.scope == Scope::All && ((parent.is_empty() && name == ".formply-vault") || (parent == ".formply-vault" && name == "meta"));
                    if !wanted {
                        continue;
                    }
                }
                let ft = e.file_type()?;
                if ft.is_dir() {
                    stack.push(e.path());
                } else if ft.is_file()
                    && let Ok(rel) = e.path().strip_prefix(&self.dir)
                {
                    let rel = rel.components().map(|c| c.as_os_str().to_string_lossy().to_string()).collect::<Vec<_>>().join("/");
                    if self.scope.takes(&rel) {
                        out.push(rel);
                    }
                }
            }
        }
        Ok(out)
    }

    /// The file's hash, read again only when its size or time differ from `known`'s.
    fn local_hash(&self, rel: &str, known: Option<&Entry>) -> Result<String> {
        let p = self.abs(rel);
        match (known, stamp(&p)) {
            (Some(e), Some(st)) if !e.hash.is_empty() && (e.size, e.mtime) == st => Ok(e.hash.clone()),
            _ => hash_file(&p),
        }
    }

    /// What the state keeps for a file just synced.
    fn entry(&self, rel: &str, id: &str, rev: i64, hash: String) -> Entry {
        let (size, mtime) = stamp(&self.abs(rel)).unwrap_or_default();
        Entry { id: id.to_string(), rev, hash, size, mtime }
    }

    /// Answer to [`SyncError::MassDelete`] that keeps the server's files: forgets what is gone
    /// here, so the next run downloads it again.
    pub fn restore_gone(&mut self) -> Result<()> {
        let mut st = self.load()?;
        st.files.retain(|rel, _| self.abs(rel).is_file());
        st.seq = 0;
        self.save(&st)
    }

    /// One full pull + push cycle.
    pub fn sync(&mut self) -> Result<Report> {
        if !self.dir.is_dir() {
            return Err(SyncError::FolderMissing(self.dir.clone()));
        }
        let mut rep = Report::default();
        let mut st = self.load()?;
        let mut by_id: HashMap<String, String> = st.files.iter().map(|(rel, e)| (e.id.clone(), rel.clone())).collect();

        // ---- 1. pull ----
        let (items, seq) = self.client.changes(st.seq)?;
        for it in items {
            let (id, item_seq) = (it.id.clone(), it.seq);
            match self.pull(&mut st, &mut by_id, &mut rep, it) {
                Ok(()) => {}
                // the item's own content does not open (wrong key, broken metadata, checksum) or
                // its name cannot exist on this device: skip it, the rest still come. A transient failure (a dropped download, a full
                // disk: CryptoError::Io, SyncError::Io, an API error) is not skipped for good but
                // falls through to the arm below, which stops here and retries on the next run.
                Err(e @ (SyncError::Crypto(crate::e2ee::CryptoError::Decrypt | crate::e2ee::CryptoError::Format(_)) | SyncError::Other(_))) => {
                    (self.log)(format!("Übersprungen: {id}: {e}"))
                }
                Err(e) => {
                    // keep what came so far; the next run starts at this item
                    if item_seq > 0 {
                        st.seq = item_seq - 1;
                    }
                    self.save(&st)?;
                    return Err(e);
                }
            }
        }
        st.seq = seq;
        self.save(&st)?;

        // ---- 2. push ----
        let mut seen = HashSet::new();
        let limit = self.client.max_blob_bytes();
        for rel in self.local_files()? {
            seen.insert(rel.clone());
            let entry = st.files.get(&rel).cloned();
            let h = self.local_hash(&rel, entry.as_ref())?;
            if let Some(e) = entry.as_ref().filter(|e| e.hash == h) {
                if e.size == 0 && e.mtime == 0 {
                    st.files.insert(rel.clone(), self.entry(&rel, &e.id, e.rev, h)); // stamp from before stamps
                }
                continue;
            }
            let size = fs::metadata(self.abs(&rel)).map(|m| m.len()).unwrap_or(0);
            if let Some(max) = limit
                && encrypted_size(size) > max
            {
                rep.skipped += 1;
                (self.log)(format!("Zu groß für den Server, nicht hochgeladen: {rel} ({} MB, Grenze {} MB)", size >> 20, max >> 20));
                continue;
            }
            let (id, base) = match &entry {
                Some(e) => (e.id.clone(), e.rev),
                None => (new_id()?, 0),
            };
            let item = match self.upload(&id, &rel, base, &h) {
                Err(SyncError::Api(e)) if entry.is_some() && e.conflict().is_some() => {
                    let current = e.conflict().flatten().map(|i| i.rev);
                    let copy = self.conflict_name(&rel);
                    self.download(&id, &copy)?;
                    rep.conflicts += 1;
                    (self.log)(format!("Konflikt beim Hochladen: {rel}, dortige Fassung als {copy} gespeichert"));
                    match current {
                        Some(rev) => self.upload(&id, &rel, rev, &h)?,
                        None => continue,
                    }
                }
                Err(SyncError::Api(e)) if Client::is_too_large(&e) => {
                    rep.skipped += 1;
                    (self.log)(format!("Zu groß für den Server, nicht hochgeladen: {rel} ({} MB)", size >> 20));
                    continue;
                }
                other => other?,
            };
            let Some(item) = item else {
                (self.log)(format!("Wird gerade geändert, folgt beim nächsten Abgleich: {rel}"));
                continue;
            };
            st.files.insert(rel.clone(), self.entry(&rel, &id, item.rev, h));
            rep.uploaded += 1;
            (self.log)(format!("{LOG_UP}{rel}"));
            self.save(&st)?;
        }

        // ---- 3. local deletions ----
        let gone: Vec<(String, Entry)> = st.files.iter().filter(|(rel, _)| !seen.contains(*rel)).map(|(r, e)| (r.clone(), e.clone())).collect();
        if !std::mem::take(&mut self.allow_mass_delete) && too_many_gone(gone.len(), st.files.len()) {
            self.save(&st)?;
            return Err(SyncError::MassDelete { gone: gone.len(), tracked: st.files.len() });
        }
        for (rel, e) in gone {
            match self.client.delete(&e.id, e.rev) {
                Ok(_) => {}
                Err(err) if err.conflict().is_some() && self.scope.takes(&rel) => {
                    // changed elsewhere after it was deleted here: bring it back
                    if let Ok((m, got)) = self.download(&e.id, &rel) {
                        st.files.insert(rel.clone(), self.entry(&rel, &e.id, got.rev, m.sha256));
                        rep.downloaded += 1;
                        (self.log)(format!("Wiederhergestellt (anderswo geändert): {rel}"));
                        continue;
                    }
                }
                Err(err) if err.is_not_found() || err.conflict().is_some() => {}
                Err(err) => return Err(err.into()),
            }
            st.files.remove(&rel);
            rep.deleted_remote += 1;
            if self.scope.takes(&rel) {
                (self.log)(format!("Auf dem Server gelöscht: {rel}"));
            } else {
                (self.log)(format!("Vom Server entfernt, weil kein FormPly-Format (bleibt hier erhalten): {rel}"));
            }
        }
        self.save(&st)?;
        Ok(rep)
    }

    /// Takes one remote change into the folder.
    fn pull(&mut self, st: &mut State, by_id: &mut HashMap<String, String>, rep: &mut Report, it: Item) -> Result<()> {
        let tracked = by_id.get(&it.id).cloned();
        let known = tracked.as_ref().and_then(|rel| st.files.get(rel)).cloned();
        if known.as_ref().is_some_and(|e| e.rev >= it.rev) {
            return Ok(()); // our own change
        }
        if it.deleted {
            if let Some(rel) = tracked {
                let unchanged = self.local_hash(&rel, known.as_ref()).ok() == known.map(|e| e.hash);
                // a file of another kind (from before only these were synced) stays here
                if unchanged && self.scope.takes(&rel) {
                    let _ = fs::remove_file(self.abs(&rel));
                    rep.deleted_local += 1;
                    (self.log)(format!("Gelöscht (auf anderem Gerät): {rel}"));
                }
                st.files.remove(&rel);
                by_id.remove(&it.id);
            }
            return Ok(());
        }
        // another app's item (a server that ignores or mixes up channels): not ours to touch
        if it.channel() != self.client.channel {
            (self.log)(format!("Übersprungen: {} gehört zum Kanal „{}“", it.id, it.channel()));
            return Ok(());
        }
        let meta = self.meta_of(&it.id, &it.meta)?;
        if let Some(c) = meta.foreign_channel(&self.client.channel) {
            (self.log)(format!("Übersprungen: {} ist für den Kanal „{c}“ verschlüsselt", it.id));
            return Ok(());
        }
        let Some(target) = clean_rel(&meta.path) else {
            (self.log)(format!("Übersprungen: unzulässiger Pfad in {}", it.id));
            return Ok(());
        };
        if !self.scope.takes(&target) {
            return Ok(()); // not something this app keeps (uploaded by another client)
        }
        let local_changed = match (&tracked, &known) {
            (Some(rel), Some(e)) => self.local_hash(rel, Some(e)).is_ok_and(|h| h != e.hash),
            _ => match hash_file(&self.abs(&target)) {
                Ok(h) if h == meta.sha256 => {
                    st.files.insert(target.clone(), self.entry(&target, &it.id, it.rev, h));
                    by_id.insert(it.id, target);
                    return Ok(());
                }
                Ok(_) => true,
                Err(_) => false,
            },
        };
        if local_changed {
            let copy = self.conflict_name(&target);
            self.download(&it.id, &copy)?;
            rep.conflicts += 1;
            (self.log)(format!("Konflikt: {target} wurde auch anderswo geändert, dortige Fassung als {copy} gespeichert"));
            match tracked.as_ref().and_then(|rel| st.files.get_mut(rel)) {
                Some(e) => e.rev = it.rev, // ours goes up on top; theirs is the conflict copy
                None => {
                    // ours goes up as the item's next revision, not as a second item of that path
                    st.files.insert(target.clone(), Entry { id: it.id.clone(), rev: it.rev, ..Entry::default() });
                    by_id.insert(it.id, target);
                }
            }
            return Ok(());
        }
        match self.download(&it.id, &target) {
            Ok((m, got)) => {
                if let Some(rel) = tracked.filter(|r| *r != target) {
                    let _ = fs::remove_file(self.abs(&rel));
                    st.files.remove(&rel);
                }
                st.files.insert(target.clone(), self.entry(&target, &it.id, got.rev, m.sha256));
                by_id.insert(it.id, target.clone());
                rep.downloaded += 1;
                (self.log)(format!("{LOG_DOWN}{target}"));
                Ok(())
            }
            Err(SyncError::Api(e)) if e.is_not_found() => Ok(()), // changed again; a later entry follows
            Err(e) => Err(e),
        }
    }
}

/// Signs in, derives the keys and checks (or on the first device sets) the passphrase.
pub fn unlock(client: &Client, passphrase: &str) -> Result<Keys> {
    let acc = client.account()?;
    let keys = Keys::derive(passphrase, &acc.e2e_salt)?;
    if acc.key_check.is_empty() {
        if passphrase.chars().count() < 12 {
            return Err(SyncError::Other("Die Sync-Passphrase braucht mindestens 12 Zeichen".into()));
        }
        client.set_key_check(&keys.key_check()?)?;
    } else if !keys.verify_key_check(&acc.key_check) {
        return Err(SyncError::Other("Falsche Sync-Passphrase".into()));
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn stamps_and_paths() {
        let st = now_stamp();
        assert_eq!(st.len(), 19, "{st}");
        assert!(st.starts_with("20"), "{st}");
        assert_eq!(clean_rel("Projekte/Teil.formply").as_deref(), Some("Projekte/Teil.formply"));
        for bad in ["../x", "/etc/passwd", "a/../../b", "C:/x", "a\\b", ".formply-sync/state.json", ""] {
            assert_eq!(clean_rel(bad), None, "{bad}");
        }
        for yes in ["Teil.formply", "a/Halter.STEP", "x.stp", "b.igs", "c.stl", "d.3mf", "e.obj", "f.glb", "g.gltf", "Blech.dxf"] {
            assert!(synced(yes), "{yes}");
        }
        for no in ["Foto.jpg", "Anleitung.pdf", "Archiv.zip", "notizen.txt", "ohne-endung", "Teil.formply.bak"] {
            assert!(!synced(no), "{no}");
        }
    }

    #[test]
    fn names_this_device_cannot_create() {
        let dir = std::env::temp_dir().join(format!("formply-sync-names-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Teile"), b"eine Datei").unwrap();
        // a file where the folder would be, and a name longer than any file system takes
        assert!(unusable_name(&fs::create_dir_all(dir.join("Teile/Halter")).unwrap_err()));
        assert!(unusable_name(&fs::rename(dir.join("Teile"), dir.join("x".repeat(5000))).unwrap_err()));
        // what a later run can get past stays an error that stops the run
        for kind in [std::io::ErrorKind::StorageFull, std::io::ErrorKind::PermissionDenied, std::io::ErrorKind::NotFound] {
            assert!(!unusable_name(&kind.into()), "{kind:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn conflict_copies_get_names_every_device_takes() {
        let mark = " (Konflikt 2026-12-24 09-30-00)";
        for (rel, want) in [
            ("Teil.formply", "Teil (Konflikt 2026-12-24 09-30-00).formply"),
            ("v1.0/Halter", "v1.0/Halter (Konflikt 2026-12-24 09-30-00)"),
            ("a/.jsonl", "a/.jsonl (Konflikt 2026-12-24 09-30-00)"),
        ] {
            assert_eq!(marked_name(rel, mark), want);
        }
        for c in ["x", "ü", "模", "🔩"] {
            for ext in [".stl", ".formply", "", ".kein Dateityp, nur ein Punkt mitten im Namen"] {
                for len in 1..=255 {
                    let name = format!("{}{ext}", c.repeat(len));
                    let got = marked_name(&format!("Teile/{name}"), mark);
                    let got = got.strip_prefix("Teile/").unwrap();
                    assert!(got.len() <= SAFE_NAME.max(name.len()), "{name}");
                    assert!(got.encode_utf16().count() <= SAFE_NAME.max(name.encode_utf16().count()), "{name}");
                    assert!(got.starts_with(c) && got.contains(mark), "{got}");
                    assert!(ext.len() > 32 || got.ends_with(&format!("{mark}{ext}")), "{got}");
                }
            }
        }
    }

    #[test]
    fn vault_scope_takes_the_shared_metadata() {
        for yes in [".formply-vault/meta/PC-A_1a2b.jsonl", "Figuren/Drache/Foto.jpg", "#1 Benchy.stl"] {
            assert!(Scope::All.takes(yes), "{yes}");
        }
        for no in [
            ".formply-vault/index.db",
            ".formply-vault/meta/sub/x.jsonl",
            ".formply-vault/meta/.tmp.jsonl",
            ".hidden/x.stl",
            "Figuren/@eaDir/x.jpg",
            "#recycle/alt.stl",
            "Thumbs.db",
        ] {
            assert!(!Scope::All.takes(no), "{no}");
        }
        assert!(!Scope::Designs.takes(".formply-vault/meta/PC.jsonl"));
    }
}

#[cfg(test)]
mod channel_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::client::fake;
    use std::sync::{Arc, Mutex};

    fn meta(channel: Option<&str>) -> Meta {
        Meta { v: 1, path: "Teil.formply".into(), sha256: "00".into(), size: 1, mtime: 0, kind: "design".into(), channel: channel.map(Into::into) }
    }

    #[test]
    fn meta_with_and_without_channel() {
        let with = serde_json::to_value(meta(Some(DESIGN))).unwrap();
        assert_eq!(with["channel"], "design");
        let without = serde_json::to_value(meta(None)).unwrap();
        assert!(without.get("channel").is_none(), "{without}");
        // an item from before Sync 1.0
        let old: Meta = serde_json::from_str(r#"{"v":1,"path":"a.formply","sha256":"00","size":1,"mtime":0,"kind":"design"}"#).unwrap();
        assert_eq!((old.channel.as_deref(), old.foreign_channel(DESIGN)), (None, None));
        assert_eq!(meta(Some("design")).foreign_channel(DESIGN), None);
        assert_eq!(meta(Some("vault")).foreign_channel(DESIGN), Some("vault"));
        // the Vault does not take an unsealed item: it is a design
        assert_eq!(old.foreign_channel("vault"), Some("design"));
    }

    #[test]
    fn another_channels_items_are_skipped() {
        let keys = Keys::derive_with("eine passphrase", "AAECAwQFBgcICQoLDA0ODw==", 1000).unwrap();
        // "a": the server calls it a design, but it was sealed for the vault (moved by a server)
        let sealed = keys.encrypt_meta("a", &serde_json::to_vec(&meta(Some("vault"))).unwrap()).unwrap();
        let changes = serde_json::json!({"items": [
            {"id": "a", "rev": 1, "seq": 1, "meta": sealed, "channel": "design"},
            // "b": the server says vault (an old client's view of a mixed list)
            {"id": "b", "rev": 1, "seq": 2, "meta": "kaputt", "channel": "vault"},
        ], "seq": 2, "next": 2, "more": false});
        let (url, rx) = fake::serve(vec![(200, fake::info("FormPly3D Sync")), (200, changes.to_string())]);
        let dir = std::env::temp_dir().join(format!("formply-sync-channel-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let lines = Arc::new(Mutex::new(Vec::new()));
        let log = lines.clone();
        fs::create_dir_all(&dir).unwrap();
        let mut s = Syncer { dir: dir.clone(), scope: Scope::Designs, client: Client::new(&url, None).unwrap(), keys, log: Box::new(move |l| log.lock().unwrap().push(l)), allow_mass_delete: false };
        let rep = s.sync().unwrap();
        assert_eq!(rep, Report::default());
        let lines = lines.lock().unwrap().clone();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines.iter().all(|l| l.starts_with("Übersprungen") && l.contains("vault")), "{lines:?}");
        assert!(rx.recv().unwrap().starts_with("GET /api/v1/info"));
        assert!(rx.recv().unwrap().contains("channel=design"));
        assert!(rx.try_recv().is_err(), "nothing downloaded");
        assert!(!dir.join("Teil.formply").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    fn empty_changes() -> String {
        serde_json::json!({"items": [], "seq": 0, "next": 0, "more": false}).to_string()
    }

    #[test]
    fn a_mostly_emptied_folder_waits_for_the_user() {
        assert!(!too_many_gone(9, 9) && !too_many_gone(10, 20) && too_many_gone(10, 19) && too_many_gone(50, 60));
        let dir = std::env::temp_dir().join(format!("formply-sync-gone-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let keys = Keys::derive_with("eine passphrase", "AAECAwQFBgcICQoLDA0ODw==", 1000).unwrap();
        let (url, _rx) = fake::serve(vec![(200, fake::info("FormPly3D Sync")), (200, empty_changes())]);
        let mut s = Syncer { dir: dir.join("fehlt"), scope: Scope::Designs, client: Client::new(&url, None).unwrap(), keys, log: Box::new(|_| {}), allow_mass_delete: false };
        assert!(matches!(s.sync(), Err(SyncError::FolderMissing(_))));
        // twelve synced files, all gone but one
        s.dir = dir.clone();
        let mut st = State { seq: 7, ..State::default() };
        for i in 0..12 {
            st.files.insert(format!("Teil {i}.formply"), Entry { id: format!("f{i}"), rev: 1, hash: "00".into(), ..Entry::default() });
        }
        s.save(&st).unwrap();
        fs::write(dir.join("Teil 0.formply"), b"x").unwrap();
        st.files.get_mut("Teil 0.formply").unwrap().hash = hash_file(&dir.join("Teil 0.formply")).unwrap();
        s.save(&st).unwrap();
        let r = s.sync();
        assert!(matches!(r, Err(SyncError::MassDelete { gone: 11, tracked: 12 })), "{r:?}");
        assert_eq!(s.load().unwrap().files.len(), 12, "nothing forgotten yet");
        // "bring them back from the server": the next run downloads them again
        s.restore_gone().unwrap();
        let st = s.load().unwrap();
        assert_eq!((st.seq, st.files.keys().cloned().collect::<Vec<_>>()), (0, vec!["Teil 0.formply".to_string()]));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unchanged_file_is_not_read_again() {
        let dir = std::env::temp_dir().join(format!("formply-sync-stamp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.stl"), b"solid").unwrap();
        let keys = Keys::derive_with("eine passphrase", "AAECAwQFBgcICQoLDA0ODw==", 1000).unwrap();
        let s = Syncer { dir: dir.clone(), scope: Scope::Designs, client: Client::new("http://127.0.0.1:9", None).unwrap(), keys, log: Box::new(|_| {}), allow_mass_delete: false };
        let e = s.entry("a.stl", "f1", 1, "bekannt".into());
        assert_eq!(s.local_hash("a.stl", Some(&e)).unwrap(), "bekannt", "size and time unchanged: the kept hash");
        fs::write(dir.join("a.stl"), b"solid teil").unwrap();
        assert_eq!(s.local_hash("a.stl", Some(&e)).unwrap(), hash_file(&dir.join("a.stl")).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }
}
