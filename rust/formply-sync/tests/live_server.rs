//! Against the real Go sync server (set FORMPLY_SYNC_BIN to its binary, and FORMPLY_SYNC_CLI
//! to the Go reference client to also check interoperability). Skipped when not set.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::{Child, Command, Stdio};
use std::time::Duration;
use formply_sync::{Client, Scope, Syncer, unlock};

struct Server {
    child: Child,
    url: String,
    pin: String,
    _dir: tempdir::Dir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

mod tempdir {
    pub struct Dir(pub std::path::PathBuf);
    impl Dir {
        pub fn new(tag: &str) -> Dir {
            let p = std::env::temp_dir().join(format!("formply-live-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

fn start(bin: &str) -> Server {
    start_with(bin, &[])
}

fn start_with(bin: &str, env: &[(&str, &str)]) -> Server {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let dir = tempdir::Dir::new(&format!("server{}", N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    let data = dir.0.join("data");
    // every test its own server and port (tests run in parallel)
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    let port = 18_000 + (std::process::id() % 2000) as u16 * 4 % 8000 + NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut add = Command::new(bin)
        .args(["user", "add", "peter"])
        .env("FORMPLY_DATA", &data)
        .env("FORMPLY_PASSWORD_ITERATIONS", "1000")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    use std::io::Write;
    add.stdin.take().unwrap().write_all(b"ein-gutes-passwort\n").unwrap();
    assert!(add.wait().unwrap().success());
    let child = Command::new(bin)
        .arg("serve")
        .env("FORMPLY_DATA", &data)
        .env("FORMPLY_MODE", "https")
        .env("FORMPLY_LISTEN", format!("127.0.0.1:{port}"))
        .env("FORMPLY_TLS_HOSTS", "localhost")
        .envs(env.iter().copied())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    let out = Command::new(bin).args(["tls", "fingerprint"]).env("FORMPLY_DATA", &data).output().unwrap();
    let pin = String::from_utf8(out.stdout).unwrap().trim().to_string();
    Server { child, url: format!("https://localhost:{port}"), pin, _dir: dir }
}

fn device(s: &Server, name: &str, dir: &std::path::Path) -> Syncer {
    device_in(s, name, dir, "design", Scope::Designs)
}

fn device_in(s: &Server, name: &str, dir: &std::path::Path, channel: &str, scope: Scope) -> Syncer {
    let mut c = Client::new(&s.url, Some(&s.pin)).unwrap();
    c.channel = channel.into();
    c.login("peter", "ein-gutes-passwort", name).unwrap();
    let keys = unlock(&c, "unsere gemeinsame sync passphrase").unwrap();
    Syncer { dir: dir.to_path_buf(), scope, client: c, keys, log: Box::new(|l| eprintln!("  {l}")), allow_mass_delete: false }
}

/// Two Vault PCs keep a whole library in step (pictures, ZIPs, PDFs too), FormPly3D on the
/// same account sees none of it, and the server keeps a deleted Vault file in its trash.
#[test]
fn vault_channel_stays_apart_from_designs() {
    let Ok(bin) = std::env::var("FORMPLY_SYNC_BIN") else {
        eprintln!("FORMPLY_SYNC_BIN not set: skipped");
        return;
    };
    let s = start(&bin);
    let (a, b, d) = (tempdir::Dir::new("va"), tempdir::Dir::new("vb"), tempdir::Dir::new("vd"));
    std::fs::create_dir_all(a.0.join("Figuren/Drache")).unwrap();
    std::fs::write(a.0.join("Figuren/Drache/kopf.stl"), b"solid kopf").unwrap();
    std::fs::write(a.0.join("Figuren/Drache/foto.jpg"), b"jpg").unwrap();
    std::fs::write(a.0.join("Figuren/Drache/anleitung.pdf"), b"%PDF").unwrap();
    std::fs::write(a.0.join("Vase.zip"), b"PK").unwrap();
    std::fs::write(a.0.join("Thumbs.db"), b"x").unwrap();
    std::fs::create_dir_all(a.0.join("Figuren/Drache/@eaDir")).unwrap();
    std::fs::write(a.0.join("Figuren/Drache/@eaDir/SYNOFILE_THUMB_M.jpg"), b"nas").unwrap();
    // the Vault's shared metadata goes along, other hidden things do not
    std::fs::create_dir_all(a.0.join(".formply-vault/meta")).unwrap();
    std::fs::write(a.0.join(".formply-vault/meta/PC-A-1a2b3c.jsonl"), b"{\"t\":1}\n").unwrap();
    std::fs::write(a.0.join(".formply-vault/other.db"), b"x").unwrap();
    std::fs::write(d.0.join("Halter.formply"), b"design").unwrap();

    let mut va = device_in(&s, "PC A", &a.0, "vault", Scope::All);
    let mut vb = device_in(&s, "PC B", &b.0, "vault", Scope::All);
    let mut fd = device(&s, "FormPly", &d.0);
    assert_eq!(va.sync().unwrap().uploaded, 5, "ohne Thumbs.db, @eaDir und other.db, mit Metadaten");
    fd.sync().unwrap();
    assert_eq!(vb.sync().unwrap().downloaded, 5);
    assert_eq!(std::fs::read(b.0.join(".formply-vault/meta/PC-A-1a2b3c.jsonl")).unwrap(), b"{\"t\":1}\n");
    assert!(!b.0.join(".formply-vault/other.db").exists());
    assert!(!b.0.join("Figuren/Drache/@eaDir").exists());
    // A writes more metadata: B gets it
    std::fs::write(a.0.join(".formply-vault/meta/PC-A-1a2b3c.jsonl"), b"{\"t\":1}\n{\"t\":2}\n").unwrap();
    va.sync().unwrap();
    vb.sync().unwrap();
    assert_eq!(std::fs::read(b.0.join(".formply-vault/meta/PC-A-1a2b3c.jsonl")).unwrap(), b"{\"t\":1}\n{\"t\":2}\n");
    assert_eq!(std::fs::read(b.0.join("Figuren/Drache/foto.jpg")).unwrap(), b"jpg");
    assert!(!b.0.join("Halter.formply").exists(), "Design im Vault gelandet");
    assert!(!b.0.join("Thumbs.db").exists());
    fd.sync().unwrap();
    assert!(!d.0.join("Figuren").exists(), "Vault-Dateien in FormPly gelandet");
    assert!(!d.0.join("Vase.zip").exists());

    // delete on B: gone on A, and restorable from the server's trash
    std::fs::remove_file(b.0.join("Vase.zip")).unwrap();
    vb.sync().unwrap();
    va.sync().unwrap();
    assert!(!a.0.join("Vase.zip").exists());
    let usage = va.client.usage().unwrap();
    assert_eq!(usage.channel_items, Some(4));
    assert!(usage.channel_or_total() > 0);
}

/// A file whose name one device cannot create (here: a file stands where its folder would be;
/// on Windows also a name with `?` or `:`) is skipped there, and everything else still syncs.
/// It used to stop every run at that file: nothing newer came, nothing went up.
#[test]
fn a_name_one_device_cannot_create_does_not_block_the_rest() {
    let Ok(bin) = std::env::var("FORMPLY_SYNC_BIN") else {
        eprintln!("FORMPLY_SYNC_BIN not set: skipped");
        return;
    };
    let s = start(&bin);
    let (a, b) = (tempdir::Dir::new("na"), tempdir::Dir::new("nb"));
    std::fs::create_dir_all(a.0.join("Teile")).unwrap();
    std::fs::write(a.0.join("Teile/Halter.stl"), b"solid halter").unwrap();
    // on B "Teile" is a file (not a synced kind, so it stays here)
    std::fs::write(b.0.join("Teile"), b"notizen").unwrap();
    std::fs::write(b.0.join("VonB.stl"), b"solid b").unwrap();
    let mut da = device(&s, "PC A", &a.0);
    let mut db = device(&s, "PC B", &b.0);
    assert_eq!(da.sync().unwrap().uploaded, 1);
    std::fs::write(a.0.join("Danach.stl"), b"solid danach").unwrap();
    assert_eq!(da.sync().unwrap().uploaded, 1);

    let rep = db.sync().unwrap();
    assert_eq!((rep.downloaded, rep.uploaded), (1, 1), "the file after it came, B's own went up");
    assert_eq!(std::fs::read(b.0.join("Danach.stl")).unwrap(), b"solid danach");
    assert_eq!(std::fs::read(b.0.join("Teile")).unwrap(), b"notizen");
    // and the next runs do not stumble over it again
    assert_eq!(db.sync().unwrap(), formply_sync::Report::default());
    assert_eq!(da.sync().unwrap().downloaded, 1);
    assert_eq!(std::fs::read(a.0.join("VonB.stl")).unwrap(), b"solid b");
    assert_eq!(std::fs::read(a.0.join("Teile/Halter.stl")).unwrap(), b"solid halter");
}

/// Both devices change a file with a very long name: the conflict copy still fits, both versions
/// stay and the rest syncs. Its name used to be too long, which stopped every run.
#[test]
fn a_conflict_over_a_very_long_name_keeps_both() {
    let Ok(bin) = std::env::var("FORMPLY_SYNC_BIN") else {
        eprintln!("FORMPLY_SYNC_BIN not set: skipped");
        return;
    };
    let s = start(&bin);
    let (a, b) = (tempdir::Dir::new("la"), tempdir::Dir::new("lb"));
    let (changed, new) = (format!("{}.stl", "x".repeat(230)), format!("{}.stl", "y".repeat(251)));
    let mut da = device(&s, "PC A", &a.0);
    let mut db = device(&s, "PC B", &b.0);
    std::fs::write(a.0.join(&changed), b"solid 1").unwrap();
    da.sync().unwrap();
    db.sync().unwrap();
    for (dir, text) in [(&a.0, "solid from a"), (&b.0, "solid from pc b")] {
        std::fs::write(dir.join(&changed), text).unwrap();
        std::fs::write(dir.join(&new), text).unwrap();
    }
    da.sync().unwrap();
    assert_eq!(db.sync().unwrap().conflicts, 2);
    da.sync().unwrap();
    for (dir, first) in [(&a.0, 'x'), (&b.0, 'y'), (&a.0, 'y'), (&b.0, 'x')] {
        let mut texts: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_name().to_string_lossy().starts_with(first))
            .map(|e| std::fs::read_to_string(e.path()).unwrap())
            .collect();
        texts.sort();
        assert_eq!(texts, ["solid from a", "solid from pc b"]);
    }
    for d in [&mut da, &mut db] {
        assert_eq!(d.sync().unwrap(), formply_sync::Report::default());
    }
}

#[test]
fn two_devices_and_the_go_client_agree() {
    let Ok(bin) = std::env::var("FORMPLY_SYNC_BIN") else {
        eprintln!("FORMPLY_SYNC_BIN not set: skipped");
        return;
    };
    let s = start(&bin);

    // a wrong pin and a missing pin are both refused
    let bad = Client::new(&s.url, Some(&format!("sha256:{}", "ab".repeat(32)))).unwrap();
    assert!(bad.info().is_err(), "wrong pin accepted");
    assert!(Client::new(&s.url, None).unwrap().info().is_err(), "self-signed accepted without pin");
    // the app can show the pin to compare before trusting it
    assert_eq!(formply_sync::http::server_pin(&s.url).unwrap(), s.pin);

    let (pc_dir, ipad_dir) = (tempdir::Dir::new("pc"), tempdir::Dir::new("ipad"));
    let mut pc = device(&s, "Windows-PC", &pc_dir.0);
    let mut ipad = device(&s, "iPad", &ipad_dir.0);

    std::fs::create_dir_all(pc_dir.0.join("Projekte")).unwrap();
    std::fs::write(pc_dir.0.join("Projekte/Halterung.formply"), b"v1").unwrap();
    let big: Vec<u8> = (0..3_500_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(pc_dir.0.join("Gehaeuse.step"), &big).unwrap();
    assert_eq!(pc.sync().unwrap().uploaded, 2);
    assert_eq!(ipad.sync().unwrap().downloaded, 2);
    assert_eq!(std::fs::read(ipad_dir.0.join("Gehaeuse.step")).unwrap(), big);

    // edit on iPad, back to PC
    std::fs::write(ipad_dir.0.join("Projekte/Halterung.formply"), b"v2 vom iPad").unwrap();
    ipad.sync().unwrap();
    pc.sync().unwrap();
    assert_eq!(std::fs::read(pc_dir.0.join("Projekte/Halterung.formply")).unwrap(), b"v2 vom iPad");

    // both edit: both versions survive
    std::fs::write(pc_dir.0.join("Projekte/Halterung.formply"), b"PC").unwrap();
    std::fs::write(ipad_dir.0.join("Projekte/Halterung.formply"), b"iPad").unwrap();
    pc.sync().unwrap();
    assert_eq!(ipad.sync().unwrap().conflicts, 1);
    pc.sync().unwrap();
    ipad.sync().unwrap();
    let names = |d: &std::path::Path| std::fs::read_dir(d.join("Projekte")).unwrap().map(|e| std::fs::read(e.unwrap().path()).unwrap()).collect::<Vec<_>>();
    for d in [&pc_dir.0, &ipad_dir.0] {
        let v = names(d);
        assert!(v.contains(&b"PC".to_vec()) && v.contains(&b"iPad".to_vec()), "a version was lost: {v:?}");
    }

    // delete on PC, gone on iPad
    std::fs::remove_file(pc_dir.0.join("Gehaeuse.step")).unwrap();
    pc.sync().unwrap();
    ipad.sync().unwrap();
    assert!(!ipad_dir.0.join("Gehaeuse.step").exists());

    // only what FormPly3D opens is synced; pictures, PDFs and archives stay on their device
    for other in ["Foto.jpg", "Anleitung.pdf", "Archiv.zip"] {
        std::fs::write(pc_dir.0.join(other), b"nicht abgleichen").unwrap();
    }
    std::fs::write(pc_dir.0.join("Blech.dxf"), b"0\nSECTION").unwrap();
    assert_eq!(pc.sync().unwrap().uploaded, 1);
    assert_eq!(ipad.sync().unwrap().downloaded, 1);
    assert!(ipad_dir.0.join("Blech.dxf").exists());
    assert!(!ipad_dir.0.join("Anleitung.pdf").exists());
    assert!(pc_dir.0.join("Foto.jpg").exists());

    // the Go reference client reads what the Rust client wrote
    if let Ok(cli) = std::env::var("FORMPLY_SYNC_CLI") {
        let go_dir = tempdir::Dir::new("go");
        let cfg = go_dir.0.join("cfg.json");
        let run = |args: &[&str]| {
            let out = Command::new(&cli)
                .args(args)
                .env("FORMPLY_CLI_CONFIG", &cfg)
                .env("FORMPLY_PASSWORD", "ein-gutes-passwort")
                .env("FORMPLY_PASSPHRASE", "unsere gemeinsame sync passphrase")
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        run(&["login", "--server", &s.url, "--pin", &s.pin, "--user", "peter", "--device", "Go"]);
        let folder = go_dir.0.join("sync");
        run(&["sync", folder.to_str().unwrap()]);
        let go_files = names(&folder);
        assert!(go_files.contains(&b"PC".to_vec()) && go_files.contains(&b"iPad".to_vec()), "Go client sees {go_files:?}");
        // and the other way round
        std::fs::write(folder.join("Vom-Go-Client.formply"), b"aus Go").unwrap();
        run(&["sync", folder.to_str().unwrap()]);
        pc.sync().unwrap();
        assert_eq!(std::fs::read(pc_dir.0.join("Vom-Go-Client.formply")).unwrap(), b"aus Go");
        // what another client uploaded but FormPly3D cannot open is not downloaded
        std::fs::write(folder.join("Rechnung.pdf"), b"pdf").unwrap();
        run(&["sync", folder.to_str().unwrap()]);
        pc.sync().unwrap();
        assert!(!pc_dir.0.join("Rechnung.pdf").exists());
    }
}

/// A file over the server's limit is left out with a note; the rest still syncs.
#[test]
fn too_large_files_are_skipped() {
    let Ok(bin) = std::env::var("FORMPLY_SYNC_BIN") else {
        eprintln!("FORMPLY_SYNC_BIN not set: skipped");
        return;
    };
    let s = start_with(&bin, &[("FORMPLY_MAX_BLOB_MB", "1")]);
    let (a, b) = (tempdir::Dir::new("ta"), tempdir::Dir::new("tb"));
    std::fs::write(a.0.join("gross.stl"), vec![7u8; 2 << 20]).unwrap();
    std::fs::write(a.0.join("klein.stl"), b"solid klein").unwrap();
    let mut va = device_in(&s, "PC A", &a.0, "vault", Scope::All);
    let mut vb = device_in(&s, "PC B", &b.0, "vault", Scope::All);
    let rep = va.sync().unwrap();
    assert_eq!((rep.uploaded, rep.skipped), (1, 1));
    assert!(rep.to_string().contains("zu groß"), "{rep}");
    assert_eq!(vb.sync().unwrap().downloaded, 1);
    assert!(!b.0.join("gross.stl").exists());
    // the next run does not stumble over it either
    assert_eq!(va.sync().unwrap().skipped, 1);
}
