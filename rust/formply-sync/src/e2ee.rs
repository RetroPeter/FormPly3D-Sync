//! FPE1: FormPly3D's end-to-end encryption, byte for byte as specified in `docs/PROTOCOL.md`
//! (checked against the Go server's test vectors in `pkg/e2ee/testdata/vectors.json`).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hkdf::Hkdf;
use sha2::Sha256;
use std::io::{Read, Write};

/// PBKDF2 iterations for the sync passphrase.
pub const KDF_ITERATIONS: u32 = 600_000;
/// Plaintext bytes per sealed chunk.
pub const CHUNK: usize = 1 << 20;
const TAG: usize = 16;
const NONCE: usize = 12;
const MAGIC: &[u8; 4] = b"FPE1";
const VERSION: u8 = 1;
const KEY_CHECK: &[u8] = b"formply-key-check-v1";

#[derive(Debug)]
pub enum CryptoError {
    /// Wrong passphrase, or the data was changed, cut short, reordered or moved to another item.
    Decrypt,
    Format(String),
    Io(std::io::Error),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::Decrypt => write!(f, "Entschlüsselung fehlgeschlagen (falsche Sync-Passphrase oder veränderte Daten)"),
            CryptoError::Format(m) => write!(f, "{m}"),
            CryptoError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<std::io::Error> for CryptoError {
    fn from(e: std::io::Error) -> Self {
        CryptoError::Io(e)
    }
}

type Result<T> = std::result::Result<T, CryptoError>;

/// The keys derived from the sync passphrase.
#[derive(Clone)]
pub struct Keys {
    blob: [u8; 32],
    meta: [u8; 32],
    check: [u8; 32],
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys(…)")
    }
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| CryptoError::Format(format!("Zufallszahlen nicht verfügbar: {e}")))?;
    Ok(b)
}

fn cipher(key: &[u8; 32]) -> Result<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Format("ungültiger Schlüssel".into()))
}

impl Keys {
    /// Derives the keys (slow on purpose: 600 000 PBKDF2 rounds).
    pub fn derive(passphrase: &str, salt_b64: &str) -> Result<Keys> {
        Self::derive_with(passphrase, salt_b64, KDF_ITERATIONS)
    }

    pub fn derive_with(passphrase: &str, salt_b64: &str, iterations: u32) -> Result<Keys> {
        if passphrase.is_empty() {
            return Err(CryptoError::Format("leere Passphrase".into()));
        }
        let salt = B64.decode(salt_b64).map_err(|_| CryptoError::Format("ungültiges Salt".into()))?;
        if salt.len() < 16 {
            return Err(CryptoError::Format("ungültiges Salt".into()));
        }
        let mut master = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), &salt, iterations, &mut master);
        let hk = Hkdf::<Sha256>::new(None, &master);
        let sub = |info: &str| -> Result<[u8; 32]> {
            let mut k = [0u8; 32];
            hk.expand(info.as_bytes(), &mut k).map_err(|_| CryptoError::Format("HKDF".into()))?;
            Ok(k)
        };
        Ok(Keys { blob: sub("formply/blob/v1")?, meta: sub("formply/meta/v1")?, check: sub("formply/check/v1")? })
    }

    /// The raw subkeys (blob, meta, check), for test vectors.
    pub fn raw(&self) -> ([u8; 32], [u8; 32], [u8; 32]) {
        (self.blob, self.meta, self.check)
    }

    /// Encrypts `src` into the FPE1 stream for item `id`.
    pub fn encrypt_blob(&self, src: &mut dyn Read, dst: &mut dyn Write, id: &str) -> Result<()> {
        self.encrypt_blob_with(src, dst, id, random::<NONCE>()?)
    }

    pub fn encrypt_blob_with(&self, src: &mut dyn Read, dst: &mut dyn Write, id: &str, base: [u8; NONCE]) -> Result<()> {
        let c = cipher(&self.blob)?;
        dst.write_all(MAGIC)?;
        dst.write_all(&[VERSION])?;
        dst.write_all(&base)?;
        let mut cur = vec![0u8; CHUNK];
        let mut next = vec![0u8; CHUNK];
        let mut n = read_full(src, &mut cur)?;
        let mut i: u64 = 0;
        loop {
            let mut m = 0;
            let fin = if n < CHUNK {
                true
            } else {
                m = read_full(src, &mut next)?;
                m == 0
            };
            let aad = chunk_aad(id, i, fin);
            let ct = c
                .encrypt(&chunk_nonce(&base, i).into(), Payload { msg: cur.get(..n).unwrap_or_default(), aad: &aad })
                .map_err(|_| CryptoError::Decrypt)?;
            dst.write_all(&ct)?;
            if fin {
                return Ok(());
            }
            std::mem::swap(&mut cur, &mut next);
            n = m;
            i += 1;
        }
    }

    /// Decrypts an FPE1 stream for item `id`. A chunk's plaintext is written only after it
    /// authenticated; on error the caller discards what was written.
    pub fn decrypt_blob(&self, src: &mut dyn Read, dst: &mut dyn Write, id: &str) -> Result<()> {
        let c = cipher(&self.blob)?;
        let mut hdr = [0u8; 4 + 1 + NONCE];
        if read_full(src, &mut hdr)? != hdr.len() {
            return Err(CryptoError::Decrypt);
        }
        if &hdr[..4] != MAGIC || hdr[4] != VERSION {
            return Err(CryptoError::Format("keine FormPly-verschlüsselte Datei".into()));
        }
        let mut base = [0u8; NONCE];
        base.copy_from_slice(&hdr[5..]);
        let mut buf = vec![0u8; CHUNK + TAG];
        // one byte of look-ahead tells a full final chunk apart from a full middle one
        let mut peek: Option<u8> = None;
        let mut i: u64 = 0;
        loop {
            let mut filled = 0;
            if let Some(b) = peek.take() {
                if let Some(first) = buf.first_mut() {
                    *first = b;
                }
                filled = 1;
            }
            filled += read_full(src, buf.get_mut(filled..).unwrap_or_default())?;
            if filled < TAG {
                return Err(CryptoError::Decrypt);
            }
            let mut fin = filled < buf.len();
            if !fin {
                let mut one = [0u8; 1];
                if read_full(src, &mut one)? == 0 {
                    fin = true;
                } else {
                    peek = Some(one[0]);
                }
            }
            let aad = chunk_aad(id, i, fin);
            let pt = c
                .decrypt(&chunk_nonce(&base, i).into(), Payload { msg: buf.get(..filled).unwrap_or_default(), aad: &aad })
                .map_err(|_| CryptoError::Decrypt)?;
            dst.write_all(&pt)?;
            if fin {
                return Ok(());
            }
            i += 1;
        }
    }

    /// Seals item metadata: base64(nonce ‖ ciphertext).
    pub fn encrypt_meta(&self, id: &str, plain: &[u8]) -> Result<String> {
        self.encrypt_meta_with(id, plain, random::<NONCE>()?)
    }

    pub fn encrypt_meta_with(&self, id: &str, plain: &[u8], nonce: [u8; NONCE]) -> Result<String> {
        let aad = format!("formply/v1|{id}|meta");
        let ct = cipher(&self.meta)?.encrypt(&nonce.into(), Payload { msg: plain, aad: aad.as_bytes() }).map_err(|_| CryptoError::Decrypt)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(B64.encode(out))
    }

    pub fn decrypt_meta(&self, id: &str, sealed: &str) -> Result<Vec<u8>> {
        let raw = B64.decode(sealed).map_err(|_| CryptoError::Decrypt)?;
        if raw.len() < NONCE + TAG {
            return Err(CryptoError::Decrypt);
        }
        let (nonce, ct) = raw.split_at(NONCE);
        let aad = format!("formply/v1|{id}|meta");
        let nonce = <&Nonce<_>>::try_from(nonce).map_err(|_| CryptoError::Decrypt)?;
        cipher(&self.meta)?.decrypt(nonce, Payload { msg: ct, aad: aad.as_bytes() }).map_err(|_| CryptoError::Decrypt)
    }

    /// The value the first device stores so others can recognise a wrong passphrase.
    pub fn key_check(&self) -> Result<String> {
        let nonce = random::<NONCE>()?;
        let ct = cipher(&self.check)?.encrypt(&nonce.into(), Payload { msg: KEY_CHECK, aad: b"formply/v1|keycheck" }).map_err(|_| CryptoError::Decrypt)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        Ok(B64.encode(out))
    }

    pub fn verify_key_check(&self, sealed: &str) -> bool {
        let Ok(raw) = B64.decode(sealed) else { return false };
        if raw.len() < NONCE + TAG {
            return false;
        }
        let (nonce, ct) = raw.split_at(NONCE);
        let Ok(c) = cipher(&self.check) else { return false };
        let Ok(nonce) = <&Nonce<_>>::try_from(nonce) else { return false };
        c.decrypt(nonce, Payload { msg: ct, aad: b"formply/v1|keycheck" }).is_ok_and(|p| p == KEY_CHECK)
    }
}

fn chunk_nonce(base: &[u8; NONCE], i: u64) -> [u8; NONCE] {
    let mut n = *base;
    for (dst, src) in n[4..].iter_mut().zip(i.to_be_bytes()) {
        *dst ^= src;
    }
    n
}

fn chunk_aad(id: &str, i: u64, fin: bool) -> Vec<u8> {
    let mut a = format!("formply/v1|{id}|blob|").into_bytes();
    a.extend_from_slice(&i.to_be_bytes());
    a.push(u8::from(fin));
    a
}

/// Length of the FPE1 stream for `n` plaintext bytes.
pub fn encrypted_size(n: u64) -> u64 {
    let chunks = n.div_ceil(CHUNK as u64).max(1);
    17 + n + chunks * TAG as u64
}

fn read_full(r: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(buf.get_mut(n..).unwrap_or_default()) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn hexd(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    /// The Go server's test vectors: same keys, same bytes.
    #[test]
    fn matches_the_server_test_vectors() {
        let raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../pkg/e2ee/testdata/vectors.json")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let s = |k: &str| v[k].as_str().unwrap().to_string();
        let iterations = u32::try_from(v["iterations"].as_u64().unwrap()).unwrap();
        let k = Keys::derive_with(&s("passphrase"), &s("salt_b64"), iterations).unwrap();
        let (b, m, c) = k.raw();
        assert_eq!(hex::encode(b), s("blob_key_hex"));
        assert_eq!(hex::encode(m), s("meta_key_hex"));
        assert_eq!(hex::encode(c), s("check_key_hex"));

        let mut base = [0u8; 12];
        base.copy_from_slice(&hexd(&s("base_nonce_hex")));
        let mut out = Vec::new();
        k.encrypt_blob_with(&mut hexd(&s("plaintext_hex")).as_slice(), &mut out, &s("item_id"), base).unwrap();
        assert_eq!(hex::encode(&out), s("blob_hex"));
        let mut back = Vec::new();
        k.decrypt_blob(&mut out.as_slice(), &mut back, &s("item_id")).unwrap();
        assert_eq!(back, hexd(&s("plaintext_hex")));

        let mut mn = [0u8; 12];
        mn.copy_from_slice(&hexd(&s("meta_nonce_hex")));
        assert_eq!(k.encrypt_meta_with(&s("item_id"), s("meta_plaintext").as_bytes(), mn).unwrap(), s("meta_b64"));
        assert_eq!(k.decrypt_meta(&s("item_id"), &s("meta_b64")).unwrap(), s("meta_plaintext").into_bytes());
    }

    #[test]
    fn round_trips_and_detects_tampering() {
        let k = Keys::derive_with("eine passphrase", "AAECAwQFBgcICQoLDA0ODw==", 1000).unwrap();
        for n in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK + 7] {
            let pt: Vec<u8> = (0..n).map(|i| (i * 31 % 251) as u8).collect();
            let mut ct = Vec::new();
            k.encrypt_blob(&mut pt.as_slice(), &mut ct, "x").unwrap();
            assert_eq!(ct.len() as u64, encrypted_size(n as u64), "size for {n}");
            let mut back = Vec::new();
            k.decrypt_blob(&mut ct.as_slice(), &mut back, "x").unwrap();
            assert_eq!(back, pt);
            let mut cut = ct.clone();
            cut.pop();
            assert!(k.decrypt_blob(&mut cut.as_slice(), &mut Vec::new(), "x").is_err(), "truncation {n}");
            assert!(k.decrypt_blob(&mut ct.as_slice(), &mut Vec::new(), "y").is_err(), "moved item {n}");
            if n >= CHUNK {
                // dropping the last chunk at a chunk boundary must not pass
                let full = 17 + CHUNK + TAG;
                assert!(k.decrypt_blob(&mut &ct[..full], &mut Vec::new(), "x").is_err() || n == CHUNK, "dropped tail {n}");
            }
        }
        let kc = k.key_check().unwrap();
        assert!(k.verify_key_check(&kc));
        let other = Keys::derive_with("andere passphrase", "AAECAwQFBgcICQoLDA0ODw==", 1000).unwrap();
        assert!(!other.verify_key_check(&kc));
    }
}
