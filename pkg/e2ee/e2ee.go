// Package e2ee implements Formply's client-side end-to-end encryption.
//
// The sync server never sees plaintext: designs and their metadata are
// encrypted on the device before upload. The format is documented in
// docs/PROTOCOL.md so that the Rust apps (Windows, iOS) can implement the
// exact same bytes; test vectors live in testdata/vectors.json.
//
// Keys
//
//	master  = PBKDF2-HMAC-SHA256(passphrase, salt = account e2e_salt, 600000 iterations, 32 bytes)
//	blobKey = HKDF-SHA256(master, salt = nil, info = "formply/blob/v1", 32 bytes)
//	metaKey = HKDF-SHA256(master, salt = nil, info = "formply/meta/v1", 32 bytes)
//	checkKey= HKDF-SHA256(master, salt = nil, info = "formply/check/v1", 32 bytes)
//
// Blob format ("FPE1", chunked AES-256-GCM, safe against truncation and reordering)
//
//	magic "FPE1" | version 0x01 | base nonce (12 bytes) | chunk 0 | chunk 1 | ... | chunk n
//
// Every chunk holds up to ChunkSize (1 MiB) plaintext bytes and is sealed
// separately: ciphertext length = plaintext length + 16. All chunks but the
// last are full. The nonce of chunk i is the base nonce with its last eight
// bytes XORed with i (big endian). The associated data binds each chunk to
// its item, position and whether it is the final one:
//
//	"formply/v1|" + itemID + "|blob|" + uint64be(i) + finalFlag (0x00 or 0x01)
package e2ee

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// KDFIterations is the PBKDF2 iteration count (OWASP 2023 recommendation for SHA-256).
	KDFIterations = 600_000
	// ChunkSize is the plaintext size of one sealed chunk.
	ChunkSize = 1 << 20
	tagSize   = 16
	nonceSize = 12
	version   = 0x01
)

var magic = []byte("FPE1")

// ErrDecrypt is returned for any authentication failure: wrong key, a
// modified, truncated, reordered or swapped blob.
var ErrDecrypt = errors.New("e2ee: decryption failed (wrong passphrase or tampered data)")

// Keys holds the per-purpose subkeys derived from the sync passphrase.
type Keys struct {
	blob, meta, check []byte
}

// DeriveKeys turns the user's sync passphrase and the account's e2e salt
// (base64, from the server) into the encryption keys. It is deliberately slow.
func DeriveKeys(passphrase string, saltB64 string) (*Keys, error) {
	return deriveKeys(passphrase, saltB64, KDFIterations)
}

func deriveKeys(passphrase, saltB64 string, iter int) (*Keys, error) {
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil || len(salt) < 16 {
		return nil, fmt.Errorf("e2ee: invalid salt")
	}
	if passphrase == "" {
		return nil, fmt.Errorf("e2ee: empty passphrase")
	}
	master, err := pbkdf2.Key(sha256.New, passphrase, salt, iter, 32)
	if err != nil {
		return nil, err
	}
	sub := func(info string) []byte {
		k, err := hkdf.Key(sha256.New, master, nil, info, 32)
		if err != nil {
			panic(err) // only fails for absurd lengths
		}
		return k
	}
	return &Keys{blob: sub("formply/blob/v1"), meta: sub("formply/meta/v1"), check: sub("formply/check/v1")}, nil
}

func gcm(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

func chunkNonce(base []byte, i uint64) []byte {
	n := make([]byte, nonceSize)
	copy(n, base)
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], i)
	for j := 0; j < 8; j++ {
		n[4+j] ^= ctr[j]
	}
	return n
}

func chunkAAD(itemID string, i uint64, final bool) []byte {
	a := []byte("formply/v1|" + itemID + "|blob|")
	a = binary.BigEndian.AppendUint64(a, i)
	if final {
		return append(a, 1)
	}
	return append(a, 0)
}

// EncryptBlob reads plaintext from src and writes the FPE1 stream to dst.
func (k *Keys) EncryptBlob(dst io.Writer, src io.Reader, itemID string) error {
	return k.encryptBlob(dst, src, itemID, nil)
}

func (k *Keys) encryptBlob(dst io.Writer, src io.Reader, itemID string, fixedNonce []byte) error {
	aead := gcm(k.blob)
	base := fixedNonce
	if base == nil {
		base = make([]byte, nonceSize)
		if _, err := rand.Read(base); err != nil {
			return err
		}
	}
	hdr := append(append(append([]byte{}, magic...), version), base...)
	if _, err := dst.Write(hdr); err != nil {
		return err
	}
	cur := make([]byte, ChunkSize)
	next := make([]byte, ChunkSize)
	n, err := io.ReadFull(src, cur)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return err
	}
	out := make([]byte, 0, ChunkSize+tagSize)
	for i := uint64(0); ; i++ {
		final := n < ChunkSize
		var m int
		if !final {
			// Look ahead: a full chunk is final only if nothing follows it.
			m, err = io.ReadFull(src, next)
			if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
				return err
			}
			final = m == 0
		}
		out = aead.Seal(out[:0], chunkNonce(base, i), cur[:n], chunkAAD(itemID, i, final))
		if _, err := dst.Write(out); err != nil {
			return err
		}
		if final {
			return nil
		}
		cur, next, n = next, cur, m
	}
}

// DecryptBlob reads an FPE1 stream from src and writes the plaintext to dst.
// Plaintext of a chunk is only written after that chunk authenticated; on
// error the caller must discard what was written so far.
func (k *Keys) DecryptBlob(dst io.Writer, src io.Reader, itemID string) error {
	aead := gcm(k.blob)
	r := bufio.NewReaderSize(src, ChunkSize+tagSize)
	hdr := make([]byte, len(magic)+1+nonceSize)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return ErrDecrypt
	}
	if !bytes.Equal(hdr[:4], magic) || hdr[4] != version {
		return fmt.Errorf("e2ee: not a Formply encrypted blob")
	}
	base := hdr[5:]
	buf := make([]byte, ChunkSize+tagSize)
	plain := make([]byte, 0, ChunkSize)
	for i := uint64(0); ; i++ {
		n, err := io.ReadFull(r, buf)
		if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
			return err
		}
		if n < tagSize {
			return ErrDecrypt
		}
		final := n < len(buf)
		if !final {
			_, perr := r.Peek(1)
			final = perr == io.EOF
		}
		plain, err = aead.Open(plain[:0], chunkNonce(base, i), buf[:n], chunkAAD(itemID, i, final))
		if err != nil {
			return ErrDecrypt
		}
		if _, err := dst.Write(plain); err != nil {
			return err
		}
		if final {
			return nil
		}
	}
}

// EncryptMeta seals a small metadata document (file name, hashes, ...) and
// returns base64(nonce || ciphertext). AAD: "formply/v1|" + itemID + "|meta".
func (k *Keys) EncryptMeta(itemID string, plaintext []byte) (string, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return k.encryptMeta(itemID, plaintext, nonce), nil
}

func (k *Keys) encryptMeta(itemID string, plaintext, nonce []byte) string {
	ct := gcm(k.meta).Seal(append([]byte{}, nonce...), nonce, plaintext, []byte("formply/v1|"+itemID+"|meta"))
	return base64.StdEncoding.EncodeToString(ct)
}

// DecryptMeta reverses EncryptMeta.
func (k *Keys) DecryptMeta(itemID, sealed string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(raw) < nonceSize+tagSize {
		return nil, ErrDecrypt
	}
	pt, err := gcm(k.meta).Open(nil, raw[:nonceSize], raw[nonceSize:], []byte("formply/v1|"+itemID+"|meta"))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

const keyCheckPlain = "formply-key-check-v1"

// KeyCheck returns a value the first device stores on the server so later
// devices can tell a wrong passphrase apart before touching any design.
func (k *Keys) KeyCheck() (string, error) {
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm(k.check).Seal(append([]byte{}, nonce...), nonce, []byte(keyCheckPlain), []byte("formply/v1|keycheck"))
	return base64.StdEncoding.EncodeToString(ct), nil
}

// VerifyKeyCheck reports whether these keys match the stored key check.
func (k *Keys) VerifyKeyCheck(sealed string) bool {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(raw) < nonceSize+tagSize {
		return false
	}
	pt, err := gcm(k.check).Open(nil, raw[:nonceSize], raw[nonceSize:], []byte("formply/v1|keycheck"))
	return err == nil && string(pt) == keyCheckPlain
}

// NewSalt returns a fresh random e2e salt (base64), created by the server per account.
func NewSalt() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// EncryptedSize returns the length of the FPE1 stream for n plaintext bytes.
func EncryptedSize(n int64) int64 {
	chunks := (n + ChunkSize - 1) / ChunkSize
	if chunks == 0 {
		chunks = 1
	}
	return int64(len(magic)+1+nonceSize) + n + chunks*tagSize
}
