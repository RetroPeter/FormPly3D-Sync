package e2ee

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"testing"
)

const testSalt = "AAECAwQFBgcICQoLDA0ODw==" // bytes 0..15

func testKeys(t *testing.T) *Keys {
	t.Helper()
	k, err := deriveKeys("correct horse battery staple", testSalt, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestBlobRoundTrip(t *testing.T) {
	k := testKeys(t)
	for _, n := range []int{0, 1, 1000, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3*ChunkSize + 17} {
		pt := make([]byte, n)
		rand.Read(pt)
		var ct bytes.Buffer
		if err := k.EncryptBlob(&ct, bytes.NewReader(pt), "item1"); err != nil {
			t.Fatal(err)
		}
		if int64(ct.Len()) != EncryptedSize(int64(n)) {
			t.Fatalf("n=%d: size %d, EncryptedSize says %d", n, ct.Len(), EncryptedSize(int64(n)))
		}
		var out bytes.Buffer
		if err := k.DecryptBlob(&out, bytes.NewReader(ct.Bytes()), "item1"); err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if !bytes.Equal(out.Bytes(), pt) {
			t.Fatalf("n=%d: plaintext mismatch", n)
		}
	}
}

func TestBlobTamper(t *testing.T) {
	k := testKeys(t)
	pt := make([]byte, 2*ChunkSize+5)
	rand.Read(pt)
	var buf bytes.Buffer
	k.EncryptBlob(&buf, bytes.NewReader(pt), "item1")
	ct := buf.Bytes()
	full := ChunkSize + tagSize
	hdr := 17
	cases := map[string][]byte{
		"flipped byte":       flip(ct, hdr+10),
		"truncated tail":     ct[:len(ct)-1],
		"dropped last chunk": ct[:hdr+2*full], // ends exactly at a chunk boundary
		"swapped chunks":     swap(ct, hdr, full),
		"empty":              ct[:hdr],
	}
	for name, c := range cases {
		if err := k.DecryptBlob(&bytes.Buffer{}, bytes.NewReader(c), "item1"); err == nil {
			t.Errorf("%s: tampering not detected", name)
		}
	}
	if err := k.DecryptBlob(&bytes.Buffer{}, bytes.NewReader(ct), "item2"); err == nil {
		t.Error("blob moved to another item id was accepted")
	}
	other, _ := deriveKeys("wrong passphrase", testSalt, 1000)
	if err := other.DecryptBlob(&bytes.Buffer{}, bytes.NewReader(ct), "item1"); err == nil {
		t.Error("wrong key accepted")
	}
}

func flip(b []byte, i int) []byte { c := append([]byte{}, b...); c[i] ^= 1; return c }

func swap(b []byte, hdr, full int) []byte {
	c := append([]byte{}, b...)
	a := append([]byte{}, c[hdr:hdr+full]...)
	copy(c[hdr:hdr+full], c[hdr+full:hdr+2*full])
	copy(c[hdr+full:hdr+2*full], a)
	return c
}

func TestMetaAndKeyCheck(t *testing.T) {
	k := testKeys(t)
	s, _ := k.EncryptMeta("a1", []byte(`{"path":"x.formply"}`))
	pt, err := k.DecryptMeta("a1", s)
	if err != nil || string(pt) != `{"path":"x.formply"}` {
		t.Fatal("meta round trip", err)
	}
	if _, err := k.DecryptMeta("a2", s); err == nil {
		t.Fatal("meta moved to another item was accepted")
	}
	kc, _ := k.KeyCheck()
	if !k.VerifyKeyCheck(kc) {
		t.Fatal("key check")
	}
	other, _ := deriveKeys("wrong passphrase", testSalt, 1000)
	if other.VerifyKeyCheck(kc) {
		t.Fatal("wrong key passed key check")
	}
}

// ---- test vectors for the Rust implementation (docs/PROTOCOL.md) ----

var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

type vectors struct {
	Passphrase string `json:"passphrase"`
	Salt       string `json:"salt_b64"`
	Iterations int    `json:"iterations"`
	BlobKey    string `json:"blob_key_hex"`
	MetaKey    string `json:"meta_key_hex"`
	CheckKey   string `json:"check_key_hex"`
	ItemID     string `json:"item_id"`
	Nonce      string `json:"base_nonce_hex"`
	Plain      string `json:"plaintext_hex"`
	Blob       string `json:"blob_hex"`
	MetaNonce  string `json:"meta_nonce_hex"`
	MetaPlain  string `json:"meta_plaintext"`
	Meta       string `json:"meta_b64"`
}

func TestVectors(t *testing.T) {
	v := vectors{Passphrase: "FormPly 3D test passphrase", Salt: testSalt, Iterations: KDFIterations,
		ItemID: "fVectorItem01", Nonce: "000102030405060708090a0b", Plain: hex.EncodeToString([]byte("Hello FormPly 3D")),
		MetaNonce: "0f0e0d0c0b0a090807060504", MetaPlain: `{"v":1,"path":"Halterung.formply"}`}
	k, err := deriveKeys(v.Passphrase, v.Salt, v.Iterations)
	if err != nil {
		t.Fatal(err)
	}
	v.BlobKey, v.MetaKey, v.CheckKey = hex.EncodeToString(k.blob), hex.EncodeToString(k.meta), hex.EncodeToString(k.check)
	nonce, _ := hex.DecodeString(v.Nonce)
	pt, _ := hex.DecodeString(v.Plain)
	var buf bytes.Buffer
	if err := k.encryptBlob(&buf, bytes.NewReader(pt), v.ItemID, nonce); err != nil {
		t.Fatal(err)
	}
	v.Blob = hex.EncodeToString(buf.Bytes())
	mn, _ := hex.DecodeString(v.MetaNonce)
	v.Meta = k.encryptMeta(v.ItemID, []byte(v.MetaPlain), mn)
	got, _ := json.MarshalIndent(v, "", "  ")
	if *update {
		if err := os.WriteFile("testdata/vectors.json", append(got, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal("missing testdata/vectors.json, run go test -run TestVectors -update")
	}
	if !bytes.Equal(bytes.TrimSpace(want), bytes.TrimSpace(got)) {
		t.Fatal("encryption output differs from testdata/vectors.json")
	}
}
