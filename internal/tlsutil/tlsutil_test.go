package tlsutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPinSurvivesRenewalAndHostChange(t *testing.T) {
	dir := t.TempDir()
	c1, self, err := LoadOrCreate("", "", dir, []string{"nas.local"})
	if err != nil || !self {
		t.Fatal(err)
	}
	fp1, _ := Fingerprint(c1)
	// same hosts, or empty host entries: reuse as is
	c2, _, _ := LoadOrCreate("", "", dir, []string{"", "nas.local"})
	if fp2, _ := Fingerprint(c2); fp2 != fp1 {
		t.Fatal("certificate changed although hosts did not")
	}
	// new host name: new certificate, same key => same pin
	before, _ := os.ReadFile(filepath.Join(dir, "cert.pem"))
	c3, _, _ := LoadOrCreate("", "", dir, []string{"nas.local", "192.168.1.10"})
	after, _ := os.ReadFile(filepath.Join(dir, "cert.pem"))
	if string(before) == string(after) {
		t.Fatal("certificate not reissued for the new host")
	}
	if fp3, _ := Fingerprint(c3); fp3 != fp1 {
		t.Fatal("pin changed on reissue")
	}
	c4, err := LoadExisting("", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	if fp4, _ := Fingerprint(c4); fp4 != fp1 {
		t.Fatal("LoadExisting returned another key")
	}
	if _, err := LoadExisting("", "", t.TempDir()); err == nil {
		t.Fatal("LoadExisting created a certificate")
	}
}

func TestPinnedClientConfigValidation(t *testing.T) {
	if _, err := PinnedClientConfig("md5:abc"); err == nil {
		t.Fatal("bad pin accepted")
	}
	if c, err := PinnedClientConfig(""); err != nil || c.InsecureSkipVerify {
		t.Fatal("empty pin must use normal verification")
	}
}

func TestRotateMakesANewKeyAndHolderServesIt(t *testing.T) {
	dir := t.TempDir()
	c1, _, err := LoadOrCreate("", "", dir, []string{"nas.local"})
	if err != nil {
		t.Fatal(err)
	}
	fp1, _ := Fingerprint(c1)
	h := NewHolder(c1)
	cfg := h.Config()
	c2, err := Rotate(dir, []string{"nas.local"})
	if err != nil {
		t.Fatal(err)
	}
	fp2, _ := Fingerprint(c2)
	if fp2 == fp1 {
		t.Fatal("rotation kept the key")
	}
	// the files on disk are the new pair, and a restart keeps it
	c3, _, _ := LoadOrCreate("", "", dir, []string{"nas.local"})
	if fp3, _ := Fingerprint(c3); fp3 != fp2 {
		t.Fatal("restart after rotation changed the key again")
	}
	if got, _ := cfg.GetCertificate(nil); got.Certificate[0] == nil {
		t.Fatal("holder empty")
	}
	h.Set(c2)
	got, _ := cfg.GetCertificate(nil)
	if fp, _ := Fingerprint(*got); fp != fp2 {
		t.Fatal("holder still serves the old certificate")
	}
	if _, err := os.Stat(filepath.Join(dir, "key.pem.new")); !os.IsNotExist(err) {
		t.Fatal("temporary file left behind")
	}
}
