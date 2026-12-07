package store

import (
	"testing"
	"time"
)

func open(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir, Options{PasswordIterations: 1})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// What the admin tool changes beside the running server is taken over, not overwritten.
func TestAdminToolChangesSurviveTheServer(t *testing.T) {
	dir := t.TempDir()
	server := open(t, dir)
	if _, err := server.AddUser("anna", "geheimgeheim", true); err != nil {
		t.Fatal(err)
	}
	d, tok, err := server.Login("anna", "geheimgeheim", "PC", "")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // a newer modification time
	tool := open(t, dir)
	if _, err := tool.AddUser("ben", "geheimgeheim", false); err != nil {
		t.Fatal(err)
	}
	if err := tool.RevokeDevice("", d.ID); err != nil {
		t.Fatal(err)
	}
	// the server's next write keeps ben, and the revoked token no longer signs in
	if _, err := server.AddUser("carla", "geheimgeheim", false); err != nil {
		t.Fatal(err)
	}
	if _, ok := server.Authenticate(tok); ok {
		t.Fatal("revoked device still signs in")
	}
	names := map[string]bool{}
	for _, u := range open(t, dir).Users() {
		names[u.Name] = true
	}
	if !names["anna"] || !names["ben"] || !names["carla"] {
		t.Fatalf("accounts after both wrote: %v", names)
	}
}

// Devices not seen for DeviceIdle are signed out by the sweep.
func TestIdleDevicesAreSignedOut(t *testing.T) {
	s := open(t, t.TempDir())
	if _, err := s.AddUser("anna", "geheimgeheim", false); err != nil {
		t.Fatal(err)
	}
	_, tok, err := s.Login("anna", "geheimgeheim", "PC", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sweep(time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Authenticate(tok); !ok {
		t.Fatal("a fresh device was signed out")
	}
	if _, err := s.Sweep(time.Now().Add(DeviceIdle + time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Authenticate(tok); ok {
		t.Fatal("an idle device still signs in")
	}
}

func TestClipKeepsCharactersWhole(t *testing.T) {
	if got := clip("Gerät", 4); got != "Ger" {
		t.Fatalf("%q", got)
	}
	if got := clip("PC", 80); got != "PC" {
		t.Fatalf("%q", got)
	}
}
