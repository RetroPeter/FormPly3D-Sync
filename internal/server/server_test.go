package server_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RetroPeter/FormPly3D-Sync/internal/netguard"
	"github.com/RetroPeter/FormPly3D-Sync/internal/server"
	"github.com/RetroPeter/FormPly3D-Sync/internal/store"
	"github.com/RetroPeter/FormPly3D-Sync/internal/tlsutil"
	"github.com/RetroPeter/FormPly3D-Sync/pkg/client"
	"github.com/RetroPeter/FormPly3D-Sync/pkg/e2ee"
	"github.com/RetroPeter/FormPly3D-Sync/pkg/syncer"
)

const pw = "sehr-geheimes-passwort"

type env struct {
	ts  *httptest.Server
	st  *store.Store
	pin string
	dir string // where the store keeps its data
}

func newEnv(t *testing.T, maxBlob int64) *env {
	t.Helper()
	st, err := store.Open(t.TempDir(), store.Options{PasswordIterations: 1000, KeepRevisions: 3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddUser("peter", pw, true); err != nil {
		t.Fatal(err)
	}
	h := server.New(st, server.Config{Guard: &netguard.Guard{Mode: netguard.ModeHTTPS}, MaxBlobBytes: maxBlob, HSTS: true,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	ts := httptest.NewUnstartedServer(h)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(func() { h.Shutdown(); ts.Close() })
	leaf := ts.Certificate()
	return &env{ts: ts, st: st, pin: tlsutil.SPKIFingerprint(leaf)}
}

func (e *env) client(t *testing.T) *client.Client {
	t.Helper()
	c, err := client.New(e.ts.URL, e.pin)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (e *env) login(t *testing.T, device string) *client.Client {
	t.Helper()
	c := e.client(t)
	if _, _, err := c.Login(context.Background(), "peter", pw, device); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPinRejectsOtherServer(t *testing.T) {
	e := newEnv(t, 1<<20)
	c, _ := client.New(e.ts.URL, "sha256:"+strings.Repeat("ab", 32))
	if _, err := c.Info(context.Background()); err == nil {
		t.Fatal("connection with a wrong pin succeeded")
	}
}

func TestAuthAndRateLimit(t *testing.T) {
	e := newEnv(t, 1<<20)
	ctx := context.Background()
	c := e.client(t)
	if _, _, err := c.Changes(ctx, 0); err == nil {
		t.Fatal("changes without token succeeded")
	}
	for i := 0; i < 10; i++ {
		if _, _, err := c.Login(ctx, "peter", "falsches-passwort", "x"); err == nil {
			t.Fatal("bad login succeeded")
		}
	}
	_, _, err := c.Login(ctx, "peter", pw, "x")
	if ae, ok := err.(*client.APIError); !ok || ae.Status != 429 {
		t.Fatalf("expected rate limit, got %v", err)
	}
}

func TestItemsLifecycle(t *testing.T) {
	e := newEnv(t, 1<<20)
	ctx := context.Background()
	a := e.login(t, "PC")
	b := e.login(t, "iPad")

	it, err := a.Put(ctx, "item1", 0, "meta1", strings.NewReader("cipher-v1"), 9)
	if err != nil || it.Rev != 1 {
		t.Fatalf("create: %v %+v", err, it)
	}
	if _, err := b.Put(ctx, "item1", 0, "", strings.NewReader("x"), 1); err == nil {
		t.Fatal("second create succeeded")
	}
	if _, err := b.Put(ctx, "item1", 1, "meta2", strings.NewReader("cipher-v2"), 9); err != nil {
		t.Fatal(err)
	}
	_, err = a.Put(ctx, "item1", 1, "meta3", strings.NewReader("stale"), 5)
	cur, ok := client.IsConflict(err)
	if !ok || cur == nil || cur.Rev != 2 {
		t.Fatalf("expected conflict with current rev 2, got %v", err)
	}
	got, body, err := a.Get(ctx, "item1")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(body)
	body.Close()
	if string(data) != "cipher-v2" || got.Meta != "meta2" || got.Rev != 2 {
		t.Fatalf("get: %q %+v", data, got)
	}
	items, seq, err := b.Changes(ctx, 0)
	if err != nil || len(items) != 1 || seq != 2 {
		t.Fatalf("changes: %v %d %+v", err, seq, items)
	}
	if _, err := a.Delete(ctx, "item1", 1); err == nil {
		t.Fatal("delete with stale rev succeeded")
	}
	if _, err := a.Delete(ctx, "item1", 2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Get(ctx, "item1"); !client.IsNotFound(err) {
		t.Fatalf("deleted item still readable: %v", err)
	}
	items, _, _ = b.Changes(ctx, 2)
	if len(items) != 1 || !items[0].Deleted {
		t.Fatalf("tombstone missing: %+v", items)
	}
	// re-create after delete
	if _, err := a.Put(ctx, "item1", 0, "", strings.NewReader("again"), 5); err != nil {
		t.Fatal(err)
	}
}

func TestValidationAndLimits(t *testing.T) {
	e := newEnv(t, 100)
	ctx := context.Background()
	a := e.login(t, "PC")
	if _, err := a.Put(ctx, "big", 0, "", bytes.NewReader(make([]byte, 101)), 101); err == nil {
		t.Fatal("oversized upload accepted")
	}
	if _, err := a.Put(ctx, "big", 0, "", bytes.NewReader(make([]byte, 101)), -1); err == nil {
		t.Fatal("oversized chunked upload accepted")
	}
	for _, id := range []string{"..", "a%2Fb", strings.Repeat("x", 65)} {
		if _, err := a.Put(ctx, id, 0, "", strings.NewReader("x"), 1); err == nil {
			t.Fatalf("bad id %q accepted", id)
		}
	}
	req, _ := http.NewRequest("PUT", e.ts.URL+"/api/v1/items/x", strings.NewReader("x"))
	req.Header.Set("Authorization", "Bearer "+a.Token)
	resp, err := a.HTTP.Do(req)
	if err != nil || resp.StatusCode != http.StatusPreconditionRequired {
		t.Fatalf("missing precondition: %v %v", err, resp.StatusCode)
	}
	if resp.Header.Get("Strict-Transport-Security") == "" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("security headers missing")
	}
}

func TestLogoutAndRevoke(t *testing.T) {
	e := newEnv(t, 1<<20)
	ctx := context.Background()
	a := e.login(t, "PC")
	b := e.login(t, "iPad")
	if err := a.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Account(ctx); err == nil {
		t.Fatal("token valid after logout")
	}
	if _, err := b.Account(ctx); err != nil {
		t.Fatal("other device affected by logout")
	}
	if err := e.st.SetPassword("peter", "ein-neues-passwort"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Account(ctx); err == nil {
		t.Fatal("token valid after password change")
	}
}

func TestKeyCheckOnlyOnce(t *testing.T) {
	e := newEnv(t, 1<<20)
	ctx := context.Background()
	a := e.login(t, "PC")
	if err := a.SetKeyCheck(ctx, "kc1"); err != nil {
		t.Fatal(err)
	}
	if err := a.SetKeyCheck(ctx, "kc2"); err == nil {
		t.Fatal("key check overwritten")
	}
	acc, _ := a.Account(ctx)
	if acc.KeyCheck != "kc1" || acc.E2ESalt == "" {
		t.Fatalf("account: %+v", acc)
	}
}

func TestLiveEvents(t *testing.T) {
	e := newEnv(t, 1<<20)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	a := e.login(t, "PC")
	b := e.login(t, "iPad")
	got := make(chan client.Event, 4)
	go b.Events(ctx, func(ev client.Event) { got <- ev })
	if ev := <-got; ev.Type != "hello" {
		t.Fatalf("first event %+v", ev)
	}
	if _, err := a.Put(ctx, "live", 0, "", strings.NewReader("x"), 1); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-got:
		if ev.Type != "change" || ev.ID != "live" || ev.Rev != 1 {
			t.Fatalf("event %+v", ev)
		}
	case <-ctx.Done():
		t.Fatal("no live event")
	}
}

func TestStorePersistsAndOnlyCiphertext(t *testing.T) {
	dir := t.TempDir()
	st, _ := store.Open(dir, store.Options{PasswordIterations: 1000})
	u, _ := st.AddUser("anna", pw, false)
	d, _, err := st.Login("anna", pw, "PC", "")
	if err != nil {
		t.Fatal(err)
	}
	k, _ := e2ee.DeriveKeys("passphrase für tests", u.E2ESalt)
	var ct bytes.Buffer
	k.EncryptBlob(&ct, strings.NewReader("GEHEIMER-ENTWURF"), "doc")
	if _, err := st.Put(u.ID, d.ID, store.DefaultChannel, "doc", store.Precondition{MustNotExist: true}, "", &ct, 1<<20); err != nil {
		t.Fatal(err)
	}
	st2, err := store.Open(dir, store.Options{PasswordIterations: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if it, err := st2.Stat(u.ID, store.DefaultChannel, "doc"); err != nil || it.Rev != 1 {
		t.Fatalf("reload: %v %+v", err, it)
	}
	filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if fi != nil && !fi.IsDir() {
			b, _ := os.ReadFile(p)
			if bytes.Contains(b, []byte("GEHEIMER-ENTWURF")) {
				t.Errorf("plaintext found on server disk in %s", p)
			}
		}
		return nil
	})
}

// ---- full two-device folder sync ----

func newDevice(t *testing.T, e *env, name string) *syncer.Syncer {
	t.Helper()
	c := e.login(t, name)
	acc, err := c.Account(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	k, err := e2ee.DeriveKeys("eine lange sync passphrase", acc.E2ESalt)
	if err != nil {
		t.Fatal(err)
	}
	return &syncer.Syncer{Dir: t.TempDir(), C: c, K: k}
}

func write(t *testing.T, s *syncer.Syncer, rel, content string) {
	t.Helper()
	p := filepath.Join(s.Dir, filepath.FromSlash(rel))
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(s *syncer.Syncer, rel string) string {
	b, err := os.ReadFile(filepath.Join(s.Dir, filepath.FromSlash(rel)))
	if err != nil {
		return "<fehlt>"
	}
	return string(b)
}

func sync(t *testing.T, s *syncer.Syncer) syncer.Report {
	t.Helper()
	r, err := s.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTwoDeviceSync(t *testing.T) {
	e := newEnv(t, 64<<20)
	pc, ipad := newDevice(t, e, "Windows-PC"), newDevice(t, e, "iPad")

	// create on PC, appears on iPad (incl. a large multi-chunk file)
	write(t, pc, "Projekte/Halterung.formply", "v1")
	big := strings.Repeat("0123456789abcdef", 200_000) // 3.2 MB, several chunks
	write(t, pc, "Gehäuse.step", big)
	sync(t, pc)
	if r := sync(t, ipad); r.Downloaded != 2 {
		t.Fatalf("iPad downloaded %d", r.Downloaded)
	}
	if read(ipad, "Projekte/Halterung.formply") != "v1" || read(ipad, "Gehäuse.step") != big {
		t.Fatal("content not synced")
	}

	// edit on iPad, back to PC
	write(t, ipad, "Projekte/Halterung.formply", "v2 vom iPad")
	sync(t, ipad)
	sync(t, pc)
	if read(pc, "Projekte/Halterung.formply") != "v2 vom iPad" {
		t.Fatal("edit not synced back")
	}

	// nothing to do: no uploads, no downloads
	if r := sync(t, pc); r.Uploaded+r.Downloaded != 0 {
		t.Fatalf("idle sync did work: %+v", r)
	}

	// concurrent edit: both versions survive
	write(t, pc, "Projekte/Halterung.formply", "PC-Version")
	write(t, ipad, "Projekte/Halterung.formply", "iPad-Version")
	sync(t, pc)
	r := sync(t, ipad)
	if r.Conflicts != 1 {
		t.Fatalf("conflicts %d", r.Conflicts)
	}
	sync(t, pc)
	sync(t, ipad)
	versions := map[string]bool{}
	for _, s := range []*syncer.Syncer{pc, ipad} {
		filepath.Walk(filepath.Join(s.Dir, "Projekte"), func(p string, fi os.FileInfo, err error) error {
			if fi != nil && !fi.IsDir() {
				b, _ := os.ReadFile(p)
				versions[filepath.Base(p)+"="+string(b)] = true
			}
			return nil
		})
	}
	var pcV, ipadV bool
	for v := range versions {
		pcV = pcV || strings.HasSuffix(v, "=PC-Version")
		ipadV = ipadV || strings.HasSuffix(v, "=iPad-Version")
	}
	if !pcV || !ipadV {
		t.Fatalf("a version was lost in the conflict: %v", versions)
	}
	if read(pc, "Projekte/Halterung.formply") != read(ipad, "Projekte/Halterung.formply") {
		t.Fatal("devices disagree after conflict resolution")
	}

	// delete on PC, gone on iPad
	os.Remove(filepath.Join(pc.Dir, "Gehäuse.step"))
	sync(t, pc)
	sync(t, ipad)
	if read(ipad, "Gehäuse.step") != "<fehlt>" {
		t.Fatal("delete not synced")
	}
}

func TestWrongPassphraseCannotRead(t *testing.T) {
	e := newEnv(t, 1<<20)
	pc := newDevice(t, e, "PC")
	write(t, pc, "a.formply", "geheim")
	sync(t, pc)
	other := newDevice(t, e, "Fremd")
	other.K, _ = e2ee.DeriveKeys("falsche passphrase!!", "AAECAwQFBgcICQoLDA0ODw==")
	if _, err := other.Sync(context.Background()); err == nil {
		t.Fatal("sync with the wrong passphrase succeeded")
	}
}

var _ = tls.VersionTLS12
var _ = json.Marshal

// newWebEnv serves over plain HTTP from the loopback address with the given web UI setting;
// remote tells it to treat the client as on the internet (as if it came from 203.0.113.7).
func newWebEnv(t *testing.T, web string, remote bool) *httptest.Server {
	t.Helper()
	st, err := store.Open(t.TempDir(), store.Options{PasswordIterations: 1000, KeepRevisions: 3})
	if err != nil {
		t.Fatal(err)
	}
	guard := &netguard.Guard{Mode: netguard.ModeHTTPS}
	if remote {
		guard = &netguard.Guard{Mode: netguard.ModeProxy, TrustedProxies: netguard.PrivateNets}
	}
	h := server.New(st, server.Config{Guard: guard, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), WebUI: web})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if remote {
			r.Header.Set("X-Forwarded-For", "203.0.113.7")
			r.Header.Set("X-Forwarded-Proto", "https")
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(func() { h.Shutdown(); ts.Close() })
	return ts
}

func TestWebUI(t *testing.T) {
	get := func(ts *httptest.Server, path string) *http.Response {
		r, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r
	}
	// from the home network: the page, its script, and a strict content policy
	home := newWebEnv(t, "lan", false)
	for _, p := range []string{"/ui/", "/ui/app.js", "/ui/app.css", "/"} {
		r := get(home, p)
		if r.StatusCode != 200 {
			t.Fatalf("%s: %d", p, r.StatusCode)
		}
		if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
			t.Fatalf("%s: CSP %q", p, csp)
		}
	}
	// from the internet: not there unless switched on; off: not there at all
	if r := get(newWebEnv(t, "lan", true), "/ui/"); r.StatusCode != 404 {
		t.Fatalf("lan, from outside: %d", r.StatusCode)
	}
	if r := get(newWebEnv(t, "on", true), "/ui/"); r.StatusCode != 200 {
		t.Fatalf("on, from outside: %d", r.StatusCode)
	}
	if r := get(newWebEnv(t, "off", false), "/ui/"); r.StatusCode != 404 {
		t.Fatalf("off: %d", r.StatusCode)
	}
	// the API keeps its own strict policy
	if r := get(home, "/api/v1/info"); r.Header.Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" {
		t.Fatalf("api CSP %q", r.Header.Get("Content-Security-Policy"))
	}
}

// call sends a JSON request to the status page's API and decodes the answer.
func call(t *testing.T, ts *httptest.Server, method, path, token string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, ts.URL+"/api/v1/"+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestAccountManagement(t *testing.T) {
	home := newWebEnv(t, "lan", false)
	login := func(name, pass string) string {
		t.Helper()
		code, r := call(t, home, "POST", "auth/login", "", map[string]string{"username": name, "password": pass, "device_name": "Test"})
		if code != 200 {
			t.Fatalf("login %s: %d %v", name, code, r)
		}
		return r["token"].(string)
	}

	// first run: the page offers the setup, once
	if _, r := call(t, home, "GET", "setup", "", nil); r["needed"] != true || r["suggested_name"] != "Admin" {
		t.Fatalf("setup state %v", r)
	}
	if code, _ := call(t, home, "POST", "setup", "", map[string]string{"username": "Admin", "password": "kurz"}); code != 400 {
		t.Fatalf("short password: %d", code)
	}
	code, r := call(t, home, "POST", "setup", "", map[string]string{"username": "Admin", "password": pw, "device_name": "Browser"})
	if code != 200 || r["token"] == nil || r["account"].(map[string]any)["admin"] != true {
		t.Fatalf("setup: %d %v", code, r)
	}
	admin := r["token"].(string)
	if code, _ := call(t, home, "POST", "setup", "", map[string]string{"username": "Zweiter", "password": pw}); code != 409 {
		t.Fatalf("second setup: %d", code)
	}
	if _, r := call(t, home, "GET", "setup", "", nil); r["needed"] != false {
		t.Fatalf("setup still offered: %v", r)
	}
	// from outside the home network the setup is never offered
	if code, _ := call(t, newWebEnv(t, "on", true), "GET", "setup", "", nil); code != 404 {
		t.Fatalf("setup from outside: %d", code)
	}

	// the admin creates an account; a plain account may not manage
	if code, _ := call(t, home, "POST", "admin/users", admin, map[string]any{"username": "anna", "password": pw}); code != 201 {
		t.Fatalf("create: %d", code)
	}
	if code, _ := call(t, home, "POST", "admin/users", admin, map[string]any{"username": "Anna", "password": pw}); code != 409 {
		t.Fatalf("duplicate: %d", code)
	}
	if code, _ := call(t, home, "POST", "admin/users", admin, map[string]any{"username": "bad name", "password": pw}); code != 400 {
		t.Fatalf("bad name: %d", code)
	}
	anna := login("anna", pw)
	if code, _ := call(t, home, "GET", "admin/users", anna, nil); code != 403 {
		t.Fatalf("plain account lists accounts: %d", code)
	}
	code, r = call(t, home, "GET", "admin/users", admin, nil)
	if code != 200 || len(r["users"].([]any)) != 2 || r["self"] != "Admin" {
		t.Fatalf("list: %d %v", code, r)
	}

	// a new password from the admin signs anna out everywhere
	if code, _ := call(t, home, "PUT", "admin/users/anna/password", admin, map[string]string{"password": "noch-ein-passwort"}); code != 204 {
		t.Fatalf("set password: %d", code)
	}
	if code, _ := call(t, home, "GET", "account", anna, nil); code != 401 {
		t.Fatalf("old token still works: %d", code)
	}
	anna = login("anna", "noch-ein-passwort")

	// her own change needs the current password and keeps this device signed in, no other
	other := login("anna", "noch-ein-passwort")
	if code, _ := call(t, home, "PUT", "account/password", anna, map[string]string{"current_password": "falsch-falsch", "new_password": "annas-eigenes-pw"}); code != 403 {
		t.Fatalf("wrong current password: %d", code)
	}
	if code, _ := call(t, home, "PUT", "account/password", anna, map[string]string{"current_password": "noch-ein-passwort", "new_password": "annas-eigenes-pw"}); code != 204 {
		t.Fatalf("own change: %d", code)
	}
	if code, _ := call(t, home, "GET", "account", anna, nil); code != 200 {
		t.Fatalf("this device signed out: %d", code)
	}
	if code, _ := call(t, home, "GET", "account", other, nil); code != 401 {
		t.Fatalf("other device still signed in: %d", code)
	}

	// the admin sees anna's devices and blocks one
	_, r = call(t, home, "GET", "admin/users", admin, nil)
	var annaDevice string
	for _, u := range r["users"].([]any) {
		if row := u.(map[string]any); row["name"] == "anna" {
			list := row["device_list"].([]any)
			if len(list) != 1 {
				t.Fatalf("anna's devices: %v", list)
			}
			annaDevice = list[0].(map[string]any)["id"].(string)
			if _, leaked := list[0].(map[string]any)["token_hash"]; leaked && list[0].(map[string]any)["token_hash"] != "" {
				t.Fatal("token hash in the device list")
			}
		}
	}
	if code, _ := call(t, home, "DELETE", "admin/users/anna/devices/"+annaDevice, anna, nil); code != 403 {
		t.Fatalf("plain account blocks via admin API: %d", code)
	}
	if code, _ := call(t, home, "DELETE", "admin/users/anna/devices/"+annaDevice, admin, nil); code != 204 {
		t.Fatalf("block device: %d", code)
	}
	if code, _ := call(t, home, "GET", "account", anna, nil); code != 401 {
		t.Fatalf("blocked device still signed in: %d", code)
	}
	if code, _ := call(t, home, "DELETE", "admin/users/anna/devices/"+annaDevice, admin, nil); code != 404 {
		t.Fatalf("block twice: %d", code)
	}
	anna = login("anna", "annas-eigenes-pw")

	// admin rights: granted and taken; the admin cannot demote or delete themselves
	if code, _ := call(t, home, "PUT", "admin/users/anna/admin", admin, map[string]bool{"admin": true}); code != 204 {
		t.Fatalf("grant: %d", code)
	}
	if code, _ := call(t, home, "GET", "admin/users", anna, nil); code != 200 {
		t.Fatalf("new admin cannot list: %d", code)
	}
	if code, _ := call(t, home, "PUT", "admin/users/anna/admin", admin, map[string]bool{"admin": false}); code != 204 {
		t.Fatalf("revoke: %d", code)
	}
	if code, _ := call(t, home, "DELETE", "admin/users/Admin", admin, nil); code != 409 {
		t.Fatalf("delete self: %d", code)
	}
	if code, _ := call(t, home, "PUT", "admin/users/Admin/admin", admin, map[string]bool{"admin": false}); code != 409 {
		t.Fatalf("demote self: %d", code)
	}
	if code, _ := call(t, home, "POST", "admin/users/anna/reset-passphrase", admin, nil); code != 204 {
		t.Fatalf("reset passphrase: %d", code)
	}
	if code, _ := call(t, home, "DELETE", "admin/users/anna", admin, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code, _ := call(t, home, "GET", "account", anna, nil); code != 401 {
		t.Fatalf("deleted account still signed in: %d", code)
	}
	if code, _ := call(t, home, "DELETE", "admin/users/anna", admin, nil); code != 404 {
		t.Fatalf("delete twice: %d", code)
	}
}

func TestLastAdminStays(t *testing.T) {
	st, err := store.Open(t.TempDir(), store.Options{PasswordIterations: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddUser("chef", pw, true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAdmin("chef", false); err != store.ErrLastAdmin {
		t.Fatalf("last admin demoted: %v", err)
	}
	if err := st.DeleteUser("chef"); err != store.ErrLastAdmin {
		t.Fatalf("last admin deleted: %v", err)
	}
	if _, err := st.SetupAdmin("zweiter", pw); err != store.ErrSetupDone {
		t.Fatalf("setup with an admin: %v", err)
	}
}

func TestRotateFingerprint(t *testing.T) {
	newEnv := func(rotate func() (string, error)) *httptest.Server {
		st, _ := store.Open(t.TempDir(), store.Options{PasswordIterations: 1000})
		st.AddUser("Admin", pw, true)
		st.AddUser("anna", pw, false)
		h := server.New(st, server.Config{Guard: &netguard.Guard{Mode: netguard.ModeHTTPS}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			WebUI: "lan", Pin: "sha256:alt", RotateTLS: rotate})
		ts := httptest.NewServer(h)
		t.Cleanup(func() { h.Shutdown(); ts.Close() })
		return ts
	}
	token := func(ts *httptest.Server, name string) string {
		_, r := call(t, ts, "POST", "auth/login", "", map[string]string{"username": name, "password": pw, "device_name": "Browser"})
		return r["token"].(string)
	}
	calls := 0
	ts := newEnv(func() (string, error) { calls++; return "sha256:neu", nil })
	if _, r := call(t, ts, "GET", "info", "", nil); r["tls_fingerprint"] != "sha256:alt" || r["tls_rotatable"] != true {
		t.Fatalf("info before: %v", r)
	}
	if code, _ := call(t, ts, "POST", "admin/tls/rotate", token(ts, "anna"), nil); code != 403 || calls != 0 {
		t.Fatalf("non-admin rotated: %d", code)
	}
	code, r := call(t, ts, "POST", "admin/tls/rotate", token(ts, "Admin"), nil)
	if code != 200 || r["tls_fingerprint"] != "sha256:neu" || calls != 1 {
		t.Fatalf("rotate: %d %v", code, r)
	}
	if _, r := call(t, ts, "GET", "info", "", nil); r["tls_fingerprint"] != "sha256:neu" {
		t.Fatalf("info after: %v", r)
	}
	// with an own certificate there is nothing to rotate
	ts2 := newEnv(nil)
	if code, _ := call(t, ts2, "POST", "admin/tls/rotate", token(ts2, "Admin"), nil); code != 409 {
		t.Fatalf("own certificate: %d", code)
	}
	if _, r := call(t, ts2, "GET", "info", "", nil); r["tls_rotatable"] != false {
		t.Fatalf("rotatable without RotateTLS: %v", r)
	}
}

// A body sent byte by byte must not hold a connection open: after the body timeout the server
// answers (or closes) instead of waiting for the rest.
func TestSlowBodyTimesOut(t *testing.T) {
	st, err := store.Open(t.TempDir(), store.Options{PasswordIterations: 1000})
	if err != nil {
		t.Fatal(err)
	}
	h := server.New(st, server.Config{Guard: &netguard.Guard{Mode: netguard.ModeHTTPS}, BodyTimeout: 200 * time.Millisecond,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	ts := httptest.NewServer(h)
	t.Cleanup(func() { h.Shutdown(); ts.Close() })
	c, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "POST /api/v1/auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n{\"username\":")
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("the server kept waiting for the rest of the body: %v", err)
	}
	if err == nil && !strings.Contains(line, "400") {
		t.Fatalf("answer to a body that never came: %q", line)
	}
}

// The status page serves its files, not a listing of its folders.
func TestWebUIHasNoListing(t *testing.T) {
	ts := newWebEnv(t, "lan", false)
	for path, want := range map[string]int{"/ui/": 200, "/ui/app.js": 200, "/ui/theme.js": 200, "/ui/logo-sync-dark.svg": 200, "/ui/fonts/": 404, "/ui/fonts/UFL.txt": 200} {
		res, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, res.StatusCode, want)
		}
	}
}
