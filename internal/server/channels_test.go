package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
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

// newChanEnv is a server with the standard channels: design keeps 10, vault keeps 3 and
// has a 60-day trash.
func newChanEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir, store.Options{PasswordIterations: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddUser("peter", pw, true); err != nil {
		t.Fatal(err)
	}
	h := server.New(st, server.Config{Guard: &netguard.Guard{Mode: netguard.ModeHTTPS}, MaxBlobBytes: 1 << 20,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	ts := httptest.NewUnstartedServer(h)
	ts.EnableHTTP2 = true
	ts.StartTLS()
	t.Cleanup(func() { h.Shutdown(); ts.Close() })
	return &env{ts: ts, st: st, pin: tlsutil.SPKIFingerprint(ts.Certificate()), dir: dir}
}

// uid is the id of the account "peter".
func (e *env) uid(t *testing.T) string {
	t.Helper()
	for _, u := range e.st.Users() {
		if u.Name == "peter" {
			return u.ID
		}
	}
	t.Fatal("no account peter")
	return ""
}

func (e *env) loginCh(t *testing.T, device, channel string) *client.Client {
	t.Helper()
	c := e.login(t, device)
	c.Channel = channel
	return c
}

// raw sends a request with the device's token.
func raw(t *testing.T, c *client.Client, method, path string, hdr map[string]string, body []byte) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, c.Base+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+c.Token)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func put(t *testing.T, c *client.Client, id string, base int64, data string) client.Item {
	t.Helper()
	it, err := c.Put(context.Background(), id, base, "", strings.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("put %s: %v", id, err)
	}
	return it
}

func TestChannelsAreSeparate(t *testing.T) {
	e := newChanEnv(t)
	ctx := context.Background()
	design := e.loginCh(t, "PC FormPly", "")
	vault := e.loginCh(t, "PC Vault", "vault")

	d1 := put(t, design, "design1", 0, "D")
	v1 := put(t, vault, "vault1", 0, "V")
	if d1.Channel != "design" || v1.Channel != "vault" {
		t.Fatalf("channels: %q %q", d1.Channel, v1.Channel)
	}

	items, _, err := design.Changes(ctx, 0)
	if err != nil || len(items) != 1 || items[0].ID != "design1" {
		t.Fatalf("design sees %+v %v", items, err)
	}
	items, seq, err := vault.Changes(ctx, 0)
	if err != nil || len(items) != 1 || items[0].ID != "vault1" || seq != 2 {
		t.Fatalf("vault sees %+v seq %d %v", items, seq, err)
	}

	// a request without channel (FormPly3D before channels) is the design channel
	resp, b := raw(t, design, "GET", "/api/v1/changes?since=0", nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(b), "design1") || strings.Contains(string(b), "vault1") {
		t.Fatalf("legacy changes: %d %s", resp.StatusCode, b)
	}
	// other channel's items are invisible ...
	if _, _, err := design.Get(ctx, "vault1"); !client.IsNotFound(err) {
		t.Fatalf("design reads vault item: %v", err)
	}
	if _, err := design.Delete(ctx, "vault1", v1.Rev); !client.IsNotFound(err) {
		t.Fatalf("design deletes vault item: %v", err)
	}
	// ... and an id keeps its channel
	_, err = design.Put(ctx, "vault1", v1.Rev, "", strings.NewReader("x"), 1)
	var ae *client.APIError
	if !asAPI(err, &ae) || ae.Status != 409 || ae.Code != "channel_mismatch" {
		t.Fatalf("cross-channel put: %v", err)
	}
	// unknown channel, and query and header that disagree
	if resp, _ := raw(t, design, "GET", "/api/v1/changes?channel=fotos", nil, nil); resp.StatusCode != 400 {
		t.Fatalf("unknown channel: %d", resp.StatusCode)
	}
	if resp, _ := raw(t, design, "GET", "/api/v1/items/design1?channel=design", map[string]string{"X-FormPly-Channel": "vault"}, nil); resp.StatusCode != 400 {
		t.Fatalf("conflicting channel: %d", resp.StatusCode)
	}
	// GET answers the channel header
	it, body, err := vault.Get(ctx, "vault1")
	if err != nil || it.Channel != "vault" {
		t.Fatalf("get vault1: %+v %v", it, err)
	}
	body.Close()
}

func asAPI(err error, out **client.APIError) bool {
	ae, ok := err.(*client.APIError)
	if ok {
		*out = ae
	}
	return ok
}

func TestInfoAndAccountUsage(t *testing.T) {
	e := newChanEnv(t)
	ctx := context.Background()
	design := e.loginCh(t, "PC", "")
	vault := e.loginCh(t, "PC Vault", "vault")
	f, err := design.Features(ctx)
	if err != nil || !f["channels"] || !f["trash"] || !f["device_app"] {
		t.Fatalf("features %v %v", f, err)
	}
	put(t, design, "d", 0, strings.Repeat("a", 600))
	put(t, vault, "v1", 0, strings.Repeat("b", 1000))
	put(t, vault, "v2", 0, strings.Repeat("c", 100))
	if _, err := vault.Delete(ctx, "v2", 1); err != nil {
		t.Fatal(err)
	}
	resp, b := raw(t, design, "GET", "/api/v1/account", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("account %d", resp.StatusCode)
	}
	var acc struct {
		Items int                           `json:"items"`
		Bytes int64                         `json:"bytes"`
		By    map[string]store.ChannelUsage `json:"usage_by_channel"`
	}
	json.Unmarshal(b, &acc)
	d, vv := acc.By["design"], acc.By["vault"]
	if d.Items != 1 || d.Bytes != 600 || d.TrashItems != 0 || d.Revisions != 1 {
		t.Fatalf("design usage %+v", d)
	}
	if vv.Items != 1 || vv.Bytes != 1000 || vv.TrashItems != 1 || vv.TrashBytes != 100 || vv.Revisions != 2 || vv.StoredBytes != 1100 {
		t.Fatalf("vault usage %+v", vv)
	}
	if acc.Items != 2 || acc.Bytes != 1600 {
		t.Fatalf("totals %+v", acc)
	}
	// the object form is fixed: every channel entry is an object with these keys
	var generic struct {
		By map[string]map[string]any `json:"usage_by_channel"`
	}
	json.Unmarshal(b, &generic)
	for _, k := range []string{"items", "bytes", "revisions", "stored_bytes", "trash_items", "trash_bytes"} {
		if _, ok := generic.By["design"][k]; !ok {
			t.Fatalf("usage_by_channel.design lacks %s: %s", k, b)
		}
	}
}

func TestEventsPerChannel(t *testing.T) {
	e := newChanEnv(t)
	design := e.loginCh(t, "A", "")
	vault := e.loginCh(t, "B", "vault")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got := make(chan client.Event, 10)
	go design.Events(ctx, func(ev client.Event) { got <- ev })
	if ev := <-got; ev.Type != "hello" {
		t.Fatalf("first event %+v", ev)
	}
	put(t, vault, "v", 0, "vault")
	put(t, design, "d", 0, "design")
	ev := <-got
	if ev.ID != "d" || ev.Channel != "design" {
		t.Fatalf("design stream got %+v (vault changes must not show up)", ev)
	}
}

func TestVaultTrashRestoreAndPurge(t *testing.T) {
	e := newChanEnv(t)
	ctx := context.Background()
	vault := e.loginCh(t, "Vault", "vault")
	design := e.loginCh(t, "PC", "")

	put(t, vault, "model", 0, "STL-1")
	put(t, vault, "model", 1, "STL-2")
	tomb, err := vault.Delete(ctx, "model", 2)
	if err != nil || !tomb.Deleted || tomb.Rev != 3 {
		t.Fatalf("delete %+v %v", tomb, err)
	}
	// other devices learn about the deletion as usual
	items, _, _ := vault.Changes(ctx, 0)
	if len(items) != 1 || !items[0].Deleted {
		t.Fatalf("tombstone %+v", items)
	}
	tr, err := vault.Trash(ctx)
	if err != nil || len(tr) != 1 || tr[0].ID != "model" || tr[0].Size != 5 ||
		tr[0].ExpiresAt.Sub(tr[0].DeletedAt) != 60*24*time.Hour {
		t.Fatalf("trash %+v %v", tr, err)
	}
	// no design was deleted, so the design trash is empty
	if tr, _ := design.Trash(ctx); len(tr) != 0 {
		t.Fatalf("design trash %+v", tr)
	}
	it, err := vault.Restore(ctx, "model")
	if err != nil || it.Rev != 4 || it.Deleted {
		t.Fatalf("restore %+v %v", it, err)
	}
	_, body, err := vault.Get(ctx, "model")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(body)
	body.Close()
	if string(b) != "STL-2" {
		t.Fatalf("restored content %q", b)
	}
	if tr, _ := vault.Trash(ctx); len(tr) != 0 {
		t.Fatalf("trash after restore %+v", tr)
	}
	if _, err := vault.Restore(ctx, "model"); !client.IsNotFound(err) {
		t.Fatalf("second restore: %v", err)
	}

	// purge one, then empty the whole trash
	if _, err := vault.Delete(ctx, "model", 4); err != nil {
		t.Fatal(err)
	}
	put(t, vault, "other", 0, "x")
	if _, err := vault.Delete(ctx, "other", 1); err != nil {
		t.Fatal(err)
	}
	if n, err := vault.Purge(ctx, "model"); err != nil || n != 1 {
		t.Fatalf("purge one: %d %v", n, err)
	}
	if n, err := vault.Purge(ctx, ""); err != nil || n != 1 {
		t.Fatalf("empty trash: %d %v", n, err)
	}
	if _, err := vault.Restore(ctx, "other"); !client.IsNotFound(err) {
		t.Fatalf("restore after purge: %v", err)
	}
	// the blobs are gone from disk
	if n, _, _ := e.st.Stored(userID(t, e)); n != 0 {
		t.Fatalf("%d revisions left on disk", n)
	}
}

func userID(t *testing.T, e *env) string {
	t.Helper()
	for _, u := range e.st.Users() {
		return u.ID
	}
	t.Fatal("no user")
	return ""
}

func TestDesignDeleteGoesToTrash(t *testing.T) {
	e := newChanEnv(t)
	ctx := context.Background()
	design := e.loginCh(t, "PC", "")
	put(t, design, "d", 0, "x")
	if _, err := design.Delete(ctx, "d", 1); err != nil {
		t.Fatal(err)
	}
	// a deleted design stays restorable from the trash (the status page, admin) for 60 days
	tr, err := design.Trash(ctx)
	if err != nil || len(tr) != 1 || tr[0].ID != "d" || tr[0].ExpiresAt.Sub(tr[0].DeletedAt) != 60*24*time.Hour {
		t.Fatalf("design trash %+v %v", tr, err)
	}
	if _, err := design.Restore(ctx, "d"); err != nil {
		t.Fatalf("design restore: %v", err)
	}
	// restored: back in the normal listing, no longer in the trash
	if tr, _ := design.Trash(ctx); len(tr) != 0 {
		t.Fatalf("still in trash after restore: %+v", tr)
	}
}

func TestRevisionsPerChannel(t *testing.T) {
	e := newChanEnv(t)
	design := e.loginCh(t, "PC", "")
	vault := e.loginCh(t, "Vault", "vault")
	for i := int64(0); i < 12; i++ {
		put(t, design, "d", i, fmt.Sprint("d", i))
		put(t, vault, "v", i, fmt.Sprint("v", i))
	}
	by, _, err := e.st.UsageByChannel(userID(t, e))
	if err != nil {
		t.Fatal(err)
	}
	if by["design"].Revisions != 10 || by["vault"].Revisions != 3 {
		t.Fatalf("kept revisions: design %d (want 10), vault %d (want 3)", by["design"].Revisions, by["vault"].Revisions)
	}
}

func TestTrashExpiresAfterSixtyDays(t *testing.T) {
	e := newChanEnv(t)
	ctx := context.Background()
	vault := e.loginCh(t, "Vault", "vault")
	put(t, vault, "v", 0, "x")
	if _, err := vault.Delete(ctx, "v", 1); err != nil {
		t.Fatal(err)
	}
	if n, _ := e.st.Sweep(time.Now().AddDate(0, 0, 59)); n != 0 {
		t.Fatalf("purged after 59 days: %d", n)
	}
	if n, _ := e.st.Sweep(time.Now().AddDate(0, 0, 61)); n != 1 {
		t.Fatalf("not purged after 61 days: %d", n)
	}
	if tr, _ := vault.Trash(ctx); len(tr) != 0 {
		t.Fatalf("trash %+v", tr)
	}
	// the tombstone stays for devices that were offline
	items, _, _ := vault.Changes(ctx, 0)
	if len(items) != 1 || !items[0].Deleted {
		t.Fatalf("tombstone gone: %+v", items)
	}
}

func TestDeviceAppName(t *testing.T) {
	e := newChanEnv(t)
	c := e.client(t)
	c.App = "FormPly3D Vault"
	if _, _, err := c.Login(context.Background(), "peter", pw, "Laptop"); err != nil {
		t.Fatal(err)
	}
	devs := e.st.Devices("")
	if len(devs) != 1 || devs[0].App != "FormPly3D Vault" {
		t.Fatalf("devices %+v", devs)
	}
}

func TestJournalReplayAndCompaction(t *testing.T) {
	dir := t.TempDir()
	open := func() *store.Store {
		st, err := store.Open(dir, store.Options{PasswordIterations: 1000})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	st := open()
	u, _ := st.AddUser("anna", pw, false)
	d, _, _ := st.Login("anna", pw, "PC", "")
	n := 1203 // more than one compaction
	for i := 0; i < n; i++ {
		if _, err := st.Put(u.ID, d.ID, "vault", fmt.Sprintf("i%d", i), store.Precondition{MustNotExist: true}, "", strings.NewReader("x"), 10); err != nil {
			t.Fatal(err)
		}
	}
	jp := filepath.Join(dir, "users", u.ID, "journal.jsonl")
	lines := func() int {
		b, _ := os.ReadFile(jp)
		return strings.Count(string(b), "\n")
	}
	if l := lines(); l >= 1000 || l == 0 {
		t.Fatalf("journal not compacted: %d lines", l)
	}
	// a crash in the middle of appending leaves a torn line, which is ignored
	f, _ := os.OpenFile(jp, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"seq":99999,"item":{"id":"torn"`)
	f.Close()

	st2 := open() // no Flush: everything must come back from index.json + journal
	items, seq, _, err := st2.Changes(u.ID, "vault", 0, 0)
	if err != nil || len(items) != n || seq != int64(n) {
		t.Fatalf("after reload: %d items, seq %d, %v", len(items), seq, err)
	}
	if _, err := st2.Stat(u.ID, "vault", "torn"); err == nil {
		t.Fatal("torn journal line was applied")
	}
	if err := st2.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(jp); !os.IsNotExist(err) {
		t.Fatalf("journal left after flush: %v", err)
	}
	st3 := open()
	if items, _, _, _ := st3.Changes(u.ID, "vault", 0, 0); len(items) != n {
		t.Fatalf("after flush: %d", len(items))
	}
}

func TestOldIndexWithoutChannels(t *testing.T) {
	// an index written by a server before channels: items have no "channel" field
	dir := t.TempDir()
	st, _ := store.Open(dir, store.Options{PasswordIterations: 1000})
	u, _ := st.AddUser("anna", pw, false)
	ud := filepath.Join(dir, "users", u.ID)
	os.MkdirAll(filepath.Join(ud, "blobs", "old"), 0o700)
	os.WriteFile(filepath.Join(ud, "blobs", "old", "1.fpe"), []byte("ct"), 0o600)
	os.WriteFile(filepath.Join(ud, "index.json"),
		[]byte(`{"seq":1,"items":{"old":{"id":"old","rev":1,"seq":1,"size":2,"sha256":"x","deleted":false,"updated_at":"2026-01-01T00:00:00Z","device_id":"d"}}}`), 0o600)
	st2, _ := store.Open(dir, store.Options{PasswordIterations: 1000})
	items, _, _, _ := st2.Changes(u.ID, store.DefaultChannel, 0, 0)
	if len(items) != 1 || items[0].Channel != "design" {
		t.Fatalf("old item: %+v", items)
	}
	if items, _, _, _ := st2.Changes(u.ID, "vault", 0, 0); len(items) != 0 {
		t.Fatalf("old item in vault: %+v", items)
	}
}

// Two syncers on one account: FormPly3D (design) and a vault folder never see each other's
// files, and a design client skips an item whose sealed metadata names another channel.
func TestSyncersStayInTheirChannel(t *testing.T) {
	e := newChanEnv(t)
	ctx := context.Background()
	design := e.loginCh(t, "PC", "")
	vault := e.loginCh(t, "Vault", "vault")
	acc, _ := design.Account(ctx)
	k, _ := e2ee.DeriveKeys("passphrase für tests", acc.E2ESalt)

	dDir, vDir := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(dDir, "halter.formply"), []byte("design"), 0o644)
	os.MkdirAll(filepath.Join(vDir, "Drache"), 0o755)
	os.WriteFile(filepath.Join(vDir, "Drache", "kopf.stl"), []byte("solid"), 0o644)
	ds := &syncer.Syncer{C: design, K: k, Dir: dDir}
	vs := &syncer.Syncer{C: vault, K: k, Dir: vDir}
	for _, s := range []*syncer.Syncer{ds, vs, ds, vs} {
		if _, err := s.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(dDir, "Drache", "kopf.stl")); !os.IsNotExist(err) {
		t.Fatal("vault file landed in the design folder")
	}
	if _, err := os.Stat(filepath.Join(vDir, "halter.formply")); !os.IsNotExist(err) {
		t.Fatal("design file landed in the vault folder")
	}

	// a server that files a vault item under "design" is caught by the sealed channel
	meta, _ := json.Marshal(syncer.Meta{V: 1, Path: "eingeschleust.stl", Channel: "vault"})
	sealed, _ := k.EncryptMeta("moved", meta)
	var ct bytes.Buffer
	k.EncryptBlob(&ct, strings.NewReader("solid"), "moved")
	if _, err := design.Put(ctx, "moved", 0, sealed, &ct, int64(ct.Len())); err != nil {
		t.Fatal(err)
	}
	ds2 := &syncer.Syncer{C: design, K: k, Dir: t.TempDir()}
	if _, err := ds2.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(ds2.Dir, "eingeschleust.stl")); !os.IsNotExist(err) {
		t.Fatal("item with a foreign sealed channel was synced")
	}
}

func TestEmptyingTheVaultKeepsTheDesigns(t *testing.T) {
	e := newChanEnv(t)
	ctx := context.Background()
	design := e.loginCh(t, "PC", "design")
	vault := e.loginCh(t, "Werkstatt", "vault")
	put(t, design, "teil", 0, "design")
	a := put(t, vault, "a", 0, "vault a")
	put(t, vault, "a", a.Rev, "vault a2")
	b := put(t, vault, "b", 0, "vault b")
	if _, err := vault.Delete(ctx, "b", b.Rev); err != nil {
		t.Fatal(err)
	}
	resp, body := raw(t, vault, "DELETE", "/api/v1/items?channel=vault", nil, nil)
	if resp.StatusCode != 200 {
		t.Fatalf("empty: %d %s", resp.StatusCode, body)
	}
	var got struct {
		Removed int   `json:"removed"`
		Bytes   int64 `json:"bytes"`
	}
	if err := json.Unmarshal(body, &got); err != nil || got.Removed != 2 || got.Bytes == 0 {
		t.Fatalf("answer %s (%v)", body, err)
	}
	// nothing of the vault is left, not even after a restart (journal replay)
	use, _, err := e.st.UsageByChannel(e.uid(t))
	if err != nil {
		t.Fatal(err)
	}
	if v := use["vault"]; v.Items+v.TrashItems+v.Revisions != 0 {
		t.Fatalf("vault left: %+v", v)
	}
	if d := use["design"]; d.Items != 1 {
		t.Fatalf("design lost: %+v", d)
	}
	st2, err := store.Open(e.dir, store.Options{PasswordIterations: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if use, _, _ := st2.UsageByChannel(e.uid(t)); use["vault"].Items != 0 || use["design"].Items != 1 {
		t.Fatalf("after reopening: %+v", use)
	}
	// the designs cannot be emptied this way
	if resp, _ := raw(t, design, "DELETE", "/api/v1/items?channel=design", nil, nil); resp.StatusCode != 400 {
		t.Fatalf("emptying the designs: %d", resp.StatusCode)
	}
}
