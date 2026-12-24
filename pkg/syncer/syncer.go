// Package syncer keeps a local folder in sync with a FormPly3D account.
//
// It is the reference for the sync logic the Windows and iOS apps implement:
// pull remote changes, push local changes with optimistic revisions, and
// never lose data on a conflict (the other side is kept as a conflict copy).
package syncer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RetroPeter/FormPly3D-Sync/pkg/client"
	"github.com/RetroPeter/FormPly3D-Sync/pkg/e2ee"
)

// StateDir is the folder inside the synced directory that holds sync state.
const StateDir = ".formply-sync"

// Meta is the encrypted per-item metadata (the server never sees it).
type Meta struct {
	V      int    `json:"v"`
	Path   string `json:"path"`   // slash separated, relative to the synced folder
	SHA256 string `json:"sha256"` // of the plaintext
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	Kind   string `json:"kind,omitempty"` // "design", "file", ...
	// Channel repeats the item's channel inside the encryption, so a server cannot move an
	// item into another app's channel unnoticed. Missing in items stored before channels ("design").
	Channel string `json:"channel,omitempty"`
}

type entry struct {
	ID   string `json:"id"`
	Rev  int64  `json:"rev"`
	Hash string `json:"hash"`
}

type state struct {
	Seq   int64             `json:"seq"`
	Files map[string]*entry `json:"files"` // by slash path
}

// Report summarises one Sync run.
type Report struct {
	Uploaded, Downloaded, DeletedLocal, DeletedRemote, Conflicts int
}

func (r Report) String() string {
	return fmt.Sprintf("%d hochgeladen, %d heruntergeladen, %d lokal gelöscht, %d entfernt gelöscht, %d Konflikte",
		r.Uploaded, r.Downloaded, r.DeletedLocal, r.DeletedRemote, r.Conflicts)
}

// Syncer syncs Dir using client C and keys K.
type Syncer struct {
	Dir string
	C   *client.Client
	K   *e2ee.Keys
	Log func(format string, a ...any)
	Now func() time.Time
	// AllowMassDelete lets one run delete on the server more than TooManyGone allows.
	AllowMassDelete bool
}

// ErrMassDelete stops a run that would delete most of the synced files on the server: a
// folder emptied or unplugged by mistake must not empty every other device too.
var ErrMassDelete = errors.New("too many files are gone from the folder")

// TooManyGone says whether losing gone of tracked synced files needs a confirmation: at least
// 10, and more than half.
func TooManyGone(gone, tracked int) bool { return gone >= 10 && gone*2 > tracked }

func (s *Syncer) logf(format string, a ...any) {
	if s.Log != nil {
		s.Log(format, a...)
	}
}

func (s *Syncer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Syncer) statePath() string { return filepath.Join(s.Dir, StateDir, "state.json") }

func (s *Syncer) load() (*state, error) {
	st := &state{Files: map[string]*entry{}}
	b, err := os.ReadFile(s.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, err
	}
	if st.Files == nil {
		st.Files = map[string]*entry{}
	}
	return st, nil
}

func (s *Syncer) save(st *state) error {
	b, _ := json.MarshalIndent(st, "", "  ")
	p := s.statePath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// cleanRel validates a path from (decrypted) metadata: it must stay inside the folder.
func cleanRel(p string) (string, bool) {
	if p == "" || strings.ContainsRune(p, '\\') || strings.ContainsRune(p, 0) || path.IsAbs(p) {
		return "", false
	}
	c := path.Clean(p)
	if c == "." || c == ".." || strings.HasPrefix(c, "../") || strings.HasPrefix(c, StateDir+"/") || c == StateDir {
		return "", false
	}
	if len(c) >= 2 && c[1] == ':' { // Windows drive letter
		return "", false
	}
	return c, true
}

func (s *Syncer) abs(rel string) string { return filepath.Join(s.Dir, filepath.FromSlash(rel)) }

func hashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return "f" + base64.RawURLEncoding.EncodeToString(b)
}

func (s *Syncer) conflictName(rel, device string) string {
	stamp := s.now().Format("2006-01-02 15-04-05")
	for i := 0; ; i++ {
		suffix := ""
		if i > 0 {
			suffix = fmt.Sprintf(" %d", i+1)
		}
		cand := markedName(rel, fmt.Sprintf(" (Konflikt %s%s)", stamp, suffix))
		// any other error (no such name possible here) is for the download to report
		if _, err := os.Stat(s.abs(cand)); err != nil {
			return cand
		}
	}
}

// safeName is a length in bytes every system takes for a file name, also an encrypted Synology
// folder (143); most take 255.
const safeName = 143

// markedName is rel with mark (ASCII) before its extension. Past safeName the end of the name
// makes room for the mark: the result is then no longer than rel, which this device already
// holds. The same rule as marked_name in the Rust client (rust/formply-sync/src/syncer.rs).
func markedName(rel, mark string) string {
	folder, name := path.Split(rel)
	ext := path.Ext(name)
	if len(ext) == len(name) || len(ext) > 32 {
		ext = "" // a hidden file, or a dot in the middle of the name
	}
	base := strings.TrimSuffix(name, ext)
	// a character is at least as long as one of the mark's, in bytes and in UTF-16 (Windows)
	for i := 0; i < len(mark) && len(base)+len(mark)+len(ext) > safeName; i++ {
		_, size := utf8.DecodeLastRuneInString(base)
		base = base[:len(base)-size]
	}
	return folder + base + mark + ext
}

// download fetches and decrypts item id into rel (atomically) and returns its meta.
func (s *Syncer) download(ctx context.Context, id, rel string) (Meta, client.Item, error) {
	it, body, err := s.C.Get(ctx, id)
	if err != nil {
		return Meta{}, it, err
	}
	defer body.Close()
	var m Meta
	raw, err := s.K.DecryptMeta(id, it.Meta)
	if err != nil {
		return m, it, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, it, err
	}
	dst := s.abs(rel)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return m, it, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".formply-dl-*")
	if err != nil {
		return m, it, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	if err := s.K.DecryptBlob(io.MultiWriter(tmp, h), body, id); err != nil {
		tmp.Close()
		return m, it, err
	}
	if err := tmp.Close(); err != nil {
		return m, it, err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != m.SHA256 {
		return m, it, fmt.Errorf("%s: content hash mismatch", rel)
	}
	if m.MTime > 0 {
		t := time.Unix(m.MTime, 0)
		os.Chtimes(tmp.Name(), t, t)
	}
	return m, it, os.Rename(tmp.Name(), dst)
}

// upload encrypts rel and stores it under id at baseRev (0 = create).
func (s *Syncer) upload(ctx context.Context, id, rel string, baseRev int64, hash string) (client.Item, error) {
	p := s.abs(rel)
	fi, err := os.Stat(p)
	if err != nil {
		return client.Item{}, err
	}
	meta, _ := json.Marshal(Meta{V: 1, Path: rel, SHA256: hash, Size: fi.Size(), MTime: fi.ModTime().Unix(), Kind: kindOf(rel), Channel: s.channel()})
	sealed, err := s.K.EncryptMeta(id, meta)
	if err != nil {
		return client.Item{}, err
	}
	f, err := os.Open(p)
	if err != nil {
		return client.Item{}, err
	}
	defer f.Close()
	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(s.K.EncryptBlob(pw, io.LimitReader(f, fi.Size()), id)) }()
	it, err := s.C.Put(ctx, id, baseRev, sealed, pr, e2ee.EncryptedSize(fi.Size()))
	pr.Close()
	return it, err
}

func (s *Syncer) channel() string {
	if s.C.Channel == "" {
		return client.DefaultChannel
	}
	return s.C.Channel
}

// ownChannel checks the channel sealed in an item's metadata. Items from before channels
// carry none and are designs.
func (s *Syncer) ownChannel(sealed string) bool {
	if sealed == "" {
		sealed = client.DefaultChannel
	}
	return sealed == s.channel()
}

func kindOf(rel string) string {
	switch strings.ToLower(path.Ext(rel)) {
	case ".formply":
		return "design"
	case ".step", ".stp", ".iges", ".igs", ".stl", ".3mf", ".obj", ".gltf", ".glb":
		return "model"
	}
	return "file"
}

// Sync runs one full pull + push cycle.
func (s *Syncer) Sync(ctx context.Context) (Report, error) {
	var rep Report
	st, err := s.load()
	if err != nil {
		return rep, err
	}
	byID := map[string]string{}
	for rel, e := range st.Files {
		byID[e.ID] = rel
	}

	// ---- 1. pull ----
	items, seq, err := s.C.Changes(ctx, st.Seq)
	if err != nil {
		return rep, err
	}
	for _, it := range items {
		rel, tracked := byID[it.ID]
		if tracked && st.Files[rel].Rev >= it.Rev {
			continue // our own change
		}
		if it.Deleted {
			if !tracked {
				continue
			}
			h, _, err := hashFile(s.abs(rel))
			if err == nil && h == st.Files[rel].Hash {
				os.Remove(s.abs(rel))
				rep.DeletedLocal++
				s.logf("gelöscht (von anderem Gerät): %s", rel)
				delete(st.Files, rel)
				delete(byID, it.ID)
			} else if err == nil {
				// edited here, deleted elsewhere: keep ours as a new item
				delete(st.Files, rel)
				delete(byID, it.ID)
			} else {
				delete(st.Files, rel)
				delete(byID, it.ID)
			}
			continue
		}
		raw, err := s.K.DecryptMeta(it.ID, it.Meta)
		if err != nil {
			return rep, fmt.Errorf("item %s: %w", it.ID, err)
		}
		var m Meta
		if err := json.Unmarshal(raw, &m); err != nil {
			return rep, fmt.Errorf("item %s: bad metadata", it.ID)
		}
		if !s.ownChannel(m.Channel) {
			s.logf("übersprungen: Element %s gehört zu Kanal %q", it.ID, m.Channel)
			continue
		}
		target, ok := cleanRel(m.Path)
		if !ok {
			s.logf("übersprungen: unzulässiger Pfad in Element %s", it.ID)
			continue
		}
		localChanged := false
		if tracked {
			h, _, err := hashFile(s.abs(rel))
			localChanged = err == nil && h != st.Files[rel].Hash
		} else if h, _, err := hashFile(s.abs(target)); err == nil {
			if h == m.SHA256 { // identical file already here: adopt it
				st.Files[target] = &entry{ID: it.ID, Rev: it.Rev, Hash: h}
				byID[it.ID] = target
				continue
			}
			localChanged = true
		}
		if localChanged {
			cp := s.conflictName(target, it.DeviceID)
			if _, _, err := s.download(ctx, it.ID, cp); err != nil {
				return rep, err
			}
			rep.Conflicts++
			s.logf("Konflikt: %s wurde hier und auf einem anderen Gerät geändert, fremde Version gespeichert als %s", target, cp)
			if tracked {
				st.Files[rel].Rev = it.Rev // our version will overwrite on push; theirs is the conflict copy
			}
			continue
		}
		dl, got, err := s.download(ctx, it.ID, target)
		if client.IsNotFound(err) {
			continue // changed again meanwhile; a later change entry follows
		}
		if err != nil {
			return rep, err
		}
		if tracked && rel != target {
			os.Remove(s.abs(rel))
			delete(st.Files, rel)
		}
		st.Files[target] = &entry{ID: it.ID, Rev: got.Rev, Hash: dl.SHA256}
		byID[it.ID] = target
		rep.Downloaded++
		s.logf("heruntergeladen: %s", target)
	}
	st.Seq = seq
	if err := s.save(st); err != nil {
		return rep, err
	}

	// ---- 2. push ----
	seen := map[string]bool{}
	err = filepath.WalkDir(s.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if p != s.Dir && (name == StateDir || strings.HasPrefix(name, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || strings.HasPrefix(name, ".") {
			return nil
		}
		r, err := filepath.Rel(s.Dir, p)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(r)
		seen[rel] = true
		h, _, err := hashFile(p)
		if err != nil {
			return err
		}
		e := st.Files[rel]
		if e != nil && e.Hash == h {
			return nil
		}
		id, base := newID(), int64(0)
		if e != nil {
			id, base = e.ID, e.Rev
		}
		it, err := s.upload(ctx, id, rel, base, h)
		if cur, ok := client.IsConflict(err); ok && e != nil {
			// changed remotely since our pull: keep theirs as conflict copy, then upload ours
			cp := s.conflictName(rel, "")
			if _, _, derr := s.download(ctx, id, cp); derr != nil {
				return derr
			}
			rep.Conflicts++
			s.logf("Konflikt beim Hochladen: %s, fremde Version gespeichert als %s", rel, cp)
			if cur != nil {
				it, err = s.upload(ctx, id, rel, cur.Rev, h)
			}
		}
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		st.Files[rel] = &entry{ID: id, Rev: it.Rev, Hash: h}
		rep.Uploaded++
		s.logf("hochgeladen: %s", rel)
		return s.save(st)
	})
	if err != nil {
		return rep, err
	}

	// ---- 3. local deletions ----
	gone := 0
	for rel := range st.Files {
		if !seen[rel] {
			gone++
		}
	}
	if !s.AllowMassDelete && TooManyGone(gone, len(st.Files)) {
		return rep, fmt.Errorf("%w: %d of %d", ErrMassDelete, gone, len(st.Files))
	}
	for rel, e := range st.Files {
		if seen[rel] {
			continue
		}
		_, err := s.C.Delete(ctx, e.ID, e.Rev)
		if _, ok := client.IsConflict(err); ok {
			// changed elsewhere after we deleted it here: bring it back
			if dl, got, derr := s.download(ctx, e.ID, rel); derr == nil {
				st.Files[rel] = &entry{ID: e.ID, Rev: got.Rev, Hash: dl.SHA256}
				rep.Downloaded++
				s.logf("wiederhergestellt (anderswo geändert): %s", rel)
				continue
			}
		}
		if err != nil && !client.IsNotFound(err) {
			return rep, fmt.Errorf("delete %s: %w", rel, err)
		}
		delete(st.Files, rel)
		rep.DeletedRemote++
		s.logf("auf dem Server gelöscht: %s", rel)
	}
	return rep, s.save(st)
}
