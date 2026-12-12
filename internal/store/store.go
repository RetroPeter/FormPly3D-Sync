// Package store keeps accounts, devices and the encrypted items on disk.
//
// Layout under the data directory:
//
//	state.json                      accounts and devices
//	users/<userID>/index.json       item index and change sequence of one account
//	users/<userID>/journal.jsonl    changes since index.json was last written (replayed on load)
//	users/<userID>/blobs/<itemID>/<rev>.fpe   encrypted blob revisions
//
// The server only ever stores ciphertext; it cannot read designs or names.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"crypto/pbkdf2"

	"github.com/RetroPeter/FormPly3D-Sync/pkg/e2ee"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrConflict     = errors.New("revision conflict")
	ErrExists       = errors.New("already exists")
	ErrBadID        = errors.New("invalid id")
	ErrTooLarge     = errors.New("blob too large")
	ErrBadLogin     = errors.New("invalid username or password")
	ErrKeyCheckSet  = errors.New("key check already set")
	ErrMetaTooLarge = errors.New("metadata too large")
	ErrLastAdmin    = errors.New("the last admin account cannot be removed or demoted")
	ErrSetupDone    = errors.New("an admin account already exists")
	ErrBadChannel   = errors.New("unknown channel")
	ErrChannel      = errors.New("item belongs to another channel")
	ErrNotInTrash   = errors.New("item is not in the trash")
)

// DefaultChannel is the channel of every request that names none, and of all items stored
// before channels existed. FormPly3D syncs it; FormPly3D Vault uses "vault".
const DefaultChannel = "design"

// ChannelPolicy says how a channel keeps history and deleted items.
type ChannelPolicy struct {
	KeepRevisions int // encrypted blob revisions kept per item
	TrashDays     int // days a deleted item stays restorable; 0 = deleted at once
}

// DefaultChannels are the channels a server offers unless configured otherwise.
func DefaultChannels(keepDesign int) map[string]ChannelPolicy {
	if keepDesign <= 0 {
		keepDesign = 10
	}
	return map[string]ChannelPolicy{
		// designs keep a 60-day server trash too, so a design deleted by mistake can be
		// restored in the web interface before it is gone for good
		DefaultChannel: {KeepRevisions: keepDesign, TrashDays: 60},
		"vault":        {KeepRevisions: 3, TrashDays: 60},
	}
}

// journalCompactEvery is how many journal entries make the store rewrite index.json.
const journalCompactEvery = 1000

// MaxMetaBytes bounds the sealed metadata stored with an item.
const MaxMetaBytes = 16 << 10

var (
	idRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	chanRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// User is one account. Each account has its own encrypted space.
type User struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	PassHash  string    `json:"pass_hash"`
	E2ESalt   string    `json:"e2e_salt"`
	KeyCheck  string    `json:"key_check,omitempty"`
	Admin     bool      `json:"admin,omitempty"` // may manage all accounts on the status page
	CreatedAt time.Time `json:"created_at"`
}

// Device is one logged-in app installation (Windows PC, iPad, ...).
type Device struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Name      string    `json:"name"`
	App       string    `json:"app,omitempty"` // e.g. "FormPly3D", "FormPly3D Vault"
	TokenHash string    `json:"token_hash"`
	CreatedAt time.Time `json:"created_at"`
	LastSeen  time.Time `json:"last_seen"`
}

// Item is the server's view of one synced object: opaque ciphertext plus
// bookkeeping. Meta is sealed by the client.
type Item struct {
	ID        string    `json:"id"`
	Rev       int64     `json:"rev"`
	Seq       int64     `json:"seq"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	Meta      string    `json:"meta,omitempty"`
	Deleted   bool      `json:"deleted"`
	UpdatedAt time.Time `json:"updated_at"`
	DeviceID  string    `json:"device_id"`
	Channel   string    `json:"channel"`
	// Trash keeps a deleted item restorable (channels with TrashDays > 0). Server-side only:
	// the API never shows it inside an item.
	Trash *Trash `json:"trash,omitempty"`
}

// Trash is the last content of a deleted item, kept until it expires or is purged.
type Trash struct {
	Rev       int64     `json:"rev"` // blob revision on disk
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	Meta      string    `json:"meta,omitempty"`
	DeletedAt time.Time `json:"deleted_at"`
	DeviceID  string    `json:"device_id"`
}

// pub is the API view of an item.
func pub(it *Item) Item {
	cp := *it
	cp.Trash = nil
	return cp
}

type state struct {
	Users   map[string]*User   `json:"users"`
	Devices map[string]*Device `json:"devices"`
}

type index struct {
	Seq     int64            `json:"seq"`
	Items   map[string]*Item `json:"items"`
	journal int              // entries in journal.jsonl not yet in index.json
}

type journalEntry struct {
	Seq  int64 `json:"seq"`
	Item *Item `json:"item"`
}

// Options tune the store.
type Options struct {
	PasswordIterations int                      // PBKDF2 iterations for account passwords
	KeepRevisions      int                      // revisions kept per design (channel "design")
	Channels           map[string]ChannelPolicy // nil = DefaultChannels(KeepRevisions)
}

// Store is safe for concurrent use.
type Store struct {
	dir  string
	opts Options

	mu      sync.RWMutex
	st      state
	byToken map[string]string // token hash -> device id
	idx     map[string]*index // user id -> index (loaded lazily)
	// stamp of state.json as this store last read or wrote it: the admin tool (formply-sync
	// user …, run beside the server) writes the file too, and the server reads it again then
	stamp fileStamp

	dummyHash string
}

// fileStamp tells a file's versions apart.
type fileStamp struct {
	mod  time.Time
	size int64
}

func stampOf(path string) fileStamp {
	if fi, err := os.Stat(path); err == nil {
		return fileStamp{fi.ModTime(), fi.Size()}
	}
	return fileStamp{}
}

// DeviceIdle is how long a device may stay away before it is signed out (Sweep).
const DeviceIdle = 180 * 24 * time.Hour

// Open loads (or initialises) the store in dir.
func Open(dir string, opts Options) (*Store, error) {
	if opts.PasswordIterations <= 0 {
		opts.PasswordIterations = 600_000
	}
	if opts.KeepRevisions <= 0 {
		opts.KeepRevisions = 10
	}
	if opts.Channels == nil {
		opts.Channels = DefaultChannels(opts.KeepRevisions)
	}
	if _, ok := opts.Channels[DefaultChannel]; !ok {
		return nil, fmt.Errorf("channel %q must exist", DefaultChannel)
	}
	for name, p := range opts.Channels {
		if !chanRe.MatchString(name) {
			return nil, fmt.Errorf("invalid channel name %q", name)
		}
		if p.KeepRevisions < 1 || p.TrashDays < 0 {
			return nil, fmt.Errorf("channel %q: keep at least 1 revision, trash days >= 0", name)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "users"), 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, opts: opts, byToken: map[string]string{}, idx: map[string]*index{}}
	if err := s.readState(); err != nil {
		return nil, err
	}
	s.dummyHash = s.hashPassword("formply-dummy-password")
	return s, nil
}

// ---------- persistence helpers ----------

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

func (s *Store) statePath() string { return filepath.Join(s.dir, "state.json") }

// readState loads state.json (an empty state when there is none yet).
func (s *Store) readState() error {
	st := state{Users: map[string]*User{}, Devices: map[string]*Device{}}
	stamp := stampOf(s.statePath())
	b, err := os.ReadFile(s.statePath())
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &st); err != nil {
			return fmt.Errorf("state.json: %w", err)
		}
	case !os.IsNotExist(err):
		return err
	}
	if st.Users == nil {
		st.Users = map[string]*User{}
	}
	if st.Devices == nil {
		st.Devices = map[string]*Device{}
	}
	s.st, s.stamp = st, stamp
	s.byToken = make(map[string]string, len(st.Devices))
	for id, d := range st.Devices {
		s.byToken[d.TokenHash] = id
	}
	return nil
}

// reloadLocked takes over what the admin tool wrote to state.json since this store last read
// or wrote it. Devices keep their last-seen time from memory (it is written lazily); indexes
// of deleted accounts are dropped.
func (s *Store) reloadLocked() error {
	if stampOf(s.statePath()) == s.stamp {
		return nil
	}
	old := s.st.Devices
	if err := s.readState(); err != nil {
		return err
	}
	for id, d := range s.st.Devices {
		if o, ok := old[id]; ok && o.LastSeen.After(d.LastSeen) {
			d.LastSeen = o.LastSeen
		}
	}
	for uid := range s.idx {
		if _, ok := s.st.Users[uid]; !ok {
			delete(s.idx, uid)
		}
	}
	return nil
}

// Reload takes over changes the admin tool made to the accounts while the server runs.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reloadLocked()
}

func (s *Store) saveState() error {
	b, err := json.MarshalIndent(&s.st, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(s.statePath(), b); err != nil {
		return err
	}
	s.stamp = stampOf(s.statePath())
	return nil
}

func (s *Store) userDir(uid string) string { return filepath.Join(s.dir, "users", uid) }

func (s *Store) loadIndex(uid string) (*index, error) {
	if ix, ok := s.idx[uid]; ok {
		return ix, nil
	}
	ix := &index{Items: map[string]*Item{}}
	b, err := os.ReadFile(filepath.Join(s.userDir(uid), "index.json"))
	switch {
	case err == nil:
		if err := json.Unmarshal(b, ix); err != nil {
			return nil, fmt.Errorf("index of %s: %w", uid, err)
		}
		if ix.Items == nil {
			ix.Items = map[string]*Item{}
		}
	case !os.IsNotExist(err):
		return nil, err
	}
	// replay changes written after the last index.json. A torn line (a crash while appending)
	// was never acknowledged to a client, so skip it and carry on: later appends sit after it
	// in the file and must still be replayed (a second crash before compaction would lose them).
	if b, err := os.ReadFile(s.journalPath(uid)); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var e journalEntry
			if json.Unmarshal([]byte(line), &e) != nil || e.Item == nil {
				continue
			}
			ix.Items[e.Item.ID] = e.Item
			if e.Seq > ix.Seq {
				ix.Seq = e.Seq
			}
			ix.journal++
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	for _, it := range ix.Items {
		if it.Channel == "" {
			it.Channel = DefaultChannel
		}
	}
	s.idx[uid] = ix
	return ix, nil
}

func (s *Store) journalPath(uid string) string { return filepath.Join(s.userDir(uid), "journal.jsonl") }

// saveIndex writes the whole index and empties the journal.
func (s *Store) saveIndex(uid string, ix *index) error {
	b, err := json.Marshal(ix)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(s.userDir(uid), "index.json"), b); err != nil {
		return err
	}
	if err := os.Remove(s.journalPath(uid)); err != nil && !os.IsNotExist(err) {
		return err // index.json is complete; replaying the old journal again is harmless
	}
	ix.journal = 0
	return nil
}

// persistLocked makes changed items durable: one small fsynced append per change instead of
// rewriting the whole index, which keeps big libraries (thousands of items) fast. The index is
// rewritten every journalCompactEvery entries and on Flush.
func (s *Store) persistLocked(uid string, ix *index, changed ...*Item) error {
	var buf []byte
	for _, it := range changed {
		b, err := json.Marshal(journalEntry{Seq: ix.Seq, Item: it})
		if err != nil {
			return err
		}
		buf = append(append(buf, b...), '\n')
	}
	if err := os.MkdirAll(s.userDir(uid), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(s.journalPath(uid), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(buf)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	ix.journal += len(changed)
	if ix.journal >= journalCompactEvery {
		_ = s.saveIndex(uid, ix) // the journal already holds everything; retried later
	}
	return nil
}

func randomID(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// ---------- passwords ----------

func (s *Store) hashPassword(pw string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	return s.hashWith(pw, salt, s.opts.PasswordIterations)
}

func (s *Store) hashWith(pw string, salt []byte, iter int) string {
	k, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", iter,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(k))
}

func (s *Store) checkPassword(stored, pw string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ---------- users ----------

// ValidUserName reports whether name is an allowed account name.
func ValidUserName(name string) bool { return nameRe.MatchString(name) }

// MinPasswordLen is the shortest account password accepted.
const MinPasswordLen = 10

// AddUser creates an account; admin lets it manage all accounts.
func (s *Store) AddUser(name, password string, admin bool) (*User, error) {
	return s.addUser(name, password, admin, false)
}

// SetupAdmin creates the first admin account. It fails with ErrSetupDone once any admin
// exists, so the first-run form on the status page works exactly once.
func (s *Store) SetupAdmin(name, password string) (*User, error) {
	return s.addUser(name, password, true, true)
}

func (s *Store) addUser(name, password string, admin, first bool) (*User, error) {
	if !ValidUserName(name) {
		return nil, fmt.Errorf("invalid user name %q (letters, digits, . _ -; max 64)", name)
	}
	if len(password) < MinPasswordLen {
		return nil, fmt.Errorf("password must have at least %d characters", MinPasswordLen)
	}
	hash := s.hashPassword(password)
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked() // unreadable: keep what is in memory
	if first && s.adminsLocked() > 0 {
		return nil, ErrSetupDone
	}
	if s.userByNameLocked(name) != nil {
		return nil, ErrExists
	}
	u := &User{ID: "u_" + randomID(9), Name: name, PassHash: hash, E2ESalt: e2ee.NewSalt(), Admin: admin, CreatedAt: time.Now().UTC()}
	s.st.Users[u.ID] = u
	if err := s.saveState(); err != nil {
		delete(s.st.Users, u.ID)
		return nil, err
	}
	cp := *u
	return &cp, nil
}

// SetPassword changes an account password and signs out all its devices.
func (s *Store) SetPassword(name, password string) error {
	if len(password) < MinPasswordLen {
		return fmt.Errorf("password must have at least %d characters", MinPasswordLen)
	}
	hash := s.hashPassword(password)
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked() // unreadable: keep what is in memory
	u := s.userByNameLocked(name)
	if u == nil {
		return ErrNotFound
	}
	u.PassHash = hash
	s.revokeAllLocked(u.ID)
	return s.saveState()
}

// ChangePassword is the account's own change: it needs the current password and signs out
// every other device of the account, keeping keep (the one asking).
func (s *Store) ChangePassword(uid, keep, current, password string) error {
	if len(password) < MinPasswordLen {
		return fmt.Errorf("password must have at least %d characters", MinPasswordLen)
	}
	s.mu.RLock()
	u, ok := s.st.Users[uid]
	var stored string
	if ok {
		stored = u.PassHash
	}
	s.mu.RUnlock()
	if !ok {
		return ErrNotFound
	}
	if !s.checkPassword(stored, current) {
		return ErrBadLogin
	}
	hash := s.hashPassword(password)
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked() // unreadable: keep what is in memory
	u, ok = s.st.Users[uid]
	if !ok {
		return ErrNotFound
	}
	u.PassHash = hash
	for id, d := range s.st.Devices {
		if d.UserID == uid && id != keep {
			delete(s.byToken, d.TokenHash)
			delete(s.st.Devices, id)
		}
	}
	return s.saveState()
}

// SetAdmin grants or takes away the right to manage accounts. The last admin stays one.
func (s *Store) SetAdmin(name string, admin bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked() // unreadable: keep what is in memory
	u := s.userByNameLocked(name)
	if u == nil {
		return ErrNotFound
	}
	if u.Admin == admin {
		return nil
	}
	if !admin && s.adminsLocked() == 1 {
		return ErrLastAdmin
	}
	u.Admin = admin
	return s.saveState()
}

// Admins counts the accounts that may manage accounts.
func (s *Store) Admins() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.adminsLocked()
}

func (s *Store) adminsLocked() int {
	n := 0
	for _, u := range s.st.Users {
		if u.Admin {
			n++
		}
	}
	return n
}

// ResetKeyCheck clears the stored passphrase check (admin recovery after a
// lost sync passphrase; existing encrypted items stay unreadable).
func (s *Store) ResetKeyCheck(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked() // unreadable: keep what is in memory
	u := s.userByNameLocked(name)
	if u == nil {
		return ErrNotFound
	}
	u.KeyCheck = ""
	return s.saveState()
}

// DeleteUser removes an account, its devices and all its data.
func (s *Store) DeleteUser(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked() // unreadable: keep what is in memory
	u := s.userByNameLocked(name)
	if u == nil {
		return ErrNotFound
	}
	if u.Admin && s.adminsLocked() == 1 {
		return ErrLastAdmin
	}
	s.revokeAllLocked(u.ID)
	delete(s.st.Users, u.ID)
	delete(s.idx, u.ID)
	if err := s.saveState(); err != nil {
		return err
	}
	return os.RemoveAll(s.userDir(u.ID))
}

func (s *Store) userByNameLocked(name string) *User {
	for _, u := range s.st.Users {
		if strings.EqualFold(u.Name, name) {
			return u
		}
	}
	return nil
}

func (s *Store) revokeAllLocked(uid string) {
	for id, d := range s.st.Devices {
		if d.UserID == uid {
			delete(s.byToken, d.TokenHash)
			delete(s.st.Devices, id)
		}
	}
}

// Users lists all accounts (without secrets).
func (s *Store) Users() []User {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]User, 0, len(s.st.Users))
	for _, u := range s.st.Users {
		cp := *u
		cp.PassHash = ""
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// User returns one account by id (without the password hash).
func (s *Store) User(uid string) (User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.st.Users[uid]
	if !ok {
		return User{}, ErrNotFound
	}
	cp := *u
	cp.PassHash = ""
	return cp, nil
}

// SetKeyCheck stores the first device's passphrase check; it cannot be overwritten.
func (s *Store) SetKeyCheck(uid, kc string) error {
	if len(kc) == 0 || len(kc) > 1024 {
		return fmt.Errorf("invalid key check")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked() // unreadable: keep what is in memory
	u, ok := s.st.Users[uid]
	if !ok {
		return ErrNotFound
	}
	if u.KeyCheck != "" {
		return ErrKeyCheckSet
	}
	u.KeyCheck = kc
	return s.saveState()
}

// ---------- devices & tokens ----------

// HashToken returns the stored form of a device token.
func HashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// Login checks the password and registers a new device. It returns the
// device and its bearer token (shown once, only its hash is stored).
func (s *Store) Login(name, password, deviceName, app string) (*Device, string, error) {
	s.mu.RLock()
	u := s.userByNameLocked(name)
	var stored string
	if u != nil {
		stored = u.PassHash
	}
	s.mu.RUnlock()
	if u == nil {
		s.checkPassword(s.dummyHash, password) // same cost: no user enumeration by timing
		return nil, "", ErrBadLogin
	}
	if !s.checkPassword(stored, password) {
		return nil, "", ErrBadLogin
	}
	deviceName = strings.TrimSpace(deviceName)
	if deviceName == "" {
		deviceName = "Unbenanntes Gerät"
	}
	deviceName = clip(deviceName, 80)
	app = clip(strings.TrimSpace(app), 40)
	tok := "fpd_" + randomID(32)
	now := time.Now().UTC()
	d := &Device{ID: "d_" + randomID(9), UserID: u.ID, Name: deviceName, App: app, TokenHash: HashToken(tok), CreatedAt: now, LastSeen: now}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked() // unreadable: keep what is in memory
	if _, ok := s.st.Users[u.ID]; !ok {
		return nil, "", ErrBadLogin
	}
	s.st.Devices[d.ID] = d
	s.byToken[d.TokenHash] = d.ID
	if err := s.saveState(); err != nil {
		delete(s.st.Devices, d.ID)
		delete(s.byToken, d.TokenHash)
		return nil, "", err
	}
	cp := *d
	return &cp, tok, nil
}

// clip cuts s to at most n bytes without splitting a character.
func clip(s string, n int) string {
	for len(s) > n {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// Authenticate resolves a bearer token to its device.
func (s *Store) Authenticate(tok string) (Device, bool) {
	h := HashToken(tok)
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked() // unreadable: keep what is in memory
	id, ok := s.byToken[h]
	if !ok {
		return Device{}, false
	}
	d := s.st.Devices[id]
	if subtle.ConstantTimeCompare([]byte(d.TokenHash), []byte(h)) != 1 {
		return Device{}, false
	}
	// LastSeen is kept in memory and persisted with the next state write.
	if time.Since(d.LastSeen) > time.Minute {
		d.LastSeen = time.Now().UTC()
	}
	return *d, true
}

// Devices lists the devices of one account.
func (s *Store) Devices(uid string) []Device {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Device
	for _, d := range s.st.Devices {
		if d.UserID == uid || uid == "" {
			cp := *d
			cp.TokenHash = ""
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// RevokeDevice signs a device out. uid limits it to that account ("" = any).
func (s *Store) RevokeDevice(uid, deviceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked() // unreadable: keep what is in memory
	d, ok := s.st.Devices[deviceID]
	if !ok || (uid != "" && d.UserID != uid) {
		return ErrNotFound
	}
	delete(s.byToken, d.TokenHash)
	delete(s.st.Devices, deviceID)
	return s.saveState()
}
