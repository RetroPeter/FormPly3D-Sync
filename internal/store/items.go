package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------- channels ----------

// Channels lists the channel names this store offers, DefaultChannel first.
func (s *Store) Channels() []string {
	out := make([]string, 0, len(s.opts.Channels))
	for name := range s.opts.Channels {
		if name != DefaultChannel {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return append([]string{DefaultChannel}, out...)
}

// Policy returns a channel's policy and whether the channel exists.
func (s *Store) Policy(channel string) (ChannelPolicy, bool) {
	p, ok := s.opts.Channels[channel]
	return p, ok
}

// ValidChannel reports whether the store offers channel.
func (s *Store) ValidChannel(channel string) bool {
	_, ok := s.opts.Channels[channel]
	return ok
}

// ---------- items ----------

// ValidItemID reports whether id is an allowed item id.
func ValidItemID(id string) bool { return idRe.MatchString(id) }

// Changes returns the channel's items changed after seq (including tombstones), oldest
// first, at most limit, plus the account's latest sequence number. Sequence numbers are
// account-wide, so a channel sees gaps where another channel changed.
func (s *Store) Changes(uid, channel string, since int64, limit int) ([]Item, int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ix, err := s.loadIndex(uid)
	if err != nil {
		return nil, 0, false, err
	}
	var out []Item
	for _, it := range ix.Items {
		if it.Seq > since && it.Channel == channel {
			out = append(out, pub(it))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	more := false
	if limit > 0 && len(out) > limit {
		out, more = out[:limit], true
	}
	return out, ix.Seq, more, nil
}

// Seq returns the account's latest sequence number.
func (s *Store) Seq(uid string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ix, err := s.loadIndex(uid)
	if err != nil {
		return 0, err
	}
	return ix.Seq, nil
}

// itemLocked finds an item of the channel. An item of another channel is reported as
// missing, so channels stay apart.
func (s *Store) itemLocked(uid, channel, id string) (*index, *Item, error) {
	if !ValidItemID(id) {
		return nil, nil, ErrBadID
	}
	ix, err := s.loadIndex(uid)
	if err != nil {
		return nil, nil, err
	}
	it, ok := ix.Items[id]
	if !ok || it.Channel != channel {
		return ix, nil, ErrNotFound
	}
	return ix, it, nil
}

// Get returns the item and an open reader of its current blob.
func (s *Store) Get(uid, channel, id string) (Item, *os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, it, err := s.itemLocked(uid, channel, id)
	if err != nil {
		return Item{}, nil, err
	}
	if it.Deleted {
		return pub(it), nil, nil
	}
	f, err := os.Open(s.blobPath(uid, id, it.Rev))
	if err != nil {
		return Item{}, nil, err
	}
	return pub(it), f, nil
}

// Stat returns the item without opening its blob.
func (s *Store) Stat(uid, channel, id string) (Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, it, err := s.itemLocked(uid, channel, id)
	if err != nil {
		return Item{}, err
	}
	return pub(it), nil
}

func (s *Store) blobDir(uid, id string) string { return filepath.Join(s.userDir(uid), "blobs", id) }

func (s *Store) blobPath(uid, id string, rev int64) string {
	return filepath.Join(s.blobDir(uid, id), strconv.FormatInt(rev, 10)+".fpe")
}

// Precondition says which revision a write expects.
type Precondition struct {
	MustNotExist bool  // If-None-Match: * (create; a tombstone counts as absent)
	Rev          int64 // If-Match: rev
}

// Put stores a new encrypted revision in channel. The body is streamed to disk first;
// the precondition is checked atomically afterwards. On conflict the current item is
// returned with ErrConflict. An id keeps the channel it was created in (ErrChannel).
func (s *Store) Put(uid, deviceID, channel, id string, pre Precondition, meta string, body io.Reader, maxBytes int64) (Item, error) {
	if !ValidItemID(id) {
		return Item{}, ErrBadID
	}
	if !s.ValidChannel(channel) {
		return Item{}, ErrBadChannel
	}
	if len(meta) > MaxMetaBytes {
		return Item{}, ErrMetaTooLarge
	}
	dir := s.blobDir(uid, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Item{}, err
	}
	tmp, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return Item{}, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(body, maxBytes+1))
	if err == nil && n > maxBytes {
		err = ErrTooLarge
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return Item{}, err
	}
	return s.commit(uid, deviceID, channel, id, pre, meta, tmp.Name(), n, h)
}

func (s *Store) commit(uid, deviceID, channel, id string, pre Precondition, meta, tmpPath string, size int64, h hash.Hash) (Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ix, err := s.loadIndex(uid)
	if err != nil {
		return Item{}, err
	}
	cur, exists := ix.Items[id]
	if exists && cur.Channel != channel {
		return Item{}, ErrChannel
	}
	if err := checkPre(cur, exists, pre); err != nil {
		if exists {
			return pub(cur), err
		}
		return Item{}, err
	}
	rev := int64(1)
	if exists {
		rev = cur.Rev + 1
	}
	if err := os.Rename(tmpPath, s.blobPath(uid, id, rev)); err != nil {
		return Item{}, err
	}
	ix.Seq++
	it := &Item{ID: id, Rev: rev, Seq: ix.Seq, Size: size, SHA256: hex.EncodeToString(h.Sum(nil)), Meta: meta,
		UpdatedAt: time.Now().UTC(), DeviceID: deviceID, Channel: channel}
	prev := ix.Items[id]
	ix.Items[id] = it
	if err := s.persistLocked(uid, ix, it); err != nil {
		ix.Seq--
		if prev != nil {
			ix.Items[id] = prev
		} else {
			delete(ix.Items, id)
		}
		os.Remove(s.blobPath(uid, id, rev))
		return Item{}, err
	}
	// a new revision over a trashed item: the trashed content becomes ordinary history
	s.pruneLocked(uid, channel, id, rev)
	return pub(it), nil
}

func checkPre(cur *Item, exists bool, pre Precondition) error {
	live := exists && !cur.Deleted
	switch {
	case pre.MustNotExist:
		if live {
			return ErrConflict
		}
	default:
		if !exists || cur.Rev != pre.Rev {
			return ErrConflict
		}
	}
	return nil
}

// pruneLocked keeps the newest revisions of an item as its channel says.
func (s *Store) pruneLocked(uid, channel, id string, newest int64) {
	keep := int64(s.opts.Channels[channel].KeepRevisions)
	if keep < 1 {
		keep = 1
	}
	ents, err := os.ReadDir(s.blobDir(uid, id))
	if err != nil {
		return
	}
	for _, e := range ents {
		r, err := strconv.ParseInt(strings.TrimSuffix(e.Name(), ".fpe"), 10, 64)
		if err != nil || !strings.HasSuffix(e.Name(), ".fpe") {
			continue
		}
		if r <= newest-keep {
			os.Remove(filepath.Join(s.blobDir(uid, id), e.Name()))
		}
	}
}

// Delete turns an item into a tombstone (so other devices learn about it). In a channel
// with a trash, its last content stays restorable for TrashDays; otherwise its blobs go.
func (s *Store) Delete(uid, deviceID, channel, id string, rev int64) (Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ix, cur, err := s.itemLocked(uid, channel, id)
	if err != nil {
		return Item{}, err
	}
	if cur.Deleted {
		return Item{}, ErrNotFound
	}
	if cur.Rev != rev {
		return pub(cur), ErrConflict
	}
	prev := *cur
	now := time.Now().UTC()
	ix.Seq++
	tomb := Item{ID: id, Rev: cur.Rev + 1, Seq: ix.Seq, Deleted: true, UpdatedAt: now, DeviceID: deviceID, Channel: channel}
	trash := s.opts.Channels[channel].TrashDays > 0
	if trash {
		tomb.Trash = &Trash{Rev: cur.Rev, Size: cur.Size, SHA256: cur.SHA256, Meta: cur.Meta, DeletedAt: now, DeviceID: deviceID}
	}
	*cur = tomb
	if err := s.persistLocked(uid, ix, cur); err != nil {
		ix.Seq--
		*cur = prev
		return Item{}, err
	}
	if trash {
		// only the trashed revision is kept: older history is not restorable from the trash
		s.keepOnlyLocked(uid, id, prev.Rev)
	} else {
		os.RemoveAll(s.blobDir(uid, id))
	}
	return pub(cur), nil
}

func (s *Store) keepOnlyLocked(uid, id string, rev int64) {
	ents, err := os.ReadDir(s.blobDir(uid, id))
	if err != nil {
		return
	}
	keep := strconv.FormatInt(rev, 10) + ".fpe"
	for _, e := range ents {
		if e.Name() != keep && strings.HasSuffix(e.Name(), ".fpe") {
			os.Remove(filepath.Join(s.blobDir(uid, id), e.Name()))
		}
	}
}

// TrashEntry is one restorable deleted item.
type TrashEntry struct {
	ID        string    `json:"id"`
	Rev       int64     `json:"rev"` // the tombstone's revision
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	Meta      string    `json:"meta,omitempty"`
	DeletedAt time.Time `json:"deleted_at"`
	ExpiresAt time.Time `json:"expires_at"`
	DeviceID  string    `json:"device_id"`
}

// TrashList returns the channel's restorable items, most recently deleted first.
func (s *Store) TrashList(uid, channel string) ([]TrashEntry, error) {
	p, ok := s.Policy(channel)
	if !ok {
		return nil, ErrBadChannel
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ix, err := s.loadIndex(uid)
	if err != nil {
		return nil, err
	}
	out := []TrashEntry{}
	for _, it := range ix.Items {
		if it.Channel != channel || !it.Deleted || it.Trash == nil {
			continue
		}
		t := it.Trash
		out = append(out, TrashEntry{ID: it.ID, Rev: it.Rev, Size: t.Size, SHA256: t.SHA256, Meta: t.Meta,
			DeletedAt: t.DeletedAt, ExpiresAt: t.DeletedAt.AddDate(0, 0, p.TrashDays), DeviceID: t.DeviceID})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeletedAt.After(out[j].DeletedAt) })
	return out, nil
}

// Restore brings a trashed item back as a new revision, which every device then syncs.
func (s *Store) Restore(uid, deviceID, channel, id string) (Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ix, cur, err := s.itemLocked(uid, channel, id)
	if err != nil {
		return Item{}, err
	}
	if !cur.Deleted || cur.Trash == nil {
		return Item{}, ErrNotInTrash
	}
	t := *cur.Trash
	rev := cur.Rev + 1
	if err := linkOrCopy(s.blobPath(uid, id, t.Rev), s.blobPath(uid, id, rev)); err != nil {
		return Item{}, err
	}
	prev := *cur
	ix.Seq++
	*cur = Item{ID: id, Rev: rev, Seq: ix.Seq, Size: t.Size, SHA256: t.SHA256, Meta: t.Meta,
		UpdatedAt: time.Now().UTC(), DeviceID: deviceID, Channel: channel}
	if err := s.persistLocked(uid, ix, cur); err != nil {
		ix.Seq--
		*cur = prev
		os.Remove(s.blobPath(uid, id, rev))
		return Item{}, err
	}
	s.pruneLocked(uid, channel, id, rev)
	return pub(cur), nil
}

func linkOrCopy(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dst)
	}
	return err
}

// Purge deletes trashed items for good: one id, or the whole trash of the channel when id
// is "". The tombstones stay, so devices that were offline still learn about the deletion.
func (s *Store) Purge(uid, channel, id string) (int, error) {
	if !s.ValidChannel(channel) {
		return 0, ErrBadChannel
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ix, err := s.loadIndex(uid)
	if err != nil {
		return 0, err
	}
	var victims []*Item
	if id != "" {
		_, it, err := s.itemLocked(uid, channel, id)
		if err != nil {
			return 0, err
		}
		if !it.Deleted || it.Trash == nil {
			return 0, ErrNotInTrash
		}
		victims = append(victims, it)
	} else {
		for _, it := range ix.Items {
			if it.Channel == channel && it.Deleted && it.Trash != nil {
				victims = append(victims, it)
			}
		}
	}
	return s.purgeLocked(uid, ix, victims)
}

func (s *Store) purgeLocked(uid string, ix *index, victims []*Item) (int, error) {
	if len(victims) == 0 {
		return 0, nil
	}
	saved := make([]*Trash, len(victims))
	for i, it := range victims {
		saved[i], it.Trash = it.Trash, nil
	}
	if err := s.persistLocked(uid, ix, victims...); err != nil {
		for i, it := range victims {
			it.Trash = saved[i]
		}
		return 0, err
	}
	for _, it := range victims {
		os.RemoveAll(s.blobDir(uid, it.ID))
	}
	return len(victims), nil
}

// EmptyChannel removes everything of the channel from the account for good: current items,
// their history, the trash and the tombstones. Devices keep their own copies (they get no
// deletions). The designs (DefaultChannel) cannot be emptied this way. Returns how many items
// went and the bytes they took on disk.
func (s *Store) EmptyChannel(uid, channel string) (int, int64, error) {
	if !s.ValidChannel(channel) || channel == DefaultChannel {
		return 0, 0, ErrBadChannel
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ix, err := s.loadIndex(uid)
	if err != nil {
		return 0, 0, err
	}
	var gone []string
	for id, it := range ix.Items {
		if it.Channel == channel {
			gone = append(gone, id)
		}
	}
	if len(gone) == 0 {
		return 0, 0, nil
	}
	removed := make(map[string]*Item, len(gone))
	for _, id := range gone {
		removed[id] = ix.Items[id]
		delete(ix.Items, id)
	}
	// the whole index is written anew: the journal would bring the items back
	if err := s.saveIndex(uid, ix); err != nil {
		for id, it := range removed {
			ix.Items[id] = it
		}
		return 0, 0, err
	}
	var bytes int64
	for _, id := range gone {
		bytes += dirSize(s.blobDir(uid, id))
		os.RemoveAll(s.blobDir(uid, id))
	}
	return len(gone), bytes, nil
}

func dirSize(dir string) int64 {
	var n int64
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if info, err := e.Info(); err == nil && !e.IsDir() {
			n += info.Size()
		}
	}
	return n
}

// Sweep purges trashed items older than their channel's TrashDays in every account, signs out
// devices not seen for DeviceIdle, and returns how many items it removed. The server runs it
// periodically.
func (s *Store) Sweep(now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked()
	if err := s.expireDevicesLocked(now); err != nil {
		return 0, err
	}
	total := 0
	for uid := range s.st.Users {
		ix, err := s.loadIndex(uid)
		if err != nil {
			return total, err
		}
		var victims []*Item
		for _, it := range ix.Items {
			if it.Trash == nil {
				continue
			}
			p, ok := s.opts.Channels[it.Channel]
			if !ok {
				continue // a channel no longer offered: its trash waits until it is again
			}
			if p.TrashDays <= 0 || !now.Before(it.Trash.DeletedAt.AddDate(0, 0, p.TrashDays)) {
				victims = append(victims, it)
			}
		}
		n, err := s.purgeLocked(uid, ix, victims)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// expireDevicesLocked signs out the devices not seen for DeviceIdle.
func (s *Store) expireDevicesLocked(now time.Time) error {
	gone := false
	for id, d := range s.st.Devices {
		if now.Sub(d.LastSeen) > DeviceIdle {
			delete(s.byToken, d.TokenHash)
			delete(s.st.Devices, id)
			gone = true
		}
	}
	if !gone {
		return nil
	}
	return s.saveState()
}

// ChannelUsage is what one channel of an account takes on the server.
type ChannelUsage struct {
	Items       int   `json:"items"`        // live items
	Bytes       int64 `json:"bytes"`        // their current revisions (ciphertext)
	Revisions   int   `json:"revisions"`    // blob revisions on disk, history and trash included
	StoredBytes int64 `json:"stored_bytes"` // bytes those revisions take
	TrashItems  int   `json:"trash_items"`  // restorable deleted items
	TrashBytes  int64 `json:"trash_bytes"`  // their size
}

// UsageByChannel reports each channel's usage plus the total. DefaultChannel is always
// present; other channels only when they hold something.
func (s *Store) UsageByChannel(uid string) (map[string]ChannelUsage, ChannelUsage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ix, err := s.loadIndex(uid)
	if err != nil {
		return nil, ChannelUsage{}, err
	}
	use := map[string]*ChannelUsage{DefaultChannel: {}}
	get := func(ch string) *ChannelUsage {
		if use[ch] == nil {
			use[ch] = &ChannelUsage{}
		}
		return use[ch]
	}
	for _, it := range ix.Items {
		u := get(it.Channel)
		switch {
		case !it.Deleted:
			u.Items++
			u.Bytes += it.Size
		case it.Trash != nil:
			u.TrashItems++
			u.TrashBytes += it.Trash.Size
		}
	}
	root := filepath.Join(s.userDir(uid), "blobs")
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() || filepath.Ext(path) != ".fpe" {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		ch := DefaultChannel
		if it, ok := ix.Items[filepath.Base(filepath.Dir(path))]; ok {
			ch = it.Channel
		}
		u := get(ch)
		u.Revisions++
		u.StoredBytes += info.Size()
		return nil
	})
	out := map[string]ChannelUsage{}
	var total ChannelUsage
	for ch, u := range use {
		out[ch] = *u
		total.Items += u.Items
		total.Bytes += u.Bytes
		total.Revisions += u.Revisions
		total.StoredBytes += u.StoredBytes
		total.TrashItems += u.TrashItems
		total.TrashBytes += u.TrashBytes
	}
	return out, total, err
}

// Usage returns the number of live items and their bytes over all channels.
func (s *Store) Usage(uid string) (int, int64, error) {
	_, t, err := s.UsageByChannel(uid)
	return t.Items, t.Bytes, err
}

// Stored returns how many revisions are kept for the user (history and trash included) and
// the bytes they take on disk.
func (s *Store) Stored(uid string) (int, int64, error) {
	_, t, err := s.UsageByChannel(uid)
	return t.Revisions, t.StoredBytes, err
}

// Flush persists in-memory bookkeeping such as device LastSeen and folds the journals into
// their index files.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var first error
	for uid, ix := range s.idx {
		if ix.journal > 0 {
			if err := s.saveIndex(uid, ix); err != nil && first == nil {
				first = err
			}
		}
	}
	if err := s.saveState(); err != nil && first == nil {
		first = err
	}
	return first
}
