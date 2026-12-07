package server

import (
	"errors"
	"net/http"
	"strings"

	"github.com/RetroPeter/FormPly3D-Sync/internal/store"
)

// channelOf reads the channel of a request from ?channel= or the X-FormPly-Channel header.
// None means store.DefaultChannel, so apps from before channels keep working unchanged.
func (s *Server) channelOf(w http.ResponseWriter, r *http.Request) (string, bool) {
	q := strings.TrimSpace(r.URL.Query().Get("channel"))
	h := strings.TrimSpace(r.Header.Get("X-FormPly-Channel"))
	if q != "" && h != "" && q != h {
		writeErr(w, 400, "bad_channel", "channel in query and header differ")
		return "", false
	}
	ch := q
	if ch == "" {
		ch = h
	}
	if ch == "" {
		ch = store.DefaultChannel
	}
	if !s.st.ValidChannel(ch) {
		writeErr(w, 400, "bad_channel", "unknown channel")
		return "", false
	}
	return ch, true
}

type channelInfo struct {
	Name          string `json:"name"`
	KeepRevisions int    `json:"keep_revisions"`
	TrashDays     int    `json:"trash_days"`
}

func (s *Server) channelInfo() []channelInfo {
	var out []channelInfo
	for _, name := range s.st.Channels() {
		p, _ := s.st.Policy(name)
		out = append(out, channelInfo{Name: name, KeepRevisions: p.KeepRevisions, TrashDays: p.TrashDays})
	}
	return out
}

// emptyChannel removes all of a channel's data of the account (DELETE /items?channel=vault):
// for a library that no longer syncs through the server. The devices keep their files.
func (s *Server) emptyChannel(w http.ResponseWriter, r *http.Request) {
	ch, ok := s.channelOf(w, r)
	if !ok {
		return
	}
	n, bytes, err := s.st.EmptyChannel(deviceOf(r).UserID, ch)
	switch {
	case errors.Is(err, store.ErrBadChannel):
		writeErr(w, 400, "bad_channel", "this channel cannot be emptied")
	case err != nil:
		s.internal(w, err)
	default:
		writeJSON(w, 200, map[string]any{"removed": n, "bytes": bytes})
	}
}

// ---------- trash ----------

func (s *Server) trashList(w http.ResponseWriter, r *http.Request) {
	ch, ok := s.channelOf(w, r)
	if !ok {
		return
	}
	items, err := s.st.TrashList(deviceOf(r).UserID, ch)
	if err != nil {
		s.internal(w, err)
		return
	}
	p, _ := s.st.Policy(ch)
	writeJSON(w, 200, map[string]any{"channel": ch, "trash_days": p.TrashDays, "items": items})
}

func (s *Server) trashRestore(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	ch, ok := s.channelOf(w, r)
	if !ok {
		return
	}
	it, err := s.st.Restore(d.UserID, d.ID, ch, r.PathValue("id"))
	if s.trashErr(w, err) {
		return
	}
	s.hub.publish(d.UserID, event{Seq: it.Seq, ID: it.ID, Rev: it.Rev, Device: d.ID, Channel: it.Channel})
	itemHeaders(w, it)
	writeJSON(w, 200, map[string]any{"item": it})
}

// trashPurge deletes one trashed item (DELETE /trash/{id}) or empties the trash (DELETE /trash).
func (s *Server) trashPurge(w http.ResponseWriter, r *http.Request) {
	ch, ok := s.channelOf(w, r)
	if !ok {
		return
	}
	n, err := s.st.Purge(deviceOf(r).UserID, ch, r.PathValue("id"))
	if s.trashErr(w, err) {
		return
	}
	writeJSON(w, 200, map[string]any{"purged": n})
}

func (s *Server) trashErr(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, store.ErrBadID):
		writeErr(w, 400, "bad_id", "invalid item id")
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrNotInTrash):
		writeErr(w, 404, "not_in_trash", "no such item in the trash")
	default:
		s.internal(w, err)
	}
	return true
}
