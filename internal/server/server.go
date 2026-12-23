// Package server implements the FormPly sync HTTP API (see docs/PROTOCOL.md).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RetroPeter/FormPly3D-Sync/internal/netguard"
	"github.com/RetroPeter/FormPly3D-Sync/internal/store"
)

// Version is set at build time.
var Version = "1.0.10"

// Config configures the HTTP layer.
type Config struct {
	Guard        *netguard.Guard
	MaxBlobBytes int64
	Logger       *slog.Logger
	HSTS         bool // send Strict-Transport-Security (https and proxy modes)
	// WebUI: the small status page at /ui/: "lan" (default: only from private networks), "on"
	// (from anywhere the server is reachable) or "off".
	WebUI string
	// Pin is the fingerprint of a self-signed certificate, which the apps need; empty otherwise.
	Pin string
	// BodyTimeout is how long a request body may take to arrive (default 30 s). Transfers of
	// signed-in devices and the event stream are exempt.
	BodyTimeout time.Duration
	// RotateTLS replaces the self-signed certificate with one on a new key and returns the new
	// fingerprint. Nil when the server does not use a self-signed certificate.
	RotateTLS func() (string, error)
}

// Server is the HTTP handler.
type Server struct {
	cfg   Config
	st    *store.Store
	hub   *hub
	login *limiter
	mux   *http.ServeMux
	pin   atomic.Pointer[string]
}

// New builds the handler.
func New(st *store.Store, cfg Config) *Server {
	if cfg.MaxBlobBytes <= 0 {
		cfg.MaxBlobBytes = 1024 << 20
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.BodyTimeout <= 0 {
		cfg.BodyTimeout = 30 * time.Second
	}
	s := &Server{cfg: cfg, st: st, hub: newHub(), login: newLimiter(10, 15*time.Minute), mux: http.NewServeMux()}
	s.pin.Store(&cfg.Pin)
	m := s.mux
	m.HandleFunc("GET /api/v1/health", s.health)
	m.HandleFunc("GET /api/v1/info", s.info)
	m.HandleFunc("POST /api/v1/auth/login", s.loginRoute)
	m.Handle("POST /api/v1/auth/logout", s.auth(s.logout))
	m.Handle("GET /api/v1/account", s.auth(s.account))
	m.Handle("PUT /api/v1/account/key-check", s.auth(s.putKeyCheck))
	m.Handle("GET /api/v1/devices", s.auth(s.devices))
	m.Handle("DELETE /api/v1/devices/{id}", s.auth(s.deleteDevice))
	m.Handle("GET /api/v1/changes", s.auth(s.changes))
	m.Handle("GET /api/v1/items/{id}", s.auth(s.getItem))
	m.Handle("HEAD /api/v1/items/{id}", s.auth(s.getItem))
	m.Handle("PUT /api/v1/items/{id}", s.auth(s.putItem))
	m.Handle("DELETE /api/v1/items/{id}", s.auth(s.deleteItem))
	m.Handle("DELETE /api/v1/items", s.auth(s.emptyChannel))
	m.Handle("GET /api/v1/events", s.auth(s.events))
	m.Handle("GET /api/v1/trash", s.auth(s.trashList))
	m.Handle("POST /api/v1/trash/{id}/restore", s.auth(s.trashRestore))
	m.Handle("DELETE /api/v1/trash/{id}", s.auth(s.trashPurge))
	m.Handle("DELETE /api/v1/trash", s.auth(s.trashPurge))
	s.routeAdmin(m)
	if cfg.WebUI != "off" {
		m.Handle("GET /{$}", s.webOnly(http.RedirectHandler("/ui/", http.StatusFound)))
		m.Handle("GET /ui/", s.webOnly(webHandler()))
	}
	return s
}

// ServeHTTP applies the network guard, security headers and logging.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if s.cfg.HSTS {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	start := time.Now()
	rw := &statusWriter{ResponseWriter: w, status: 200}
	// a body must arrive in time, or a client could hold a connection for ever by sending it
	// byte by byte; transfers and the event stream lift the limit once the device is known
	http.NewResponseController(rw).SetReadDeadline(start.Add(s.cfg.BodyTimeout))
	var next http.Handler = s.mux
	if s.cfg.Guard != nil {
		next = s.cfg.Guard.Middleware(next)
	}
	next.ServeHTTP(rw, r)
	if r.URL.Path != "/api/v1/health" {
		s.cfg.Logger.Info("request", "method", r.Method, "path", r.URL.Path, "status", rw.status,
			"ms", time.Since(start).Milliseconds(), "client", s.clientIP(r))
	}
}

// Shutdown ends all live event streams.
func (s *Server) Shutdown() { s.hub.closeAll() }

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }
func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// clientAddr is the client's address as the network guard sees it (behind a trusted proxy:
// the forwarded one).
func (s *Server) clientAddr(r *http.Request) (netip.Addr, bool) {
	if s.cfg.Guard != nil {
		return s.cfg.Guard.ClientAddr(r)
	}
	return netguard.RemoteAddr(r)
}

// clientIP is clientAddr as text, for the log.
func (s *Server) clientIP(r *http.Request) string {
	if a, ok := s.clientAddr(r); ok {
		return a.String()
	}
	return r.RemoteAddr
}

// unhurried lifts the body timeout for a transfer or a stream of a signed-in device.
func unhurried(w http.ResponseWriter) {
	http.NewResponseController(w).SetReadDeadline(time.Time{})
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

type ctxKey struct{}

func deviceOf(r *http.Request) store.Device { return r.Context().Value(ctxKey{}).(store.Device) }

func (s *Server) auth(fn http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || tok == "" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="formply"`)
			writeErr(w, http.StatusUnauthorized, "unauthorized", "missing bearer token")
			return
		}
		d, ok := s.st.Authenticate(strings.TrimSpace(tok))
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="formply", error="invalid_token"`)
			writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid or revoked token")
			return
		}
		fn(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, d)))
	})
}

// ---------- public ----------

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	mode := ""
	if s.cfg.Guard != nil {
		mode = string(s.cfg.Guard.Mode)
	}
	info := map[string]any{
		"name": "FormPly3D Sync", "version": Version, "api": 1, "mode": mode,
		"max_blob_bytes": s.cfg.MaxBlobBytes, "e2ee": "FPE1",
		"features": []string{"channels", "trash", "device_app"},
		"channels": s.channelInfo(),
	}
	if pin := *s.pin.Load(); pin != "" {
		info["tls_fingerprint"] = pin // not secret: every client sees the certificate
		info["tls_rotatable"] = s.cfg.RotateTLS != nil
	}
	writeJSON(w, 200, info)
}

type loginReq struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	DeviceName string `json:"device_name"`
	App        string `json:"app,omitempty"` // which app signs in, shown in the device list
}

type accountResp struct {
	UserID   string `json:"user_id"`
	Username string `json:"username"`
	E2ESalt  string `json:"e2e_salt"`
	KeyCheck string `json:"key_check,omitempty"`
	Admin    bool   `json:"admin,omitempty"`
}

func accountOf(u store.User) accountResp {
	return accountResp{UserID: u.ID, Username: u.Name, E2ESalt: u.E2ESalt, KeyCheck: u.KeyCheck, Admin: u.Admin}
}

// limitKey is what password checks are counted by: the client's address, or for IPv6 its /64
// (one line usually has a whole /64, so single addresses would be no limit at all).
func (s *Server) limitKey(r *http.Request) string {
	a, ok := s.clientAddr(r)
	if !ok {
		return r.RemoteAddr
	}
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

// passwordSlot reserves a password check for the client (see limiter.begin) or answers 429.
// The caller releases the slot when the check is done.
func (s *Server) passwordSlot(w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	key := s.limitKey(r)
	if wait := s.login.begin(key); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many failed logins, try again later")
		return nil, false
	}
	return func() { s.login.done(key) }, true
}

func (s *Server) loginRoute(w http.ResponseWriter, r *http.Request) {
	release, ok := s.passwordSlot(w, r)
	if !ok {
		return
	}
	defer release()
	var req loginReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad_request", "invalid JSON body")
		return
	}
	s.handleLogin(w, r, &req)
}

// handleLogin signs a device in and answers its token and account.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request, req *loginReq) {
	ip := s.clientIP(r)
	d, tok, err := s.st.Login(req.Username, req.Password, req.DeviceName, req.App)
	if errors.Is(err, store.ErrBadLogin) {
		s.login.fail(s.limitKey(r))
		s.cfg.Logger.Warn("login failed", "user", req.Username, "client", ip)
		writeErr(w, http.StatusUnauthorized, "bad_login", "invalid username or password")
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	// failed tries are not forgiven by a success: an account of one's own must not reset the
	// count while guessing another's password
	u, _ := s.st.User(d.UserID)
	s.cfg.Logger.Info("device signed in", "user", u.Name, "device", d.Name, "device_id", d.ID, "client", ip)
	writeJSON(w, 200, map[string]any{
		"token": tok, "device_id": d.ID,
		"account": accountOf(u),
	})
}

func (s *Server) internal(w http.ResponseWriter, err error) {
	s.cfg.Logger.Error("internal error", "err", err)
	writeErr(w, 500, "internal", "internal server error")
}

// ---------- account & devices ----------

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	if err := s.st.RevokeDevice(d.UserID, d.ID); err != nil {
		s.internal(w, err)
		return
	}
	s.hub.kick(d.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) account(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	u, err := s.st.User(d.UserID)
	if err != nil {
		s.internal(w, err)
		return
	}
	byCh, t, err := s.st.UsageByChannel(u.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"account":   accountOf(u),
		"device_id": d.ID, "items": t.Items, "bytes": t.Bytes, "revisions": t.Revisions, "stored_bytes": t.StoredBytes,
		"usage_by_channel": byCh,
	})
}

func (s *Server) putKeyCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		KeyCheck string `json:"key_check"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad_request", "invalid JSON body")
		return
	}
	err := s.st.SetKeyCheck(deviceOf(r).UserID, req.KeyCheck)
	switch {
	case errors.Is(err, store.ErrKeyCheckSet):
		writeErr(w, http.StatusConflict, "key_check_set", "a sync passphrase is already set for this account")
	case err != nil:
		writeErr(w, 400, "bad_request", err.Error())
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) devices(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	writeJSON(w, 200, map[string]any{"devices": s.st.Devices(d.UserID), "current": d.ID})
}

func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	id := r.PathValue("id")
	if err := s.st.RevokeDevice(d.UserID, id); errors.Is(err, store.ErrNotFound) {
		writeErr(w, 404, "not_found", "no such device")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	s.hub.kick(id)
	w.WriteHeader(http.StatusNoContent)
}

// ---------- items ----------

func (s *Server) changes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	since, err := strconv.ParseInt(q.Get("since"), 10, 64)
	if q.Get("since") == "" {
		since, err = 0, nil
	}
	if err != nil || since < 0 {
		writeErr(w, 400, "bad_request", "since must be a non-negative integer")
		return
	}
	limit := 1000
	if l := q.Get("limit"); l != "" {
		if limit, err = strconv.Atoi(l); err != nil || limit < 1 || limit > 5000 {
			writeErr(w, 400, "bad_request", "limit must be 1..5000")
			return
		}
	}
	ch, ok := s.channelOf(w, r)
	if !ok {
		return
	}
	items, seq, more, err := s.st.Changes(deviceOf(r).UserID, ch, since, limit)
	if err != nil {
		s.internal(w, err)
		return
	}
	if items == nil {
		items = []store.Item{}
	}
	next := seq
	if more {
		next = items[len(items)-1].Seq
	}
	writeJSON(w, 200, map[string]any{"items": items, "seq": seq, "next": next, "more": more})
}

func itemHeaders(w http.ResponseWriter, it store.Item) {
	h := w.Header()
	h.Set("ETag", strconv.Quote(strconv.FormatInt(it.Rev, 10)))
	h.Set("X-FormPly-Rev", strconv.FormatInt(it.Rev, 10))
	h.Set("X-FormPly-Seq", strconv.FormatInt(it.Seq, 10))
	h.Set("X-FormPly-Channel", it.Channel)
	if it.SHA256 != "" {
		h.Set("X-FormPly-SHA256", it.SHA256)
	}
	if it.Meta != "" {
		h.Set("X-FormPly-Meta", it.Meta)
	}
}

func (s *Server) getItem(w http.ResponseWriter, r *http.Request) {
	ch, ok := s.channelOf(w, r)
	if !ok {
		return
	}
	unhurried(w)
	it, f, err := s.st.Get(deviceOf(r).UserID, ch, r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrBadID):
		writeErr(w, 400, "bad_id", "invalid item id")
		return
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, 404, "not_found", "no such item")
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	if it.Deleted {
		itemHeaders(w, it)
		writeErr(w, http.StatusGone, "deleted", "item was deleted")
		return
	}
	defer f.Close()
	itemHeaders(w, it)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(it.Size, 10))
	w.WriteHeader(200)
	if r.Method != http.MethodHead {
		io.Copy(w, f)
	}
}

func parseRev(h string) (int64, bool) {
	h = strings.TrimPrefix(strings.TrimSpace(h), "W/")
	if u, err := strconv.Unquote(h); err == nil {
		h = u
	}
	v, err := strconv.ParseInt(h, 10, 64)
	return v, err == nil && v > 0
}

func (s *Server) putItem(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	id := r.PathValue("id")
	ch, ok := s.channelOf(w, r)
	if !ok {
		return
	}
	var pre store.Precondition
	switch {
	case strings.TrimSpace(r.Header.Get("If-None-Match")) == "*":
		pre.MustNotExist = true
	case r.Header.Get("If-Match") != "":
		rev, ok := parseRev(r.Header.Get("If-Match"))
		if !ok {
			writeErr(w, 400, "bad_request", "If-Match must be a revision number")
			return
		}
		pre.Rev = rev
	default:
		writeErr(w, http.StatusPreconditionRequired, "precondition_required",
			"send If-None-Match: * to create or If-Match: <rev> to update")
		return
	}
	if r.ContentLength > s.cfg.MaxBlobBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "blob exceeds the server limit")
		return
	}
	meta := r.Header.Get("X-FormPly-Meta")
	unhurried(w)
	it, err := s.st.Put(d.UserID, d.ID, ch, id, pre, meta, r.Body, s.cfg.MaxBlobBytes)
	switch {
	case errors.Is(err, store.ErrBadID):
		writeErr(w, 400, "bad_id", "invalid item id")
	case errors.Is(err, store.ErrMetaTooLarge):
		writeErr(w, 400, "meta_too_large", "X-FormPly-Meta is too large")
	case errors.Is(err, store.ErrChannel):
		writeErr(w, http.StatusConflict, "channel_mismatch", "the item belongs to another channel")
	case errors.Is(err, store.ErrTooLarge):
		writeErr(w, http.StatusRequestEntityTooLarge, "too_large", "blob exceeds the server limit")
	case errors.Is(err, store.ErrConflict):
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{"error": "conflict",
			"message": "the item changed on another device", "current": nullIfEmpty(it)})
	case err != nil:
		s.internal(w, err)
	default:
		s.hub.publish(d.UserID, event{Seq: it.Seq, ID: it.ID, Rev: it.Rev, Device: d.ID, Channel: it.Channel})
		itemHeaders(w, it)
		writeJSON(w, 200, map[string]any{"item": it})
	}
}

func nullIfEmpty(it store.Item) any {
	if it.ID == "" {
		return nil
	}
	return it
}

func (s *Server) deleteItem(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	ch, ok := s.channelOf(w, r)
	if !ok {
		return
	}
	rev, ok := parseRev(r.Header.Get("If-Match"))
	if !ok {
		writeErr(w, http.StatusPreconditionRequired, "precondition_required", "send If-Match: <rev>")
		return
	}
	it, err := s.st.Delete(d.UserID, d.ID, ch, r.PathValue("id"), rev)
	switch {
	case errors.Is(err, store.ErrBadID):
		writeErr(w, 400, "bad_id", "invalid item id")
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, 404, "not_found", "no such item")
	case errors.Is(err, store.ErrConflict):
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{"error": "conflict",
			"message": "the item changed on another device", "current": it})
	case err != nil:
		s.internal(w, err)
	default:
		s.hub.publish(d.UserID, event{Seq: it.Seq, ID: it.ID, Rev: it.Rev, Deleted: true, Device: d.ID, Channel: it.Channel})
		writeJSON(w, 200, map[string]any{"item": it})
	}
}

// ---------- live events (Server-Sent Events) ----------

type event struct {
	Seq     int64  `json:"seq"`
	ID      string `json:"id"`
	Rev     int64  `json:"rev"`
	Deleted bool   `json:"deleted,omitempty"`
	Device  string `json:"device_id"`
	Channel string `json:"channel"`
}

type sub struct {
	user, device, channel string
	ch                    chan event
	done                  chan struct{}
	once                  sync.Once
}

func (s *sub) stop() { s.once.Do(func() { close(s.done) }) }

type hub struct {
	mu   sync.Mutex
	subs map[*sub]bool
}

func newHub() *hub { return &hub{subs: map[*sub]bool{}} }

func (h *hub) add(user, device, channel string) *sub {
	s := &sub{user: user, device: device, channel: channel, ch: make(chan event, 64), done: make(chan struct{})}
	h.mu.Lock()
	h.subs[s] = true
	h.mu.Unlock()
	return s
}

func (h *hub) remove(s *sub) {
	h.mu.Lock()
	delete(h.subs, s)
	h.mu.Unlock()
	s.stop()
}

func (h *hub) publish(user string, e event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		if s.user == user && s.channel == e.Channel {
			select {
			case s.ch <- e:
			default: // slow client: it will catch up via /changes on reconnect
				s.stop()
			}
		}
	}
}

func (h *hub) kick(device string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		if s.device == device {
			s.stop()
		}
	}
}

// kickUser ends the event streams of an account's devices, except one.
func (h *hub) kickUser(user, except string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		if s.user == user && s.device != except {
			s.stop()
		}
	}
}

func (h *hub) closeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		s.stop()
	}
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	d := deviceOf(r)
	fl, ok := w.(http.Flusher)
	if !ok {
		s.internal(w, fmt.Errorf("streaming unsupported"))
		return
	}
	ch, ok := s.channelOf(w, r)
	if !ok {
		return
	}
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(time.Time{}) // the stream outlives the normal write timeout
	rc.SetReadDeadline(time.Time{})  // and the body timeout
	seq, err := s.st.Seq(d.UserID)
	if err != nil {
		s.internal(w, err)
		return
	}
	sb := s.hub.add(d.UserID, d.ID, ch)
	defer s.hub.remove(sb)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	fmt.Fprintf(w, "retry: 5000\nevent: hello\ndata: {\"seq\":%d,\"channel\":%q}\n\n", seq, ch)
	fl.Flush()
	tick := time.NewTicker(25 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-sb.done:
			return
		case <-tick.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case e := <-sb.ch:
			b, _ := json.Marshal(e)
			fmt.Fprintf(w, "id: %d\nevent: change\ndata: %s\n\n", e.Seq, b)
			fl.Flush()
		}
	}
}

// ---------- login rate limiting ----------

type limiter struct {
	mu       sync.Mutex
	max      int
	window   time.Duration
	fails    map[string][]time.Time
	inflight map[string]int
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, fails: map[string][]time.Time{}, inflight: map[string]int{}}
}

func (l *limiter) prune(ip string, now time.Time) []time.Time {
	ts := l.fails[ip]
	i := 0
	for i < len(ts) && now.Sub(ts[i]) > l.window {
		i++
	}
	ts = ts[i:]
	if len(ts) == 0 {
		delete(l.fails, ip)
	} else {
		l.fails[ip] = ts
	}
	return ts
}

// begin reserves a slot for a password check from ip. Recent failures and the checks already
// in flight for that ip both count toward max, so a burst of parallel guesses cannot all slip
// through between the check and fail() (and cannot tie up more than max password hashes at
// once). Returns how long to wait when no slot is free; then nothing was reserved and done
// must not be called.
func (l *limiter) begin(ip string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	ts := l.prune(ip, now)
	if len(ts)+l.inflight[ip] >= l.max {
		if len(ts) == 0 {
			return time.Second // only concurrent checks: slots free up as they finish
		}
		return l.window - now.Sub(ts[0])
	}
	l.inflight[ip]++
	return 0
}

// done releases a slot reserved by begin.
func (l *limiter) done(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.inflight[ip] <= 1 {
		delete(l.inflight, ip)
	} else {
		l.inflight[ip]--
	}
}

func (l *limiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.prune(ip, time.Now())
	l.fails[ip] = append(l.fails[ip], time.Now())
	if len(l.fails) > 100_000 { // memory bound under a distributed attack
		for k := range l.fails {
			delete(l.fails, k)
			break
		}
	}
}
