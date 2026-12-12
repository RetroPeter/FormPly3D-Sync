package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/RetroPeter/FormPly3D-Sync/internal/store"
)

// Account management for the status page: the first-run setup of the admin account, the
// account's own password, and (for admins) creating, changing and deleting accounts. All of it
// is reachable only where the status page is (FORMPLY_WEB); the first-run setup only from the
// home network, whatever FORMPLY_WEB says, since until then anyone could claim the server.

func (s *Server) routeAdmin(m *http.ServeMux) {
	m.Handle("GET /api/v1/setup", s.homeOnly(s.setupState))
	m.Handle("POST /api/v1/setup", s.homeOnly(s.setup))
	m.Handle("PUT /api/v1/account/password", s.auth(s.changePassword))
	m.Handle("GET /api/v1/admin/users", s.admin(s.adminUsers))
	m.Handle("POST /api/v1/admin/users", s.admin(s.adminAddUser))
	m.Handle("PUT /api/v1/admin/users/{name}/password", s.admin(s.adminSetPassword))
	m.Handle("PUT /api/v1/admin/users/{name}/admin", s.admin(s.adminSetAdmin))
	m.Handle("POST /api/v1/admin/users/{name}/reset-passphrase", s.admin(s.adminResetPassphrase))
	m.Handle("DELETE /api/v1/admin/users/{name}", s.admin(s.adminDeleteUser))
	m.Handle("DELETE /api/v1/admin/users/{name}/devices/{id}", s.admin(s.adminRevokeDevice))
	m.Handle("POST /api/v1/admin/tls/rotate", s.admin(s.adminRotateTLS))
}

// adminRotateTLS makes a new self-signed certificate on a new key. Every app must confirm the
// new fingerprint afterwards, so it is only offered to admins in the home network.
func (s *Server) adminRotateTLS(w http.ResponseWriter, r *http.Request, me store.User) {
	if !s.private(r) {
		writeErr(w, 404, "not_found", "only from the home network")
		return
	}
	if s.cfg.RotateTLS == nil {
		writeErr(w, http.StatusConflict, "not_self_signed", "the server does not use a self-signed certificate")
		return
	}
	pin, err := s.cfg.RotateTLS()
	if err != nil {
		s.internal(w, err)
		return
	}
	s.pin.Store(&pin)
	s.cfg.Logger.Warn("TLS certificate replaced: every app must confirm the new fingerprint", "fingerprint", pin, "by", me.Name, "client", s.clientIP(r))
	writeJSON(w, 200, map[string]string{"tls_fingerprint": pin})
}

// webReachable reports whether the status page (and with it account management) may be used
// by this client.
func (s *Server) webReachable(r *http.Request) bool {
	return s.cfg.WebUI == "on" || (s.cfg.WebUI != "off" && s.private(r))
}

func (s *Server) homeOnly(fn http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.WebUI == "off" || !s.private(r) {
			writeErr(w, 404, "not_found", "not available from this network")
			return
		}
		fn(w, r)
	})
}

// admin lets only admin accounts through, and only where the status page is reachable.
func (s *Server) admin(fn func(http.ResponseWriter, *http.Request, store.User)) http.Handler {
	return s.auth(func(w http.ResponseWriter, r *http.Request) {
		if !s.webReachable(r) {
			writeErr(w, 404, "not_found", "not available from this network")
			return
		}
		u, err := s.st.User(deviceOf(r).UserID)
		if err != nil || !u.Admin {
			writeErr(w, http.StatusForbidden, "forbidden", "this account may not manage accounts")
			return
		}
		fn(w, r, u)
	})
}

func (s *Server) audit(r *http.Request, by store.User, action, user string) {
	s.cfg.Logger.Info("account management", "action", action, "user", user, "by", by.Name, "client", s.clientIP(r))
}

// accountErr answers the store's refusals with a code the status page can explain.
func (s *Server) accountErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, 404, "not_found", "no such account")
	case errors.Is(err, store.ErrExists):
		writeErr(w, http.StatusConflict, "exists", "an account with this name already exists")
	case errors.Is(err, store.ErrLastAdmin):
		writeErr(w, http.StatusConflict, "last_admin", err.Error())
	case errors.Is(err, store.ErrSetupDone):
		writeErr(w, http.StatusConflict, "setup_done", err.Error())
	default:
		s.internal(w, err)
	}
}

// checkNew answers 400 for a name or password the store would refuse.
func checkNew(w http.ResponseWriter, name, password string) bool {
	if name != "" && !store.ValidUserName(name) {
		writeErr(w, 400, "bad_name", "names use letters, digits, . _ - (at most 64)")
		return false
	}
	if len(password) < store.MinPasswordLen {
		writeErr(w, 400, "short_password", "the password needs at least 10 characters")
		return false
	}
	return true
}

// ---------- first run ----------

func (s *Server) setupState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"needed": s.st.Admins() == 0, "suggested_name": "Admin"})
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad_request", "invalid JSON body")
		return
	}
	if req.Username == "" {
		writeErr(w, 400, "bad_name", "a name is needed")
		return
	}
	if !checkNew(w, req.Username, req.Password) {
		return
	}
	u, err := s.st.SetupAdmin(req.Username, req.Password)
	if err != nil {
		s.accountErr(w, err)
		return
	}
	s.cfg.Logger.Warn("first admin account created on the status page", "user", u.Name, "client", s.clientIP(r))
	s.handleLogin(w, r, &req)
}

// ---------- own account ----------

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	release, ok := s.passwordSlot(w, r)
	if !ok {
		return
	}
	defer release()
	var req struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad_request", "invalid JSON body")
		return
	}
	if !checkNew(w, "", req.New) {
		return
	}
	d := deviceOf(r)
	err := s.st.ChangePassword(d.UserID, d.ID, req.Current, req.New)
	if errors.Is(err, store.ErrBadLogin) {
		s.login.fail(s.limitKey(r))
		writeErr(w, http.StatusForbidden, "bad_password", "the current password is wrong")
		return
	}
	if err != nil {
		s.accountErr(w, err)
		return
	}
	s.hub.kickUser(d.UserID, d.ID)
	u, _ := s.st.User(d.UserID)
	s.cfg.Logger.Info("password changed", "user", u.Name, "client", s.clientIP(r))
	w.WriteHeader(http.StatusNoContent)
}

// ---------- admin ----------

type userRow struct {
	ID          string                        `json:"id"`
	Name        string                        `json:"name"`
	Admin       bool                          `json:"admin"`
	Passphrase  bool                          `json:"passphrase_set"`
	CreatedAt   time.Time                     `json:"created_at"`
	Devices     int                           `json:"devices"`
	DeviceList  []store.Device                `json:"device_list"`
	LastSeen    time.Time                     `json:"last_seen"`
	Items       int                           `json:"items"`
	StoredBytes int64                         `json:"stored_bytes"`
	Channels    map[string]store.ChannelUsage `json:"channels"`
}

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request, me store.User) {
	rows := []userRow{}
	for _, u := range s.st.Users() {
		row := userRow{ID: u.ID, Name: u.Name, Admin: u.Admin, Passphrase: u.KeyCheck != "", CreatedAt: u.CreatedAt}
		row.DeviceList = s.st.Devices(u.ID)
		for _, d := range row.DeviceList {
			row.Devices++
			if d.LastSeen.After(row.LastSeen) {
				row.LastSeen = d.LastSeen
			}
		}
		byCh, t, err := s.st.UsageByChannel(u.ID)
		if err != nil {
			s.internal(w, err)
			return
		}
		row.Items, row.StoredBytes, row.Channels = t.Items, t.StoredBytes, byCh
		rows = append(rows, row)
	}
	writeJSON(w, 200, map[string]any{"users": rows, "self": me.Name, "current": deviceOf(r).ID})
}

func (s *Server) adminAddUser(w http.ResponseWriter, r *http.Request, me store.User) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Admin    bool   `json:"admin"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad_request", "invalid JSON body")
		return
	}
	if req.Username == "" {
		writeErr(w, 400, "bad_name", "a name is needed")
		return
	}
	if !checkNew(w, req.Username, req.Password) {
		return
	}
	u, err := s.st.AddUser(req.Username, req.Password, req.Admin)
	if err != nil {
		s.accountErr(w, err)
		return
	}
	s.audit(r, me, "create", u.Name)
	writeJSON(w, http.StatusCreated, map[string]any{"id": u.ID, "name": u.Name})
}

// target resolves {name} to an account other than the admin's own, which the admin changes
// under "Mein Konto" instead: that way nobody locks themselves out by accident.
func (s *Server) target(w http.ResponseWriter, r *http.Request, me store.User, allowSelf bool) (store.User, bool) {
	name := r.PathValue("name")
	for _, u := range s.st.Users() {
		if strings.EqualFold(u.Name, name) {
			if u.ID == me.ID && !allowSelf {
				writeErr(w, http.StatusConflict, "self", "change your own account under \"Mein Konto\"")
				return u, false
			}
			return u, true
		}
	}
	writeErr(w, 404, "not_found", "no such account")
	return store.User{}, false
}

func (s *Server) adminSetPassword(w http.ResponseWriter, r *http.Request, me store.User) {
	u, ok := s.target(w, r, me, false)
	if !ok {
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad_request", "invalid JSON body")
		return
	}
	if !checkNew(w, "", req.Password) {
		return
	}
	if err := s.st.SetPassword(u.Name, req.Password); err != nil {
		s.accountErr(w, err)
		return
	}
	s.hub.kickUser(u.ID, "")
	s.audit(r, me, "set password", u.Name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminSetAdmin(w http.ResponseWriter, r *http.Request, me store.User) {
	u, ok := s.target(w, r, me, false)
	if !ok {
		return
	}
	var req struct {
		Admin bool `json:"admin"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad_request", "invalid JSON body")
		return
	}
	if err := s.st.SetAdmin(u.Name, req.Admin); err != nil {
		s.accountErr(w, err)
		return
	}
	action := "revoke admin"
	if req.Admin {
		action = "grant admin"
	}
	s.audit(r, me, action, u.Name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminResetPassphrase(w http.ResponseWriter, r *http.Request, me store.User) {
	u, ok := s.target(w, r, me, true)
	if !ok {
		return
	}
	if err := s.st.ResetKeyCheck(u.Name); err != nil {
		s.accountErr(w, err)
		return
	}
	s.audit(r, me, "reset passphrase", u.Name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminDeleteUser(w http.ResponseWriter, r *http.Request, me store.User) {
	u, ok := s.target(w, r, me, false)
	if !ok {
		return
	}
	if err := s.st.DeleteUser(u.Name); err != nil {
		s.accountErr(w, err)
		return
	}
	s.hub.kickUser(u.ID, "")
	s.audit(r, me, "delete", u.Name)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminRevokeDevice(w http.ResponseWriter, r *http.Request, me store.User) {
	u, ok := s.target(w, r, me, true)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if err := s.st.RevokeDevice(u.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, 404, "no_device", "no such device")
			return
		}
		s.internal(w, err)
		return
	}
	s.hub.kick(id)
	s.audit(r, me, "revoke device "+id, u.Name)
	w.WriteHeader(http.StatusNoContent)
}
