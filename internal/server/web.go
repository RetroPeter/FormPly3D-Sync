package server

import (
	"embed"
	"io/fs"
	"net/http"
	"net/netip"

	"github.com/RetroPeter/FormPly3D-Sync/internal/netguard"
)

// The status page: plain files, no server-side rendering. It signs in through the same API as
// the apps and only ever shows what the server knows: never a design, since those are sealed
// on the devices.
//
//go:embed web
var webFiles embed.FS

// The page may load its own script and style and talk to this server, nothing else. Inline style
// is allowed so a password manager's icons in the fields keep their look (Firefox applies this
// policy to them too); scripts stay limited to the page's own.
const webCSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

func webHandler() http.Handler {
	sub, err := fs.Sub(webFiles, "web")
	if err != nil {
		panic(err)
	}
	return http.StripPrefix("/ui/", http.FileServerFS(sub))
}

// webOnly serves h where the web UI is allowed: in "lan" only to clients on a private network
// or one the operator allowed (FORMPLY_ALLOWED_CIDRS).
func (s *Server) webOnly(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.webReachable(r) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Security-Policy", webCSP)
		w.Header().Set("Cache-Control", "no-cache")
		h.ServeHTTP(w, r)
	})
}

func (s *Server) private(r *http.Request) bool {
	a, err := netip.ParseAddr(s.clientIP(r))
	if err != nil {
		ap, err2 := netip.ParseAddrPort(s.clientIP(r))
		if err2 != nil {
			return false
		}
		a = ap.Addr()
	}
	a = a.Unmap()
	// the networks the operator allowed (a VPN, say) count as home too
	if g := s.cfg.Guard; g != nil {
		for _, p := range g.Allowed {
			if p.Contains(a) {
				return true
			}
		}
	}
	return netguard.IsPrivate(a)
}
