// Package netguard decides which clients may talk to the server and what
// their real address is.
//
// Three transport modes exist:
//
//	https  TLS terminated by formply-sync itself.
//	lan    plain HTTP, but only clients from private networks are accepted
//	       (designs stay end-to-end encrypted anyway).
//	proxy  plain HTTP behind a reverse proxy (Caddy, Traefik, nginx) that does
//	       HTTPS; only the proxy may connect and it must report https.
package netguard

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Mode is the transport mode.
type Mode string

const (
	ModeHTTPS Mode = "https"
	ModeLAN   Mode = "lan"
	ModeProxy Mode = "proxy"
)

// ParseMode validates a mode string.
func ParseMode(s string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(s))) {
	case ModeHTTPS:
		return ModeHTTPS, nil
	case ModeLAN:
		return ModeLAN, nil
	case ModeProxy:
		return ModeProxy, nil
	}
	return "", fmt.Errorf("unknown mode %q (https, lan or proxy)", s)
}

// PrivateNets are the address ranges treated as "local network".
var PrivateNets = mustPrefixes(
	"127.0.0.0/8", "::1/128", // loopback
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", // RFC 1918
	"169.254.0.0/16", "fe80::/10", // link-local
	"fc00::/7", // IPv6 unique local
)

// vpnNets are the addresses VPNs such as Tailscale hand out.
var vpnNets = mustPrefixes("100.64.0.0/10")

// LocalHost reports whether a client may use plain http to host: only in the own network or a
// VPN. The same rule as is_local in the Rust client (rust/formply-sync/src/http.rs), by the
// address or the name alone, never by asking DNS. Its cases are shared by all apps
// (testdata/server-addresses.json).
func LocalHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	host = strings.TrimRight(host, ".")
	if a, err := netip.ParseAddr(host); err == nil {
		// an IPv4 address wrapped in IPv6 (::ffff:10.0.0.1) is not local; a zone (fe80::1%eth0)
		// does not change where the address lies
		a = a.WithZone("")
		return !a.Is4In6() && (contains(PrivateNets, a) || contains(vpnNets, a))
	}
	if !strings.Contains(host, ".") {
		// a name of digits only is an address in disguise (134744072 is 8.8.8.8)
		return host != "" && host[0] >= 'a' && host[0] <= 'z'
	}
	for _, s := range []string{".local", ".lan", ".home.arpa", ".internal"} {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

func mustPrefixes(ss ...string) []netip.Prefix {
	out, err := ParsePrefixes(strings.Join(ss, ","))
	if err != nil {
		panic(err)
	}
	return out
}

// ParsePrefixes parses a comma separated CIDR list ("" gives nil).
func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			a, err := netip.ParseAddr(p)
			if err != nil {
				return nil, fmt.Errorf("invalid address %q", p)
			}
			p = netip.PrefixFrom(a, a.BitLen()).String()
		}
		pf, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q", p)
		}
		out = append(out, pf.Masked())
	}
	return out, nil
}

func contains(nets []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, n := range nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// Guard filters requests by source address.
type Guard struct {
	Mode Mode
	// Allowed restricts clients (lan: defaults to PrivateNets; https: nil = everyone).
	Allowed []netip.Prefix
	// TrustedProxies may connect in proxy mode (defaults to PrivateNets).
	TrustedProxies []netip.Prefix
}

// RemoteAddr is the address of the TCP peer.
func RemoteAddr(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// forwardedClient is the address the proxy appended to X-Forwarded-For, if any: the last entry
// of the last header line. Some proxies add a line of their own instead of extending the one
// the client sent, so reading only the first line would trust the client's own claim.
func forwardedClient(r *http.Request) (netip.Addr, bool) {
	lines := r.Header.Values("X-Forwarded-For")
	if len(lines) == 0 {
		return netip.Addr{}, false
	}
	parts := strings.Split(lines[len(lines)-1], ",")
	c, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1]))
	if err != nil {
		return netip.Addr{}, false
	}
	return c.Unmap(), true
}

// ClientAddr returns the client's address: the TCP peer, or in proxy mode the
// last address the trusted proxy appended to X-Forwarded-For.
func (g *Guard) ClientAddr(r *http.Request) (netip.Addr, bool) {
	a, ok := RemoteAddr(r)
	if !ok {
		return netip.Addr{}, false
	}
	if g.Mode == ModeProxy && contains(g.TrustedProxies, a) {
		if c, ok := forwardedClient(r); ok {
			return c, true
		}
	}
	return a, true
}

// ClientIP is ClientAddr as text, for the log.
func (g *Guard) ClientIP(r *http.Request) string {
	if a, ok := g.ClientAddr(r); ok {
		return a.String()
	}
	return r.RemoteAddr
}

// Check returns "" when the request may proceed, else a reason.
func (g *Guard) Check(r *http.Request) string {
	a, ok := RemoteAddr(r)
	if !ok {
		return "unknown client address"
	}
	switch g.Mode {
	case ModeLAN:
		if !contains(g.Allowed, a) {
			return "this server only accepts clients from the local network"
		}
	case ModeProxy:
		if !contains(g.TrustedProxies, a) {
			return "direct connections are not allowed; use the HTTPS address"
		}
		if !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			return "HTTPS is required"
		}
		// without the client's address the request would pass as coming from the proxy
		// itself (a private address) and reach the home-only pages from the internet
		c, ok := forwardedClient(r)
		if !ok {
			return "the proxy must pass the client address (X-Forwarded-For)"
		}
		if len(g.Allowed) > 0 && !contains(g.Allowed, c) {
			return "client address not allowed"
		}
	case ModeHTTPS:
		if len(g.Allowed) > 0 && !contains(g.Allowed, a) {
			return "client address not allowed"
		}
	}
	return ""
}

// Middleware rejects requests that fail Check with 403.
func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reason := g.Check(r); reason != "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, "{\"error\":\"forbidden\",\"message\":%q}\n", reason)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// IsPrivate reports whether a is in PrivateNets.
func IsPrivate(a netip.Addr) bool { return contains(PrivateNets, a) }
