package netguard

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"
)

func TestLocalHost(t *testing.T) {
	for host, want := range map[string]bool{
		"192.168.178.30": true, "100.64.0.1": true, "::1": true, "fd00::1": true, "nas": true, "NAS.local.": true, "nas.home.arpa": true,
		"8.8.8.8": false, "100.128.0.1": false, "2001:db8::1": false, "example.org": false, "nas.fritz.box": false, "134744072": false, "127.1": false, "": false,
	} {
		if got := LocalHost(host); got != want {
			t.Errorf("LocalHost(%q) = %v", host, got)
		}
	}
}

// The same file lies in every project: all apps decide alike where http may go.
func TestSharedServerAddresses(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/server-addresses.json")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Hosts []struct {
			Host  string
			Local bool
		}
	}
	if err := json.Unmarshal(raw, &list); err != nil || len(list.Hosts) == 0 {
		t.Fatal("no cases", err)
	}
	for _, c := range list.Hosts {
		if LocalHost(c.Host) != c.Local {
			t.Errorf("LocalHost(%q) = %v", c.Host, !c.Local)
		}
	}
}

func TestLAN(t *testing.T) {
	g := &Guard{Mode: ModeLAN, Allowed: PrivateNets}
	for addr, ok := range map[string]bool{
		"192.168.1.20:5000": true, "10.0.0.5:1": true, "172.20.1.1:1": true, "127.0.0.1:1": true,
		"[fd12::1]:1": true, "[::ffff:192.168.0.2]:1": true,
		"8.8.8.8:1": false, "[2001:db8::1]:1": false, "172.32.0.1:1": false, "100.64.0.1:1": false,
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = addr
		if got := g.Check(r) == ""; got != ok {
			t.Errorf("%s: allowed=%v, want %v", addr, got, ok)
		}
	}
}

func TestProxy(t *testing.T) {
	g := &Guard{Mode: ModeProxy, TrustedProxies: PrivateNets}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "172.18.0.2:4000"
	if g.Check(r) == "" {
		t.Error("proxy request without X-Forwarded-Proto accepted")
	}
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.9")
	if reason := g.Check(r); reason != "" {
		t.Errorf("valid proxied request rejected: %s", reason)
	}
	if ip := g.ClientIP(r); ip != "203.0.113.9" {
		t.Errorf("client ip %s", ip)
	}
	// a proxy that adds a header line of its own: the client's line before it is only a claim
	r.Header.Set("X-Forwarded-For", "192.168.1.5")
	r.Header.Add("X-Forwarded-For", "203.0.113.9")
	if ip := g.ClientIP(r); ip != "203.0.113.9" {
		t.Errorf("client ip with a forged first line: %s", ip)
	}
	// a proxied request without the client address must not pass as the (private) proxy
	r.Header.Del("X-Forwarded-For")
	if g.Check(r) == "" {
		t.Error("proxied request without X-Forwarded-For accepted")
	}
	r.Header.Set("X-Forwarded-For", "not-an-address")
	if g.Check(r) == "" {
		t.Error("proxied request with unreadable X-Forwarded-For accepted")
	}
	r.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.9")
	r.RemoteAddr = "203.0.113.50:1"
	if g.Check(r) == "" {
		t.Error("direct connection bypassing the proxy accepted")
	}
	if ip := g.ClientIP(r); ip != "203.0.113.50" {
		t.Errorf("spoofed X-Forwarded-For trusted from untrusted peer: %s", ip)
	}
}

func TestHTTPSAllowList(t *testing.T) {
	p, _ := ParsePrefixes("100.64.0.0/10, 192.168.1.0/24")
	g := &Guard{Mode: ModeHTTPS, Allowed: p}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "100.101.1.1:1"
	if g.Check(r) != "" {
		t.Error("tailscale address rejected")
	}
	r.RemoteAddr = "192.168.2.1:1"
	if g.Check(r) == "" {
		t.Error("address outside allow list accepted")
	}
	if (&Guard{Mode: ModeHTTPS}).Check(r) != "" {
		t.Error("https without allow list should accept everyone")
	}
}
