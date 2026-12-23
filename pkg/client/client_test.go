package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// answering starts a server that gives this answer to /info and counts everything else.
func answering(t *testing.T, status int, body string) (c *Client, others *int) {
	t.Helper()
	others = new(int)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != infoPath || r.Header.Get("Authorization") != "" {
			*others++
		}
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	c, err := New(ts.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	return c, others
}

func TestOnlyOurServerGetsPasswordAndToken(t *testing.T) {
	ctx := context.Background()
	for _, a := range []struct {
		status int
		body   string
	}{
		{200, `{"name":"Cartarium Server","version":"1.0.12"}`},
		{200, `{"features":["channels"]}`},
		{200, `[1,2]`},
		{200, `<!doctype html><title>Router</title>`},
		{200, ``},
		{302, ``},
		{404, `404 page not found`},
		{404, `{"error":"not_found"}`},
	} {
		c, others := answering(t, a.status, a.body)
		c.App = "test"
		if _, _, err := c.Login(ctx, "peter", "geheim", "PC"); !errors.Is(err, ErrNotOurs) {
			t.Errorf("login %d %q: %v", a.status, a.body, err)
		}
		c.Token = "t"
		if _, _, err := c.Changes(ctx, 0); !errors.Is(err, ErrNotOurs) {
			t.Errorf("changes %d %q: %v", a.status, a.body, err)
		}
		if *others != 0 {
			t.Errorf("%d %q: %d requests beside /info or with the token", a.status, a.body, *others)
		}
	}
}

func TestIdentify(t *testing.T) {
	ctx := context.Background()
	c, _ := answering(t, 200, `{"name":"FormPly3D Sync","version":"1.0.3"}`)
	if err := c.Identify(ctx); err != nil {
		t.Error(err)
	}
	// a proxy that does not reach our server right now, and nobody at all
	c, _ = answering(t, 502, "Bad Gateway")
	if err := c.Identify(ctx); err == nil || errors.Is(err, ErrNotOurs) {
		t.Errorf("502: %v", err)
	}
	c, _ = New("http://127.0.0.1:1", "")
	if err := c.Identify(ctx); err == nil || errors.Is(err, ErrNotOurs) {
		t.Errorf("empty port: %v", err)
	}
}
