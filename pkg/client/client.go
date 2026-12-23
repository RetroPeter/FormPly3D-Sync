// Package client is a Go client for the FormPly sync API. It is the reference
// the Rust apps follow and is used by formply-sync-cli and the tests.
package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/RetroPeter/FormPly3D-Sync/internal/netguard"
	"github.com/RetroPeter/FormPly3D-Sync/internal/tlsutil"
)

// Item mirrors the server's item record.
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
	Channel   string    `json:"channel,omitempty"` // empty from servers without channels (= "design")
}

// TrashItem is a deleted item that can still be restored.
type TrashItem struct {
	ID        string    `json:"id"`
	Rev       int64     `json:"rev"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	Meta      string    `json:"meta,omitempty"`
	DeletedAt time.Time `json:"deleted_at"`
	ExpiresAt time.Time `json:"expires_at"`
	DeviceID  string    `json:"device_id"`
}

// Account is what the server tells a device about its account.
type Account struct {
	UserID   string `json:"user_id"`
	Username string `json:"username"`
	E2ESalt  string `json:"e2e_salt"`
	KeyCheck string `json:"key_check,omitempty"`
}

// APIError is a non-2xx answer.
type APIError struct {
	Status  int
	Code    string `json:"error"`
	Message string `json:"message"`
	Current *Item  `json:"current,omitempty"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("server: %d %s: %s", e.Status, e.Code, e.Message)
}

// IsConflict reports a 412 revision conflict.
func IsConflict(err error) (*Item, bool) {
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusPreconditionFailed {
		return ae.Current, true
	}
	return nil, false
}

// IsNotFound reports a 404 or 410.
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && (ae.Status == 404 || ae.Status == 410)
}

// Client talks to one server.
type Client struct {
	Base  string // e.g. https://sync.example.org:9090
	Token string
	HTTP  *http.Client
	// Channel is the channel all item calls use: "design" (FormPly3D, the default when
	// empty) or "vault" (FormPly3D Vault). Servers without channels only know "design".
	Channel string
	// App names the app in the server's device list (sent only to servers that support it).
	App string
	// ours: the server was seen to be a FormPly3D Sync server (see Identify).
	ours atomic.Bool
}

const infoPath = "/api/v1/info"

// ErrNotOurs: whatever answers at the address, it is no FormPly3D Sync server.
var ErrNotOurs = errors.New("this is not a FormPly3D Sync server")

// Identify makes sure a FormPly3D Sync server answers at the address, without sending the
// token. Every other call does this once by itself; call it before asking for a password, and
// again when another server may have taken the address.
func (c *Client) Identify(ctx context.Context) error {
	c.ours.Store(false)
	_, err := c.Info(ctx)
	return err
}

// DefaultChannel is the channel of FormPly3D designs.
const DefaultChannel = "design"

func (c *Client) channel() string {
	if c.Channel == "" {
		return DefaultChannel
	}
	return c.Channel
}

// chq is the channel as a query parameter for paths without other parameters.
func (c *Client) chq() string { return "?channel=" + url.QueryEscape(c.channel()) }

// chHeader adds the channel header.
func (c *Client) chHeader(h http.Header) http.Header {
	if h == nil {
		h = http.Header{}
	}
	h.Set("X-FormPly-Channel", c.channel())
	return h
}

// Features returns the server's feature list from /info ("channels", "trash", ...).
func (c *Client) Features(ctx context.Context) (map[string]bool, error) {
	var out struct {
		Features []string `json:"features"`
	}
	if _, err := c.do(ctx, "GET", infoPath, nil, nil, &out); err != nil {
		return nil, err
	}
	m := map[string]bool{}
	for _, f := range out.Features {
		m[f] = true
	}
	return m, nil
}

// New creates a client. pin is "sha256:<hex>" for self-signed servers, or "".
func New(base, pin string) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("invalid server URL %q", base)
	}
	if u.Scheme == "http" && !netguard.LocalHost(u.Hostname()) {
		return nil, fmt.Errorf("http only works in the own network or a VPN, otherwise use https://")
	}
	if u.Scheme == "http" && pin != "" {
		return nil, fmt.Errorf("a pin needs an https:// URL")
	}
	tc, err := tlsutil.PinnedClientConfig(pin)
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tc
	tr.ForceAttemptHTTP2 = true
	// the API never redirects: whoever does is another server
	stay := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{Base: u.String(), HTTP: &http.Client{Transport: tr, CheckRedirect: stay}}, nil
}

func (c *Client) do(ctx context.Context, method, path string, hdr http.Header, body io.Reader, out any) (*http.Response, error) {
	if path != infoPath && !c.ours.Load() {
		if err := c.Identify(ctx); err != nil {
			return nil, err // password and token only go to a server that is ours
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if sr, ok := body.(*sizedReader); ok {
		req.ContentLength = sr.n
		if sr.n == 0 {
			req.Body = http.NoBody
		}
	}
	if c.Token != "" && path != infoPath {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if body != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		ae := &APIError{Status: resp.StatusCode}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if json.Unmarshal(b, ae) != nil || ae.Code == "" {
			ae.Code, ae.Message = http.StatusText(resp.StatusCode), strings.TrimSpace(string(b))
		}
		return resp, ae
	}
	if out != nil {
		defer resp.Body.Close()
		return resp, json.NewDecoder(resp.Body).Decode(out)
	}
	return resp, nil
}

func jsonBody(v any) io.Reader {
	b, _ := json.Marshal(v)
	return bytes.NewReader(b)
}

// Info returns public server information, or ErrNotOurs.
func (c *Client) Info(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if _, err := c.do(ctx, "GET", infoPath, nil, nil, &out); err != nil {
		if fromOurs(err) {
			return nil, err
		}
		return nil, ErrNotOurs
	}
	if out["name"] != "FormPly3D Sync" {
		return nil, ErrNotOurs
	}
	c.ours.Store(true)
	return out, nil
}

// fromOurs reports whether a failed /info may still be our server (or a proxy in front of it
// that does not reach it right now), or nobody answered. The rules of the Rust client.
func fromOurs(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		switch ae.Status {
		case 429, 502, 503, 504:
			return true
		case 403:
			return ae.Code == "forbidden" // the network guard
		case 400:
			return strings.Contains(ae.Message, "to an HTTPS server") // http:// typed for its https port
		}
		return false
	}
	var ne net.Error // the request failed; all else is an answer that is no JSON object
	return errors.As(err, &ne) && !strings.Contains(err.Error(), "malformed HTTP")
}

// Login registers this device and stores the token in c.Token.
func (c *Client) Login(ctx context.Context, user, password, device string) (Account, string, error) {
	var out struct {
		Token    string  `json:"token"`
		DeviceID string  `json:"device_id"`
		Account  Account `json:"account"`
	}
	req := map[string]string{"username": user, "password": password, "device_name": device}
	if c.App != "" {
		// servers without "device_app" reject unknown fields, so only send it where it is understood
		if f, err := c.Features(ctx); err == nil && f["device_app"] {
			req["app"] = c.App
		}
	}
	_, err := c.do(ctx, "POST", "/api/v1/auth/login", nil, jsonBody(req), &out)
	if err != nil {
		return Account{}, "", err
	}
	c.Token = out.Token
	return out.Account, out.DeviceID, nil
}

// Logout revokes this device's token.
func (c *Client) Logout(ctx context.Context) error {
	_, err := c.do(ctx, "POST", "/api/v1/auth/logout", nil, nil, nil)
	return err
}

// Account returns the account of this device.
func (c *Client) Account(ctx context.Context) (Account, error) {
	var out struct {
		Account Account `json:"account"`
	}
	_, err := c.do(ctx, "GET", "/api/v1/account", nil, nil, &out)
	return out.Account, err
}

// SetKeyCheck stores the passphrase check (only possible once).
func (c *Client) SetKeyCheck(ctx context.Context, kc string) error {
	_, err := c.do(ctx, "PUT", "/api/v1/account/key-check", nil, jsonBody(map[string]string{"key_check": kc}), nil)
	return err
}

// Changes returns everything changed after since.
func (c *Client) Changes(ctx context.Context, since int64) ([]Item, int64, error) {
	var all []Item
	for {
		var out struct {
			Items []Item `json:"items"`
			Seq   int64  `json:"seq"`
			Next  int64  `json:"next"`
			More  bool   `json:"more"`
		}
		if _, err := c.do(ctx, "GET", "/api/v1/changes?since="+strconv.FormatInt(since, 10)+"&channel="+url.QueryEscape(c.channel()), nil, nil, &out); err != nil {
			return nil, 0, err
		}
		all = append(all, out.Items...)
		if !out.More {
			return all, out.Seq, nil
		}
		since = out.Next
	}
}

// Get opens the encrypted blob of an item; the caller closes the reader.
func (c *Client) Get(ctx context.Context, id string) (Item, io.ReadCloser, error) {
	resp, err := c.do(ctx, "GET", "/api/v1/items/"+url.PathEscape(id)+c.chq(), nil, nil, nil)
	if err != nil {
		return Item{}, nil, err
	}
	rev, _ := strconv.ParseInt(resp.Header.Get("X-FormPly-Rev"), 10, 64)
	seq, _ := strconv.ParseInt(resp.Header.Get("X-FormPly-Seq"), 10, 64)
	it := Item{ID: id, Rev: rev, Seq: seq, Size: resp.ContentLength,
		SHA256: resp.Header.Get("X-FormPly-SHA256"), Meta: resp.Header.Get("X-FormPly-Meta"),
		Channel: resp.Header.Get("X-FormPly-Channel")}
	return it, resp.Body, nil
}

// Put uploads an encrypted blob. baseRev 0 creates the item (fails if it
// exists); otherwise the server must still be at baseRev.
func (c *Client) Put(ctx context.Context, id string, baseRev int64, meta string, blob io.Reader, size int64) (Item, error) {
	h := http.Header{}
	if baseRev == 0 {
		h.Set("If-None-Match", "*")
	} else {
		h.Set("If-Match", strconv.Quote(strconv.FormatInt(baseRev, 10)))
	}
	h.Set("Content-Type", "application/octet-stream")
	if meta != "" {
		h.Set("X-FormPly-Meta", meta)
	}
	var out struct {
		Item Item `json:"item"`
	}
	body := blob
	if size >= 0 {
		body = &sizedReader{r: blob, n: size}
	}
	_, err := c.do(ctx, "PUT", "/api/v1/items/"+url.PathEscape(id), c.chHeader(h), body, &out)
	return out.Item, err
}

// sizedReader carries the Content-Length of a streamed body.
type sizedReader struct {
	r io.Reader
	n int64
}

func (s *sizedReader) Read(p []byte) (int, error) { return s.r.Read(p) }

// Delete removes an item (the server keeps a tombstone for other devices).
func (c *Client) Delete(ctx context.Context, id string, rev int64) (Item, error) {
	h := http.Header{}
	h.Set("If-Match", strconv.Quote(strconv.FormatInt(rev, 10)))
	var out struct {
		Item Item `json:"item"`
	}
	_, err := c.do(ctx, "DELETE", "/api/v1/items/"+url.PathEscape(id), c.chHeader(h), nil, &out)
	return out.Item, err
}

// Trash lists the restorable deleted items of the channel (servers with the "trash" feature).
func (c *Client) Trash(ctx context.Context) ([]TrashItem, error) {
	var out struct {
		Items []TrashItem `json:"items"`
	}
	_, err := c.do(ctx, "GET", "/api/v1/trash"+c.chq(), nil, nil, &out)
	return out.Items, err
}

// Restore brings a trashed item back as a new revision.
func (c *Client) Restore(ctx context.Context, id string) (Item, error) {
	var out struct {
		Item Item `json:"item"`
	}
	_, err := c.do(ctx, "POST", "/api/v1/trash/"+url.PathEscape(id)+"/restore", c.chHeader(nil), nil, &out)
	return out.Item, err
}

// Purge deletes a trashed item for good; id "" empties the channel's trash.
func (c *Client) Purge(ctx context.Context, id string) (int, error) {
	path := "/api/v1/trash"
	if id != "" {
		path += "/" + url.PathEscape(id)
	}
	var out struct {
		Purged int `json:"purged"`
	}
	_, err := c.do(ctx, "DELETE", path, c.chHeader(nil), nil, &out)
	return out.Purged, err
}

// Event is one live change notification.
type Event struct {
	Type    string // "hello" or "change"
	Seq     int64  `json:"seq"`
	ID      string `json:"id"`
	Rev     int64  `json:"rev"`
	Deleted bool   `json:"deleted"`
	Device  string `json:"device_id"`
	Channel string `json:"channel"`
}

// Events streams live notifications until ctx ends or the server closes the
// stream. Apps reconnect and call Changes to catch up.
func (c *Client) Events(ctx context.Context, fn func(Event)) error {
	h := http.Header{}
	h.Set("Accept", "text/event-stream")
	resp, err := c.do(ctx, "GET", "/api/v1/events"+c.chq(), h, nil, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	var typ, data string
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if data != "" {
				var e Event
				if json.Unmarshal([]byte(data), &e) == nil {
					e.Type = typ
					fn(e)
				}
			}
			typ, data = "", ""
		case strings.HasPrefix(line, "event: "):
			typ = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			data += strings.TrimPrefix(line, "data: ")
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return sc.Err()
}
