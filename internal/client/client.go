// Package client talks to the vault: over a local socket, or over HTTPS to another machine.
package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/whispernight/vault4ai/internal/broker"
)

// Remote is what a paired device stores.
type Remote struct {
	URL   string `json:"url"`
	Token string `json:"token"`
	Cert  string `json:"cert_sha256,omitempty"` // set when the vault uses a self-signed certificate
}

type Client struct {
	http   *http.Client
	base   string
	token  string // device token
	ui     string // page key
	UIURL  string
	Remote bool
	Admin  string
	Open   func(string) // opens the approval page on this machine

	mu     sync.Mutex
	opened map[string]bool // pages already shown, so that retries don't open them again
}

// Error is a refusal from the vault.
type Error struct {
	Status  int
	Msg     string
	Pending string // the page to open, when a person has to act
	ID      string
}

func (e *Error) Error() string { return e.Msg }

func remotePath(home string) string { return filepath.Join(home, "remote.json") }

func LoadRemote(home string) (*Remote, error) {
	if u, t := os.Getenv("VAULT4AI_URL"), os.Getenv("VAULT4AI_TOKEN"); u != "" && t != "" {
		return checkRemote(&Remote{URL: u, Token: t, Cert: os.Getenv("VAULT4AI_CERT_SHA256")})
	}
	raw, err := os.ReadFile(remotePath(home))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var r Remote
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	return checkRemote(&r)
}

func checkRemote(r *Remote) (*Remote, error) {
	r.URL = strings.TrimSuffix(r.URL, "/")
	if !strings.HasPrefix(r.URL, "https://") {
		return nil, errors.New("the vault's address must start with https://")
	}
	return r, nil
}

func Disconnect(home string) error { return os.Remove(remotePath(home)) }

func httpsClient(pin string) (*http.Client, error) {
	t := http.DefaultTransport.(*http.Transport).Clone()
	if pin != "" {
		want, err := hex.DecodeString(pin)
		if err != nil || len(want) != sha256.Size {
			return nil, errors.New("the certificate fingerprint is not valid")
		}
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12,
			// The usual checks don't fit a self-signed certificate. Instead, only the exact
			// certificate seen when pairing is accepted, on every connection.
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if got := sha256.Sum256(cs.PeerCertificates[0].Raw); !bytes.Equal(got[:], want) {
					return errors.New("the vault's certificate changed; pair this device again if you replaced it")
				}
				return nil
			}}
	}
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// Pair uses the link from the Devices tab and stores the token it gets.
func Pair(ctx context.Context, home, link, name string) (*Remote, error) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("that is not a pairing link")
	}
	q, err := url.ParseQuery(u.Fragment)
	if err != nil || q.Get("pair") == "" {
		return nil, errors.New("that link has no pairing code; make one on the vault's Devices tab")
	}
	r := &Remote{URL: "https://" + u.Host, Cert: q.Get("cert")}
	hc, err := httpsClient(r.Cert)
	if err != nil {
		return nil, err
	}
	c := &Client{http: hc, base: r.URL}
	var out struct{ Token string }
	if err := c.Send(ctx, "POST", "/pair", map[string]string{"code": q.Get("pair"), "name": name}, &out); err != nil {
		return nil, err
	}
	r.Token = out.Token
	raw, _ := json.MarshalIndent(r, "", "  ")
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, err
	}
	p := remotePath(home)
	os.Remove(p) // so that the new file gets the right permissions
	return r, os.WriteFile(p, raw, 0o600)
}

// Dial connects to the paired vault, or to the local one, starting it when needed.
func Dial(ctx context.Context, home string, start func() error) (*Client, error) {
	rem, err := LoadRemote(home)
	if err != nil {
		return nil, err
	}
	if rem != nil {
		hc, err := httpsClient(rem.Cert)
		if err != nil {
			return nil, err
		}
		c := &Client{http: hc, base: rem.URL, token: rem.Token, Remote: true}
		return c, c.info(ctx)
	}
	c := &Client{base: "http://vault4ai", http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", broker.SocketPath(home))
		}}}}
	if c.info(ctx) == nil {
		return c, nil
	}
	if start == nil {
		return nil, errors.New("vault4ai is not running")
	}
	if err := start(); err != nil {
		return nil, err
	}
	for range 50 {
		if err = c.info(ctx); err == nil {
			return c, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, fmt.Errorf("vault4ai did not start; see %s (%w)", filepath.Join(home, "daemon.log"), err)
}

func (c *Client) info(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var in struct{ URL, Token string }
	if err := c.Send(ctx, "GET", "/agent/info", nil, &in); err != nil {
		return err
	}
	c.UIURL, c.ui = in.URL, in.Token
	return nil
}

func (c *Client) PageURL() string { return c.UIURL + "/#k=" + c.ui }

// Send makes one call. Refusals come back as *Error.
func (c *Client) Send(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault4ai-Token", c.ui)
	req.Header.Set("X-Vault4ai-Admin", c.Admin)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		var e struct {
			Error      string
			PendingURL string `json:"pending_url"`
			PendingID  string `json:"pending_id"`
		}
		if json.Unmarshal(raw, &e) != nil || e.Error == "" {
			e.Error = "the vault answered with status " + resp.Status
		}
		return &Error{resp.StatusCode, e.Error, e.PendingURL, e.PendingID}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// Do is the MCP server's way in. With a remote vault, it opens the approval page
// here, because the vault can't open one on this machine.
func (c *Client) Do(ctx context.Context, path string, in, out any) error {
	if path == "/agent/state" {
		return c.Send(ctx, "GET", path, nil, out)
	}
	m, isMap := in.(map[string]any)
	if !c.Remote || !isMap || c.Open == nil {
		return c.Send(ctx, "POST", path, in, out)
	}
	if path == "/agent/call" {
		m["no_wait"] = true
		err := c.Send(ctx, "POST", path, m, out)
		var e *Error
		if !errors.As(err, &e) || e.Pending == "" {
			return err
		}
		c.open(ctx, e.Pending)
		delete(m, "no_wait")
		return c.Send(ctx, "POST", path, m, out)
	}
	var raw json.RawMessage
	if err := c.Send(ctx, "POST", path, in, &raw); err != nil {
		return err
	}
	if path == "/agent/new" {
		var n struct{ URL string }
		if json.Unmarshal(raw, &n) == nil {
			c.open(ctx, n.URL)
		}
	}
	return json.Unmarshal(raw, out)
}

// open shows a page of the paired vault, and nothing else.
func (c *Client) open(ctx context.Context, page string) {
	var st struct {
		OpenPage bool `json:"open_page"`
	}
	c.mu.Lock()
	seen := c.opened[page]
	if c.opened == nil {
		c.opened = map[string]bool{}
	}
	c.opened[page] = true
	c.mu.Unlock()
	if !seen && strings.HasPrefix(page, c.base+"/#") && c.Send(ctx, "GET", "/agent/state", nil, &st) == nil && st.OpenPage {
		go c.Open(page)
	}
}
