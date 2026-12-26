package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/whispernight/vault4ai/internal/vault"
)

const (
	pass   = "correct horse battery"
	secret = "s3cr3t/value+with=chars"
)

type rig struct {
	t     *testing.T
	b     *Broker
	clock time.Time
	sock  *httptest.Server // same-user access
	api   *httptest.Server // the service that the credential is for
	hits  []*http.Request
	admin string
	totp  []byte
}

func newRig(t *testing.T, preset string) *rig {
	r := &rig{t: t, clock: time.Unix(1_800_000_000, 0)}
	r.b = New(t.TempDir())
	r.b.now = func() time.Time { return r.clock }
	r.b.openURL = func(string) {}
	r.b.uiURL = "http://127.0.0.1:1"
	r.api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.hits = append(r.hits, q)
		if q.URL.Path == "/redirect" {
			http.Redirect(w, q, "http://evil.example/?t="+secret, 302)
			return
		}
		w.Header().Set("Set-Cookie", "a=b")
		body, _ := io.ReadAll(q.Body)
		io.WriteString(w, "auth="+q.Header.Get("Authorization")+" q="+q.URL.RawQuery+" body="+string(body))
	}))
	t.Cleanup(r.api.Close)
	r.sock = httptest.NewServer(r.b.socketHandler(func() {}))
	t.Cleanup(r.sock.Close)

	var e struct{ Secret string }
	r.must("POST", "/api/setup/start", map[string]string{"passphrase": pass}, &e)
	r.totp = bytes.Clone(r.b.setup.secret) // locking wipes the original
	var f struct{ Admin string }
	r.must("POST", "/api/setup/finish", map[string]string{"code": r.code()}, &f)
	r.admin = f.Admin
	c := vault.Credential{Name: "svc", Hosts: []string{r.api.URL}, Policy: vault.Presets[preset],
		Fields: []vault.Field{{Name: "TOKEN", Value: secret, Secret: true}}, Auth: []vault.Injection{{Type: "bearer", Field: "TOKEN"}},
		Commands: []vault.CommandRule{{Pattern: "printenv *", Level: vault.Read}}}
	r.save(c)
	r.b.mu.Lock()
	r.b.v.Data.Settings.WaitSeconds = 0
	if err := r.b.v.Save(); err != nil {
		t.Fatal(err)
	}
	r.b.mu.Unlock()
	return r
}

func (r *rig) code() string { // a fresh code each time
	r.clock = r.clock.Add(30 * time.Second)
	return vault.TOTPCode(r.totp, vault.Step(r.clock))
}

func (r *rig) do(method, path string, in, out any) (int, string) {
	raw, _ := json.Marshal(in)
	q, _ := http.NewRequest(method, r.sock.URL+path, bytes.NewReader(raw))
	q.Header.Set("X-Vault4ai-Admin", r.admin)
	res, err := http.DefaultClient.Do(q)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if out != nil && res.StatusCode == 200 {
		if err := json.Unmarshal(body, out); err != nil {
			r.t.Fatal(err)
		}
	}
	return res.StatusCode, string(body)
}

func (r *rig) must(method, path string, in, out any) {
	r.t.Helper()
	if s, b := r.do(method, path, in, out); s != 200 {
		r.t.Fatalf("%s %s: %d %s", method, path, s, b)
	}
}

func (r *rig) save(c vault.Credential) {
	r.t.Helper()
	old := ""
	r.b.mu.Lock()
	if r.b.v.Data.Credentials[c.Name] != nil {
		old = c.Name
	}
	r.b.mu.Unlock()
	r.must("PUT", "/api/admin/credential", struct {
		vault.Credential
		Old string `json:"old_name"`
	}{c, old}, nil)
}

func (r *rig) call(method, path string) (int, string) {
	return r.do("POST", "/agent/call", Call{Kind: "http", Credential: "svc", Method: method, URL: path, Session: "s1"}, nil)
}

func (r *rig) want(status int, s int, body string) {
	r.t.Helper()
	if s != status {
		r.t.Fatalf("status %d, want %d: %s", s, status, body)
	}
}

// approve approves whatever the last 202 answer was about.
func (r *rig) approve(body string, extra map[string]any) (int, string) {
	var p struct {
		ID string `json:"pending_id"`
	}
	json.Unmarshal([]byte(body), &p)
	in := map[string]any{"ids": []string{p.ID}, "code": r.code()}
	for k, v := range extra {
		in[k] = v
	}
	return r.do("POST", "/api/approve", in, nil)
}

func TestApprovalFlowAndLevels(t *testing.T) {
	r := newRig(t, "standard")
	s, b := r.call("GET", "/x?q=1")
	r.want(202, s, b)
	if _, st := r.do("GET", "/api/state", nil, nil); !strings.Contains(st, `"url":"`+r.api.URL+`/x?q=1"`) {
		t.Fatal("the page doesn't show the full address: " + st)
	}
	if len(r.hits) != 0 {
		t.Fatal("sent before approval")
	}
	s, b2 := r.approve(b, nil)
	r.want(200, s, b2)
	s, b = r.call("GET", "/x?q=1")
	r.want(200, s, b)
	if r.hits[0].Header.Get("Authorization") != "Bearer "+secret {
		t.Fatal("no sign-in added")
	}
	if strings.Contains(b, secret) || !strings.Contains(b, "[hidden:TOKEN]") {
		t.Fatal("secret not hidden: " + b)
	}
	if _, st := r.do("GET", "/api/state", nil, nil); strings.Contains(st, `"requests":[{`) {
		t.Fatal("request still listed: " + st)
	}
	s, b = r.call("GET", "/other") // the same approval covers more reads
	r.want(200, s, b)
	s, b = r.call("POST", "/x") // but not a write
	r.want(202, s, b)
	r.approve(b, nil)
	s, b = r.call("POST", "/x")
	r.want(200, s, b)

	// Full is "each": bound to one exact request, once.
	s, b = r.call("DELETE", "/x/1")
	r.want(202, s, b)
	r.approve(b, nil)
	s, b = r.call("DELETE", "/x/2")
	r.want(202, s, b)
	s, b = r.call("DELETE", "/x/1")
	r.want(200, s, b)
	s, b = r.call("DELETE", "/x/1")
	r.want(202, s, b)

	// Everything runs out after 24 hours.
	r.clock = r.clock.Add(25 * time.Hour)
	s, b = r.call("GET", "/x")
	r.want(202, s, b)

	// Reveal is off, whatever else is open.
	s, b = r.do("POST", "/agent/call", Call{Kind: "reveal", Credential: "svc", Field: "TOKEN"}, nil)
	r.want(403, s, b)
}

func TestChosenTimeCanOnlyBeShorter(t *testing.T) {
	r := newRig(t, "standard")
	_, b := r.call("GET", "/x")
	r.approve(b, map[string]any{"ttl_minutes": 15})
	r.clock = r.clock.Add(16 * time.Minute)
	s, b := r.call("GET", "/x")
	r.want(202, s, b)
	r.approve(b, map[string]any{"ttl_minutes": 999999})
	r.clock = r.clock.Add(24*time.Hour + time.Minute)
	s, b = r.call("GET", "/x")
	r.want(202, s, b)
}

func TestCodes(t *testing.T) {
	r := newRig(t, "standard")
	_, b := r.call("GET", "/x")
	code := r.code()
	s, m := r.approve(b, map[string]any{"code": code})
	r.want(200, s, m)
	_, b = r.call("POST", "/x")
	r.clock = r.clock.Add(-30 * time.Second)
	s, m = r.approve(b, map[string]any{"code": code}) // each code works once
	r.want(409, s, m)
	for i := range maxFailures {
		s, m = r.approve(b, map[string]any{"code": "000000"})
		if want := map[bool]int{true: 403, false: 429}[i < maxFailures-1]; s != want {
			t.Fatalf("try %d: %d %s", i, s, m)
		}
	}
	if r.b.v != nil || len(r.b.grants) != 0 {
		t.Fatal("guessing codes did not lock the vault")
	}
	s, m = r.do("POST", "/api/login", map[string]string{"passphrase": pass, "code": r.code()}, nil)
	r.want(429, s, m)
	r.clock = r.clock.Add(2 * time.Minute)
	s, m = r.do("POST", "/api/login", map[string]string{"passphrase": "wrong passphrase", "code": r.code()}, nil)
	r.want(429, s, m) // one more failure right after a lockout starts a longer one
	r.clock = r.clock.Add(time.Hour)
	r.must("POST", "/api/login", map[string]string{"passphrase": pass, "code": r.code()}, nil)
}

func TestLockedVault(t *testing.T) {
	r := newRig(t, "standard")
	old := r.admin
	r.must("POST", "/api/lock", nil, nil)
	s, b := r.do("GET", "/api/admin/settings", nil, nil)
	r.want(401, s, b)
	s, b = r.do("POST", "/agent/call", Call{Kind: "http", Credential: "svc", Method: "GET", URL: "/x", Session: "s1", NoWait: true}, nil)
	r.want(202, s, b)
	s, m := r.do("POST", "/api/login", map[string]string{"passphrase": pass, "code": "123456"}, nil)
	r.want(403, s, m)
	if r.b.v != nil {
		t.Fatal("the passphrase alone opened the vault")
	}
	var out struct{ Admin, Ticket string }
	r.must("POST", "/api/login", map[string]string{"passphrase": pass, "code": r.code()}, &out)
	if s, _ := r.do("GET", "/api/admin/settings", nil, nil); s != 401 || out.Admin == old {
		t.Fatal("old sign-in survived a lock")
	}
	s, m = r.approve(b, map[string]any{"code": "", "ticket": out.Ticket})
	r.want(200, s, m)
	s, b = r.call("GET", "/x")
	r.want(200, s, b)
	_, b = r.call("POST", "/x")
	s, m = r.approve(b, map[string]any{"code": "", "ticket": out.Ticket}) // a ticket works once
	r.want(403, s, m)
	s, m = r.approve(b, map[string]any{"code": "", "ticket": out.Admin}) // signing in is not approving
	r.want(403, s, m)
}

func TestDenyIsRemembered(t *testing.T) {
	r := newRig(t, "standard")
	_, b := r.call("GET", "/x")
	var p struct {
		ID string `json:"pending_id"`
	}
	json.Unmarshal([]byte(b), &p)
	r.must("POST", "/api/deny", map[string]any{"ids": []string{p.ID}}, nil)
	s, b := r.call("GET", "/x")
	r.want(403, s, b)
	r.clock = r.clock.Add(denyLife + time.Second)
	s, b = r.call("GET", "/x")
	r.want(202, s, b)
}

func TestAgentCannotSteerTheRequest(t *testing.T) {
	r := newRig(t, "relaxed") // read needs no code
	for _, h := range []string{"Authorization", "cookie", "Host", "X-HTTP-Method-Override", "X-Forwarded-Host", "Proxy-Authorization"} {
		s, b := r.do("POST", "/agent/call", Call{Kind: "http", Credential: "svc", Method: "GET", URL: "/x", Headers: map[string]string{h: "v"}}, nil)
		r.want(400, s, b)
	}
	s, b := r.call("GET", "http://evil.example/x")
	r.want(403, s, b)
	s, b = r.call("GET", "/x?_method=DELETE")
	r.want(202, s, b)
	s, b = r.call("GET", "/redirect")
	r.want(200, s, b)
	if strings.Contains(b, secret) || !strings.Contains(b, `"status":302`) {
		t.Fatal("redirect: " + b)
	}
	if strings.Contains(b, "Set-Cookie") {
		t.Fatal("cookie passed on")
	}
	// A proxy from the environment must not see the traffic.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("http_proxy", "http://127.0.0.1:9")
	s, b = r.call("GET", "/x")
	r.want(200, s, b)
}

func TestRunHidesSecretsAndIsLimited(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs printenv")
	}
	r := newRig(t, "relaxed")
	t.Setenv("LEAK_ME", "agent-env")
	run := func(argv ...string) (int, string) {
		return r.do("POST", "/agent/call", Call{Kind: "run", Credential: "svc", Argv: argv, Cwd: t.TempDir()}, nil)
	}
	s, b := run("printenv", "TOKEN")
	r.want(200, s, b)
	if strings.Contains(b, secret) || !strings.Contains(b, "hidden:TOKEN") {
		t.Fatal(b)
	}
	s, b = run("printenv", "LEAK_ME")
	if s != 200 || !strings.Contains(b, `"exit_code":1`) {
		t.Fatal("environment passed on: " + b)
	}
	s, b = run("sh", "-c", "echo $TOKEN | rev")
	r.want(403, s, b)
	s, b = run()
	r.want(400, s, b)
}

func TestSessionAndPolicyChange(t *testing.T) {
	r := newRig(t, "standard")
	c := *r.b.v.Data.Credentials["svc"].Clone()
	c.Policy.PerSession = true
	r.save(c)
	_, b := r.call("GET", "/x")
	r.approve(b, nil)
	s, b := r.call("GET", "/x")
	r.want(200, s, b)
	s, b = r.do("POST", "/agent/call", Call{Kind: "http", Credential: "svc", Method: "GET", URL: "/x", Session: "s2"}, nil)
	r.want(202, s, b)
	c.Policy.Read.MaxUses = 2
	r.save(c) // saving ends open approvals
	s, b = r.call("GET", "/x")
	r.want(202, s, b)
	r.approve(b, nil)
	for i, want := range []int{200, 200, 202} {
		if s, b = r.call("GET", "/x"); s != want {
			t.Fatalf("use %d: %d %s", i, s, b)
		}
	}
}

func TestNothingLeaks(t *testing.T) {
	r := newRig(t, "standard")
	_, b := r.call("GET", "/x?token=in-query")
	r.approve(b, nil)
	r.call("GET", "/x?token=in-query")
	all := ""
	for _, p := range []string{"/api/state", "/agent/state", "/agent/info", "/api/audit", "/api/admin/credential?name=svc"} {
		_, b := r.do("GET", p, nil, nil)
		all += b
	}
	files, _ := filepath.Glob(filepath.Join(r.b.home, "*"))
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		all += string(raw)
		if st, _ := os.Stat(f); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", f, st.Mode())
		}
	}
	j, _ := json.Marshal(secret)
	for _, bad := range []string{secret, string(j), "in-query", pass, vault.EncodeSecret(r.totp)} {
		if strings.Contains(all, bad) {
			t.Errorf("found %q", bad)
		}
	}
}

func TestWaitingCallGoesThroughWhenApproved(t *testing.T) {
	r := newRig(t, "standard")
	r.b.mu.Lock()
	r.b.v.Data.Settings.WaitSeconds = 20
	r.b.mu.Unlock()
	done := make(chan string, 1)
	go func() { _, b := r.call("GET", "/x"); done <- b }()
	var st struct{ Requests []requestView }
	for len(st.Requests) == 0 {
		time.Sleep(10 * time.Millisecond)
		r.must("GET", "/api/state", nil, &st)
	}
	r.b.mu.Lock()
	code := r.code()
	r.b.mu.Unlock()
	r.must("POST", "/api/approve", map[string]any{"ids": []string{st.Requests[0].ID}, "code": code}, nil)
	select {
	case b := <-done:
		if !strings.Contains(b, `"status":200`) {
			t.Fatal(b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting")
	}
}

// --- the page and remote devices ---

func (r *rig) web(host string, h map[string]string, method, path, body string) (int, string) {
	q := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
	for k, v := range h {
		q.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.b.webHandler().ServeHTTP(w, q)
	return w.Code, w.Body.String()
}

func TestPageIsGuarded(t *testing.T) {
	r := newRig(t, "standard")
	host, key := "127.0.0.1:1", map[string]string{"X-Vault4ai-Token": r.b.uiToken}
	for _, x := range []struct {
		host, path string
		h          map[string]string
		want       int
	}{
		{host, "/", nil, 200}, {host, "/api/state", key, 200}, {host, "/api/state", nil, 401},
		{"evil.example", "/", nil, 403}, {"evil.example", "/api/state", key, 403},
		{host, "/api/state", map[string]string{"X-Vault4ai-Token": r.b.uiToken, "Origin": "https://evil.example"}, 403},
		{host, "/agent/info", key, 404}, {host, "/agent/state", key, 404}, {host, "/mcp", key, 404},
	} {
		if s, b := r.web(x.host, x.h, "GET", x.path, ""); s != x.want {
			t.Errorf("%s%s: %d, want %d %s", x.host, x.path, s, x.want, b)
		}
	}
}

func TestDevices(t *testing.T) {
	r := newRig(t, "standard")
	r.b.remote, r.b.uiURL, r.b.certPin = true, "https://vault.example:8443", strings.Repeat("ab", 32)
	host := "vault.example:8443"
	if s, _ := r.web(host, nil, "POST", "/agent/call", "{}"); s != 401 {
		t.Fatal("unpaired device got in", s)
	}
	if s, _ := r.web(host, nil, "POST", "/pair", `{"code":"guess"}`); s != 403 {
		t.Fatal("guessed pairing code", s)
	}
	pair := func(name string) map[string]string {
		var p struct{ Command string }
		r.must("POST", "/api/admin/devices/pair", nil, &p)
		_, rest, _ := strings.Cut(p.Command, "#pair=")
		code, _, _ := strings.Cut(rest, "&")
		s, b := r.web(host, nil, "POST", "/pair", `{"code":"`+code+`","name":"`+name+`"}`)
		r.want(200, s, b)
		if s, _ := r.web(host, nil, "POST", "/pair", `{"code":"`+code+`"}`); s != 403 {
			t.Fatal("pairing code worked twice")
		}
		var o struct{ Token string }
		json.Unmarshal([]byte(b), &o)
		if raw, _ := os.ReadFile(r.b.devicesPath()); strings.Contains(string(raw), o.Token) {
			t.Fatal("token stored in plain text")
		}
		return map[string]string{"Authorization": "Bearer " + o.Token}
	}
	one, two := pair("laptop"), pair("server")
	call := `{"kind":"http","credential":"svc","method":"GET","url":"/x"}`
	_, b := r.web(host, one, "POST", "/agent/call", call)
	s, m := r.approve(b, nil)
	r.want(200, s, m)
	s, b = r.web(host, one, "POST", "/agent/call", call)
	r.want(200, s, b)
	s, b = r.web(host, two, "POST", "/agent/call", call) // approvals don't carry over
	r.want(202, s, b)
	s, b = r.do("POST", "/agent/call", json.RawMessage(call), nil)
	r.want(202, s, b)
	s, b = r.web(host, one, "POST", "/agent/call", `{"kind":"run","credential":"svc","argv":["printenv","TOKEN"],"cwd":"/"}`)
	r.want(403, s, b)
	s, _ = r.web(host, one, "POST", "/agent/stop", "{}")
	r.want(404, s, "stop")

	oldKey := r.b.uiToken
	r.must("DELETE", "/api/admin/devices?id="+r.b.devices[0].ID, nil, nil)
	s, b = r.web(host, one, "POST", "/agent/call", call)
	r.want(401, s, b)
	if s, _ = r.web(host, map[string]string{"X-Vault4ai-Token": oldKey}, "GET", "/api/state", ""); s != 401 {
		t.Fatal("a removed device still knows the page's key")
	}
	s, b = r.web(host, two, "GET", "/agent/state", "")
	r.want(200, s, b)
}

func TestImportAndCleanup(t *testing.T) {
	r := newRig(t, "standard")
	root := t.TempDir()
	p := filepath.Join(root, "github", ".env")
	os.MkdirAll(filepath.Dir(p), 0o700)
	os.WriteFile(p, []byte("GITHUB_TOKEN=ghp_abcdefgh\n"), 0o600)
	var f struct{ Found []vault.Found }
	r.must("POST", "/api/admin/scan", map[string]string{"root": root}, &f)
	if len(f.Found) != 1 || f.Found[0].Name != "github" {
		t.Fatalf("%+v", f)
	}
	items := map[string]any{"items": []map[string]string{{"path": p, "name": "github"}}}
	r.must("POST", "/api/admin/import", items, nil)
	os.WriteFile(p, []byte("GITHUB_TOKEN=ghp_changed\n"), 0o600)
	r.must("POST", "/api/admin/import/cleanup", items, nil)
	if _, err := os.Stat(p); err != nil {
		t.Fatal("deleted a file that the vault doesn't fully hold")
	}
	os.WriteFile(p, []byte("GITHUB_TOKEN=ghp_abcdefgh\n"), 0o600)
	r.must("POST", "/api/admin/import/cleanup", items, nil)
	if _, err := os.Stat(p); err == nil {
		t.Fatal("not deleted")
	}
}

func TestAutoLock(t *testing.T) {
	r := newRig(t, "standard")
	r.clock = r.clock.Add(23 * time.Hour)
	r.b.Tick()
	if r.b.v == nil {
		t.Fatal("locked too early")
	}
	r.clock = r.clock.Add(2 * time.Hour)
	r.b.Tick()
	if r.b.v != nil {
		t.Fatal("not locked")
	}
}

func TestOnlyOneProcess(t *testing.T) {
	home, err := os.MkdirTemp("", "v4a") // t.TempDir can be too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(home)
	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, 1)
	go func() { errs <- Serve(ctx, home, ServerOptions{}) }()
	for range 100 {
		if _, err := os.Stat(SocketPath(home)); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := Serve(ctx, home, ServerOptions{}); err != ErrRunning {
		t.Fatal(err)
	}
	cancel()
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
}
