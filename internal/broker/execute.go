package broker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/whispernight/vault4ai/internal/vault"
)

const (
	maxBody   = 256 << 10 // returned to the agent
	readLimit = 32 << 20  // read from the server, so that redaction sees whole values
)

type httpResult struct {
	Status     int               `json:"status"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
	BodyBase64 bool              `json:"body_is_base64,omitempty"`
	Truncated  bool              `json:"truncated,omitempty"`
}

// Headers an agent may not set: they carry sign-in, change the target or method,
// or alter how the message is framed.
var refusedHeaders = []string{"authorization", "cookie", "host", "content-length", "transfer-encoding", "connection",
	"upgrade", "te", "trailer", "keep-alive", "accept-encoding", "expect", "forwarded", "x-original-url", "x-rewrite-url"}

func checkHeaders(cred *vault.Credential, h map[string]string) error {
	for k := range h {
		l := strings.ToLower(strings.TrimSpace(k))
		bad := slices.Contains(refusedHeaders, l) || strings.HasPrefix(l, "proxy-") || strings.HasPrefix(l, "x-forwarded") ||
			strings.HasPrefix(l, "x-http-method") || strings.Contains(l, "method-override")
		for _, a := range cred.Auth {
			bad = bad || (a.Type == "header" && strings.EqualFold(a.Name, l))
		}
		if bad {
			return fail(400, "The header %q can't be set by an agent. Vault4AI adds the sign-in itself.", k)
		}
	}
	return nil
}

func (b *Broker) doHTTP(ctx context.Context, c Call, cred *vault.Credential, proxy string) (*httpResult, error) {
	u, err := cred.ResolveURL(c.URL)
	if err != nil {
		return nil, err
	}
	val := func(name string) string { f, _ := cred.Field(name); return f.Value }
	var extra []string
	hdr := http.Header{}
	for k, v := range c.Headers {
		hdr.Set(k, v)
	}
	if c.Body != "" && hdr.Get("Content-Type") == "" && json.Valid([]byte(c.Body)) {
		hdr.Set("Content-Type", "application/json")
	}
	if hdr.Get("User-Agent") == "" {
		hdr.Set("User-Agent", "vault4ai")
	}
	for _, a := range cred.Auth {
		switch a.Type {
		case "bearer":
			hdr.Set("Authorization", "Bearer "+val(a.Field))
		case "basic":
			tok := base64.StdEncoding.EncodeToString([]byte(val(a.UserField) + ":" + val(a.Field)))
			extra = append(extra, tok)
			hdr.Set("Authorization", "Basic "+tok)
		case "header":
			hdr.Set(a.Name, a.Prefix+val(a.Field))
		case "query":
			q := u.Query()
			q.Set(a.Name, val(a.Field))
			u.RawQuery = q.Encode()
		}
	}
	red := newRedactor(cred, extra...)

	timeout := time.Duration(c.TimeoutSec) * time.Second
	if timeout <= 0 || timeout > 10*time.Minute {
		timeout = time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, c.Method, u.String(), strings.NewReader(c.Body))
	if err != nil {
		return nil, errors.New(red.text(err.Error()))
	}
	req.Header = hdr
	client := &http.Client{
		Transport: b.transport,
		// Following a redirect could carry the secret to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if b.transport == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil // an agent could set HTTPS_PROXY for this process, so only the vault's setting counts
		t.DisableKeepAlives = true
		if proxy != "" {
			pu, err := url.Parse(proxy)
			if err != nil {
				return nil, errors.New("the proxy in Vault4AI's settings is not valid")
			}
			t.Proxy = http.ProxyURL(pu)
		}
		client.Transport = t
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("the request failed: " + red.text(err.Error()))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, readLimit))
	if err != nil {
		return nil, errors.New("reading the answer failed: " + red.text(err.Error()))
	}
	out := &httpResult{Status: resp.StatusCode, Headers: map[string]string{}}
	for k, v := range resp.Header {
		l := strings.ToLower(k)
		if slices.Contains([]string{"content-type", "location", "link", "retry-after", "etag", "last-modified"}, l) ||
			strings.Contains(l, "ratelimit") || strings.Contains(l, "request-id") {
			out.Headers[k] = red.text(strings.Join(v, ", "))
		}
	}
	raw = red.bytes(raw)
	if len(raw) > maxBody {
		raw, out.Truncated = raw[:maxBody], true
		for len(raw) > 0 && !utf8.RuneStart(raw[len(raw)-1]) {
			raw = raw[:len(raw)-1]
		}
		if n := len(raw); n > 0 && raw[n-1] >= utf8.RuneSelf {
			raw = raw[:n-1]
		}
	}
	if utf8.Valid(raw) {
		out.Body = string(raw)
	} else {
		out.Body, out.BodyBase64 = base64.StdEncoding.EncodeToString(raw), true
	}
	return out, nil
}

type runResult struct {
	ExitCode  int    `json:"exit_code"`
	Output    string `json:"output"`
	Truncated bool   `json:"truncated,omitempty"`
}

// passEnv is all that a command gets from Vault4AI's own environment.
var passEnv = []string{"HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TZ", "TMPDIR", "TEMP", "TMP",
	"SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PATHEXT", "COMSPEC"}

func doRun(ctx context.Context, c Call, cred *vault.Credential, path string) (*runResult, error) {
	if !filepath.IsAbs(c.Cwd) {
		return nil, fail(400, "cwd must be a full path")
	}
	if path == "" {
		path = os.Getenv("PATH")
	}
	prog, err := findProgram(c.Argv[0], path)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(c.TimeoutSec) * time.Second
	if timeout <= 0 || timeout > 10*time.Minute {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, c.Argv[1:]...)
	cmd.Dir = c.Cwd
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = []string{"PATH=" + path}
	for _, k := range passEnv {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	for _, f := range cred.Fields {
		cmd.Env = append(cmd.Env, f.Name+"="+f.Value)
	}
	var buf capped
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err = cmd.Run()
	red := newRedactor(cred)
	// Hide secrets before cutting, so a cut can't leave half of one behind.
	text := red.text(buf.String())
	res := &runResult{Truncated: buf.over || len(text) > maxBody}
	res.Output = strings.ToValidUTF8(text[:min(len(text), maxBody)], "\uFFFD")
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return nil, errors.New("the command ran out of time")
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
	case err != nil:
		return nil, errors.New("the command could not run: " + red.text(err.Error()))
	}
	return res, nil
}

// findProgram looks only in the configured PATH, never in the working folder.
func findProgram(name, path string) (string, error) {
	if filepath.IsAbs(name) {
		return exec.LookPath(name)
	}
	if strings.ContainsAny(name, `/\`) {
		return "", fail(400, "use a program name or a full path")
	}
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}
		if p, err := exec.LookPath(filepath.Join(dir, name)); err == nil {
			return p, nil
		}
	}
	return "", fail(404, "%s was not found on the PATH in Vault4AI's settings", name)
}

type capped struct {
	bytes.Buffer
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := 16*maxBody - c.Len(); n > room {
		p, c.over = p[:max(room, 0)], true
	}
	c.Buffer.Write(p)
	return n, nil
}

// redactor hides secrets that a server or command echoes back. It catches the
// common encodings, not a program that deliberately scrambles its output.
type redactor struct{ pairs [][2][]byte }

func newRedactor(cred *vault.Credential, extra ...string) *redactor {
	r := &redactor{}
	add := func(s, label string) {
		if len(s) >= 6 { // shorter values would blank out ordinary text
			r.pairs = append(r.pairs, [2][]byte{[]byte(s), []byte("[hidden:" + label + "]")})
		}
	}
	for _, f := range cred.Fields {
		if !f.Secret {
			continue
		}
		j, _ := json.Marshal(f.Value)
		add(f.Value, f.Name)
		add(string(j[1:len(j)-1]), f.Name)
		add(url.QueryEscape(f.Value), f.Name)
		add(url.PathEscape(f.Value), f.Name)
		add(strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(f.Value)), "="), f.Name)
		add(strings.TrimRight(base64.URLEncoding.EncodeToString([]byte(f.Value)), "="), f.Name)
		for _, line := range strings.Split(f.Value, "\n") { // private keys printed line by line
			if len(line) >= 16 {
				add(line, f.Name)
			}
		}
	}
	for _, s := range extra {
		add(s, "sign-in")
	}
	slices.SortStableFunc(r.pairs, func(a, b [2][]byte) int { return len(b[0]) - len(a[0]) })
	return r
}

func (r *redactor) bytes(b []byte) []byte {
	for _, p := range r.pairs {
		b = bytes.ReplaceAll(b, p[0], p[1])
	}
	return b
}

func (r *redactor) text(s string) string { return string(r.bytes([]byte(s))) }

// OpenBrowser shows a page in the default browser.
func OpenBrowser(u string) {
	if os.Getenv("VAULT4AI_NO_BROWSER") != "" {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	if cmd.Start() == nil {
		cmd.Wait()
	}
}
