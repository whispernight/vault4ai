package broker

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/whispernight/vault4ai/internal/vault"

	"rsc.io/qr"
)

//go:embed web
var webFiles embed.FS

// Version is set at build time.
var Version = "dev"

const preferredAddr = "127.0.0.1:47823"

// Home is the folder that holds the vault, the log and the socket.
func Home() (string, error) {
	if h := os.Getenv("VAULT4AI_HOME"); h != "" {
		return filepath.Abs(h)
	}
	if runtime.GOOS == "windows" {
		d, err := os.UserCacheDir() // %LocalAppData%
		return filepath.Join(d, "vault4ai"), err
	}
	d, err := os.UserHomeDir()
	return filepath.Join(d, ".config", "vault4ai"), err
}

func SocketPath(home string) string { return filepath.Join(home, "vault4ai.sock") }

var ErrRunning = errors.New("vault4ai is already running")

// Serve runs until ctx ends or a client asks it to stop.
func Serve(ctx context.Context, home string, opt ServerOptions) error {
	// An agent may have started this process, so ignore certificate overrides from its environment.
	os.Unsetenv("SSL_CERT_FILE")
	os.Unsetenv("SSL_CERT_DIR")
	harden()
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(home, 0o700); err != nil {
		return err
	}
	release, err := lockFile(filepath.Join(home, "vault4ai.lock"))
	if err != nil {
		return ErrRunning
	}
	defer release()
	sock := SocketPath(home)
	if len(sock) > 100 {
		return fmt.Errorf("the path %s is too long for a socket; set VAULT4AI_HOME to a shorter folder", sock)
	}
	os.Remove(sock) // left over from a crash; the lock shows that nobody uses it
	local, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	defer os.Remove(sock)
	if err := os.Chmod(sock, 0o600); err != nil && runtime.GOOS != "windows" {
		return err
	}
	b := New(home)
	web, err := b.listenWeb(opt)
	if err != nil {
		return err
	}
	if b.remote {
		how := "HTTPS"
		if opt.BehindProxy {
			how = "plain HTTP for the reverse proxy"
		}
		fmt.Printf("Vault4AI %s listens on %s (%s).\nOpen this page to set up or unlock the vault. Keep the address private:\n%s/#k=%s\n", Version, web.Addr(), how, b.uiURL, b.uiToken)
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	s1 := &http.Server{Handler: b.socketHandler(stop), ReadHeaderTimeout: 10 * time.Second}
	s2 := &http.Server{Handler: b.webHandler(), ReadHeaderTimeout: 10 * time.Second}
	errs := make(chan error, 2)
	go func() { errs <- s1.Serve(local) }()
	go func() { errs <- s2.Serve(web) }()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			b.Tick()
		case err := <-errs:
			return err
		case <-ctx.Done():
			b.mu.Lock()
			b.lock("stopped")
			b.mu.Unlock()
			time.Sleep(100 * time.Millisecond) // let the last answers go out
			s1.Close()
			s2.Close()
			return nil
		}
	}
}

// listenWeb opens the page's port: loopback only, unless opt asks for more.
func (b *Broker) listenWeb(opt ServerOptions) (net.Listener, error) {
	if opt.Listen == "" {
		web, err := net.Listen("tcp", preferredAddr)
		if err != nil {
			web, err = net.Listen("tcp", "127.0.0.1:0")
		}
		if err == nil {
			b.uiURL = "http://" + web.Addr().String()
		}
		return web, err
	}
	pub, err := url.Parse(strings.TrimSuffix(opt.PublicURL, "/"))
	if err != nil || pub.Scheme != "https" || pub.Host == "" || pub.Path != "" || pub.RawQuery != "" {
		return nil, errors.New("give the address other machines will use, such as --public-url https://vault.example.com:8443")
	}
	b.uiURL, b.remote = "https://"+strings.ToLower(strings.TrimSuffix(pub.Host, ":443")), true
	if err := b.loadDevices(); err != nil {
		return nil, err
	}
	if err := b.keepUIKey(); err != nil {
		return nil, err
	}
	if opt.BehindProxy {
		return net.Listen("tcp", opt.Listen)
	}
	conf, pin, err := opt.tlsConfig(b.home, pub)
	if err != nil {
		return nil, err
	}
	b.certPin = pin
	return tls.Listen("tcp", opt.Listen, conf)
}

type handler func(r *http.Request) (any, error)

func respond(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 12<<20)
		out, err := h(r)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err != nil {
			status, body := 500, map[string]string{"error": err.Error()}
			var ae *apiError
			var pe *PendingError
			if errors.As(err, &ae) {
				status = ae.Status
			} else if errors.As(err, &pe) {
				status = 202
				body["pending_url"], body["pending_id"] = pe.URL, pe.ID
			}
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(body)
			return
		}
		if out == nil {
			out = map[string]bool{"ok": true}
		}
		json.NewEncoder(w).Encode(out)
	}
}

func decode(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return fail(400, "that request could not be read")
	}
	return nil
}

// webHandler serves the page on the loopback address. Any program on the machine
// can connect to it, so every API call needs the token that only the socket gives out.
func (b *Broker) webHandler() http.Handler {
	api := http.NewServeMux()
	b.routes(api)
	sub, _ := fs.Sub(webFiles, "web")
	files := http.FileServerFS(sub)
	_, host, _ := strings.Cut(b.uiURL, "://")
	agent := http.NewServeMux()
	b.agentRoutes(agent)
	mcpHTTP := b.mcpHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		// Checking Host stops DNS rebinding, where a website points its own name at 127.0.0.1.
		if r.URL.Path == "/healthz" {
			io.WriteString(w, "ok")
			return
		}
		if strings.TrimSuffix(strings.ToLower(r.Host), ":443") != host {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != b.uiURL {
			http.Error(w, "wrong origin", http.StatusForbidden)
			return
		}
		if b.remote && r.URL.Path == "/pair" && r.Method == "POST" {
			respond(b.pairHandler)(w, r)
			return
		}
		if b.remote && (strings.HasPrefix(r.URL.Path, "/agent/") || r.URL.Path == "/mcp") {
			b.mu.Lock()
			d := b.deviceFor(r)
			b.mu.Unlock()
			if d == nil {
				w.Header().Set("WWW-Authenticate", "Bearer")
				respond(func(*http.Request) (any, error) { return nil, fail(401, "This device is not paired with the vault.") })(w, r)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), deviceKey{}, d.ID))
			if r.URL.Path == "/mcp" {
				mcpHTTP.ServeHTTP(w, r)
			} else {
				agent.ServeHTTP(w, r)
			}
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			b.mu.Lock()
			key := b.uiToken
			b.mu.Unlock()
			if !sameToken(r.Header.Get("X-Vault4ai-Token"), key) {
				respond(func(*http.Request) (any, error) {
					return nil, fail(401, "This link is out of date. Open the page again with: vault4ai ui")
				})(w, r)
				return
			}
			api.ServeHTTP(w, r)
			return
		}
		h.Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	})
}

// socketHandler serves the command line and the MCP server.
func (b *Broker) socketHandler(stop func()) http.Handler {
	mux := http.NewServeMux()
	b.routes(mux)
	b.agentRoutes(mux)
	mux.HandleFunc("POST /agent/stop", respond(func(*http.Request) (any, error) {
		stop()
		return nil, nil
	}))
	return mux
}

// agentRoutes are open to this user's programs and to paired devices.
func (b *Broker) agentRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /agent/info", respond(func(*http.Request) (any, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		return map[string]string{"url": b.uiURL, "token": b.uiToken, "version": Version}, nil
	}))
	mux.HandleFunc("GET /agent/state", respond(func(r *http.Request) (any, error) { return b.agentState(r.Context()), nil }))
	mux.HandleFunc("POST /agent/release", respond(func(r *http.Request) (any, error) {
		var in struct{ Credential string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return b.release(r.Context(), in.Credential), nil
	}))
	mux.HandleFunc("POST /agent/call", respond(func(r *http.Request) (any, error) {
		var c Call
		if err := decode(r, &c); err != nil {
			return nil, err
		}
		return b.agentCall(r.Context(), c)
	}))
	mux.HandleFunc("POST /agent/new", respond(func(r *http.Request) (any, error) {
		var in NewCredential
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return b.agentNew(r.Context(), in)
	}))
}

type deviceKey struct{}

func deviceOf(ctx context.Context) string {
	id, _ := ctx.Value(deviceKey{}).(string)
	return id
}

func (b *Broker) pairHandler(r *http.Request) (any, error) {
	var in struct{ Code, Name string }
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	token, err := b.pair(in.Code, in.Name)
	if err != nil {
		return nil, err
	}
	return map[string]string{"token": token}, nil
}

func (b *Broker) agentState(ctx context.Context) any {
	b.mu.Lock()
	defer b.mu.Unlock()
	return map[string]any{"set_up": vault.Exists(b.vaultPath()), "locked": b.v == nil, "credentials": b.credentials(deviceOf(ctx)),
		"open_page": b.v == nil || b.v.Data.Settings.OpenBrowser}
}

// release ends the caller's own approvals for one credential, or for all.
func (b *Broker) release(ctx context.Context, credential string) any {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for k, g := range b.grants {
		if g.device == deviceOf(ctx) && (credential == "" || g.Credential == credential) {
			delete(b.grants, k)
			n++
		}
	}
	b.audit(entry{Action: "released by the agent", Credential: credential, Device: b.deviceName(deviceOf(ctx))})
	return map[string]int{"ended": n}
}

func (b *Broker) agentCall(ctx context.Context, c Call) (any, error) {
	c.device = deviceOf(ctx)
	if c.Kind == "run" && len(c.Argv) == 0 {
		return nil, fail(400, "the command is empty")
	}
	c.Method = strings.ToUpper(c.Method)
	cred, level, err := b.authorize(ctx, c)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	var set vault.Settings
	if b.v != nil {
		set = b.v.Data.Settings
	}
	b.mu.Unlock()
	log := func(decision, detail string) {
		b.mu.Lock()
		b.auditCall(c, level, decision, detail)
		b.mu.Unlock()
	}
	switch c.Kind {
	case "http":
		res, err := b.doHTTP(ctx, c, cred, set.Proxy)
		if err != nil {
			log("allowed", "failed")
			return nil, err
		}
		log("allowed", fmt.Sprintf("status %d", res.Status))
		return res, nil
	case "run":
		res, err := doRun(ctx, c, cred, set.RunPath)
		if err != nil {
			log("allowed", "failed")
			return nil, err
		}
		log("allowed", fmt.Sprintf("exit %d", res.ExitCode))
		return res, nil
	case "reveal":
		out := map[string]string{}
		for _, f := range cred.Fields {
			if c.Field == "" || f.Name == c.Field {
				out[f.Name] = f.Value
			}
		}
		log("allowed", "plain value handed over")
		return out, nil
	}
	log("allowed", "")
	return map[string]string{"access": level + " access to " + cred.Name + " is open"}, nil
}

// NewCredential is an agent's suggestion. The person fills in the values.
type NewCredential struct{ Name, Hosts, Fields, Reason, Client string }

func (b *Broker) agentNew(ctx context.Context, in NewCredential) (any, error) {
	if !vault.ValidName(in.Name) {
		return nil, fail(400, "the name can hold letters, digits, dots, dashes and underscores")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	q := url.Values{"k": {b.uiToken}, "new": {in.Name}, "hosts": {in.Hosts}, "fields": {in.Fields}, "why": {in.Reason}}
	u := b.uiURL + "/#" + q.Encode()
	b.audit(entry{Action: "new credential asked", Credential: in.Name, Client: in.Client, Device: b.deviceName(deviceOf(ctx))})
	if now := b.now(); deviceOf(ctx) == "" && now.Sub(b.lastOpen) > 5*time.Second && (b.v == nil || b.v.Data.Settings.OpenBrowser) {
		b.lastOpen = now
		go b.openURL(u)
	}
	return map[string]string{"url": u}, nil
}

// routes are the calls the page and the command line share.
func (b *Broker) routes(mux *http.ServeMux) {
	// locked runs a handler while holding b.mu.
	locked := func(pattern string, h handler) {
		mux.HandleFunc(pattern, respond(func(r *http.Request) (any, error) {
			b.mu.Lock()
			defer b.mu.Unlock()
			return h(r)
		}))
	}
	admin := func(pattern string, h handler) {
		locked(pattern, func(r *http.Request) (any, error) {
			if b.v == nil || !b.validToken(b.admins, r.Header.Get("X-Vault4ai-Admin")) {
				return nil, fail(401, "Sign in again to change things.")
			}
			b.admins[r.Header.Get("X-Vault4ai-Admin")] = b.now().Add(adminLife)
			b.lastUse = b.now()
			return h(r)
		})
	}

	locked("GET /api/state", func(*http.Request) (any, error) {
		out := map[string]any{"version": Version, "initialized": vault.Exists(b.vaultPath()), "locked": b.v == nil,
			"credentials": b.credentials(""), "remote": b.remote}
		reqs := []requestView{}
		for _, r := range b.requests {
			if v := b.view(r); v.Status == "pending" {
				reqs = append(reqs, v)
			}
		}
		gs := []*grant{}
		for _, g := range b.grants {
			if b.now().Before(g.Expires) {
				gs = append(gs, g)
			}
		}
		out["requests"], out["grants"] = reqs, gs
		return out, nil
	})
	locked("GET /api/requests/{id}", func(r *http.Request) (any, error) {
		id := r.PathValue("id")
		if len(id) >= 8 {
			for k, p := range b.requests {
				if strings.HasPrefix(k, id) {
					return b.view(p), nil
				}
			}
		}
		return nil, fail(404, "That request is gone. Ask the agent to try again.")
	})
	locked("GET /api/audit", func(*http.Request) (any, error) { return b.readAudit(300), nil })

	locked("POST /api/setup/start", func(r *http.Request) (any, error) {
		var in struct{ Passphrase string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if vault.Exists(b.vaultPath()) {
			return nil, fail(409, "There is already a vault here.")
		}
		if len([]rune(in.Passphrase)) < vault.MinPassphrase {
			return nil, fail(400, "The passphrase needs at least %d characters.", vault.MinPassphrase)
		}
		b.setup = &setupState{in.Passphrase, vault.NewTOTPSecret()}
		return enrolment(b.setup.secret)
	})
	locked("POST /api/setup/finish", func(r *http.Request) (any, error) {
		var in struct{ Code string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if b.setup == nil {
			return nil, fail(409, "Start the setup again.")
		}
		step, ok := vault.MatchTOTP(b.setup.secret, in.Code, b.now())
		if !ok {
			return nil, fail(403, "That code is not right. Check that your phone's clock is set automatically.")
		}
		codes, hashes := vault.NewRecoveryCodes(8)
		set := vault.DefaultSettings()
		set.RunPath = os.Getenv("PATH")
		v, err := vault.Create(b.vaultPath(), b.setup.passphrase, vault.Data{TOTPSecret: b.setup.secret,
			RecoveryHashes: hashes, Credentials: map[string]*vault.Credential{}, Settings: set})
		if err != nil {
			return nil, err
		}
		b.v, b.setup, b.lastStep, b.lastUse = v, nil, step, b.now()
		b.audit(entry{Action: "vault created"})
		b.notify()
		return map[string]any{"recovery_codes": codes, "admin": b.issue(b.admins, adminLife)}, nil
	})

	locked("POST /api/login", func(r *http.Request) (any, error) {
		var in struct{ Passphrase, Code string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if !vault.Exists(b.vaultPath()) {
			return nil, fail(412, "There is no vault yet. Run: vault4ai setup")
		}
		wasLocked := b.v == nil
		if err := b.login(in.Passphrase, in.Code); err != nil {
			return nil, err
		}
		out := map[string]string{"admin": b.issue(b.admins, adminLife)}
		if wasLocked {
			out["ticket"] = b.issue(b.tickets, ticketLife)
		}
		return out, nil
	})
	locked("POST /api/approve", func(r *http.Request) (any, error) {
		var in approveInput
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return nil, b.approve(in)
	})
	locked("POST /api/deny", func(r *http.Request) (any, error) {
		var in struct{ IDs []string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		b.deny(in.IDs)
		return nil, nil
	})
	locked("POST /api/revoke", func(r *http.Request) (any, error) {
		var in struct{ ID, Credential string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return map[string]int{"revoked": b.revoke(in.ID, in.Credential)}, nil
	})
	locked("POST /api/lock", func(*http.Request) (any, error) {
		b.lock("asked")
		return nil, nil
	})

	admin("GET /api/admin/credential", func(r *http.Request) (any, error) {
		c := b.v.Data.Credentials[r.URL.Query().Get("name")]
		if c == nil {
			return nil, fail(404, "no such credential")
		}
		c = c.Clone()
		for i := range c.Fields {
			if c.Fields[i].Secret {
				c.Fields[i].Value = ""
			}
		}
		return c, nil
	})
	admin("PUT /api/admin/credential", func(r *http.Request) (any, error) {
		var in struct {
			vault.Credential
			OldName string            `json:"old_name"`
			Keep    map[string]string `json:"keep"` // new field name -> old field whose value stays
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		c := in.Credential.Clone()
		old := b.v.Data.Credentials[in.OldName]
		if in.OldName != "" && old == nil {
			return nil, fail(404, "no such credential")
		}
		for i := range c.Fields {
			if from, ok := in.Keep[c.Fields[i].Name]; ok && old != nil {
				f, found := old.Field(from)
				if !found {
					return nil, fail(400, "field %s has no stored value", from)
				}
				c.Fields[i].Value = f.Value
			}
		}
		if err := c.Validate(); err != nil {
			return nil, fail(400, "%s", err.Error())
		}
		if c.Name != in.OldName && b.v.Data.Credentials[c.Name] != nil {
			return nil, fail(409, "There is already a credential called %s.", c.Name)
		}
		return nil, b.change(func(d *vault.Data) {
			delete(d.Credentials, in.OldName)
			c.Updated = b.now()
			d.Credentials[c.Name] = c
		}, "credential saved", c.Name, in.OldName)
	})
	admin("DELETE /api/admin/credential", func(r *http.Request) (any, error) {
		name := r.URL.Query().Get("name")
		return nil, b.change(func(d *vault.Data) { delete(d.Credentials, name) }, "credential deleted", name, "")
	})
	admin("POST /api/admin/show", func(r *http.Request) (any, error) {
		var in struct{ Name, Field string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if c := b.v.Data.Credentials[in.Name]; c != nil {
			if f, ok := c.Field(in.Field); ok {
				b.audit(entry{Action: "shown in the page", Credential: in.Name, Target: in.Field})
				return map[string]string{"value": f.Value}, nil
			}
		}
		return nil, fail(404, "no such field")
	})
	admin("GET /api/admin/settings", func(*http.Request) (any, error) {
		return map[string]any{"settings": b.v.Data.Settings, "presets": vault.Presets, "recovery_left": len(b.v.Data.RecoveryHashes)}, nil
	})
	admin("PUT /api/admin/settings", func(r *http.Request) (any, error) {
		var s vault.Settings
		if err := decode(r, &s); err != nil {
			return nil, err
		}
		if err := s.Validate(); err != nil {
			return nil, fail(400, "%s", err.Error())
		}
		return nil, b.change(func(d *vault.Data) { d.Settings = s }, "settings saved", "", "")
	})
	admin("POST /api/admin/passphrase", func(r *http.Request) (any, error) {
		var in struct{ Passphrase string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if err := b.v.SetPassphrase(in.Passphrase); err != nil {
			return nil, fail(400, "%s", err.Error())
		}
		b.audit(entry{Action: "passphrase changed"})
		return nil, nil
	})
	admin("POST /api/admin/2fa/start", func(*http.Request) (any, error) {
		b.setup = &setupState{secret: vault.NewTOTPSecret()}
		return enrolment(b.setup.secret)
	})
	admin("POST /api/admin/2fa/finish", func(r *http.Request) (any, error) {
		var in struct{ Code string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if b.setup == nil {
			return nil, fail(409, "Start again.")
		}
		step, ok := vault.MatchTOTP(b.setup.secret, in.Code, b.now())
		if !ok {
			return nil, fail(403, "That code is not right.")
		}
		secret := b.setup.secret
		codes, hashes := vault.NewRecoveryCodes(8)
		err := b.change(func(d *vault.Data) { d.TOTPSecret, d.RecoveryHashes = secret, hashes }, "2FA replaced", "", "")
		if err != nil {
			return nil, err
		}
		b.setup, b.lastStep = nil, step
		return map[string]any{"recovery_codes": codes}, nil
	})
	admin("GET /api/admin/devices", func(*http.Request) (any, error) {
		out := []device{}
		for _, d := range b.devices {
			v := *d
			v.Hash = ""
			out = append(out, v)
		}
		return map[string]any{"remote": b.remote, "devices": out}, nil
	})
	admin("POST /api/admin/devices/pair", func(*http.Request) (any, error) {
		if !b.remote {
			return nil, fail(400, "This vault only listens to its own machine. Start it with vault4ai serve to connect others.")
		}
		code := randomID()
		b.pairing[hashToken(code)] = b.now().Add(pairLife)
		link := b.uiURL + "/#pair=" + code
		if b.certPin != "" {
			link += "&cert=" + b.certPin
		}
		return map[string]string{"command": "vault4ai connect '" + link + "'"}, nil
	})
	admin("DELETE /api/admin/devices", func(r *http.Request) (any, error) {
		if err := b.removeDevice(r.URL.Query().Get("id")); err != nil {
			return nil, err
		}
		return map[string]string{"token": b.uiToken}, nil
	})
	admin("POST /api/admin/scan", func(r *http.Request) (any, error) {
		var in struct{ Root string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		root, err := scanRoot(in.Root)
		if err != nil {
			return nil, err
		}
		found, err := vault.Scan(root)
		if err != nil {
			return nil, fail(400, "could not read %s", root)
		}
		return map[string]any{"root": root, "found": found}, nil
	})
	admin("POST /api/admin/import", func(r *http.Request) (any, error) {
		var in struct {
			Items  []struct{ Path, Name, Text string } // Text comes from the command line, which may run elsewhere
			Preset string
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if in.Preset == "" {
			in.Preset = b.v.Data.Settings.DefaultPreset
		}
		policy, ok := vault.Presets[in.Preset]
		if !ok {
			return nil, fail(400, "unknown preset")
		}
		fresh := map[string]*vault.Credential{}
		var skipped []string
		for _, it := range in.Items {
			fields, err := vault.ParseEnv(it.Text), error(nil)
			if it.Text == "" {
				fields, err = vault.ReadEnvFile(it.Path)
			}
			if err != nil || len(fields) == 0 {
				skipped = append(skipped, it.Path+": could not be read")
				continue
			}
			c := vault.Suggest(it.Name, fields, policy)
			if b.v.Data.Credentials[c.Name] != nil || fresh[c.Name] != nil {
				skipped = append(skipped, c.Name+": the name is taken")
				continue
			}
			if err := c.Validate(); err != nil {
				skipped = append(skipped, it.Path+": "+err.Error())
				continue
			}
			c.Updated = b.now()
			fresh[c.Name] = c
		}
		names := []string{}
		err := b.change(func(d *vault.Data) {
			for n, c := range fresh {
				d.Credentials[n] = c
				names = append(names, n)
			}
		}, "imported", "", "")
		return map[string]any{"imported": names, "skipped": skipped}, err
	})
	admin("POST /api/admin/import/check", func(r *http.Request) (any, error) {
		var in struct{ Name, Text string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return map[string]bool{"stored": b.stored(in.Name, vault.ParseEnv(in.Text))}, nil
	})
	admin("POST /api/admin/import/cleanup", func(r *http.Request) (any, error) {
		var in struct {
			Items []struct{ Path, Name string }
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		deleted, kept := []string{}, []string{}
		for _, it := range in.Items {
			fields, err := vault.ReadEnvFile(it.Path)
			if err == nil && b.stored(it.Name, fields) && os.Remove(it.Path) == nil {
				deleted = append(deleted, it.Path)
				b.audit(entry{Action: "original deleted", Credential: it.Name, Target: it.Path})
			} else {
				kept = append(kept, it.Path)
			}
		}
		return map[string]any{"deleted": deleted, "kept": kept}, nil
	})
}

// stored reports whether every value from an .env file is in the vault.
func (b *Broker) stored(name string, fields []vault.Field) bool {
	c := b.v.Data.Credentials[name]
	if c == nil || len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		if got, ok := c.Field(f.Name); !ok || got.Value != f.Value {
			return false
		}
	}
	return true
}

// change edits the data and saves it, or puts the old data back. Approvals for
// the named credentials end, because they were given under the old rules.
func (b *Broker) change(edit func(*vault.Data), action string, names ...string) error {
	old := b.v.Data
	next := old
	next.Credentials = map[string]*vault.Credential{}
	for k, v := range old.Credentials {
		next.Credentials[k] = v
	}
	edit(&next)
	b.v.Data = next
	if err := b.v.Save(); err != nil {
		b.v.Data = old
		return err
	}
	for _, n := range names {
		if n != "" {
			b.revoke("", n)
		}
	}
	b.audit(entry{Action: action, Credential: names[0]})
	b.notify()
	return nil
}

func scanRoot(root string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if root == "" {
		return filepath.Join(home, ".config"), nil
	}
	if r, ok := strings.CutPrefix(root, "~"); ok {
		root = filepath.Join(home, r)
	}
	if !filepath.IsAbs(root) {
		return "", fail(400, "Give the full path of the folder.")
	}
	return filepath.Clean(root), nil
}

func enrolment(secret []byte) (any, error) {
	account := "vault"
	if h, err := os.Hostname(); err == nil {
		account = h
	}
	if u, err := user.Current(); err == nil {
		account = filepath.Base(strings.ReplaceAll(u.Username, `\`, "/")) + "@" + account
	}
	uri := vault.OTPAuthURI(secret, account)
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		return nil, err
	}
	return map[string]string{"uri": uri, "secret": vault.EncodeSecret(secret),
		"qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())}, nil
}
