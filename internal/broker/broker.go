// Package broker is the background process that holds the unlocked vault. Agents
// ask it to act on their behalf; people approve those requests with a 2FA code.
package broker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/whispernight/vault4ai/internal/vault"
)

const (
	pendingLife = 15 * time.Minute
	eachLife    = 10 * time.Minute // how long a one-time approval waits for the agent to retry
	denyLife    = 5 * time.Minute  // the same request is refused without asking again
	adminLife   = 10 * time.Minute
	ticketLife  = 2 * time.Minute
	maxPending  = 20
	maxFailures = 5
)

// Call is one thing an agent wants to do.
type Call struct {
	Kind       string            `json:"kind"` // http, run, reveal, access
	Credential string            `json:"credential"`
	Level      string            `json:"level,omitempty"` // access only
	Method     string            `json:"method,omitempty"`
	URL        string            `json:"url,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	Argv       []string          `json:"argv,omitempty"`
	Cwd        string            `json:"cwd,omitempty"`
	Field      string            `json:"field,omitempty"`
	TimeoutSec int               `json:"timeout_seconds,omitempty"`
	Reason     string            `json:"reason,omitempty"`
	Client     string            `json:"client,omitempty"`  // as the agent describes itself; not verified
	NoWait     bool              `json:"no_wait,omitempty"` // answer at once if a person has to act
	Session    string            `json:"session,omitempty"` // random, one per MCP process
	device     string            // set by the server from the caller's token; empty = this machine
}

func (c Call) fingerprint() string {
	c.Reason, c.Client, c.NoWait = "", "", false
	b, _ := json.Marshal(c) // map keys are sorted, so this is stable
	sum := sha256.Sum256(append(b, c.device...))
	return hex.EncodeToString(sum[:])
}

type grant struct {
	ID          string    `json:"id"`
	Credential  string    `json:"credential"`
	Level       string    `json:"level"`
	Client      string    `json:"client"`
	Created     time.Time `json:"created"`
	Expires     time.Time `json:"expires"`
	UsesLeft    int       `json:"uses_left"` // -1 = no limit
	OneRequest  bool      `json:"one_request"`
	Device      string    `json:"device,omitempty"` // the device's name
	device      string    // approvals never carry over to another device
	session     string
	fingerprint string
}

type pending struct {
	id      string
	call    Call
	fp      string
	created time.Time
	status  string // pending, approved, denied
	decided time.Time
	opened  bool
}

type Broker struct {
	mu       sync.Mutex
	home     string
	v        *vault.Vault
	setup    *setupState
	grants   map[string]*grant
	requests map[string]*pending
	changed  chan struct{} // closed and replaced on every state change

	lastStep    int64 // newest accepted TOTP step; each code works once
	failures    int
	lockedUntil time.Time
	lastUse     time.Time
	lastOpen    time.Time

	admins  map[string]time.Time
	tickets map[string]time.Time

	uiToken string
	uiURL   string
	certPin string // SHA-256 of a self-signed certificate
	remote  bool   // other machines may connect

	devices []*device
	pairing map[string]time.Time // hash of a pairing code -> when it ends

	now       func() time.Time
	openURL   func(string)
	transport http.RoundTripper // tests only
}

type setupState struct {
	passphrase string
	secret     []byte
}

func New(home string) *Broker {
	return &Broker{
		home: home, grants: map[string]*grant{}, requests: map[string]*pending{},
		changed: make(chan struct{}), admins: map[string]time.Time{}, tickets: map[string]time.Time{}, pairing: map[string]time.Time{},
		uiToken: randomID(), openURL: OpenBrowser,
		// Wall-clock time, so that approvals also run out while a laptop sleeps.
		now: func() time.Time { return time.Now().Round(0) },
	}
}

func randomID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (b *Broker) vaultPath() string { return filepath.Join(b.home, "vault.json") }

// notify wakes every waiting agent call. Hold b.mu.
func (b *Broker) notify() {
	close(b.changed)
	b.changed = make(chan struct{})
}

// lock forgets the key and every approval. Hold b.mu.
func (b *Broker) lock(why string) {
	if b.v != nil {
		b.v.Close()
		b.v = nil
		b.audit(entry{Action: "lock", Detail: why})
	}
	clear(b.grants)
	clear(b.admins)
	clear(b.tickets)
	b.notify()
}

// Tick expires things. It runs every few seconds.
func (b *Broker) Tick() {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	for id, g := range b.grants {
		if !now.Before(g.Expires) {
			delete(b.grants, id)
		}
	}
	for id, r := range b.requests {
		if now.Sub(r.created) > pendingLife && now.Sub(r.decided) > pendingLife {
			delete(b.requests, id)
		}
	}
	for _, m := range []map[string]time.Time{b.admins, b.tickets, b.pairing} {
		for id, t := range m {
			if !now.Before(t) {
				delete(m, id)
			}
		}
	}
	if b.v != nil {
		if h := b.v.Data.Settings.AutoLockHours; h > 0 && now.Sub(b.lastUse) > time.Duration(h)*time.Hour {
			b.lock("not used for a while")
		}
	}
}

// --- proof: passphrase and codes ---

type apiError struct {
	Status int
	Msg    string
}

func (e *apiError) Error() string { return e.Msg }

func fail(status int, format string, a ...any) error {
	return &apiError{status, fmt.Sprintf(format, a...)}
}

func (b *Broker) throttled() error {
	if d := b.lockedUntil.Sub(b.now()); d > 0 {
		return fail(429, "Too many wrong attempts. Try again in %s.", d.Round(time.Second))
	}
	return nil
}

// failed counts a wrong passphrase or code. After five in a row the vault locks,
// so guessing codes never gets far: the next try also needs the passphrase.
func (b *Broker) failed(what string) error {
	b.failures++
	b.audit(entry{Action: "failed " + what, Decision: "refused"})
	if b.failures >= maxFailures {
		b.lockedUntil = b.now().Add(min(time.Minute<<min(b.failures-maxFailures, 10), time.Hour))
		b.lock("too many wrong attempts")
		return fail(429, "Too many wrong attempts. The vault is locked; wait %s.", b.lockedUntil.Sub(b.now()).Round(time.Second))
	}
	return fail(403, "That %s is not right.", what)
}

// checkCode accepts each TOTP code once. Hold b.mu, with the vault unlocked.
func (b *Broker) checkCode(code string) error {
	step, ok := vault.MatchTOTP(b.v.Data.TOTPSecret, code, b.now())
	if !ok {
		return b.failed("code")
	}
	if step <= b.lastStep {
		return fail(409, "That code was already used. Wait for the next one in your authenticator app.")
	}
	b.lastStep = step
	b.failures = 0
	return nil
}

// login checks passphrase and code, and unlocks the vault if needed. A recovery
// code can stand in for the 2FA code here, but not for approvals.
func (b *Broker) login(passphrase, code string) error {
	if err := b.throttled(); err != nil {
		return err
	}
	wasLocked := b.v == nil
	if wasLocked {
		v, err := vault.Open(b.vaultPath(), passphrase)
		if errors.Is(err, vault.ErrWrongPassphrase) {
			return b.failed("passphrase")
		} else if err != nil {
			return err
		}
		b.v = v
	} else if !b.v.CheckPassphrase(passphrase) {
		return b.failed("passphrase")
	}
	if len(strings.TrimSpace(code)) > 8 && b.v.Data.UseRecoveryCode(code) {
		if err := b.v.Save(); err != nil {
			b.lock("could not save")
			return err
		}
		b.failures = 0
		b.audit(entry{Action: "recovery code used"})
	} else if err := b.checkCode(code); err != nil {
		if wasLocked && b.v != nil { // the passphrase alone must not leave the vault open
			b.v.Close()
			b.v = nil
		}
		return err
	}
	b.lastUse = b.now()
	if wasLocked {
		b.audit(entry{Action: "unlock"})
		b.notify()
	}
	return nil
}

func (b *Broker) issue(m map[string]time.Time, life time.Duration) string {
	id := randomID()
	m[id] = b.now().Add(life)
	return id
}

func (b *Broker) validToken(m map[string]time.Time, id string) bool {
	for k, t := range m {
		if subtle.ConstantTimeCompare([]byte(k), []byte(id)) == 1 {
			return b.now().Before(t)
		}
	}
	return false
}

// --- deciding ---

type decision struct {
	level    string
	access   vault.Access
	allowed  bool
	grant    *grant
	needCode bool
}

var errLocked = errors.New("locked")

// evaluate decides what a call needs. Hold b.mu.
func (b *Broker) evaluate(c Call) (decision, *vault.Credential, error) {
	if b.v == nil {
		return decision{}, nil, errLocked
	}
	cred := b.v.Data.Credentials[c.Credential]
	if cred == nil {
		return decision{}, nil, fail(404, "There is no credential called %q. Use list_credentials to see the names, or request_new_credential to ask the user for it.", c.Credential)
	}
	var d decision
	switch c.Kind {
	case "http":
		u, err := cred.ResolveURL(c.URL)
		if err != nil {
			return d, nil, fail(403, "%s", err.Error())
		}
		if err := checkHeaders(cred, c.Headers); err != nil {
			return d, nil, err
		}
		d.level = cred.Classify(c.Method, u, []byte(c.Body))
		if d.level == vault.Deny {
			return d, nil, fail(403, "A rule on %s blocks %s %s.", cred.Name, c.Method, u.Path)
		}
	case "run":
		if c.device != "" {
			return d, nil, fail(403, "Commands only run where the vault is, so a remote device can't start them. Use http_request, or ask the user to run: vault4ai run %s -- <command>", cred.Name)
		}
		l, ok := cred.ClassifyCommand(c.Argv)
		if !ok {
			return d, nil, fail(403, "This command is not on the allowed list for %s. The user can add it in Vault4AI.", cred.Name)
		}
		d.level = l
	case "reveal":
		if c.Field != "" {
			if _, ok := cred.Field(c.Field); !ok {
				return d, nil, fail(404, "%s has no field %q.", cred.Name, c.Field)
			}
		}
		d.level = vault.Reveal
	case "access":
		if c.Level != vault.Read && c.Level != vault.Write && c.Level != vault.Full {
			return d, nil, fail(400, "The level must be read, write or full.")
		}
		d.level = c.Level
	default:
		return d, nil, fail(400, "unknown request")
	}
	d.access = cred.Policy.For(d.level)
	switch d.access.Approval {
	case vault.None:
		d.allowed = true
		return d, cred, nil
	case vault.Timed, vault.Each:
	default:
		return d, nil, fail(403, "%s access is turned off for %s. The user can change that in Vault4AI.", strings.ToUpper(d.level[:1])+d.level[1:], cred.Name)
	}
	each := d.access.Approval == vault.Each
	if each && c.Kind == "access" {
		return d, nil, fail(400, "%s needs a code for every %s request, so access can't be opened ahead of time. Just make the request.", cred.Name, d.level)
	}
	fp := c.fingerprint()
	for _, g := range b.grants {
		if g.Credential != cred.Name || !b.now().Before(g.Expires) || g.UsesLeft == 0 || g.device != c.device ||
			(g.session != "" && g.session != c.Session) ||
			(g.Level == vault.Reveal) != (d.level == vault.Reveal) ||
			vault.Rank(g.Level) < vault.Rank(d.level) {
			continue
		}
		if g.OneRequest != each || (each && g.fingerprint != fp) {
			continue
		}
		d.allowed, d.grant = true, g
		return d, cred, nil
	}
	d.needCode = true
	return d, cred, nil
}

// PendingError tells the agent that a person has to act first.
type PendingError struct{ URL, ID, Msg string }

func (e *PendingError) Error() string { return e.Msg }

// authorize returns once the call is allowed, refused, or has waited long enough.
func (b *Broker) authorize(ctx context.Context, c Call) (*vault.Credential, string, error) {
	c.Method = strings.ToUpper(c.Method)
	var deadline <-chan time.Time
	b.mu.Lock()
	defer b.mu.Unlock()
	if !vault.Exists(b.vaultPath()) {
		return nil, "", fail(412, "Vault4AI isn't set up yet. Ask the user to run: vault4ai setup")
	}
	for {
		d, cred, err := b.evaluate(c)
		if err != nil && !errors.Is(err, errLocked) {
			b.auditCall(c, d.level, "refused", err.Error())
			return nil, d.level, err
		}
		if d.allowed {
			if d.grant != nil && d.grant.UsesLeft > 0 && c.Kind != "access" {
				if d.grant.UsesLeft--; d.grant.UsesLeft == 0 {
					delete(b.grants, d.grant.ID)
				}
			}
			b.lastUse = b.now()
			return cred.Clone(), d.level, nil
		}
		r, err := b.ask(c, d)
		if err != nil {
			b.auditCall(c, d.level, "refused", err.Error())
			return nil, d.level, err
		}
		if deadline == nil {
			wait := vault.DefaultSettings().WaitSeconds
			if b.v != nil {
				wait = b.v.Data.Settings.WaitSeconds
			}
			if c.NoWait {
				wait = 0
			}
			t := time.NewTimer(time.Duration(wait) * time.Second)
			defer t.Stop()
			deadline = t.C
		}
		ch := b.changed
		b.mu.Unlock()
		timedOut := false
		select {
		case <-ch:
		case <-deadline:
			timedOut = true
		case <-ctx.Done():
			timedOut = true
		}
		b.mu.Lock()
		if timedOut {
			what := "approve this with a code from their authenticator app"
			if b.v == nil {
				what = "unlock the vault"
			}
			url := b.requestURL(r.id)
			return nil, d.level, &PendingError{URL: url, ID: r.id,
				Msg: fmt.Sprintf("Waiting for the user to %s. Ask them to open %s (or run: vault4ai approve %s), then make the same call again. Never ask them to type the code in this chat.", what, url, r.id[:8])}
		}
	}
}

func (b *Broker) requestURL(id string) string { return b.uiURL + "/#k=" + b.uiToken + "&r=" + id }

// ask finds or creates the request that a person will see. Hold b.mu.
func (b *Broker) ask(c Call, d decision) (*pending, error) {
	fp, now, open := c.fingerprint(), b.now(), 0
	for _, r := range b.requests {
		same := r.fp == fp
		if !same && r.status == "pending" && d.level != "" && d.access.Approval == vault.Timed &&
			r.call.Credential == c.Credential && r.call.device == c.device && r.call.Session == c.Session {
			if rd, _, err := b.evaluate(r.call); err == nil && rd.level == d.level {
				same = true // one approval will cover both
			}
		}
		if same && r.status == "denied" && now.Sub(r.decided) < denyLife {
			return nil, fail(403, "The user denied this request. Don't retry it; ask them how to go on.")
		}
		if r.status == "pending" && now.Sub(r.created) <= pendingLife {
			if same {
				return r, nil
			}
			open++
		}
	}
	if open >= maxPending {
		return nil, fail(429, "Too many requests are waiting for the user already.")
	}
	r := &pending{id: randomID(), call: c, fp: fp, created: now, status: "pending"}
	b.requests[r.id] = r
	b.auditCall(c, d.level, "asked", "")
	if (b.v == nil || b.v.Data.Settings.OpenBrowser) && now.Sub(b.lastOpen) > 5*time.Second && c.device == "" {
		b.lastOpen = now
		go b.openURL(b.requestURL(r.id))
	}
	return r, nil
}

type approveInput struct {
	IDs        []string `json:"ids"`
	Code       string   `json:"code"`
	Ticket     string   `json:"ticket"`
	TTLMinutes int      `json:"ttl_minutes"`
}

// approve turns requests into grants after checking one code.
func (b *Broker) approve(in approveInput) error {
	if b.v == nil {
		return fail(423, "The vault is locked.")
	}
	if err := b.throttled(); err != nil {
		return err
	}
	var rs []*pending
	for _, id := range in.IDs {
		r := b.requests[id]
		if r == nil || r.status != "pending" || b.now().Sub(r.created) > pendingLife {
			return fail(410, "That request is no longer waiting. Ask the agent to try again.")
		}
		if !slices.Contains(rs, r) {
			rs = append(rs, r)
		}
	}
	if len(rs) == 0 {
		return fail(400, "Pick at least one request.")
	}
	// A ticket comes from unlocking a moment ago, which already took a code.
	if in.Ticket != "" && b.validToken(b.tickets, in.Ticket) {
		delete(b.tickets, in.Ticket)
	} else if err := b.checkCode(in.Code); err != nil {
		return err
	}
	for _, r := range rs {
		d, cred, err := b.evaluate(r.call)
		if err != nil {
			return err
		}
		r.status, r.decided = "approved", b.now()
		if !d.needCode {
			continue
		}
		g := &grant{ID: randomID(), Credential: cred.Name, Level: d.level, Client: r.call.Client, Created: b.now(), UsesLeft: -1,
			device: r.call.device, Device: b.deviceName(r.call.device)}
		if d.access.Approval == vault.Each {
			g.OneRequest, g.fingerprint, g.UsesLeft = true, r.fp, 1
			g.Expires = b.now().Add(eachLife)
		} else {
			ttl := d.access.TTLMinutes
			if in.TTLMinutes > 0 {
				ttl = min(ttl, in.TTLMinutes)
			}
			g.Expires = b.now().Add(time.Duration(ttl) * time.Minute)
			if d.access.MaxUses > 0 {
				g.UsesLeft = d.access.MaxUses
			}
		}
		if cred.Policy.PerSession {
			g.session = r.call.Session
		}
		b.grants[g.ID] = g
		b.auditCall(r.call, d.level, "approved", "until "+g.Expires.Format(time.RFC3339))
	}
	b.lastUse = b.now()
	b.notify()
	return nil
}

func (b *Broker) deny(ids []string) {
	for _, id := range ids {
		if r := b.requests[id]; r != nil && r.status == "pending" {
			r.status, r.decided = "denied", b.now()
			b.auditCall(r.call, "", "denied", "")
		}
	}
	b.notify()
}

// revoke ends grants by id, by credential, or all when both are empty.
func (b *Broker) revoke(id, credential string) int {
	n := 0
	for k, g := range b.grants {
		if (id == "" || g.ID == id) && (credential == "" || g.Credential == credential) {
			delete(b.grants, k)
			n++
		}
	}
	if n > 0 {
		b.audit(entry{Action: "revoke", Credential: credential, Detail: fmt.Sprintf("%d approvals ended", n)})
	}
	return n
}

// --- views ---

type requestView struct {
	ID       string    `json:"id"`
	Status   string    `json:"status"`
	Call     Call      `json:"call"`
	Level    string    `json:"level,omitempty"`
	Approval string    `json:"approval,omitempty"`
	TTL      int       `json:"ttl_minutes,omitempty"`
	MaxUses  int       `json:"max_uses,omitempty"`
	Bound    bool      `json:"per_session,omitempty"`
	Device   string    `json:"device,omitempty"`
	Error    string    `json:"error,omitempty"`
	Created  time.Time `json:"created"`
}

func (b *Broker) view(r *pending) requestView {
	v := requestView{ID: r.id, Status: r.status, Call: r.call, Created: r.created, Device: b.deviceName(r.call.device)}
	v.Call.Session = ""
	if r.status == "pending" {
		if b.now().Sub(r.created) > pendingLife {
			v.Status = "expired"
			return v
		}
		d, cred, err := b.evaluate(r.call)
		if err != nil {
			if !errors.Is(err, errLocked) {
				v.Error = err.Error()
			}
			return v
		}
		if u, err := cred.ResolveURL(r.call.URL); r.call.Kind == "http" && err == nil {
			v.Call.URL = u.String() // show the real destination, even when the agent gave only a path
		}
		v.Level, v.Approval, v.TTL, v.MaxUses, v.Bound = d.level, d.access.Approval, d.access.TTLMinutes, d.access.MaxUses, cred.Policy.PerSession
		if !d.needCode {
			v.Status = "approved"
		}
	}
	return v
}

type fieldView struct {
	Name   string `json:"name"`
	Secret bool   `json:"secret"`
	Value  string `json:"value,omitempty"` // only for fields that aren't secret
}

type credentialView struct {
	Name        string              `json:"name"`
	Description string              `json:"description,omitempty"`
	Fields      []fieldView         `json:"fields"`
	Hosts       []string            `json:"hosts"`
	SignIn      bool                `json:"sign_in_configured"`
	Rules       []vault.Rule        `json:"rules,omitempty"`
	Commands    []vault.CommandRule `json:"commands,omitempty"`
	Access      map[string]string   `json:"access"`
	OpenNow     []string            `json:"open_now,omitempty"`
}

// credentials lists what an agent may know. OpenNow is about the given device.
func (b *Broker) credentials(device string) []credentialView {
	out := []credentialView{}
	if b.v == nil {
		return out
	}
	for _, c := range b.v.Data.Credentials {
		v := credentialView{Name: c.Name, Description: c.Description, Hosts: c.Hosts, SignIn: len(c.Auth) > 0,
			Rules: c.Rules, Commands: c.Commands, Fields: []fieldView{}, Access: map[string]string{}}
		for _, f := range c.Fields {
			fv := fieldView{Name: f.Name, Secret: f.Secret}
			if !f.Secret {
				fv.Value = f.Value
			}
			v.Fields = append(v.Fields, fv)
		}
		for _, l := range []string{vault.Read, vault.Write, vault.Full, vault.Reveal} {
			a := c.Policy.For(l)
			switch a.Approval {
			case vault.Timed:
				v.Access[l] = "one code opens it for " + minutes(a.TTLMinutes)
			case vault.Each:
				v.Access[l] = "a code for every use"
			case vault.None:
				v.Access[l] = "no code needed"
			default:
				v.Access[l] = "off"
			}
		}
		for _, g := range b.grants {
			if g.Credential == c.Name && g.device == device && !g.OneRequest && b.now().Before(g.Expires) {
				v.OpenNow = append(v.OpenNow, g.Level+" until "+g.Expires.Format("2006-01-02 15:04"))
			}
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func minutes(m int) string {
	switch {
	case m%1440 == 0 && m > 1440:
		return fmt.Sprintf("%d days", m/1440)
	case m%60 == 0:
		return fmt.Sprintf("%dh", m/60)
	}
	return fmt.Sprintf("%d min", m)
}

func (b *Broker) deviceName(id string) string {
	for _, d := range b.devices {
		if d.ID == id {
			return d.Name
		}
	}
	return ""
}
