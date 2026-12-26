package vault

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Access levels, from least to most powerful. Reveal stands apart: it hands the
// agent the plain value, so no other level includes it.
const (
	Read   = "read"
	Write  = "write"
	Full   = "full"
	Reveal = "reveal"
	Deny   = "deny" // only in rules
)

// How a level is approved.
const (
	Off   = "off"   // never allowed
	Timed = "timed" // one code opens it for TTLMinutes
	Each  = "each"  // a code for every single use, tied to that exact request
	None  = "none"  // no code while the vault is unlocked
)

func Rank(level string) int {
	switch level {
	case Read:
		return 1
	case Write:
		return 2
	case Full:
		return 3
	}
	return 99 // deny and anything unknown
}

type Data struct {
	TOTPSecret     []byte                 `json:"totp_secret"`
	RecoveryHashes []string               `json:"recovery_hashes"`
	Credentials    map[string]*Credential `json:"credentials"`
	Settings       Settings               `json:"settings"`
}

type Settings struct {
	AutoLockHours int    `json:"auto_lock_hours"` // idle time; 0 = never
	OpenBrowser   bool   `json:"open_browser"`
	WaitSeconds   int    `json:"wait_seconds"` // how long an agent call waits for approval
	DefaultPreset string `json:"default_preset"`
	Proxy         string `json:"proxy"`    // outbound proxy; environment variables are ignored
	RunPath       string `json:"run_path"` // PATH for run_command
}

func DefaultSettings() Settings {
	return Settings{AutoLockHours: 24, OpenBrowser: true, WaitSeconds: 50, DefaultPreset: "standard"}
}

func (s Settings) Validate() error {
	if s.AutoLockHours < 0 || s.AutoLockHours > 24*30 {
		return errors.New("auto-lock must be between 0 and 720 hours")
	}
	if s.WaitSeconds < 0 || s.WaitSeconds > 600 {
		return errors.New("waiting time must be between 0 and 600 seconds")
	}
	if _, ok := Presets[s.DefaultPreset]; !ok {
		return errors.New("unknown default preset")
	}
	return nil
}

type Field struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Secret bool   `json:"secret"`
}

// Injection says how a secret is added to an outgoing request.
type Injection struct {
	Type      string `json:"type"` // bearer, basic, header, query
	Field     string `json:"field"`
	UserField string `json:"user_field,omitempty"` // basic
	Name      string `json:"name,omitempty"`       // header or query parameter name
	Prefix    string `json:"prefix,omitempty"`     // header
}

// Rule changes the level a request needs. The first match wins.
type Rule struct {
	Methods []string `json:"methods,omitempty"` // empty = all
	Path    string   `json:"path"`              // * = one segment, ** = any number
	Level   string   `json:"level"`
}

type CommandRule struct {
	Pattern string `json:"pattern"` // "gh pr list *": a final * allows any more arguments
	Level   string `json:"level"`
}

type Access struct {
	Approval   string `json:"approval"`
	TTLMinutes int    `json:"ttl_minutes"`
	MaxUses    int    `json:"max_uses"` // per approval; 0 = no limit
}

type Policy struct {
	Read       Access `json:"read"`
	Write      Access `json:"write"`
	Full       Access `json:"full"`
	Reveal     Access `json:"reveal"`
	PerSession bool   `json:"per_session"` // an approval only covers the agent session that asked
}

func (p Policy) For(level string) Access {
	switch level {
	case Read:
		return p.Read
	case Write:
		return p.Write
	case Full:
		return p.Full
	case Reveal:
		return p.Reveal
	}
	return Access{Approval: Off}
}

const day = 24 * 60

var Presets = map[string]Policy{
	"standard": {Read: Access{Timed, day, 0}, Write: Access{Timed, day, 0}, Full: Access{Each, day, 0}, Reveal: Access{Off, day, 0}},
	"readonly": {Read: Access{Timed, day, 0}, Write: Access{Off, day, 0}, Full: Access{Off, day, 0}, Reveal: Access{Off, day, 0}},
	"strict":   {Read: Access{Timed, 60, 0}, Write: Access{Each, 60, 0}, Full: Access{Off, 60, 0}, Reveal: Access{Off, 60, 0}, PerSession: true},
	"relaxed":  {Read: Access{None, day, 0}, Write: Access{Timed, day, 0}, Full: Access{Timed, day, 0}, Reveal: Access{Each, day, 0}},
}

type Credential struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Fields      []Field       `json:"fields"`
	Hosts       []string      `json:"hosts"`
	Auth        []Injection   `json:"auth"`
	Rules       []Rule        `json:"rules"`
	Commands    []CommandRule `json:"commands"`
	Policy      Policy        `json:"policy"`
	Updated     time.Time     `json:"updated"`
}

func (c *Credential) Field(name string) (Field, bool) {
	for _, f := range c.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return Field{}, false
}

func (c *Credential) Clone() *Credential {
	n := *c
	n.Fields = append([]Field(nil), c.Fields...)
	n.Hosts = append([]string(nil), c.Hosts...)
	n.Auth = append([]Injection(nil), c.Auth...)
	n.Rules = append([]Rule(nil), c.Rules...)
	n.Commands = append([]CommandRule(nil), c.Commands...)
	return &n
}

var (
	nameRE   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	fieldRE  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	headerRE = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
	// Variables that change how a program loads code, so they can't be fields.
	envDenied = regexp.MustCompile(`(?i)^(PATH|LD_.*|DYLD_.*|NODE_OPTIONS|PYTHONPATH|PYTHONSTARTUP|BASH_ENV|ENV|IFS|SHELL|HOME)$`)
)

func ValidName(s string) bool { return nameRE.MatchString(s) }

func (c *Credential) Validate() error {
	if !ValidName(c.Name) {
		return errors.New("names use letters, digits, dots, dashes and underscores, up to 64 characters")
	}
	seen := map[string]bool{}
	for _, f := range c.Fields {
		if !fieldRE.MatchString(f.Name) || envDenied.MatchString(f.Name) {
			return fmt.Errorf("%q can't be used as a field name", f.Name)
		}
		if seen[f.Name] {
			return fmt.Errorf("field %s appears twice", f.Name)
		}
		if strings.ContainsRune(f.Value, 0) {
			return fmt.Errorf("field %s holds an invalid character", f.Name)
		}
		seen[f.Name] = true
	}
	for i, h := range c.Hosts {
		p, err := ParseHost(h)
		if err != nil {
			return err
		}
		c.Hosts[i] = p.String()
	}
	for _, a := range c.Auth {
		if !seen[a.Field] {
			return fmt.Errorf("sign-in uses field %q, which this credential doesn't have", a.Field)
		}
		switch a.Type {
		case "bearer":
		case "basic":
			if a.UserField != "" && !seen[a.UserField] {
				return fmt.Errorf("sign-in uses field %q, which this credential doesn't have", a.UserField)
			}
		case "header":
			if !headerRE.MatchString(a.Name) {
				return errors.New("a header sign-in needs a valid header name")
			}
		case "query":
			if a.Name == "" {
				return errors.New("a query sign-in needs a parameter name")
			}
		default:
			return fmt.Errorf("unknown sign-in type %q", a.Type)
		}
	}
	for _, r := range c.Rules {
		if !strings.HasPrefix(r.Path, "/") {
			return fmt.Errorf("rule path %q must start with /", r.Path)
		}
		if r.Level != Read && r.Level != Write && r.Level != Full && r.Level != Deny {
			return fmt.Errorf("rule level %q must be read, write, full or deny", r.Level)
		}
		if err := checkGlob(r.Path); err != nil {
			return err
		}
	}
	for _, r := range c.Commands {
		words := strings.Fields(r.Pattern)
		if len(words) == 0 || strings.Contains(words[0], "*") {
			return errors.New("a command rule must start with a program name")
		}
		if r.Level != Read && r.Level != Write && r.Level != Full {
			return fmt.Errorf("command level %q must be read, write or full", r.Level)
		}
	}
	for _, l := range []string{Read, Write, Full, Reveal} {
		a := c.Policy.For(l)
		switch a.Approval {
		case Off, Each:
		case Timed:
			if a.TTLMinutes < 1 || a.TTLMinutes > 60*24*90 {
				return fmt.Errorf("%s: the time must be between 1 minute and 90 days", l)
			}
		case None:
			if l == Reveal {
				return errors.New("showing secrets to an agent always needs a code")
			}
		default:
			return fmt.Errorf("%s: unknown approval %q", l, a.Approval)
		}
		if a.MaxUses < 0 {
			return fmt.Errorf("%s: uses can't be negative", l)
		}
	}
	return nil
}
