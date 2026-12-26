package vault

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ParseEnv reads .env syntax: comments, export, and single, double or no quotes.
func ParseEnv(text string) []Field {
	var out []Field
	index := map[string]int{}
	text = strings.TrimPrefix(strings.ReplaceAll(text, "\r\n", "\n"), "\ufeff")
	for len(text) > 0 {
		var line string
		line, rest, _ := strings.Cut(text, "\n")
		trim := strings.TrimSpace(line)
		name, val, ok := strings.Cut(trim, "=")
		name = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(name), "export "))
		if !ok || strings.HasPrefix(trim, "#") || !fieldRE.MatchString(name) {
			text = rest
			continue
		}
		val = strings.TrimLeft(val, " \t")
		if val != "" && (val[0] == '"' || val[0] == '\'') {
			quote := val[0]
			// Search from the value's position in the full text, so quoted values can span lines.
			start := strings.Index(text, "=") + 1
			start += strings.IndexByte(text[start:], quote) + 1
			if v, used, closed := readQuoted(text[start:], quote); closed {
				val = v
				_, rest, _ = strings.Cut(text[start+used:], "\n")
			}
		} else {
			if i := strings.Index(val, " #"); i >= 0 {
				val = val[:i]
			}
			val = strings.TrimSpace(val)
		}
		f := Field{Name: name, Value: val, Secret: looksSecret(name, val)}
		if i, dup := index[name]; dup {
			out[i] = f
		} else {
			index[name] = len(out)
			out = append(out, f)
		}
		text = rest
	}
	return out
}

func readQuoted(s string, quote byte) (string, int, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == quote:
			return b.String(), i + 1, true
		case quote == '"' && s[i] == '\\' && i+1 < len(s):
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '"', '\\', '$':
				b.WriteByte(s[i])
			default:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
		default:
			b.WriteByte(s[i])
		}
	}
	return "", 0, false
}

var (
	secretWords = regexp.MustCompile(`(?i)(TOKEN|SECRET|KEY|PASS|PWD|PRIVATE|CREDENTIAL|AUTH|WEBHOOK|DSN|COOKIE|SESSION|PAT$)`)
	publicWords = regexp.MustCompile(`(?i)(URL|URI|HOST|EMAIL|USER|USERNAME|LOGIN|REGION|DOMAIN|PORT|SITE|ORG|PROJECT|WORKSPACE|VERSION|BASE|SERVER|ENDPOINT|INSTANCE)$`)
)

// looksSecret errs on the side of secret. Public values are shown to agents.
func looksSecret(name, val string) bool {
	if secretWords.MatchString(name) || !publicWords.MatchString(name) {
		return true
	}
	if u, err := url.Parse(val); err == nil && u.Host != "" && (u.User != nil || u.RawQuery != "") {
		return true
	}
	return false
}

type service struct {
	match string
	hosts []string
	kind  string // bearer, basic, header
	name  string
	rules []Rule
}

var services = []service{
	{"github", []string{"api.github.com"}, "bearer", "", nil},
	{"gitlab", []string{"gitlab.com"}, "header", "PRIVATE-TOKEN", nil},
	{"jira", nil, "basic", "", []Rule{{[]string{"POST"}, "/rest/api/*/search/**", Read}}},
	{"confluence", nil, "basic", "", nil},
	{"atlassian", nil, "basic", "", []Rule{{[]string{"POST"}, "/rest/api/*/search/**", Read}}},
	{"openai", []string{"api.openai.com"}, "bearer", "", nil},
	{"anthropic", []string{"api.anthropic.com"}, "header", "x-api-key", nil},
	{"notion", []string{"api.notion.com"}, "bearer", "", []Rule{
		{[]string{"POST"}, "/v1/search", Read}, {[]string{"POST"}, "/v1/databases/*/query", Read}, {[]string{"POST"}, "/v1/data_sources/*/query", Read}}},
	{"linear", []string{"api.linear.app"}, "header", "Authorization", nil},
	// Slack runs any method over GET, so the method name decides here, not the HTTP verb.
	{"slack", []string{"slack.com"}, "bearer", "", []Rule{
		{nil, "/api/admin.*", Full}, {nil, "/api/*.delete", Full}, {nil, "/api/*.archive", Full}, {nil, "/api/*.kick", Full},
		{nil, "/api/*.list", Read}, {nil, "/api/*.history", Read}, {nil, "/api/*.info", Read}, {nil, "/api/*.replies", Read},
		{nil, "/api/search.*", Read}, {nil, "/api/auth.test", Read}, {nil, "/**", Write}}},
	{"stripe", []string{"api.stripe.com"}, "bearer", "", nil},
	{"sendgrid", []string{"api.sendgrid.com"}, "bearer", "", nil},
	{"cloudflare", []string{"api.cloudflare.com"}, "bearer", "", nil},
	{"vercel", []string{"api.vercel.com"}, "bearer", "", nil},
	{"digitalocean", []string{"api.digitalocean.com"}, "bearer", "", nil},
	{"figma", []string{"api.figma.com"}, "header", "X-Figma-Token", nil},
	{"airtable", []string{"api.airtable.com"}, "bearer", "", nil},
	{"hubspot", []string{"api.hubapi.com"}, "bearer", "", nil},
}

var (
	userWords = regexp.MustCompile(`(?i)(EMAIL|USER|USERNAME|LOGIN)$`)
	passWords = regexp.MustCompile(`(?i)(TOKEN|KEY|PASS|PASSWORD|PWD|PAT|SECRET)$`)
	// A public prefix or an identifier is not the thing to sign in with.
	skipToken = regexp.MustCompile(`(?i)(REFRESH|WEBHOOK|SIGNING|CLIENT_SECRET|PUBLISHABLE|PUBLIC)`)
)

// Suggest fills in hosts, sign-in and rules from the name and fields. The user
// reviews the result; nothing works until at least one host is set.
func Suggest(name string, fields []Field, policy Policy) *Credential {
	c := &Credential{Name: name, Fields: fields, Policy: policy}
	var user, token string
	for _, f := range fields {
		if u, err := url.Parse(f.Value); !f.Secret && err == nil && u.Host != "" && (u.Scheme == "https" || u.Scheme == "http") {
			h := u.Host
			if u.Scheme == "http" {
				h = "http://" + h
			}
			if p, err := ParseHost(h); err == nil && !contains(c.Hosts, p.String()) {
				c.Hosts = append(c.Hosts, p.String())
			}
		}
		if user == "" && !f.Secret && userWords.MatchString(f.Name) {
			user = f.Name
		}
		if token == "" && f.Secret && passWords.MatchString(f.Name) && !skipToken.MatchString(f.Name) {
			token = f.Name
		}
	}
	kind, header := "bearer", ""
	if user != "" {
		kind = "basic"
	}
	for _, s := range services {
		if strings.Contains(strings.ToLower(name), s.match) {
			if len(c.Hosts) == 0 {
				c.Hosts = append(c.Hosts, s.hosts...)
			}
			c.Rules = append(c.Rules, s.rules...)
			kind, header = s.kind, s.name
			break
		}
	}
	if token != "" {
		switch kind {
		case "basic":
			if user != "" {
				c.Auth = []Injection{{Type: "basic", UserField: user, Field: token}}
			} else { // Atlassian personal access tokens have no user
				c.Auth = []Injection{{Type: "bearer", Field: token}}
			}
		case "header":
			c.Auth = []Injection{{Type: "header", Name: header, Field: token}}
		default:
			c.Auth = []Injection{{Type: "bearer", Field: token}}
		}
	}
	return c
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// Found is an .env file that can be imported.
type Found struct {
	Path   string   `json:"path"`
	Name   string   `json:"name"`
	Fields []string `json:"fields"`
}

// Scan looks for <root>/<app>/.env and <root>/<app>/*.env.
func Scan(root string) ([]Found, error) {
	dirs, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	out := []Found{}
	for _, d := range dirs {
		sub := filepath.Join(root, d.Name())
		files, err := os.ReadDir(sub)
		if err != nil {
			continue
		}
		for _, f := range files {
			if !f.Type().IsRegular() || !strings.HasSuffix(f.Name(), ".env") && !strings.HasPrefix(f.Name(), ".env") {
				continue
			}
			p := filepath.Join(sub, f.Name())
			fields, err := ReadEnvFile(p)
			if err != nil || len(fields) == 0 {
				continue
			}
			name := cleanName(d.Name())
			if extra := strings.Trim(strings.ReplaceAll(f.Name(), ".env", ""), "."); extra != "" {
				name = cleanName(d.Name() + "-" + extra)
			}
			e := Found{Path: p, Name: name}
			for _, x := range fields {
				e.Fields = append(e.Fields, x.Name)
			}
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func cleanName(s string) string {
	s = regexp.MustCompile(`[^a-zA-Z0-9._-]+`).ReplaceAllString(s, "-")
	s = strings.TrimLeft(s, "._-")
	return s[:min(len(s), 64)]
}

func ReadEnvFile(p string) ([]Field, error) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.Size() > 1<<20 {
		return nil, os.ErrInvalid
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return ParseEnv(string(b)), nil
}
