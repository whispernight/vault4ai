package vault

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"strings"
)

// Host is one allowed destination: [http://]name[:port], or *.name for subdomains.
type Host struct {
	Scheme, Name, Port string
	Wildcard           bool
}

func ParseHost(s string) (Host, error) {
	h := Host{Scheme: "https"}
	rest := strings.ToLower(strings.TrimSpace(s))
	if r, ok := strings.CutPrefix(rest, "http://"); ok {
		h.Scheme, rest = "http", r
	} else {
		rest = strings.TrimPrefix(rest, "https://")
	}
	rest = strings.TrimSuffix(rest, "/")
	if r, ok := strings.CutPrefix(rest, "*."); ok {
		h.Wildcard, rest = true, r
	}
	u, err := url.Parse("https://" + rest)
	if err != nil || u.Host != rest || u.Hostname() == "" || strings.ContainsAny(rest, "*/@?# ") {
		return h, fmt.Errorf("%q is not a valid host", s)
	}
	h.Name, h.Port = u.Hostname(), u.Port()
	if h.Port == "" {
		h.Port = defaultPort(h.Scheme)
	}
	if h.Wildcard && !strings.Contains(h.Name, ".") {
		return h, fmt.Errorf("%q is too broad", s)
	}
	return h, nil
}

func defaultPort(scheme string) string {
	if scheme == "http" {
		return "80"
	}
	return "443"
}

func (h Host) String() string {
	s := h.Name
	if strings.Contains(s, ":") {
		s = "[" + s + "]"
	}
	if h.Wildcard {
		s = "*." + s
	}
	if h.Port != defaultPort(h.Scheme) {
		s += ":" + h.Port
	}
	if h.Scheme == "http" {
		s = "http://" + s
	}
	return s
}

func (h Host) match(u *url.URL) bool {
	port := u.Port()
	if port == "" {
		port = defaultPort(u.Scheme)
	}
	if u.Scheme != h.Scheme || port != h.Port {
		return false
	}
	name := strings.ToLower(u.Hostname())
	if h.Wildcard {
		return net.ParseIP(name) == nil && strings.HasSuffix(name, "."+h.Name)
	}
	return name == h.Name
}

// ResolveURL parses an agent's URL and checks it against the allowed hosts.
// A URL that starts with a single / is taken to be on the first host.
func (c *Credential) ResolveURL(raw string) (*url.URL, error) {
	if len(c.Hosts) == 0 {
		return nil, fmt.Errorf("%s has no allowed hosts yet; the user has to add one in Vault4AI", c.Name)
	}
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") {
		h, err := ParseHost(c.Hosts[0])
		if err != nil || h.Wildcard {
			return nil, errors.New("use a full URL for this credential")
		}
		base := h.String()
		if h.Scheme == "https" {
			base = "https://" + base
		}
		raw = base + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("that is not a valid URL")
	}
	if u.User != nil {
		return nil, errors.New("the URL must not contain a username or password")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Fragment, u.RawFragment = "", ""
	if u.Path == "" {
		u.Path = "/"
	}
	for _, s := range c.Hosts {
		if h, err := ParseHost(s); err == nil && h.match(u) {
			return u, checkPath(u)
		}
	}
	return nil, fmt.Errorf("%s://%s is not an allowed host for %s (allowed: %s)", u.Scheme, u.Host, c.Name, strings.Join(c.Hosts, ", "))
}

// checkPath refuses paths that a server might read differently than the rules do.
func checkPath(u *url.URL) error {
	low := strings.ToLower(u.Path)
	if strings.ContainsAny(u.Path, "\\\x00\r\n") || strings.Contains(low, "%2e") || strings.Contains(low, "%2f") || strings.Contains(low, "%5c") {
		return errors.New("the URL path holds characters that Vault4AI refuses")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		seg, _, _ = strings.Cut(seg, ";")
		if seg == "." || seg == ".." {
			return errors.New("the URL path must not contain . or .. segments")
		}
	}
	return nil
}

var overrideNames = []string{"_method", "x-http-method-override", "x-http-method", "x-method-override", "$httpmethod"}

// Classify returns the level a request needs. When the path can be read in more
// than one way, the strictest reading counts.
func (c *Credential) Classify(method string, u *url.URL, body []byte) string {
	base := Full
	switch method {
	case "GET", "HEAD", "OPTIONS":
		base = Read
	case "POST", "PUT", "PATCH":
		base = Write
	}
	level := ""
	for _, p := range []string{u.Path, u.EscapedPath(), stripParams(u.Path)} {
		l := base
		for _, r := range c.Rules {
			if methodMatch(r.Methods, method) && Glob(r.Path, p) {
				l = r.Level
				break
			}
		}
		if level == "" || Rank(l) > Rank(level) {
			level = l
		}
	}
	// Some servers let a parameter replace the method, which could turn a write into a delete.
	q := strings.ToLower(u.RawQuery)
	if dec, err := url.QueryUnescape(q); err == nil {
		q += "&" + dec
	}
	b := strings.ToLower(string(body))
	for _, n := range overrideNames {
		if strings.Contains(q, n) || strings.Contains(b, n) {
			if Rank(level) < Rank(Full) {
				level = Full
			}
		}
	}
	return level
}

func methodMatch(methods []string, m string) bool {
	if len(methods) == 0 {
		return true
	}
	for _, x := range methods {
		if strings.EqualFold(x, m) {
			return true
		}
	}
	return false
}

func stripParams(p string) string {
	segs := strings.Split(p, "/")
	for i := range segs {
		segs[i], _, _ = strings.Cut(segs[i], ";")
	}
	return strings.Join(segs, "/")
}

func segments(p string) []string {
	var out []string
	for _, s := range strings.Split(strings.ToLower(p), "/") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func checkGlob(pattern string) error {
	for _, s := range segments(pattern) {
		if _, err := path.Match(s, "x"); err != nil {
			return fmt.Errorf("rule path %q is not valid", pattern)
		}
	}
	return nil
}

// Glob matches a path. It ignores case, repeated slashes and a trailing slash.
func Glob(pattern, p string) bool { return globSegs(segments(pattern), segments(p)) }

func globSegs(pat, p []string) bool {
	// Iterative with one backtrack point, so hostile paths can't make it slow.
	i, j, star, mark := 0, 0, -1, 0
	for j < len(p) {
		if i < len(pat) && pat[i] == "**" {
			star, mark = i, j
			i++
			continue
		}
		if i < len(pat) {
			if ok, _ := path.Match(pat[i], p[j]); ok {
				i++
				j++
				continue
			}
		}
		if star < 0 {
			return false
		}
		mark++
		i, j = star+1, mark
	}
	for i < len(pat) && pat[i] == "**" {
		i++
	}
	return i == len(pat)
}

// ClassifyCommand returns the level a command needs, or false if none allows it.
func (c *Credential) ClassifyCommand(argv []string) (string, bool) {
	for _, r := range c.Commands {
		words := strings.Fields(r.Pattern)
		open := len(words) > 1 && words[len(words)-1] == "*"
		if open {
			words = words[:len(words)-1]
		}
		if len(argv) < len(words) || (!open && len(argv) != len(words)) {
			continue
		}
		ok := true
		for i, w := range words {
			if w != argv[i] && !(w == "*" && i > 0) {
				ok = false
				break
			}
		}
		if ok {
			return r.Level, true
		}
	}
	return "", false
}
