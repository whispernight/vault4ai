package vault

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pass = "correct horse battery"

func TestFileRoundTripAndTampering(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vault.json")
	d := Data{TOTPSecret: NewTOTPSecret(), Credentials: map[string]*Credential{"x": {Name: "x", Fields: []Field{{"TOKEN", "very-secret-value", true}}}}}
	if _, err := Create(p, "short", d); err == nil {
		t.Fatal("short passphrase accepted")
	}
	v, err := Create(p, pass, d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Create(p, pass, d); err != ErrExists {
		t.Fatal("overwrote a vault")
	}
	raw, _ := os.ReadFile(p)
	if strings.Contains(string(raw), "very-secret") || strings.Contains(string(raw), "TOKEN") {
		t.Fatal("plaintext in file")
	}
	if _, err := Open(p, pass+"x"); err != ErrWrongPassphrase {
		t.Fatal(err)
	}
	got, err := Open(p, pass)
	if err != nil || got.Data.Credentials["x"].Fields[0].Value != "very-secret-value" {
		t.Fatal("round trip failed", err)
	}
	if !v.CheckPassphrase(pass) || v.CheckPassphrase("wrong wrong wrong") {
		t.Fatal("CheckPassphrase")
	}
	if err := v.SetPassphrase("another long phrase"); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p, pass); err != ErrWrongPassphrase {
		t.Fatal("old passphrase still works")
	}
	raw, _ = os.ReadFile(p)
	var f fileFormat
	json.Unmarshal(raw, &f)
	f.Data[3] ^= 1
	bad, _ := json.Marshal(f)
	os.WriteFile(p, bad, 0o600)
	if _, err := Open(p, "another long phrase"); err != ErrWrongPassphrase {
		t.Fatal("tampered data accepted")
	}
	f.KDF.Memory = 1 << 31
	bad, _ = json.Marshal(f)
	os.WriteFile(p, bad, 0o600)
	if _, err := Open(p, pass); err == nil || err == ErrWrongPassphrase {
		t.Fatal("absurd key settings accepted")
	}
}

func TestTOTPVectors(t *testing.T) { // RFC 6238, last six digits
	s := []byte("12345678901234567890")
	for sec, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 20000000000: "353130"} {
		if got := TOTPCode(s, sec/30); got != want {
			t.Errorf("%d: %s != %s", sec, got, want)
		}
	}
	now := time.Unix(1_000_000_000, 0)
	for d, want := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		if _, ok := MatchTOTP(s, TOTPCode(s, Step(now)+d), now); ok != want {
			t.Errorf("drift %d: %v", d, ok)
		}
	}
	if _, ok := MatchTOTP(s, "", now); ok {
		t.Error("empty code")
	}
}

func TestRecoveryCodesWorkOnce(t *testing.T) {
	codes, hashes := NewRecoveryCodes(3)
	d := Data{RecoveryHashes: hashes}
	if d.UseRecoveryCode("aaaa-bbbb-cccc-dddd") || !d.UseRecoveryCode(strings.ToUpper(codes[1])) || d.UseRecoveryCode(codes[1]) || len(d.RecoveryHashes) != 2 {
		t.Fatal("recovery codes")
	}
}

func TestHosts(t *testing.T) {
	c := &Credential{Name: "c", Hosts: []string{"api.example.com", "*.wild.example.org", "http://localhost:8080"}}
	ok := []string{"https://api.example.com/x", "/x", "https://API.example.com:443/x", "https://a.wild.example.org/", "http://localhost:8080/y"}
	no := []string{
		"http://api.example.com/x", "https://api.example.com:8443/", "https://api.example.com.evil.com/", "https://evil.com/api.example.com",
		"https://api.example.com@evil.com/", "https://user:pw@api.example.com/", "//evil.com/x", "https://wild.example.org/", "https://evilwild.example.org/",
		"https://localhost:8080/", "https://api.example.com/a/../b", "https://api.example.com/a/%2e%2e/b", "https://api.example.com/a%252f..%252fb",
		"https://api.example.com/a\\b", "https://api.example.com/a/..;/b", "file:///etc/passwd", "", "https://api.example.com./x",
	}
	for _, u := range ok {
		if _, err := c.ResolveURL(u); err != nil {
			t.Errorf("%s refused: %v", u, err)
		}
	}
	for _, u := range no {
		if _, err := c.ResolveURL(u); err == nil {
			t.Errorf("%s allowed", u)
		}
	}
	for _, h := range []string{"", "*", "*.com", "a/b", "a b", "ftp://x", "u@h"} {
		if _, err := ParseHost(h); err == nil {
			t.Errorf("host %q allowed", h)
		}
	}
}

func TestClassify(t *testing.T) {
	c := &Credential{Name: "c", Hosts: []string{"h.example"}, Rules: []Rule{
		{[]string{"POST"}, "/rest/api/*/search/**", Read},
		{nil, "/admin/**", Deny},
		{[]string{"GET"}, "/export", Write},
	}}
	for _, x := range []struct{ m, u, body, want string }{
		{"GET", "/a", "", Read}, {"POST", "/a", "", Write}, {"DELETE", "/a", "", Full}, {"PURGE", "/a", "", Full},
		{"POST", "/rest/api/3/search", "", Read}, {"POST", "/rest/api/3/search/jql", "", Read}, {"POST", "/rest/api/3/issue", "", Write},
		{"DELETE", "/rest/api/3/search", "", Full},
		{"GET", "/admin", "", Deny}, {"GET", "/Admin/x", "", Deny}, {"GET", "//admin//x", "", Deny}, {"GET", "/%61dmin/x", "", Deny}, {"GET", "/admin;a=1/x", "", Deny},
		{"GET", "/export/", "", Write},
		{"GET", "/a?_method=delete", "", Full}, {"GET", "/a?%5Fmethod=delete", "", Full}, {"POST", "/a", "_method=DELETE", Full},
	} {
		u, err := c.ResolveURL("https://h.example" + x.u)
		if err != nil {
			t.Fatal(x.u, err)
		}
		if got := c.Classify(x.m, u, []byte(x.body)); got != x.want {
			t.Errorf("%s %s: %s, want %s", x.m, x.u, got, x.want)
		}
	}
	// An encoded slash must not slip a write under a rule that lowers a path to read.
	u, _ := url.Parse("https://h.example/rest/api/3%2Fx/search")
	if got := c.Classify("POST", u, nil); got != Write {
		t.Errorf("encoded slash: %s", got)
	}
}

func TestCommands(t *testing.T) {
	c := &Credential{Commands: []CommandRule{{"gh pr list *", Read}, {"gh pr view * --json title", Read}, {"gh auth status", Read}}}
	for cmd, want := range map[string]bool{
		"gh pr list": true, "gh pr list --limit 3": true, "gh pr view 5 --json title": true, "gh auth status": true,
		"gh auth status -t": false, "gh auth token": false, "gh": false, "/tmp/gh pr list": false, "gh pr": false,
	} {
		if _, ok := c.ClassifyCommand(strings.Fields(cmd)); ok != want {
			t.Errorf("%s: %v", cmd, ok)
		}
	}
}

func TestParseEnv(t *testing.T) {
	fs := ParseEnv("\ufeff# c\r\nexport JIRA_URL=https://me.atlassian.net\nJIRA_EMAIL = a@b.c\nJIRA_API_TOKEN='ab=c#d' # note\nPLAIN=x y # note\nKEY=\"line1\nline2=\\\"q\\\"\"\nAFTER=1\nbad line\nEMPTY=\nAFTER=2\nDATABASE_URL=postgres://u:p@h/db\n")
	want := map[string]string{"JIRA_URL": "https://me.atlassian.net", "JIRA_EMAIL": "a@b.c", "JIRA_API_TOKEN": "ab=c#d", "PLAIN": "x y",
		"KEY": "line1\nline2=\"q\"", "AFTER": "2", "EMPTY": "", "DATABASE_URL": "postgres://u:p@h/db"}
	if len(fs) != len(want) {
		t.Fatalf("%+v", fs)
	}
	for _, f := range fs {
		if want[f.Name] != f.Value {
			t.Errorf("%s = %q", f.Name, f.Value)
		}
		if public := f.Name == "JIRA_URL" || f.Name == "JIRA_EMAIL"; public == f.Secret {
			t.Errorf("%s secret=%v", f.Name, f.Secret)
		}
	}
	c := Suggest("jira", fs[:3], Presets["standard"])
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Hosts[0] != "me.atlassian.net" || c.Auth[0].Type != "basic" || c.Auth[0].Field != "JIRA_API_TOKEN" {
		t.Fatalf("%+v", c)
	}
}

func TestSlackRules(t *testing.T) { // Slack accepts GET for every method, so the path decides
	c := Suggest("slack", ParseEnv("SLACK_BOT_TOKEN=xoxb-1234567"), Presets["standard"])
	for p, want := range map[string]string{"conversations.list": Read, "chat.postMessage": Write, "chat.delete": Full, "admin.users.list": Full} {
		u, err := c.ResolveURL("/api/" + p)
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Classify("GET", u, nil); got != want {
			t.Errorf("%s: %s", p, got)
		}
	}
}

func TestPresetsAreValid(t *testing.T) {
	for n, p := range Presets {
		if err := (&Credential{Name: "x", Policy: p}).Validate(); err != nil {
			t.Error(n, err)
		}
	}
	bad := Presets["relaxed"]
	bad.Reveal.Approval = None
	if (&Credential{Name: "x", Policy: bad}).Validate() == nil {
		t.Error("reveal without a code accepted")
	}
	if (&Credential{Name: "x", Policy: bad, Fields: []Field{{"LD_PRELOAD", "x", true}}}).Validate() == nil {
		t.Error("LD_PRELOAD accepted")
	}
}
