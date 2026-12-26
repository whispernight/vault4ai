package broker

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// entry is one line in audit.log. It never holds secrets, bodies or query strings.
type entry struct {
	Time       time.Time `json:"time"`
	Action     string    `json:"action"`
	Credential string    `json:"credential,omitempty"`
	Level      string    `json:"level,omitempty"`
	Target     string    `json:"target,omitempty"`
	Decision   string    `json:"decision,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	Client     string    `json:"client,omitempty"`
	Device     string    `json:"device,omitempty"`
}

const maxLog = 10 << 20

func (b *Broker) logPath() string { return filepath.Join(b.home, "audit.log") }

func (b *Broker) audit(e entry) {
	e.Time = b.now()
	if st, err := os.Stat(b.logPath()); err == nil && st.Size() > maxLog {
		os.Rename(b.logPath(), b.logPath()+".1")
	}
	f, err := os.OpenFile(b.logPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	json.NewEncoder(f).Encode(e)
}

func (b *Broker) auditCall(c Call, level, decision, detail string) {
	b.audit(entry{Action: c.Kind, Credential: c.Credential, Level: level, Target: target(c), Decision: decision, Detail: detail, Client: c.Client, Device: b.deviceName(c.device)})
}

func target(c Call) string {
	switch c.Kind {
	case "http":
		s := c.URL
		if u, err := url.Parse(c.URL); err == nil {
			u.RawQuery, u.Fragment, u.User = "", "", nil
			s = u.String()
		} else {
			s, _, _ = strings.Cut(s, "?")
		}
		return c.Method + " " + s
	case "run":
		return strings.Join(c.Argv, " ")
	case "reveal":
		return c.Field
	}
	return ""
}

func (b *Broker) readAudit(n int) []entry {
	out := []entry{}
	f, err := os.Open(b.logPath())
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var e entry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			out = append(out, e)
		}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}

func sameToken(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
