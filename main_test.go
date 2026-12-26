package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"encoding/base32"

	"github.com/whispernight/vault4ai/internal/vault"
)

// TestBinary drives the real program: it starts the background process, sets up
// a vault, answers an MCP client and stops again. It runs on every system in CI.
func TestBinary(t *testing.T) {
	dir, err := os.MkdirTemp("", "v4a")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	bin := filepath.Join(dir, "vault4ai")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	env := append(os.Environ(), "VAULT4AI_HOME="+filepath.Join(dir, "home"), "VAULT4AI_NO_BROWSER=1")
	run := func(stdin string, args ...string) string {
		t.Helper()
		c := exec.Command(bin, args...)
		c.Env, c.Stdin = env, strings.NewReader(stdin)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
		return string(out)
	}
	if out := run("", "status"); !strings.Contains(out, "Not set up yet") {
		t.Fatal(out)
	}
	defer run("", "stop")

	c := exec.Command(bin, "setup", "--terminal")
	c.Env = env
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	in.Write([]byte("correct horse battery\ncorrect horse battery\n"))
	seen, buf := "", make([]byte, 4096)
	key := regexp.MustCompile(`this key: ([A-Z2-7]+)\n`)
	for key.FindStringSubmatch(seen) == nil {
		n, err := out.Read(buf)
		if err != nil {
			t.Fatal(err, seen)
		}
		seen += string(buf[:n])
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(key.FindStringSubmatch(seen)[1])
	if err != nil {
		t.Fatal(err)
	}
	in.Write([]byte(vault.TOTPCode(secret, vault.Step(time.Now())) + "\n"))
	for !strings.Contains(seen, "The vault is ready") {
		n, err := out.Read(buf)
		if err != nil {
			t.Fatal(err, seen)
		}
		seen += string(buf[:n])
	}
	in.Close()
	c.Wait()
	if out := run("", "status"); !strings.Contains(out, "Unlocked, 0 credentials") {
		t.Fatal(out)
	}
	m := exec.Command(bin, "mcp")
	m.Env = env
	min, _ := m.StdinPipe()
	mout, _ := m.StdoutPipe()
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	min.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}` + "\n"))
	n, err := mout.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), `"name":"vault4ai"`) {
		t.Fatal(err, string(buf[:n]))
	}
	min.Close()
	m.Wait()
	run("", "lock")
	if out := run("", "status"); !strings.Contains(out, "Locked") {
		t.Fatal(out)
	}
}
