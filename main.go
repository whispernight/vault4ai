// Vault4AI keeps API credentials in an encrypted vault and lets AI agents use
// them, with a person's 2FA approval, without seeing them.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/whispernight/vault4ai/internal/broker"
	"github.com/whispernight/vault4ai/internal/client"
	"github.com/whispernight/vault4ai/internal/mcpserver"
	"github.com/whispernight/vault4ai/internal/vault"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/term"
	"rsc.io/qr"
)

const usage = `Vault4AI: a credential vault that AI agents can use but not read.

  vault4ai setup [--terminal]     create the vault and connect your authenticator app
  vault4ai import [folder]        move .env files into the vault (default: ~/.config)
  vault4ai ui                     open the page to manage everything
  vault4ai mcp-config             show how to connect Claude and other AI tools

  vault4ai status                 what is locked, open or waiting
  vault4ai approve [request]      approve a request in the terminal
  vault4ai revoke [credential]    end open approvals now
  vault4ai lock                   lock the vault now
  vault4ai log                    show recent activity
  vault4ai run <credential> -- <command>
                                   run a command with the secrets as environment variables

  vault4ai serve --public-url https://host:8443
                                   run the vault for other machines
  vault4ai connect <link>         use a vault on another machine
  vault4ai disconnect             go back to the vault on this machine

  vault4ai mcp                    the MCP server; your AI tool starts this
  vault4ai stop                   stop the background process
  vault4ai version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usage)
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	home, err := broker.Home()
	if err == nil {
		err = run(ctx, home, os.Args[1], os.Args[2:])
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		os.Exit(max(ee.ExitCode(), 1))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vault4ai: "+clean(err.Error()))
		os.Exit(1)
	}
}

func run(ctx context.Context, home, cmd string, args []string) error {
	dial := func() (*client.Client, error) {
		c, err := client.Dial(ctx, home, func() error { return startDaemon(home) })
		if err == nil {
			c.Open = broker.OpenBrowser
		}
		return c, err
	}
	switch cmd {
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	case "version", "--version":
		fmt.Println("vault4ai " + broker.Version)
		return nil
	case "daemon":
		if len(args) > 0 && args[0] == "--detach" {
			return spawn(home, "daemon")
		}
		if err := broker.Serve(ctx, home, broker.ServerOptions{}); !errors.Is(err, broker.ErrRunning) {
			return err
		}
		return nil
	case "serve":
		return serve(ctx, home, args)
	case "connect":
		return connect(ctx, home, args)
	case "disconnect":
		if err := client.Disconnect(home); errors.Is(err, os.ErrNotExist) {
			return errors.New("this machine isn't connected to another vault")
		} else if err != nil {
			return err
		}
		fmt.Println("Disconnected. Also remove this device on the vault's Devices tab.")
		return nil
	case "mcp-config":
		return mcpConfig()
	case "mcp":
		c, err := dial()
		if err != nil {
			return err
		}
		return mcpserver.New(c, broker.Version, !c.Remote).Run(ctx, &mcp.StdioTransport{})
	case "health":
		c, err := client.Dial(ctx, home, nil)
		if err != nil {
			return err
		}
		return c.Send(ctx, "GET", "/agent/info", nil, nil)
	}

	known := map[string]func(context.Context, *client.Client, []string) error{
		"setup": setup, "ui": ui, "status": status, "approve": approve, "revoke": revoke,
		"lock": lock, "log": showLog, "import": importEnv, "run": runWith, "stop": stop,
	}
	f, ok := known[cmd]
	if !ok {
		return fmt.Errorf("unknown command %q; run vault4ai help", cmd)
	}
	c, err := dial()
	if err != nil {
		return err
	}
	return f(ctx, c, args)
}

// startDaemon goes through a short-lived helper process, so that the background
// process isn't a child of the AI tool that needed it and doesn't end with it.
func startDaemon(home string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "daemon", "--detach")
	broker.Detach(cmd)
	return cmd.Run()
}

func spawn(home string, args ...string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	log, err := os.OpenFile(filepath.Join(home, "daemon.log"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	cmd := exec.Command(self, args...)
	cmd.Dir = home
	cmd.Stdout, cmd.Stderr = log, log
	broker.Detach(cmd)
	return cmd.Start()
}

func serve(ctx context.Context, home string, args []string) error {
	env := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	var o broker.ServerOptions
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.StringVar(&o.Listen, "listen", env("VAULT4AI_LISTEN", "0.0.0.0:8443"), "address to listen on")
	fs.StringVar(&o.PublicURL, "public-url", env("VAULT4AI_PUBLIC_URL", ""), "address other machines use, starting with https://")
	fs.StringVar(&o.Cert, "tls-cert", env("VAULT4AI_TLS_CERT", ""), "certificate file (default: make a self-signed one)")
	fs.StringVar(&o.Key, "tls-key", env("VAULT4AI_TLS_KEY", ""), "key file")
	fs.BoolVar(&o.BehindProxy, "behind-proxy", env("VAULT4AI_BEHIND_PROXY", "") == "true", "plain HTTP, only for a reverse proxy that adds HTTPS")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return broker.Serve(ctx, home, o)
}

func connect(ctx context.Context, home string, args []string) error {
	if len(args) != 1 {
		return errors.New("use: vault4ai connect '<link from the Devices tab>'")
	}
	name, _ := os.Hostname()
	r, err := client.Pair(ctx, home, args[0], name)
	if err != nil {
		return err
	}
	fmt.Printf("Connected to %s as %q. Vault4AI on this machine now uses that vault.\n", r.URL, name)
	return nil
}

func mcpConfig() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	fmt.Printf(`Claude Code, on this machine:

  claude mcp add --transport stdio --scope user vault4ai -- "%s" mcp

Claude Desktop and other tools with a JSON config:

  {"mcpServers": {"vault4ai": {"command": %q, "args": ["mcp"]}}}

To keep Claude Code away from old .env files and the vault's folder, add this to ~/.claude/settings.json:

  {"permissions": {"deny": ["Read(~/.config/**/.env)", "Read(~/.config/vault4ai/**)"]}}
`, self, self)
	return nil
}

// --- terminal helpers ---

// clean drops control characters, so text from an agent can't rewrite the screen.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}

var stdin = bufio.NewReader(os.Stdin)

func ask(prompt string, hidden bool) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	if hidden && term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	s, err := stdin.ReadString('\n')
	if err != nil && s == "" {
		return "", errors.New("no answer given")
	}
	return strings.TrimRight(s, "\r\n"), nil
}

type state struct {
	Initialized bool
	Locked      bool
	Remote      bool
	Credentials []struct{ Name string }
	Requests    []request
	Grants      []struct {
		Credential, Level, Client, Device string
		Expires                           time.Time
		OneRequest                        bool `json:"one_request"`
	}
}

type request struct {
	ID, Status, Level, Approval, Error, Device string
	TTL                                        int `json:"ttl_minutes"`
	Call                                       broker.Call
}

func getState(ctx context.Context, c *client.Client) (state, error) {
	var s state
	err := c.Send(ctx, "GET", "/api/state", nil, &s)
	return s, err
}

// login signs in to change things.
func login(ctx context.Context, c *client.Client) error {
	pass, err := ask("Passphrase: ", true)
	if err != nil {
		return err
	}
	code, err := ask("Code from your authenticator app: ", false)
	if err != nil {
		return err
	}
	var out struct{ Admin string }
	if err := c.Send(ctx, "POST", "/api/login", map[string]string{"passphrase": pass, "code": code}, &out); err != nil {
		return err
	}
	c.Admin = out.Admin
	return nil
}

// --- commands ---

func setup(ctx context.Context, c *client.Client, args []string) error {
	s, err := getState(ctx, c)
	if err != nil {
		return err
	}
	if s.Initialized {
		return errors.New("the vault is already set up; run vault4ai ui to manage it")
	}
	if len(args) == 0 || args[0] != "--terminal" {
		fmt.Println("Finish the setup in your browser. If it doesn't open, go to:\n" + c.PageURL())
		broker.OpenBrowser(c.PageURL())
		return nil
	}
	p1, err := ask(fmt.Sprintf("Choose a passphrase, at least %d characters: ", vault.MinPassphrase), true)
	if err != nil {
		return err
	}
	p2, err := ask("Type it again: ", true)
	if err != nil {
		return err
	}
	if p1 != p2 {
		return errors.New("the two passphrases differ")
	}
	var e struct{ URI, Secret string }
	if err := c.Send(ctx, "POST", "/api/setup/start", map[string]string{"passphrase": p1}, &e); err != nil {
		return err
	}
	if err := printQR(e.URI); err != nil {
		return err
	}
	fmt.Println("Scan this with your authenticator app, or type in this key: " + e.Secret)
	for {
		code, err := ask("Code from the app: ", false)
		if err != nil {
			return err
		}
		var out struct {
			Codes []string `json:"recovery_codes"`
		}
		err = c.Send(ctx, "POST", "/api/setup/finish", map[string]string{"code": code}, &out)
		var ae *client.Error
		if errors.As(err, &ae) && ae.Status == 403 {
			fmt.Println(err)
			continue
		} else if err != nil {
			return err
		}
		fmt.Println("\nThe vault is ready. Keep these recovery codes somewhere safe. Each one replaces a 2FA code once, if you lose your phone:")
		for _, x := range out.Codes {
			fmt.Println("  " + x)
		}
		fmt.Println("\nNext: vault4ai import, then vault4ai mcp-config")
		return nil
	}
}

func printQR(text string) error {
	code, err := qr.Encode(text, qr.L)
	if err != nil {
		return err
	}
	const quiet = 2
	var b strings.Builder
	for y := -quiet; y < code.Size+quiet; y += 2 {
		b.WriteString("\x1b[30;107m") // black on white, whatever the terminal's theme
		for x := -quiet; x < code.Size+quiet; x++ {
			switch top, low := code.Black(x, y), code.Black(x, y+1); {
			case top && low:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case low:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	fmt.Print(b.String())
	return nil
}

func ui(_ context.Context, c *client.Client, _ []string) error {
	fmt.Println(c.PageURL())
	broker.OpenBrowser(c.PageURL())
	return nil
}

func status(ctx context.Context, c *client.Client, _ []string) error {
	s, err := getState(ctx, c)
	if err != nil {
		return err
	}
	if c.Remote {
		fmt.Println("Vault: " + c.UIURL)
	}
	switch {
	case !s.Initialized:
		fmt.Println("Not set up yet. Run: vault4ai setup")
	case s.Locked:
		fmt.Println("Locked.")
	default:
		fmt.Printf("Unlocked, %d credentials.\n", len(s.Credentials))
	}
	for _, g := range s.Grants {
		how := ""
		if g.OneRequest {
			how = ", one request only"
		}
		fmt.Printf("Open: %s, %s, until %s%s (%s)\n", g.Credential, g.Level, g.Expires.Local().Format("Mon 15:04"), how, clean(g.Client+" "+g.Device))
	}
	for _, r := range s.Requests {
		fmt.Printf("Waiting: %s  %s\n", r.ID[:8], describe(r))
	}
	return nil
}

func describe(r request) string {
	c := r.Call
	what := ""
	switch c.Kind {
	case "http":
		what = c.Method + " " + c.URL
	case "run":
		what = "run " + strings.Join(c.Argv, " ") + " in " + c.Cwd
	case "reveal":
		what = "show the secret " + c.Field
		if c.Field == "" {
			what = "show all its secrets"
		}
	case "access":
		what = "open " + c.Level + " access"
	}
	return clean(c.Credential + ": " + what)
}

func approve(ctx context.Context, c *client.Client, args []string) error {
	s, err := getState(ctx, c)
	if err != nil {
		return err
	}
	if len(s.Requests) == 0 {
		return errors.New("nothing is waiting for approval")
	}
	pick := s.Requests[0]
	if len(args) == 0 && len(s.Requests) > 1 {
		for _, r := range s.Requests {
			fmt.Printf("%s  %s\n", r.ID[:8], describe(r))
		}
		return errors.New("more than one request is waiting; name the one to approve")
	}
	if len(args) > 0 {
		found := false
		for _, r := range s.Requests {
			if len(args[0]) >= 8 && strings.HasPrefix(r.ID, args[0]) {
				pick, found = r, true
			}
		}
		if !found {
			return errors.New("that request is no longer waiting")
		}
	}
	in := map[string]any{"ids": []string{pick.ID}}
	if s.Locked {
		pass, err := ask("The vault is locked. Passphrase: ", true)
		if err != nil {
			return err
		}
		code, err := ask("Code from your authenticator app: ", false)
		if err != nil {
			return err
		}
		var out struct{ Ticket string }
		if err := c.Send(ctx, "POST", "/api/login", map[string]string{"passphrase": pass, "code": code}, &out); err != nil {
			return err
		}
		in["ticket"] = out.Ticket
		if err := c.Send(ctx, "GET", "/api/requests/"+pick.ID, nil, &pick); err != nil { // now with its level
			return err
		}
	}
	if pick.Error != "" {
		return errors.New(pick.Error)
	}
	if pick.Status != "pending" {
		fmt.Println("Unlocked. This request needs no further approval.")
		return nil
	}
	fmt.Printf("\n  %s\n  From: %s\n  It says: %s\n", describe(pick), clean(pick.Call.Client+" "+pick.Device), clean(pick.Call.Reason))
	if pick.Call.Body != "" {
		fmt.Printf("  Sends: %s\n", clean(pick.Call.Body))
	}
	if pick.Approval == vault.Each {
		fmt.Printf("  Allows: this one %s request\n\n", pick.Level)
	} else {
		fmt.Printf("  Allows: %s access for %s\n\n", pick.Level, time.Duration(pick.TTL)*time.Minute)
	}
	if in["ticket"] != nil {
		yes, err := ask("Approve? (y/N) ", false)
		if err != nil {
			return err
		}
		if !strings.EqualFold(yes, "y") {
			return c.Send(ctx, "POST", "/api/deny", in, nil)
		}
	} else {
		code, err := ask("Code to approve, or empty to deny: ", false)
		if err != nil {
			return err
		}
		if code == "" {
			return c.Send(ctx, "POST", "/api/deny", in, nil)
		}
		in["code"] = code
	}
	if err := c.Send(ctx, "POST", "/api/approve", in, nil); err != nil {
		return err
	}
	fmt.Println("Approved.")
	return nil
}

func revoke(ctx context.Context, c *client.Client, args []string) error {
	in := map[string]string{}
	if len(args) > 0 {
		in["credential"] = args[0]
	}
	var out struct{ Revoked int }
	if err := c.Send(ctx, "POST", "/api/revoke", in, &out); err != nil {
		return err
	}
	fmt.Printf("Ended %d approvals.\n", out.Revoked)
	return nil
}

func lock(ctx context.Context, c *client.Client, _ []string) error {
	return c.Send(ctx, "POST", "/api/lock", map[string]string{}, nil)
}

func stop(ctx context.Context, c *client.Client, _ []string) error {
	if c.Remote {
		return errors.New("stop the vault on the machine where it runs")
	}
	return c.Send(ctx, "POST", "/agent/stop", map[string]string{}, nil)
}

func showLog(ctx context.Context, c *client.Client, _ []string) error {
	var es []struct {
		Time                                                                time.Time
		Action, Credential, Level, Target, Decision, Detail, Client, Device string
	}
	if err := c.Send(ctx, "GET", "/api/audit", nil, &es); err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, e := range es {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", e.Time.Local().Format("2006-01-02 15:04:05"),
			clean(e.Action), clean(e.Credential), e.Level, e.Decision, clean(e.Target), clean(e.Detail))
	}
	return w.Flush()
}

func importEnv(ctx context.Context, c *client.Client, args []string) error {
	h, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	root := filepath.Join(h, ".config")
	if len(args) > 0 {
		if root, err = filepath.Abs(args[0]); err != nil {
			return err
		}
	}
	found, err := vault.Scan(root)
	if err != nil {
		return err
	}
	if len(found) == 0 {
		return fmt.Errorf("no .env files found in the folders under %s", root)
	}
	type item struct {
		Path string `json:"path"`
		Name string `json:"name"`
		Text string `json:"text"`
	}
	var items []item
	for _, f := range found {
		raw, err := os.ReadFile(f.Path)
		if err != nil {
			return err
		}
		items = append(items, item{f.Path, f.Name, string(raw)})
		fmt.Printf("  %s  (%s)\n", f.Path, strings.Join(f.Fields, ", "))
	}
	yes, err := ask(fmt.Sprintf("Import these %d files? (y/N) ", len(items)), false)
	if err != nil || !strings.EqualFold(yes, "y") {
		return err
	}
	if err := login(ctx, c); err != nil {
		return err
	}
	var out struct{ Imported, Skipped []string }
	if err := c.Send(ctx, "POST", "/api/admin/import", map[string]any{"items": items}, &out); err != nil {
		return err
	}
	fmt.Printf("Imported %d.\n", len(out.Imported))
	for _, s := range out.Skipped {
		fmt.Println("Skipped " + s)
	}
	yes, err = ask("Delete the original files that are now in the vault? (y/N) ", false)
	if err != nil || !strings.EqualFold(yes, "y") {
		fmt.Println("The original files are still there, and any program can read them.")
		return err
	}
	for _, it := range items {
		var chk struct{ Stored bool }
		now, err := os.ReadFile(it.Path)
		if err != nil {
			return err
		}
		if err := c.Send(ctx, "POST", "/api/admin/import/check", map[string]string{"name": it.Name, "text": string(now)}, &chk); err != nil {
			return err
		}
		if !chk.Stored {
			fmt.Println("Kept " + it.Path + ", because the vault doesn't hold all of it")
		} else if err := os.Remove(it.Path); err != nil {
			return err
		} else {
			fmt.Println("Deleted " + it.Path)
		}
	}
	fmt.Println("These secrets were on disk unencrypted, so consider replacing them with new ones.\nCheck each credential's hosts and access with: vault4ai ui")
	return nil
}

func runWith(ctx context.Context, c *client.Client, args []string) error {
	if len(args) < 3 || args[1] != "--" {
		return errors.New("use: vault4ai run <credential> -- <command>")
	}
	argv := args[2:]
	in := func() map[string]any {
		return map[string]any{"kind": "reveal", "credential": args[0], "client": "vault4ai run", "session": "cli",
			"reason": "To run: " + strings.Join(argv, " ")}
	}
	var values map[string]string
	shown := false
	for {
		err := c.Do(ctx, "/agent/call", in(), &values)
		var e *client.Error
		if errors.As(err, &e) && e.Pending != "" && ctx.Err() == nil {
			if !shown {
				fmt.Fprintf(os.Stderr, "Waiting for approval. Open %s or run: vault4ai approve %s\n", e.Pending, e.ID[:8])
				shown = true
			}
			time.Sleep(2 * time.Second)
			continue
		}
		if err != nil {
			return err
		}
		break
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = os.Environ()
	for k, v := range values {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	return cmd.Run()
}
