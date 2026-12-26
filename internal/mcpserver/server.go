// Package mcpserver offers the vault to AI agents over the Model Context Protocol.
package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Backend carries calls to the vault, in this process or another.
type Backend interface {
	Do(ctx context.Context, path string, in, out any) error
}

const instructions = `Vault4AI holds the user's API credentials. You can use them without seeing them.
- Call list_credentials first to see names, allowed hosts and access levels.
- Use http_request to call an API. Leave out sign-in headers; Vault4AI adds them.
- If a call answers that it is waiting for the user, show them the link, then make the same call again. The code goes on that page only. Never ask for a 2FA code, passphrase or secret in the chat, and never fill in that page yourself.
- If the user denies a request, stop and ask how to go on. Don't look for the secret elsewhere.
- Always give an honest, specific reason. The user reads it before approving.
- If a credential is missing, call request_new_credential. Don't ask the user to paste a key into the chat.`

type args = map[string]any

func ptr[T any](v T) *T { return &v }

// New returns an MCP server. withRun adds run_command, which only works where the vault is.
func New(b Backend, version string, withRun bool) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "vault4ai", Title: "Vault4AI", Version: version}, &mcp.ServerOptions{Instructions: instructions})
	id := make([]byte, 16)
	rand.Read(id)
	session := hex.EncodeToString(id)

	do := func(ctx context.Context, req *mcp.CallToolRequest, path string, in args) (*mcp.CallToolResult, any, error) {
		in["client"], in["session"] = "unknown", session
		if req.Session != nil {
			if p := req.Session.InitializeParams(); p != nil && p.ClientInfo != nil && p.ClientInfo.Name != "" {
				in["client"] = p.ClientInfo.Name
			}
		}
		var out json.RawMessage
		if err := b.Do(ctx, path, in, &out); err != nil {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}}}, nil, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(out)}}}, nil, nil
	}

	mcp.AddTool(s, &mcp.Tool{Name: "list_credentials",
		Description: "List the credentials in the vault: names, allowed hosts, access levels, special rules, and which approvals are open now. Secret values are never included.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptr(false)},
	}, func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
		return do(ctx, req, "/agent/state", args{})
	})

	type httpArgs struct {
		Credential string            `json:"credential" jsonschema:"name of the credential"`
		Method     string            `json:"method" jsonschema:"HTTP method, such as GET or POST"`
		URL        string            `json:"url" jsonschema:"full URL, or a path starting with / on the credential's first host"`
		Headers    map[string]string `json:"headers,omitempty" jsonschema:"extra headers; leave out sign-in headers"`
		Body       string            `json:"body,omitempty" jsonschema:"request body as text"`
		Timeout    int               `json:"timeout_seconds,omitempty" jsonschema:"default 60, at most 600"`
		Reason     string            `json:"reason" jsonschema:"why you need this, shown to the user"`
	}
	mcp.AddTool(s, &mcp.Tool{Name: "http_request",
		Description: "Call an API with a credential from the vault. Vault4AI adds the sign-in, checks the host and access level, and returns the answer. By default GET needs read access, POST, PUT and PATCH need write, and DELETE needs full. Redirects are returned, not followed.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true), OpenWorldHint: ptr(true)},
	}, func(ctx context.Context, req *mcp.CallToolRequest, a httpArgs) (*mcp.CallToolResult, any, error) {
		return do(ctx, req, "/agent/call", args{"kind": "http", "credential": a.Credential, "method": a.Method, "url": a.URL,
			"headers": a.Headers, "body": a.Body, "timeout_seconds": a.Timeout, "reason": a.Reason})
	})

	type accessArgs struct {
		Credential string `json:"credential" jsonschema:"name of the credential"`
		Level      string `json:"level" jsonschema:"read, write or full; ask for the least you need"`
		Reason     string `json:"reason" jsonschema:"why you need this, shown to the user"`
	}
	mcp.AddTool(s, &mcp.Tool{Name: "request_access",
		Description: "Ask the user to open a credential at a level before you start, so later calls don't stop to wait. Optional: http_request asks by itself when needed.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(false), OpenWorldHint: ptr(false)},
	}, func(ctx context.Context, req *mcp.CallToolRequest, a accessArgs) (*mcp.CallToolResult, any, error) {
		return do(ctx, req, "/agent/call", args{"kind": "access", "credential": a.Credential, "level": a.Level, "reason": a.Reason})
	})

	type releaseArgs struct {
		Credential string `json:"credential,omitempty" jsonschema:"name of the credential; leave out for all"`
	}
	mcp.AddTool(s, &mcp.Tool{Name: "release_access",
		Description: "End open approvals early, when you are done with a credential.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(false), IdempotentHint: true, OpenWorldHint: ptr(false)},
	}, func(ctx context.Context, req *mcp.CallToolRequest, a releaseArgs) (*mcp.CallToolResult, any, error) {
		return do(ctx, req, "/agent/release", args{"credential": a.Credential})
	})

	type revealArgs struct {
		Credential string `json:"credential" jsonschema:"name of the credential"`
		Field      string `json:"field" jsonschema:"name of the field"`
		Reason     string `json:"reason" jsonschema:"why http_request is not enough, shown to the user"`
	}
	mcp.AddTool(s, &mcp.Tool{Name: "reveal_secret",
		Description: "Get a secret as plain text. Off for most credentials. Only use it when http_request can't do the job, and never write the value into files, commands or messages unless the user asked for that.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(false), OpenWorldHint: ptr(false)},
	}, func(ctx context.Context, req *mcp.CallToolRequest, a revealArgs) (*mcp.CallToolResult, any, error) {
		if a.Field == "" {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "Name the field you need."}}}, nil, nil
		}
		return do(ctx, req, "/agent/call", args{"kind": "reveal", "credential": a.Credential, "field": a.Field, "reason": a.Reason})
	})

	type newArgs struct {
		Name   string `json:"name" jsonschema:"short name, such as jira"`
		Hosts  string `json:"hosts,omitempty" jsonschema:"API hosts, separated by commas, such as api.github.com"`
		Fields string `json:"fields,omitempty" jsonschema:"names of the values needed, separated by commas, such as GITHUB_TOKEN"`
		Reason string `json:"reason" jsonschema:"why it is needed, shown to the user"`
	}
	mcp.AddTool(s, &mcp.Tool{Name: "request_new_credential",
		Description: "Ask the user to add a credential that the vault doesn't have. Returns a link to a page where they enter the secret themselves. Never pass a secret to this tool.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(false), OpenWorldHint: ptr(false)},
	}, func(ctx context.Context, req *mcp.CallToolRequest, a newArgs) (*mcp.CallToolResult, any, error) {
		return do(ctx, req, "/agent/new", args{"name": a.Name, "hosts": a.Hosts, "fields": a.Fields, "reason": a.Reason})
	})

	if withRun {
		type runArgs struct {
			Credential string   `json:"credential" jsonschema:"name of the credential"`
			Argv       []string `json:"argv" jsonschema:"program and arguments as a list; no shell is used"`
			Cwd        string   `json:"cwd" jsonschema:"full path of the working folder"`
			Timeout    int      `json:"timeout_seconds,omitempty" jsonschema:"default 120, at most 600"`
			Reason     string   `json:"reason" jsonschema:"why you need this, shown to the user"`
		}
		mcp.AddTool(s, &mcp.Tool{Name: "run_command",
			Description: "Run a command that the user has put on a credential's allowed list, with its fields as environment variables. Secrets are hidden in the output.",
			Annotations: &mcp.ToolAnnotations{DestructiveHint: ptr(true), OpenWorldHint: ptr(true)},
		}, func(ctx context.Context, req *mcp.CallToolRequest, a runArgs) (*mcp.CallToolResult, any, error) {
			return do(ctx, req, "/agent/call", args{"kind": "run", "credential": a.Credential, "argv": a.Argv, "cwd": a.Cwd, "timeout_seconds": a.Timeout, "reason": a.Reason})
		})
	}
	return s
}
