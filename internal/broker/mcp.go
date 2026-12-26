package broker

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/whispernight/vault4ai/internal/mcpserver"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// direct lets the MCP server call the broker inside this process.
type direct struct {
	b      *Broker
	device string
}

func (d direct) Do(ctx context.Context, path string, in, out any) error {
	ctx = context.WithValue(ctx, deviceKey{}, d.device)
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	var res any
	switch path {
	case "/agent/state":
		res = d.b.agentState(ctx)
	case "/agent/call":
		var c Call
		if err = json.Unmarshal(raw, &c); err == nil {
			c.Session = d.device // this transport has no lasting session of its own
			res, err = d.b.agentCall(ctx, c)
		}
	case "/agent/new":
		var n NewCredential
		if err = json.Unmarshal(raw, &n); err == nil {
			res, err = d.b.agentNew(ctx, n)
		}
	case "/agent/release":
		var c struct{ Credential string }
		if err = json.Unmarshal(raw, &c); err == nil {
			res = d.b.release(ctx, c.Credential)
		}
	}
	if err != nil {
		return err
	}
	if raw, err = json.Marshal(res); err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// mcpHandler serves MCP over HTTP to paired devices, for clients that can't start
// a local program. The caller has already checked the device's token.
func (b *Broker) mcpHandler() http.Handler {
	return mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		id := deviceOf(r.Context())
		if id == "" {
			return nil
		}
		return mcpserver.New(direct{b, id}, Version, false)
	}, &mcp.StreamableHTTPOptions{Stateless: true, DisableLocalhostProtection: true, PropagateRequestCancellation: true, MaxRequestBodyBytes: 12 << 20})
}
