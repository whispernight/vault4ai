# Vault4AI

An encrypted vault for API credentials that AI agents can use but not read.

If you keep keys in files such as `~/.config/jira/.env`, every program and every AI agent on your machine can read them. Vault4AI moves them into one encrypted file. An agent asks for an API call through MCP, you approve it with a code from your authenticator app, and the vault makes the call and returns the answer. The agent never holds the key.

![The approval page: an agent wants to post a comment on GitHub, with a field for a 2FA code](docs/approve.png)

It is one program with no other dependencies, for Windows, macOS and Linux. It can also run on a server or in Docker for several machines. It is new and nobody has audited it yet, so read [SECURITY.md](SECURITY.md) before you trust it with important keys.

## Start

You need [Go](https://go.dev/dl/) 1.27 or newer to build it:

```sh
go install github.com/whispernight/vault4ai@latest
```

Then:

```sh
vault4ai setup        # choose a passphrase and scan the QR code with an authenticator app
vault4ai import       # move the .env files from ~/.config into the vault
vault4ai mcp-config   # show how to connect Claude and other AI tools
```

For Claude Code, the last step comes down to:

```sh
claude mcp add --transport stdio --scope user vault4ai -- vault4ai mcp
```

`import` offers to delete the original files once the vault holds everything in them. Those keys were on disk unencrypted, so consider replacing them.

## What happens when an agent needs a key

1. The agent calls `http_request` with the name of a credential, a URL and a reason.
2. Vault4AI opens a page that shows the exact request. You enter a code, or deny it.
3. Vault4AI adds the key, sends the request and returns the answer, with the key hidden if it appears there.
4. Until the approval runs out, similar requests go through without asking.

The code goes on that page or in your terminal (`vault4ai approve`), never in the chat.

## Access levels

Each credential has four levels, each with its own approval, time and number of uses:

| Level | By default covers | Standard setting for new credentials |
| --- | --- | --- |
| Read | `GET`, `HEAD`, `OPTIONS` | One code opens it for 24 hours |
| Write | `POST`, `PUT`, `PATCH` | One code opens it for 24 hours |
| Full | `DELETE` and everything else | A code every time, for that exact request |
| Show secret | The agent gets the plain value | Never |

An approval can be *one code, then open for a time*, *a code every time*, *no code* or *never*. There are presets (standard, read only, strict, relaxed), and you can go further for each credential:

- **Hosts.** The key is only sent to the hosts you list, over HTTPS.
- **Path rules.** Change the level for a path or block it, such as `DELETE /repos/**` → block. For Jira, Notion and Slack, import adds rules for searches and calls whose HTTP method is misleading.
- **Commands.** Let an agent run listed commands, such as `gh pr list *`, with the key as an environment variable.
- **Sessions.** Make an approval count only for the agent session that asked.

Everything is on the page that `vault4ai ui` opens, along with open approvals, a log of all activity and a button to lock the vault.

GraphQL sends reads and changes alike as `POST` to one address, so it counts as write. A path rule can't tell the two apart.

## MCP tools

| Tool | What it does |
| --- | --- |
| `list_credentials` | Names, hosts and access levels, without secrets |
| `http_request` | Calls an API with a credential |
| `request_access` | Asks for a level ahead of time |
| `release_access` | Ends approvals early |
| `request_new_credential` | Opens a page where you add a missing key |
| `run_command` | Runs a command you allowed (local vault only) |
| `reveal_secret` | Returns a plain value, where you turned that on |

For your own scripts, `vault4ai run jira -- ./report.sh` sets the values as environment variables. It counts as showing the secret, so turn that level on for the credential first.

## Use it from other machines

This is also the safer setup: an agent with a shell on your PC can't touch the vault's files or process when they are somewhere else.

With Docker, on the server:

```sh
git clone https://github.com/whispernight/vault4ai && cd vault4ai
export VAULT4AI_PUBLIC_URL=https://your-server:8443
docker compose up -d
docker compose logs      # shows the private address of the page; open it to set up the vault
```

Without Docker, run `vault4ai serve --public-url https://your-server:8443`.

Then open **Devices → Connect a device** on the page and run the command it shows on each machine. From then on, `vault4ai` and its MCP server on that machine use the remote vault. Each device has its own token and its own approvals, and you can remove it at any time.

A client that can't start a local program can use `https://your-server:8443/mcp` with the header `Authorization: Bearer <token>`. The token is in `remote.json` on a connected machine. Clients that only support OAuth, such as connectors on claude.ai, don't work yet.

**Encryption.** Without a certificate, the server makes its own. Connected devices accept only that exact certificate, but your browser will show a warning. To avoid it, give a real certificate with `--tls-cert` and `--tls-key`, or put a reverse proxy in front:

```
# Caddyfile
vault.example.com {
    reverse_proxy vault4ai:8443
}
```

and set `VAULT4AI_PUBLIC_URL=https://vault.example.com` and `VAULT4AI_BEHIND_PROXY=true`. That last setting turns off the vault's own HTTPS, so make sure only the proxy can reach the port.

A private network such as WireGuard or Tailscale is better than opening the port to the internet. After a restart, the vault stays locked until you unlock it on the page.

## Files

Everything is in `~/.config/vault4ai`, or `%LocalAppData%\vault4ai` on Windows. Set `VAULT4AI_HOME` to change it. To back up, copy `vault.json`. It is encrypted, and only your passphrase opens it. If you forget the passphrase, nobody can recover the vault.

## Develop

```sh
go test ./...
go build .
```

[MIT licence](LICENSE)
