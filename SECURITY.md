# Security

Vault4AI is new and has not had an independent review. This page says what it protects, how, and what it can't do.

Please report a vulnerability privately, through **Security → Report a vulnerability** on GitHub, not in a public issue.

## What protects what

- **The passphrase encrypts the vault.** The key comes from it through Argon2id (128 MiB, 3 passes), and the file uses XChaCha20-Poly1305. A copied `vault.json` is as strong as your passphrase.
- **The 2FA code approves use.** A code can't encrypt anything. It proves to the running vault that you are there. Someone with both the file and the passphrase doesn't need it.
- **Agents never see either.** Both go on the vault's page or in your terminal. Each code works once. After five wrong attempts the vault locks, and the next try needs the passphrase too.

## Prompt injection

A web page or an issue can trick an agent into leaking a key it holds. Here the agent doesn't hold it:

- The vault makes the call, and only to the hosts you listed. It doesn't follow redirects.
- Agents can't set headers that carry a sign-in or change the host or method. The vault refuses paths that a server could read differently than its rules do.
- Keys that a service or command sends back are hidden, also in common encodings.
- The approval page shows the real request, not only the agent's reason, which may be a lie.

**What remains: a tricked agent can misuse access that is open.** If you opened write access to GitHub for 24 hours, it can write there for 24 hours, and send data it read from one service to another that is open. Keep times short, open only the level you need, and use *a code every time* where a mistake would hurt.

Turning on *Show secret*, `vault4ai run`, or a command that runs code from the project folder gives up this protection for that credential.

## An agent with a shell on the same machine

Many agents can run commands as you. On the same machine, under the same user:

| What it could try | What happens |
| --- | --- |
| Read the vault file | It is encrypted |
| Ask the vault directly | Same rules and approvals as through MCP |
| Read the key from the vault's memory | Blocked on Linux. macOS refuses debuggers. **Not blocked on Windows** |
| Use an approval that is open | **Possible**, up to the level you approved. *Sessions* makes it harder, not impossible |
| Send traffic through its own proxy or certificate | Those environment variables are ignored |
| Delete the vault file | **Possible.** Keep a backup |
| Replace the program, fake the page or record your keyboard | **Possible**, as for any program that runs as you. Vault4AI can't prevent this |
| Get at a browser you are signed in with | **Possible** if it controls your browser. Changes need a new sign-in after 10 minutes, and approvals always take a code |

To close these gaps, **run the vault on another machine or in Docker elsewhere**, and enter codes on your phone. A malicious agent then only has the device's token, which lets it ask for things and use what you approved for that device. Docker on the same PC doesn't help if the agent can run `docker`.

An agent's own permission settings help as well. `vault4ai mcp-config` shows rules that keep Claude Code out of the vault's folder.

## Over the network

- `serve` only speaks HTTPS, unless you say that a proxy adds it.
- A device joins with a one-time code that you create after signing in, valid for 10 minutes. The server stores only a hash of its token. Approvals never carry over between devices.
- The page needs the private address that the server prints when it starts, and then your passphrase and a code. Treat that address like a password. Connected devices know it too, and removing a device changes it.
- Remote devices can't run commands on the server.
- The server can read your keys while it is unlocked, so only run it on a machine you trust.

## Other limits

- Hiding keys in answers catches accidents and simple tricks, not a service that deliberately scrambles them.
- The activity log is an ordinary file. It helps you see what happened, but a program running as you could change it.
- Go may leave copies of secrets in the vault's memory until it stops.
