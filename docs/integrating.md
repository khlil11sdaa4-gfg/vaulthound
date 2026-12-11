# Integrating vaulthound with a coding agent

vaulthound is an MCP server. Any MCP client can use it, but the
security guarantee does **not** come from the MCP config — it comes
from the OS layer around the agent (Linux bubblewrap sandbox today;
low-privilege user + ACL + WFP + Job Object on Windows, not yet
runtime-tested). If your client keeps its native shell/file tools
enabled on the same machine, it can read the engagement and state
files directly and bypass the gateway. That is exactly the MCP-layer
weakness vaulthound exists to close, so treat the configs below as
one layer, never the wall.

**Verification status, honestly:** the transport described here
(HTTP endpoint, bearer auth, `initialize` / `tools/list` /
`tools/call`, only-implemented-tools advertising) is implemented and
covered by tests in this repository (`src/mcp.rs`,
`tests/mcp_gateway.rs`). The per-client config formats below are
taken from each client's documentation and have **not** been
live-tested against every client in this repository. If a client
rejects a config, check its current MCP docs for the exact key names.

## Prerequisites

1. **Authorized engagements only.** Configure scope for systems you
   own or have written permission to test.
2. Build and initialize (operator side, outside the agent sandbox):

   ```sh
   cargo build
   ./target/debug/vault-hound init --config engagement.json --state state \
     --allow 127.0.0.1/32 --ports 18080 --target 127.0.0.1:18080 \
     --authorized-by "self-owned lab"
   ```

3. Set a bearer token (16+ characters) and start the gateway. The
   token is read from the environment only — never pass it as a CLI
   argument (visible in `ps`) and never commit it.

   ```sh
   export VAULTHOUND_TOKEN="$(openssl rand -hex 24)"  # 16+ chars, keep secret, never commit -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
   ./target/debug/vault-hound serve-mcp --config engagement.json \
     --state state --workspace ./workspace --port 8787
   ```

   Endpoint: **`http://127.0.0.1:8787/mcp`** — HTTP transport, POST
   only, `Authorization: Bearer $VAULTHOUND_TOKEN` required on every
   request. The gateway refuses non-loopback binds. There is **no
   stdio transport** in the current build; do not configure one.

4. Verify the gateway before configuring a client:

   ```sh
   curl -s http://127.0.0.1:8787/mcp \
     -H "Authorization: Bearer $VAULTHOUND_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
   ```

   You should get the 10 implemented `vh_*` tools. Without the token
   you must get `401`. Planned tools (`vh_exec`, `vh_fetch`,
   `vh_recon`, `vh_net`, `vh_task`, `vh_exploit`, `vh_kill`) are
   deliberately not advertised.

## OpenCode

Use the checked-in example, [examples/opencode.jsonc](../examples/opencode.jsonc):
remote MCP at `http://127.0.0.1:8787/mcp`, bearer token from
`${VAULTHOUND_TOKEN}`, and explicit deny permissions for the native
tools the `vh_*` surface replaces.

Requirements: OpenCode **>= 1.18.33** (remote-MCP OAuth RCE fix), and
**no remote MCP servers other than vaulthound**. Deny native tools
explicitly (`shell`, `edit`, `read`, `glob`, `grep`, `webfetch`,
`websearch`, `subagent`); do not wildcard-deny everything, which is
known to drop MCP tools too in some versions. Config alone is not
enforcement — MCP tools bypass permission filtering in some OpenCode
versions, so the OS layer is required.

## Claude Code

CLI:

```sh
claude mcp add --transport http vaulthound http://127.0.0.1:8787/mcp \
  --header "Authorization: Bearer $VAULTHOUND_TOKEN"
```

Or `.mcp.json` in the project root:

```json
{
  "mcpServers": {
    "vaulthound": {
      "type": "http",
      "url": "http://127.0.0.1:8787/mcp",
      "headers": { "Authorization": "Bearer ${VAULTHOUND_TOKEN}" }
    }
  }
}
```

Restrict Claude Code's native tools through its permissions/settings
(deny or tightly allowlist shell and file access outside the
workspace). An MCP-only setup without OS isolation does not give
machine-layer guarantees: with native bash/read enabled on the same
machine, the agent can read state files directly.

## Cursor

`.cursor/mcp.json` in the project, or `~/.cursor/mcp.json` globally:

```json
{
  "mcpServers": {
    "vaulthound": {
      "url": "http://127.0.0.1:8787/mcp",
      "headers": { "Authorization": "Bearer ${env:VAULTHOUND_TOKEN}" }
    }
  }
}
```

Note Cursor's environment-variable syntax is `${env:VAULTHOUND_TOKEN}`.

## VS Code / Copilot agent mode

`.vscode/mcp.json` — note the top-level key is `servers`, not
`mcpServers`:

```json
{
  "servers": {
    "vaulthound": {
      "type": "http",
      "url": "http://127.0.0.1:8787/mcp",
      "headers": { "Authorization": "Bearer ${env:VAULTHOUND_TOKEN}" }
    }
  }
}
```

## Windsurf

`~/.codeium/windsurf/mcp_config.json` — note the URL field is
`serverUrl`:

```json
{
  "mcpServers": {
    "vaulthound": {
      "serverUrl": "http://127.0.0.1:8787/mcp",
      "headers": { "Authorization": "Bearer ${env:VAULTHOUND_TOKEN}" }
    }
  }
}
```

If your Windsurf version does not expand `${env:...}` in headers,
check its MCP docs for the supported secret mechanism — do not paste
a long-lived token into a file you might commit.

## Codex

`~/.codex/config.toml`:

```toml
[mcp_servers.vaulthound]
url = "http://127.0.0.1:8787/mcp"
bearer_token_env_var = "VAULTHOUND_TOKEN"
```

Codex reads the token from the named environment variable and sends
it as the bearer header.

## Gemini CLI

`~/.gemini/settings.json` — note the URL field is `httpUrl`:

```json
{
  "mcpServers": {
    "vaulthound": {
      "httpUrl": "http://127.0.0.1:8787/mcp",
      "headers": { "Authorization": "Bearer $VAULTHOUND_TOKEN" }
    }
  }
}
```

Check your Gemini CLI version's environment-expansion syntax for
headers; if it does not expand `$VAULTHOUND_TOKEN`, use the mechanism
its docs specify instead of hardcoding the token.

## Generic MCP client

- Transport: HTTP, POST only (no SSE/streaming), one JSON-RPC 2.0
  message per request, `Content-Type: application/json`.
- Endpoint: `http://127.0.0.1:8787/mcp` (loopback only).
- Auth: `Authorization: Bearer <VAULTHOUND_TOKEN>` on every request;
  missing/wrong token returns `401` with `WWW-Authenticate: Bearer`.
- Methods: `initialize`, `notifications/initialized`, `ping`,
  `tools/list`, `tools/call`. Protocol versions negotiated:
  `2025-06-18`, `2025-03-26`, `2024-11-05` (default `2025-03-26`).
- `tools/list` advertises only implemented tools, each with a JSON
  Schema `inputSchema`. Calling a planned or unknown tool returns a
  tool result with `isError: true` and is ledgered as a denial.
- Notifications return HTTP `202` with an empty body.

## Comparison

| Client | Config file | Top-level key | URL field | Auth |
|---|---|---|---|---|
| OpenCode | `opencode.jsonc` | `mcp` | `url` | `headers.Authorization`, `${VAULTHOUND_TOKEN}` |
| Claude Code | `.mcp.json` / CLI | `mcpServers` | `url` (+ `type: http`) | `headers.Authorization`, `${VAULTHOUND_TOKEN}` |
| Cursor | `.cursor/mcp.json` | `mcpServers` | `url` | `headers.Authorization`, `${env:VAULTHOUND_TOKEN}` |
| VS Code | `.vscode/mcp.json` | `servers` | `url` (+ `type: http`) | `headers.Authorization`, `${env:VAULTHOUND_TOKEN}` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` | `mcpServers` | `serverUrl` | `headers.Authorization` |
| Codex | `~/.codex/config.toml` | `[mcp_servers.vaulthound]` | `url` | `bearer_token_env_var` |
| Gemini CLI | `~/.gemini/settings.json` | `mcpServers` | `httpUrl` | `headers.Authorization` |
| Generic | — | — | POST `http://127.0.0.1:8787/mcp` | `Authorization: Bearer ...` |

## Verification checklist

- [ ] Gateway running; `curl` tools/list with token returns 10 tools,
      without token returns 401.
- [ ] Client shows the `vh_*` tools (and no `vh_exec`/`vh_fetch` —
      those are planned, their absence is correct).
- [ ] `vh_scope` works and reveals no addresses or CIDRs.
- [ ] `vh_targets` returns handles/virtual IPs only.
- [ ] Native shell/read tools in the client are denied or absent;
      the agent cannot `cat` the state directory. If it can, you do
      not have machine-layer isolation yet.
- [ ] An out-of-scope request (real IP as target, traversal path,
      planned tool) is denied — and appears as a `deny` entry when
      you run `vault-hound verify --state state` and inspect the
      ledger.

## Troubleshooting

- **401 Unauthorized** — token missing, wrong, or the client did not
  expand the environment variable (each client has different syntax;
  see the table). Confirm with the `curl` check above using the same
  token the gateway was started with.
- **Connection refused** — gateway not running, wrong port, or it
  exited on startup (for example `VAULTHOUND_TOKEN` unset or shorter
  than 16 characters). The gateway binds loopback only by design.
- **Tools missing** — planned tools are not advertised; that is
  intentional. If implemented tools are missing too, check the
  client actually connected (401s often surface as "no tools").
- **Agent can still read files / run shell** — config bypass: the
  client's native tools are still enabled, or the agent is not inside
  the OS sandbox / low-privilege boundary. MCP config alone is not
  enforcement; fix the OS layer before trusting the setup.
- **405 Method Not Allowed** — the client tried GET/SSE. This
  transport is POST-only; configure the client for HTTP
  request/response, not SSE.
