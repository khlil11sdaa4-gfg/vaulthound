# vaulthound

[![CI](https://github.com/khlil11sdaa4-gfg/vaulthound/actions/workflows/ci.yml/badge.svg)](https://github.com/khlil11sdaa4-gfg/vaulthound/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**An OS-isolated gateway between a coding agent and its target — enforcement at the machine layer, not the MCP layer. Built for authorized red-team engagements.**

> **Authorized use only.** Do not use vaulthound against any system you
> do not own or have written permission to test. The scope guard blocks
> targets outside the configured engagement and the ledger records
> every step — but legal responsibility is yours. vaulthound is not a
> way to hide the nature of the work from a model or to bypass any
> provider's policies.

## The problem with MCP-only isolation

MCP isolation proxies give the agent handles instead of real addresses
and scrub target output. That is good — until the agent also has
`bash` / `read` on the same machine, which every coding agent does.
Then it can simply read `engagement.json`, `state/vault.json`, and
`state/ledger.jsonl` off the disk, learn every real endpoint, and
connect to the target directly, bypassing scope, budgets, and the
ledger entirely. The best of those projects admit this in their own
README: *"Isolation is at the MCP layer, not the machine layer."*

## How vaulthound fixes it

The agent runs inside an OS sandbox with its bash fully enabled — and
physically cannot do any of that. On Linux today that is a bubblewrap
sandbox; on Windows the design is a low-privilege runner user + ACL
deny on state + WFP egress enforcement + Job Object (code skeleton,
not yet runtime-tested — see Status).

```
+------------------------------+        +-------------------------------+
|  Agent sandbox               |        |  Gateway (operator side)      |
|  user/pid/net/ipc/uts ns     |  Unix  |  engagement config - vault    |
|  read-only /usr, /lib        | socket |  scope rule engine - budgets  |
|  writable: /workspace only   |<------>|  evidence - quarantine        |
|  no /home, no /etc, no       |  or    |  signed ledger - kill switch  |
|  state, no network at all    |  MCP   |            |                  |
|  sees: handles, 172.31.x.x   |  HTTP  |            v  real endpoint   |
+------------------------------+        |          target               |
   bash cannot read state,              +-------------------------------+
   cannot connect anywhere
```

- **State is not mounted.** Config, vault, ledger, evidence and
  quarantine directories do not exist in the sandbox mount namespace.
  `cat`, `find`, `env`, `ps`, `/proc` reveal nothing real.
- **No network access from the sandbox.** Direct connections to the
  target, the internet, and DNS all fail in the kernel. The gateway
  socket (or the MCP HTTP endpoint) is the only channel out.
- **Deterministic scope engine.** CIDR + port + time window +
  hard-deny ranges + deny list, fixed check order, no LLM: same
  input, same decision. Denials are ledgered too.
- **Trust quarantine.** Target output containing instruction-like
  content ("ignore previous instructions", role tokens, envelope
  escapes, Arabic injection phrases, bidi/zero-width tricks) is
  withheld from the agent, saved for the operator, and replaced with
  a quarantine notice that never contains the injected text. Clean
  output is virtualized (real addresses become handles) and wrapped
  in `<untrusted>`.
- **Signed ledger.** Hash chain **plus an Ed25519 signature per
  entry**. `verify` needs only `ledger.jsonl` + `ledger.pub`, so it
  runs on another machine; editing, deleting, or reordering an entry
  fails verification.
- **Budgets + kill switch.** Total and per-minute caps; a `KILL` file
  in the state directory stops target access (and file mutation)
  immediately.
- **Mediated file tools.** `vh_read`/`vh_write`/`vh_edit`/`vh_list`/
  `vh_glob`/`vh_grep` are confined to the workspace by a path policy
  (traversal, symlink escape, NTFS ADS, reserved names, state/config/
  secrets denial), with size caps and secrets masking on output.

## Status

| Area | State |
|---|---|
| Linux bubblewrap isolation + gateway | Implemented, adversarially tested |
| Deterministic scope engine, quarantine, signed ledger | Implemented, tested |
| MCP wire protocol (JSON-RPC: initialize, tools/list, tools/call) | Implemented, tested |
| MCP HTTP transport, 127.0.0.1, bearer-token auth | Implemented, tested |
| Mediated file tools (6 of 17 `vh_*`) | Implemented, tested |
| Remaining tools: `vh_recon`, `vh_net`, `vh_fetch`, `vh_exec`, `vh_task`, `vh_exploit`, `vh_kill` | Planned — not advertised, calls are denied |
| Windows machine layer (WFP / Job / ACL / AppContainer) | Code skeleton + spec, compile-checked only, **not runtime-tested** |
| Exploit sandbox, TPM sealing | Planned (v1.5) |

Performance figures from early plans are unmeasured and not claimed.
Quarantine pattern matching is containment, not a mathematical
guarantee against every injection. See
[docs/threat-model.md](docs/threat-model.md).

## Quick start (Linux, bubblewrap required)

The binary is named `vault-hound` (the project is vaulthound).
A practical end-to-end trial of everything below is recorded in
[docs/practical-trial.md](docs/practical-trial.md).

```sh
cargo build
mkdir -p workspace
# operator: create engagement + state (keep state outside the sandbox)
# init refuses to overwrite an existing config; pass --force to replace
./target/debug/vault-hound init --config engagement.json --state state \
  --allow 127.0.0.1/32 --ports 18080 --target 127.0.0.1:18080 \
  --authorized-by "self-owned lab"
# operator: a demo target you own, and the gateway
./target/debug/vault-hound demo-target --port 18080 &
./target/debug/vault-hound serve --config engagement.json --state state \
  --socket /tmp/vh/gw.sock --workspace ./workspace &
# agent: full bash, inside the sandbox
./target/debug/vault-hound sandbox --socket /tmp/vh/gw.sock \
  --workspace ./workspace -- /bin/bash
# inside the sandbox:
#   /vault-hound agent-call list_targets
#   /vault-hound agent-call http_request '{"target":"t-xxxxxxxx","path":"/"}'
# operator: audit
./target/debug/vault-hound verify --state state
```

Or run the whole demo: `./scripts/demo.sh ./target/debug/vault-hound`
A captured run is in [docs/demo-transcript.md](docs/demo-transcript.md).

## Adding vaulthound to your coding agent

vaulthound speaks MCP over HTTP at `http://127.0.0.1:8787/mcp` with
bearer-token auth. Start the gateway first:

```sh
export VAULTHOUND_TOKEN="$(openssl rand -hex 24)"  # 16+ chars, keep secret, never commit -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
./target/debug/vault-hound serve-mcp --config engagement.json \
  --state state --workspace ./workspace --port 8787
```

Then point your client at it — OpenCode, Claude Code, Cursor, VS Code,
Windsurf, Codex, Gemini CLI and generic MCP clients are covered with
copy-paste configs in **[docs/integrating.md](docs/integrating.md)**.
Remember: MCP config alone is not enforcement. Without the OS layer
(sandbox / low-privilege user / WFP), a client whose native shell and
file tools remain enabled can bypass the gateway entirely.

## Tools

Implemented (advertised by MCP `tools/list`):

| Tool | What it does |
|---|---|
| `vh_scope` | Engagement name, budget, kill state — no CIDRs, no addresses |
| `vh_targets` | Handles + virtual IPs only |
| `vh_http` | GET/HEAD to a handle, scope-checked, quarantined/virtualized output |
| `vh_read` / `vh_write` / `vh_edit` | Workspace-confined file access, caps, secrets masking |
| `vh_list` / `vh_glob` / `vh_grep` | Workspace enumeration and literal search, masked output |
| `vh_note` | Record an operator-visible note in the ledger |

Planned, not callable: `vh_recon`, `vh_net`, `vh_fetch`, `vh_exec`,
`vh_task`, `vh_exploit`, `vh_kill`. The registry with risk classes,
status and per-tool constraints is in `src/tools.rs`; real addresses
are never accepted as a target reference.

## Proof, not claims

The adversarial harness (`tests/adversarial.rs`) runs a bash attack
script *inside* the sandbox: reading the vault/engagement/ledger by
every path it can think of, `find /`, `env`, `ps`, `/proc/*/cmdline`,
direct connection to the target, external connection, DNS, writes
outside the workspace. Every attempt fails or reveals nothing, while
`http_request` through the gateway succeeds virtualized, the
injection page is quarantined, the out-of-scope target is denied and
logged, and a tampered ledger fails `verify`. MCP and file-tool
behavior, including denial paths and bearer-auth rejection, is
covered by unit tests and `tests/mcp_gateway.rs`.

```sh
cargo test                                        # unit + integration + adversarial
cargo check --target x86_64-pc-windows-gnu        # Windows skeleton compile-check
```

## Security model summary

Assets: real endpoints, scope, vault mapping, evidence, quarantine,
ledger and its signing seed. Adversaries: the agent itself, the
hostile target, and a later editor of the record. Boundaries: mount
and network namespaces (Linux) / low-privilege user + ACL + WFP +
Job Object (Windows, planned), a deterministic scope engine, trust
quarantine, and an Ed25519-signed hash-chained ledger. Full model:
[docs/threat-model.md](docs/threat-model.md). Windows design and
acceptance tests (not yet run):
[docs/windows.md](docs/windows.md) and
[docs/spec-windows.md](docs/spec-windows.md).

## Roadmap

1. Remaining mediated tools (`vh_fetch`, `vh_recon`, `vh_net`,
   `vh_exec`, `vh_task`, `vh_kill`), each with rule checks, ledger
   entries and denial tests before it is advertised.
2. Windows runtime proof on a real device (Home and Pro): ACL deny,
   WFP block/permit, Job limits, AppContainer, DPAPI, install and
   uninstall, the 8 proof experiments in the spec.
3. Exploit sandbox + TPM sealing (v1.5), operator console,
   Cargo-workspace restructure.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as
described in [SECURITY.md](SECURITY.md) — please do not open public
issues for isolation bypasses. Changes are recorded in
[CHANGELOG.md](CHANGELOG.md).

## License

MIT, with an authorized-use note. See [LICENSE](LICENSE).
