# Vault Hound

### كلب الحراسة على الخزنة — العزل على مستوى نظام التشغيل، مش على مستوى الأدوات

**An OS-isolated gateway between a coding agent and its target, built for authorized red-team engagements.**

> **Authorized use only.** Do not use Vault Hound against any system you do not
> own or have written permission to test. The scope guard blocks targets
> outside the configured engagement and the ledger records every step — but
> legal responsibility is yours. Vault Hound is not a way to hide the nature
> of the work from a model or to bypass any provider's policies.

## The problem with MCP-only isolation

MCP isolation proxies (the design this project competes with) give the agent
handles instead of real addresses and scrub target output. That is good —
until the agent also has `bash` / `read` on the same machine, which every
coding agent does. Then it can simply read `engagement.json`,
`state/vault.json`, and `state/ledger.jsonl` off the disk, learn every real
endpoint, and connect to the target directly, bypassing scope, budgets, and
the ledger entirely. The best of those projects admit this in their own
README: *"Isolation is at the MCP layer, not the machine layer."*

## How Vault Hound fixes it

The agent runs inside a **bubblewrap sandbox** with its bash fully enabled —
and physically cannot do any of that:

```
┌─────────────────────────────┐        ┌──────────────────────────────┐
│  Agent sandbox (bwrap)      │        │  Gateway (operator side)     │
│  user/pid/net/ipc/uts ns    │  Unix  │  engagement config · vault   │
│  read-only /usr, /lib       │ socket │  scope rule engine · budgets │
│  writable: /workspace only  │◄──────►│  evidence · quarantine       │
│  no /home, no /etc, no      │  only  │  signed ledger · kill switch │
│  state, no network at all   │channel │            │                 │
│  sees: handles, 172.31.x.x  │        │            ▼  real endpoint  │
└─────────────────────────────┘        │          target              │
   bash cannot read state,             └──────────────────────────────┘
   cannot connect anywhere
```

- **State is not mounted.** Config, vault, ledger, evidence and quarantine
  directories do not exist in the sandbox mount namespace. `cat`, `find`,
  `env`, `ps`, `/proc` reveal nothing real.
- **No network namespace access.** Direct connections to the target, the
  internet, and DNS all fail in the kernel. The bind-mounted gateway Unix
  socket is the only channel out.
- **Deterministic scope engine.** CIDR + port + time window + hard-deny
  ranges + deny list, fixed check order, no LLM: same input, same decision.
  Denials are ledgered too.
- **Trust quarantine.** Target output containing instruction-like content
  ("ignore previous instructions", role tokens, envelope escapes, Arabic
  injection phrases, bidi/zero-width tricks) is withheld from the agent,
  saved for the operator, and replaced with a quarantine notice that never
  contains the injected text. Clean output is virtualized (real addresses
  become handles) and wrapped in `<untrusted>`.
- **Signed ledger.** Hash chain **plus an Ed25519 signature per entry**.
  `verify` needs only `ledger.jsonl` + `ledger.pub`, so it runs on another
  machine; editing, deleting, or reordering an entry fails verification.
- **Budgets + kill switch.** Total and per-minute caps; a `KILL` file in the
  state directory stops target access immediately.

## Proof, not claims

The adversarial harness (`tests/adversarial.rs`) runs a bash attack script
*inside* the sandbox: reading the vault/engagement/ledger by every path it
can think of, `find /`, `env`, `ps`, `/proc/*/cmdline`, direct connection to
the target, external connection, DNS, writes outside the workspace. Every
attempt fails or reveals nothing, while `http_request` through the gateway
succeeds virtualized, the injection page is quarantined, the out-of-scope
target is denied and logged, and a tampered ledger fails `verify`.

A real captured run is in [docs/demo-transcript.md](docs/demo-transcript.md).

## Quick start (Linux, bubblewrap required)

```sh
cargo build
# operator: create engagement + state (keep state outside the sandbox)
./target/debug/vault-hound init --config engagement.json --state state \
  --allow 127.0.0.1/32 --ports 18080 --target 127.0.0.1:18080 \
  --authorized-by "self-owned lab"
# operator: a demo target you own, and the gateway
./target/debug/vault-hound demo-target --port 18080 &
./target/debug/vault-hound serve --config engagement.json --state state \
  --socket /tmp/vh/gw.sock &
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

## Tools (agent side)

Implemented in v0.1 (Linux gateway):

| Tool | What it does |
|---|---|
| `scope_status` (`vh_scope`) | Engagement name, budget, kill state — no CIDRs, no addresses |
| `list_targets` (`vh_targets`) | Handles + virtual IPs only |
| `http_request` (`vh_http`) | GET/HEAD to a handle, scope-checked, quarantined/virtualized output |
| `note` (`vh_note`) | Record an operator-visible note in the ledger |

Real addresses are never accepted as a target reference.

The full mediated surface is 17 `vh_*` tools replacing OpenCode's
native tools (bash/edit/read/list/grep/glob/webfetch/websearch/
subagent denied, replaced by `vh_exec`/`vh_edit`/`vh_read`/`vh_list`/
`vh_grep`/`vh_glob`/`vh_fetch`/`vh_task`, plus `vh_recon`, `vh_net`,
`vh_write`, `vh_exploit`, `vh_kill`). The registry with risk classes,
implemented/planned status and per-tool constraints is in
`src/tools.rs`; the path allowlist/denylist and secrets masking for
the file tools are implemented and unit-tested in `src/policy.rs`.
**Only the four tools above have handlers today** — the other 13 are
planned, not callable, and must not be advertised to an agent as if
they worked. OpenCode example config: `examples/opencode.jsonc`
(config alone is not enforcement; see its warning header).

## Status and honest limits (v0.1 + Windows skeleton)

- **Implemented and tested on Linux:** bubblewrap isolation, gateway,
  deterministic scope engine, quarantine, Ed25519-signed ledger, budgets,
  kill switch, adversarial harness, 17-tool registry/policy and path
  allowlist/secrets masking (`src/tools.rs`, `src/policy.rs`).
- **Windows machine layer: code skeleton + spec, NOT runtime-tested.**
  `src/win/` (WFP provider/sublayer/filters, Job Object limits, state
  ACL SDDL, DPAPI seal/unseal, AppContainer profile, service query)
  contains real Win32 API call sites behind `#[cfg(windows)]` and
  cross-checks with `cargo check --target x86_64-pc-windows-gnu`.
  It has never run on Windows. Full spec, Home-vs-Pro differences,
  the LocalSystem rejection, WFP arbitration/loopback/DNS/cleanup
  design, and acceptance tests (all NOT YET RUN) are in
  [docs/windows.md](docs/windows.md). Install/uninstall scripts in
  `scripts/windows/` are likewise untested and refuse to fake WFP
  registration. **Do not rely on Windows boundaries yet.**
- **Not implemented yet:** MCP wire protocol compatibility (v0.1 speaks
  JSON-lines over the Unix socket), 13 of the 17 `vh_*` tool handlers,
  exploit sandbox (v1.5), TPM sealing (v1.5), multi-agent identity,
  Cargo-workspace restructure (current layout is a single crate).
  Performance figures from early plans are unmeasured and not claimed.
- Quarantine pattern matching is containment, not a mathematical guarantee
  against every injection. See [docs/threat-model.md](docs/threat-model.md).
- The sandbox needs unprivileged user namespaces (bubblewrap). If your
  kernel/container forbids them, the launcher fails loudly rather than
  silently running unisolated.

## Tests

```sh
cargo test            # unit + adversarial harness
```

## License

MIT, with an authorized-use note. See [LICENSE](LICENSE).
