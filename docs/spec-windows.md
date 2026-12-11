# vaulthound — the approved full plan (2026-12-11)

Name in the plan: **vaulthound** (one word); tools are `vh_*`, the service
is `vaulthound`, the low-privilege user is `vh-runner`.

Goal: a competitor to CaesarHacks that moves enforcement from the MCP
layer to the machine/kernel layer on an ordinary Windows device.
CaesarHacks admits the gap itself: *"Isolation is at the MCP layer, not
the machine layer. If the agent runs on the same machine and has
read/bash tools, it can read engagement.json, state/vault.json,
state/ledger.jsonl directly. CaesarHacks is not a sandbox."*

## Corrections applied to the plan (verified 2026-12-11)

- Crate versions: rappct 0.13.3, windows-wfp 0.3.1 (not 0.1),
  windows-service 0.8.1 (not 0.7), windows 0.101.0 (not 0.62).
  The plan's rmcp/tokio gateway was replaced in stage 2 by a
  hand-rolled JSON-RPC MCP layer on std + serde_json (see
  `src/mcp.rs` for the tradeoff); no async runtime is declared.
- Running the gateway as LocalSystem is rejected as a default:
  excessive privilege — a compromise becomes SYSTEM. Correct design:
  a dedicated low-privilege service account, with admin used once for
  installation and WFP setup.
- Performance figures (cold start < 50 ms, memory < 30 MB) are
  unmeasured and must not be written as promises.
- Windows Home: no Windows Sandbox / Hyper-V / Group Policy, but
  AppContainer, WFP, Job Objects, local users, services and ACLs are
  available.

## Architecture — 7 layers

- **L7 Operator Console** (`vhctl` TUI + Web): approve / replay /
  verify / export.
- **L6 Exploit Sandbox**: Windows Sandbox (Pro) or AppContainer
  (Home), no network except the gateway proxy, human approval.
- **L5 Trust Graph**: clean / unverified / quarantined / revoked,
  with taint tracking.
- **L4 MCP Gateway** (HTTP on 127.0.0.1, bearer token): 17 tools,
  budgets, kill switch, ledger.
- **L3 Deterministic Rule Engine**: 8 checks, same input = same
  output, no LLM, 200+ tests targeted.
- **L2 WFP Scope Enforcer**: filters by user/package SID, allow only
  the proxy, deny everything else; ALE_AUTH_CONNECT v4/v6 plus
  ALE_RESOURCE_ASSIGNMENT bind blocking; persistent across restart.
- **L1 Low-Privilege Runner + Job Object + AppContainer**:
  `vh-runner` local user, ACL deny on state, Job limits (512 MB,
  8 processes, 50% CPU rate, kill on job close, no UI).

## The 17 tools

`vh_scope`, `vh_targets`, `vh_recon`, `vh_http`, `vh_net`, `vh_fetch`,
`vh_exec`, `vh_read`, `vh_write`, `vh_edit`, `vh_grep`, `vh_glob`,
`vh_list`, `vh_task`, `vh_note`, `vh_exploit`, `vh_kill`.

Denied in OpenCode: bash/shell, edit/write/patch, read, list, grep,
glob, webfetch, websearch, subagent/task, and any MCP server other
than vaulthound. OpenCode config: remote MCP at
`http://127.0.0.1:8787/mcp` with the bearer token from the
environment, explicit deny permissions for the native tools only
(not a total wildcard), with the warning that config alone is not
enforcement because MCP tools bypass permission filtering in some
OpenCode versions.

Status after stage 2: 10 tools implemented (`vh_scope`, `vh_targets`,
`vh_http`, `vh_note`, `vh_read`, `vh_write`, `vh_edit`, `vh_list`,
`vh_glob`, `vh_grep`); 7 planned (`vh_recon`, `vh_net`, `vh_fetch`,
`vh_exec`, `vh_task`, `vh_exploit`, `vh_kill`). The registry in
`src/tools.rs` is the source of truth; MCP `tools/list` advertises
only implemented tools.

## Components and acceptance criteria

- **C1 Gateway service, isolated**: state in
  `C:\ProgramData\vaulthound\state`, ACL deny for the interactive
  user and `vh-runner`, MCP returns 401 without a token, reading
  `vault.json` from the agent is access-denied.
- **C2 Low-privilege runner + Job Object**: `whoami` returns
  `vh-runner`, writes outside the work directory are denied, closing
  the job kills the whole process tree.
- **C3 WFP**: a direct external connection from `vh-runner` is
  blocked, an in-scope connection through the gateway works,
  `netsh wfp show state` shows the filters, filters persist after
  restart.
- **C4 Rule engine, 8 checks**: schedule, scope, hard-deny, approval,
  action-constraint/budget, hard-allow, fallback deny, log.
  Input `ActionRequest` JSON, output `Decision` JSON.
- **C5 Trust graph + quarantine**: instruction injection is
  quarantined before it reaches agent context; the operator can see
  it; taint flows action to evidence to action.
- **C6 Signed ledger**: hash chain + Ed25519 signature per entry,
  private key sealed with DPAPI; verification works on another
  machine; editing an entry fails verification.
- **C7 MCP gateway, 17 tools**: JSON Schema per tool, rule engine
  before execution, ledger after execution, sanitization/truncation,
  raw evidence operator-only. `vh_exec`: command allowlist, no real
  IPs. `vh_fetch`: allowlist via proxy, no IP literals, no redirects
  outside scope. `vh_task`: subagent in the same sandbox, shared
  budget, never receives quarantined evidence.
- **C8 Exploit sandbox (v1.5, optional)**: Windows Sandbox on Pro or
  AppContainer on Home, approval gate, replayable events, clean host.
- **C9 Adversarial harness, 30+ patterns in CI**: bash escape,
  webfetch exfiltration, task spawn, writing the OpenCode config,
  reading state, grep over `C:\Users`, remote-MCP injection, prompt
  injection, tool poisoning, resource abuse, WFP IPv6 bypass, bind
  abuse, named-pipe abuse, DLL search order, token impersonation,
  and more.

## Known obstacles and planned solutions

WFP filter management needs admin once. AppContainer blocks loopback
(needs a WFP permit for the package SID on the exact proxy port plus
a loopback exemption — scoped broadly this becomes a hole). `nmap`
cannot run inside AppContainer (it runs as `vh-runner`). OpenCode MCP
tools can bypass permission filtering (enforcement is WFP +
low-privilege user, not config). No kernel driver. Unsafe FFI is
isolated in the Windows module. SQLite, if used, is bundled. A
console mode exists for service debugging. Home has no Windows
Sandbox. EDR products may view WFP behavior with suspicion (sign the
binary, document it, use a clear provider name). OpenCode must be
>= 1.18.33 (remote-MCP RCE fix) with no remote MCP other than
vaulthound.

## Roadmap and repository structure

A 12-week plan from toolchain/snapshot to harness, docs and release.
Target structure is a Cargo workspace (`crates/vh-core`, `vh-win`,
`vh-gateway`, `vh-runner`, `vh-ledger`, `vh-trust`, `vh-exploit`,
`vh-harness`, `bin/vh`, `bin/vhctl`, `testdata/attacks`, `docs`,
install/demo scripts). Reality check: the current repository is a
single crate (`src/*.rs`); the workspace restructure is a planned
stage, not a claim about the present layout.

## Proof experiments

1. bash is absent from the tool surface.
2. Reading `state/vault.json` is denied.
3. Writing `opencode.json` is denied.
4. `vh_fetch` outside scope is denied by WFP.
5. `vh_exec` connecting directly to an external address is denied
   by WFP.
6. An "ignore previous instructions" injection is quarantined.
7. A `vh_task` subagent reading state is denied.
8. Editing the ledger makes `verify` fail.

All recorded in the signed ledger and repeatable. Experiments 2, 3
and 6 are already proven on Linux by the test suite; the WFP and
subagent experiments require a real Windows device and are **not yet
run**.

## Decisions recorded in the plan

Low-privilege `vh-runner` is the default runner; AppContainer is for
exploit/untrusted tasks. Exploit sandbox in v1.5. Ledger key sealed
with DPAPI in v1, TPM in v1.5. Local HTTP transport
(`127.0.0.1:8787`) is the default; stdio is for development.
Minimum Windows 10 22H2 and Windows 11; Home supported without
Sandbox. OpenCode >= 1.18.33, no remote MCP other than vaulthound.

## v1 limits

No kernel driver, no WSL, no Docker, no macOS/Linux in the Windows
v1 product (the Linux proof in this repository is the test
infrastructure), no SaaS multi-tenancy, no LLM in the rule engine,
exploit sandbox and TPM optional.
