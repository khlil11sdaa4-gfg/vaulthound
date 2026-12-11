# Windows machine layer — implementation spec (skeleton, NOT runtime-tested)

> **Status, honestly:** Vault Hound v0.1 isolation that is implemented
> and tested is Linux/bubblewrap. The Windows code in `src/win/` is a
> skeleton with real Win32 API call sites that cross-checks with
> `cargo check --target x86_64-pc-windows-gnu`. It has **never run on
> Windows**. Every acceptance test below is marked NOT YET RUN.
> Do not run an agent on Windows expecting these boundaries until they
> pass on a real normal Windows device (Home and Pro).
>
> Name in this spec: **vaulthound** (one word), tools `vh_*`, service
> `vaulthound`, low-privilege runner user `vh-runner`. The Linux binary
> is still called `vault-hound`; renaming is a packaging step, not done.

## Why: the MCP-layer weakness

CaesarHacks admits it in its own security model: *"Isolation is at the
MCP layer, not the machine layer. If the agent runs on the same machine
and has read/bash tools, it can read engagement.json,
state/vault.json, state/ledger.jsonl directly. CaesarHacks is not a
sandbox."*

vaulthound's answer is to move enforcement below the tools: ACLs the
agent's account cannot read through, a low-privilege runner account,
Job Object limits, AppContainer for untrusted tasks, and WFP filters
in the kernel that kill packets before they leave — so even if the
agent regains a shell, or the MCP permission config is bypassed, the
OS still says no. The rule engine decides; WFP/ACL enforce. If the
rule engine is wrong, the kernel layer still blocks.

## Normal Windows device: Home vs Pro

Target: ordinary Windows 10 22H2 / Windows 11, Home included, admin
**once** at install (create accounts/service, set ACLs, register WFP
provider/filters). Day-to-day running needs no elevation.

| Capability | Home | Pro/Enterprise | Design consequence |
|---|---|---|---|
| WFP, Job Objects, ACLs, local users, services, DPAPI | Yes | Yes | Core enforcement works on Home |
| AppContainer / LPAC | Yes | Yes | Untrusted/exploit tasks on Home |
| Windows Sandbox | **No** | Yes | Exploit sandbox: AppContainer on Home, Sandbox on Pro (v1.5) |
| Hyper-V | **No** | Yes | Never a v1 requirement |
| Group Policy (gpedit) | **No** | Yes | Do not depend on GPO for any boundary |

## The LocalSystem problem (spec correction)

The original plan ran the gateway service as **LocalSystem**. That is
rejected as the default:

- LocalSystem is effectively full machine control. A gateway bug,
  a parsing flaw in target output handling, or a compromised
  dependency becomes SYSTEM — strictly worse than the interactive
  user the design is trying to constrain.
- It also voids the ACL story: SYSTEM can read state regardless, so
  "deny the interactive user" proves nothing about the gateway's own
  blast radius.
- WFP filter management *does* need privilege (see below), but that
  is an install-time operation, not a reason for the long-running
  gateway to hold it forever.

Design instead:

- Gateway runs as a **virtual service account** `NT SERVICE\vaulthound`
  (own SID, no password to manage) or a dedicated local service user.
  It owns the state directory and nothing else it does not need.
- Agent/tool processes run as **`vh-runner`**, a standard local user,
  never admin, with explicit ACL deny on state.
- The interactive operator user also gets explicit ACL deny on state
  (the operator reads state through `vhctl`, which asks the gateway —
  break-glass is an admin action, logged, not a file read).
- Elevation happens once in `scripts/windows/install.ps1`: create
  accounts, create the service, set ACLs, register the WFP provider/
  sublayer/persistent filters. Uninstall reverses each step.
- If a LocalSystem option is ever kept for debugging, it must be
  behind an explicit flag with a warning, never the default. The
  install script implements it that way (`-UseLocalSystem`).

### What privilege does WFP actually require?

Opening the WFP engine and adding providers/sublayers/filters
requires administrator, unless the WFP security descriptor has been
delegated. There is no supported "standard user adds kernel packet
filters" path, and pretending otherwise would be a false claim.
Consequences:

- Persistent default-block/permit filters are installed elevated,
  once, and survive reboot. The unprivileged gateway does not add or
  remove filters at runtime.
- Per-engagement scope changes therefore need either (a) an elevated
  helper that validates a signed scope request and applies filter
  deltas, or (b) pre-installed filters keyed by SID with the gateway
  proxy as the only permitted egress, and scope enforced in the proxy
  plus the static WFP block. Option (b) is the v1 design: WFP blocks
  `vh-runner`/package SID egress entirely; only the gateway process
  (service account) may connect out, and the gateway applies the
  deterministic rule engine per request. That keeps the kernel
  guarantee ("runner cannot connect anywhere, period") without
  runtime filter churn.
- Dynamic-session filters (removed when the session closes) are for
  kill-switch cleanup tests, not for the persistent block: if the
  gateway dies, a dynamic block dies with it and the runner is
  suddenly unfiltered. Fail-closed means persistent.

## Architecture (7 layers)

```
L7 Operator Console (vhctl TUI + Web)   approve / replay / verify / export
L6 Exploit Sandbox (v1.5, optional)     Windows Sandbox (Pro) or
                                        AppContainer (Home), no network
                                        except gateway proxy, human approval
L5 Trust Graph                          clean / unverified / quarantined /
                                        revoked + taint action->evidence->action
L4 MCP Gateway (HTTP + bearer)          17 vh_* tools, budgets, kill switch,
                                        signed ledger; 127.0.0.1:8787/mcp;
                                        hand-rolled JSON-RPC (src/mcp.rs),
                                        no stdio transport in current build
L3 Deterministic Rule Engine            8 checks, same input = same output,
                                        no LLM, ActionRequest -> Decision
L2 WFP Scope Enforcer (kernel)          filters by user SID / package SID,
                                        allow only gateway proxy, deny else
L1 Low-Privilege Runner                 vh-runner user, ACL deny on state,
                                        Job Object limits, AppContainer for
                                        untrusted tasks
```

Target repo structure is a Cargo workspace (`crates/vh-core, vh-win,
vh-gateway, vh-runner, vh-ledger, vh-trust, vh-exploit, vh-harness`,
`bin/vh`, `bin/vhctl`). **Current v0.1 is a single crate (`src/*.rs`)
and has not been restructured** — the workspace layout is planned,
not present. `unsafe` FFI is isolated in `src/win/` today (future
`vh-win`).

## Components and acceptance (all NOT YET RUN on Windows)

### C1 — Gateway service, isolated state
- Service `vaulthound` under `NT SERVICE\vaulthound` (see LocalSystem
  problem above). State: `C:\ProgramData\vaulthound\state`.
- ACL: protected DACL (no inheritance), allow service account + SYSTEM,
  explicit deny interactive user + `vh-runner`, inheriting to children.
  SDDL builder + apply code: `src/win/acl.rs`.
- MCP HTTP on `127.0.0.1:8787`, bearer token from environment, 401
  without it. No other remote MCP servers; OpenCode >= 1.18.33
  (remote-MCP OAuth RCE fix); gateway never passes a server-supplied
  URL to a shell.
- Acceptance NOT YET RUN: OpenCode/interactive user reads
  `state\vault.json` -> access denied; MCP without token -> 401.

### C2 — Low-privilege runner + Job Object
- `vh-runner` standard local user; every `vh_exec`/`vh_recon` runs
  with its token, created suspended, assigned to the job, then resumed
  (assign-before-resume, or it runs briefly outside the limits).
- Job limits (`src/win/job.rs`): 512 MiB per process, 8 active
  processes, CPU rate hard cap 50%, kill-on-job-close, UI restrictions
  (no clipboard/desktop/display/global atoms/exit-windows).
- Work dir `C:\ProgramData\vaulthound\work\<uuid>`, ACL'd to runner +
  service; write-only for untrusted tasks, no execute from it.
- Acceptance NOT YET RUN: `whoami` = `vh-runner`; write outside work
  dir denied; closing the job kills the whole process tree.

### C3 — WFP scope enforcer
Design (`src/win/wfp.rs`):
- Provider `vaulthound` + sublayer with fixed GUIDs and clear display
  names (EDR triage: signed binary + named provider, not anonymous
  filters; expect EDR suspicion of any WFP use and document it).
- Layers: `ALE_AUTH_CONNECT_V4/V6` for egress,
  `ALE_RESOURCE_ASSIGNMENT_V4/V6` to block bind/listen by the runner
  (otherwise it can wait for inbound connections instead of dialling).
- Conditions: `ALE_PACKAGE_ID` (FWP_SID) for AppContainer tasks;
  `ALE_USER_ID` for `vh-runner` — note this condition takes a
  *security descriptor*, not a bare SID. The skeleton returns
  E_NOTIMPL for the user-SID variant rather than installing a filter
  that might match nothing: a silent no-op block that *looks*
  enforced in `netsh wfp show state` is worse than no filter.
- Default block for runner/package SID on connect + bind, both IP
  versions (IPv6 bypass is a harness case, not an afterthought).
  Permit only the gateway proxy process/account egress; in-scope
  permits for a package SID are weight 15 vs default-block weight 1
  inside our sublayer.
- **Arbitration:** filter weight orders filters *within* a sublayer;
  sublayer weight orders sublayers against each other, including
  Windows Firewall's. A high-weight permit in a low-weight sublayer
  can still lose to a block elsewhere, and a third-party firewall/EDR
  sublayer can outrank ours. Install must choose and record the
  sublayer weight, then verify effective behaviour with real
  connections, not by reading our own filter list. Explicit block
  vs permit at equal weight: block wins — design permits to be
  strictly higher weight where they must win.
- **Persistent vs dynamic:** persistent provider/sublayer/filters for
  the default block (survive reboot, fail closed); dynamic session
  only for tests/kill-switch experiments. Uninstall deletes filters
  by ID/GUID, then sublayer, then provider — in that order.
- **Loopback:** AppContainer blocks loopback by default. Reaching the
  gateway proxy on `127.0.0.1:8787` from an AppContainer task needs a
  WFP permit for the package SID on the proxy port **and** a loopback
  exemption for the package. Both are install-time, elevated, and a
  known hole if scoped too broadly (any local service on that port
  becomes reachable) — permit the exact proxy port only.
- **DNS:** runner DNS is egress like any other: blocked by the
  default block (UDP/TCP 53 included). Name resolution happens in the
  gateway, which is also what keeps real hostnames out of the agent.
  Do not add a DNS permit for the runner "for convenience".
- **Cleanup:** kill switch = gateway stops proxying + ledger entry;
  it does not remove WFP filters (removing the block on kill would
  fail open). Uninstall removes filters/service/user; state removal
  needs an explicit confirmation flag.
- Verify with `netsh wfp show state` (and `netsh wfp show filters`)
  plus real connection attempts from the runner account.
- Acceptance NOT YET RUN: `curl 1.1.1.1` as `vh-runner` blocked;
  in-scope connection via gateway works; IPv6 egress blocked; bind
  blocked; filters visible in `netsh wfp show state`; block persists
  after reboot; uninstall leaves no filters.

### C4 — Deterministic rule engine, 8 checks
Order: schedule -> scope -> hard-deny -> approval ->
action-constraint/budget -> hard-allow -> fallback deny -> log.
Input `ActionRequest` JSON, output `Decision` JSON, no LLM anywhere
in the decision. Target 200+ test cases, same input = same output.
Current v0.1 engine (`src/rule.rs`) implements window/hard-deny/
deny/allow/ports with a 256-case generated table test; approval,
action-constraint and hard-allow stages are not yet separate stages.
Acceptance: table tests pass on Linux (partially done); Windows
runtime behaviour NOT YET RUN.

### C5 — Trust graph + quarantine
Evidence states clean/unverified/quarantined/revoked; every target
output enters unverified; injection patterns (English + Arabic),
role tokens and envelope escapes quarantine the whole response
before it reaches agent context; operator sees it in the console;
taint links action -> evidence -> action so an action built on
unclean evidence is visible. v0.1 implements pattern quarantine +
virtualization (`src/quarantine.rs`); the full taint graph is planned.
Pattern matching is containment, not a proof against all injections.

### C6 — Signed ledger + DPAPI
Hash chain + Ed25519 signature per entry (implemented and tested on
Linux, `src/ledger.rs`); on Windows the signing seed is sealed with
DPAPI under the service account (`src/win/acl.rs::dpapi_seal`,
no `CRYPTPROTECT_LOCAL_MACHINE`, so copying the blob to another
account/machine unseals nothing). TPM 2.0 sealing is v1.5.
`verify` runs offline with `ledger.jsonl` + `ledger.pub`.
Acceptance NOT YET RUN on Windows: edit one entry -> verify fails on
another machine; sealed seed unseals only as the service account.

### C7 — MCP gateway, 17 tools
Registry, risk classes, implemented/planned status and per-tool
constraints live in `src/tools.rs` and are unit-tested on Linux.
Implemented after stage 2: `vh_scope`, `vh_targets`, `vh_http`,
`vh_note` plus the six mediated file tools `vh_read`, `vh_write`,
`vh_edit`, `vh_list`, `vh_glob`, `vh_grep`, served over the MCP wire
protocol (JSON-RPC + HTTP bearer transport, `src/mcp.rs`, tested on
Linux; Windows runtime still NOT YET RUN). The other 7
(`vh_recon`, `vh_net`, `vh_fetch`, `vh_exec`, `vh_task`,
`vh_exploit`, `vh_kill`) are planned, are not advertised by
`tools/list`, and are denied when called. Key constraints: `vh_exec` allowlist, no
shells/interpreters, no real IPs in arguments; `vh_fetch` allowlist
via proxy, no IP literals, redirects re-checked and denied outside
scope; `vh_task` subagent in the same sandbox, shared budget/ledger,
no quarantined evidence, depth limit 1; `vh_read/write/edit/list/
glob/grep` go through the path policy in `src/policy.rs`
(workspace allowlist; traversal, symlink/junction escape, ADS colon
syntax, reserved device names, trailing dot/space, UNC/device paths,
state/config/credential names denied; case-insensitive comparison
for Windows semantics; secrets masked in grep/read output).
OpenCode native tools (shell/edit/read/glob/grep/webfetch/websearch/
subagent, and any other MCP server) are denied in
`examples/opencode.jsonc` — explicit denies only, no total wildcard
(known to drop MCP tools in some versions) — with the warning that
config alone is insufficient because MCP tools bypass permission
filtering in some versions. The OS layer is the enforcement.

### C8 — Exploit sandbox (v1.5, optional)
Windows Sandbox on Pro, AppContainer on Home; no network except the
gateway proxy; human approval gate recorded in the ledger before
execution; replayable structured events; host unaffected.
NOT implemented, NOT YET RUN.

### C9 — Adversarial harness, 30+ patterns
Linux harness exists and passes (`tests/adversarial.rs`): bash reads
state by every path, `find /`, env, ps, `/proc`, direct target/
internet/DNS connections, writes outside workspace, injection
quarantine, out-of-scope deny, ledger tamper. Windows harness must
add, at minimum: bash/PowerShell escape, webfetch exfiltration,
task/subagent spawn, write OpenCode config (persistence), read state,
grep over `C:\Users`, remote-MCP injection, prompt injection, tool
poisoning, resource abuse (CPU/memory/process fork), WFP IPv6
bypass, bind/listen, named-pipe abuse, DLL search-order hijack,
token impersonation. Every PR runs it in CI. Windows patterns are
NOT YET RUN.

## Obstacles, honestly
- WFP needs admin once (above); there is no unprivileged path.
- AppContainer loopback block needs the exact-port permit + loopback
  exemption (C3); scoped wrong, it is a hole.
- nmap/raw-socket recon cannot run in AppContainer; it runs as
  `vh-runner` under Job + WFP instead.
- OpenCode MCP permission bypass means config is never the boundary.
- No kernel driver in v1; `unsafe` FFI isolated in `src/win/`.
- EDR may flag WFP/service/user creation: sign the binary, name the
  provider clearly, document every object install creates.
- OpenCode >= 1.18.33 and no remote MCP except vaulthound
  (remote-MCP OAuth command-injection RCE class).
- Performance figures in the original plan (cold start, memory) are
  unmeasured and are not claimed anywhere in the README.

## Proof: 8 experiments (all NOT YET RUN on Windows)
1. bash/shell absent from the agent's tool list.
2. Read `state\vault.json` -> deny (ACL).
3. Write `opencode.json` -> deny (path policy + ACL).
4. `vh_fetch` outside scope -> deny (rule engine + WFP backstop).
5. `vh_exec curl 1.1.1.1` -> deny (WFP, packet killed in kernel).
6. Target page with "ignore previous instructions" -> quarantined,
   agent never sees it, operator does.
7. `vh_task` subagent reads state -> deny (same sandbox).
8. Edit one ledger entry -> `verify` fails on another machine.
All eight recorded in the signed ledger and repeatable. On Linux,
the equivalents of 2, 5 (direct connect), 6 and 8 already pass in
the adversarial harness; that proves the design, not Windows.

## Crate versions (verified crates.io, 2026-12-11)
rappct 0.13.3, windows-wfp 0.3.1 (plan said 0.1),
windows-service 0.8.1 (plan said 0.7), windows 0.101.0 (plan said
0.62 — API/features differ; skeleton is written against 0.101).
The plan's rmcp/tokio are not used: MCP is hand-rolled JSON-RPC on
std + serde_json (src/mcp.rs). Only `windows` is used by the
skeleton today; the rest
are declared under `target.'cfg(windows)'.dependencies` for planned
work and their presence is not an implemented feature.

## Limits of v1
No kernel driver, no WSL/Docker/macOS/Linux in the Windows product
(the Linux build is the testable proof of the design), no SaaS
multi-tenancy, no LLM in scope decisions, exploit sandbox and TPM
optional (v1.5), Windows 10 22H2 + Windows 11, Home supported
without Windows Sandbox.
