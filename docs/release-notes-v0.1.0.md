# vaulthound v0.1.0 — release notes

First public release. vaulthound is an OS-isolated gateway between a
coding agent and its target, built for authorized red-team
engagements. It exists because MCP-only isolation proxies admit their
own gap: if the agent runs on the same machine with read/bash tools,
it can read the engagement, vault and ledger files directly and
bypass scope entirely. vaulthound moves the boundary to the machine
layer.

## What is in v0.1.0

- **Linux isolation proof.** The agent runs in a bubblewrap sandbox
  (user/pid/net/ipc/uts namespaces unshared, read-only system binds,
  writable workspace only, cleared environment). State, config,
  evidence and quarantine are not mounted at all; there is no network
  access from the sandbox; the gateway Unix socket is the only
  channel out.
- **Gateway with handles.** The agent sees handles and virtual IPs;
  real addresses are never accepted as a target reference.
- **Deterministic scope engine.** CIDR, port, time window, hard-deny
  ranges and deny list, IPv4 and IPv6, fixed check order, no LLM.
  Denials are ledgered.
- **Trust quarantine.** Hostile target output (instruction injection
  in English and Arabic, role tokens, envelope escapes,
  bidi/zero-width tricks) is withheld from the agent, saved for the
  operator, and replaced with a notice that never contains the
  injected text. Clean output is virtualized and wrapped in
  `<untrusted>`.
- **Signed ledger.** Hash chain plus an Ed25519 signature per entry;
  `verify` works offline with `ledger.jsonl` + `ledger.pub` and
  detects edits, deletions and reordering.
- **Budgets, rate limit, kill switch.**
- **17-tool registry and path policy.** The full `vh_*` mediated
  surface is registered with risk classes and constraints; the path
  allowlist/denylist and secrets masking for file tools are
  implemented and unit-tested.
- **Adversarial harness.** A bash attack script inside the sandbox
  proves state cannot be read and no direct connection is possible,
  while gateway access succeeds virtualized and injections are
  quarantined.

## Honest limits of this release

- Only four tools have handlers in v0.1.0 (`vh_scope`, `vh_targets`,
  `vh_http`, `vh_note`, under their v0.1 names on the socket). The
  other 13 are planned and must not be advertised as callable.
  (Stage 2, after this release, adds the MCP wire protocol and the
  six mediated file tools; see CHANGELOG "Unreleased".)
- The Windows machine layer (WFP, Job Object, ACL, AppContainer,
  DPAPI) is a code skeleton plus a full spec. It compile-checks for
  `x86_64-pc-windows-gnu` and has **never run on Windows**. Do not
  rely on Windows boundaries yet.
- Quarantine pattern matching is containment, not a guarantee.
- Performance figures are unmeasured and not claimed.

## Authorized use only

Do not use vaulthound against systems you do not own or have written
permission to test. Legal responsibility is yours.
