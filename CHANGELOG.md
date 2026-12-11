# Changelog

All notable changes to vaulthound are recorded here. The format is
based on Keep a Changelog; versions follow semantic versioning once
the tool surface stabilizes.

## [Unreleased]

### Added

- MCP wire protocol: hand-rolled JSON-RPC 2.0 (`initialize`,
  `notifications/initialized`, `ping`, `tools/list`, `tools/call`)
  over an HTTP transport on 127.0.0.1 with bearer-token auth
  (`serve-mcp`, token from `VAULTHOUND_TOKEN`). `tools/list`
  advertises only implemented tools.
- Mediated file tools `vh_read`, `vh_write`, `vh_edit`, `vh_list`,
  `vh_glob`, `vh_grep`: workspace-confined by the path policy, size
  caps, secrets masking, allow/deny ledgered.
- `docs/integrating.md`: adding vaulthound to OpenCode, Claude Code,
  Cursor, VS Code, Windsurf, Codex, Gemini CLI and generic MCP
  clients.
- CI workflow (Linux tests + Windows target compile-check) and a
  tag-triggered release workflow.
- `docs/practical-trial.md`: recorded end-to-end trial of the release
  binary (MCP workflow 25/25, sandbox attacks, ledger tamper,
  measured size/startup/memory).

### Fixed

- `--help`/`-h`/`help` now print to stdout and exit 0; unknown
  commands name themselves.
- `init` no longer silently drops invalid `--target`/`--ports`
  values, accepts bracketed IPv6 targets, and refuses to overwrite
  an existing config without `--force`.
- `scripts/demo.sh` fails clearly when the demo port is taken
  (`VH_DEMO_PORT` override) instead of half-running.

## [0.1.0] - 2026-12-11

### Added

- Linux bubblewrap sandbox: state/config/evidence/quarantine are not
  mounted into the agent sandbox at all; no network namespace access;
  the gateway Unix socket is the only channel out.
- Gateway with handles/virtual IPs; real addresses are never accepted
  as a target reference.
- Deterministic scope engine: CIDR + port + time window + hard-deny
  ranges + deny list, IPv4 and IPv6, denials ledgered.
- Trust quarantine for hostile target output (English and Arabic
  injection patterns, role tokens, envelope escapes, bidi/zero-width
  stripping), with virtualization and `<untrusted>` wrapping.
- Ed25519-signed, hash-chained ledger with offline `verify`.
- Budgets, rate limit and kill switch.
- 17-tool `vh_*` registry with risk classes and implemented/planned
  status; path allowlist/denylist and secrets masking policy.
- Windows machine-layer design and code skeleton (WFP, Job Object,
  ACL, AppContainer, DPAPI) behind `#[cfg(windows)]`,
  compile-checked for `x86_64-pc-windows-gnu`, **not runtime-tested**,
  plus untested install/uninstall scripts that refuse to fake WFP
  registration.
- Adversarial harness proving the sandbox boundary from bash inside
  it; demo target and captured demo transcript.
