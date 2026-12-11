# Practical trial — vaulthound end to end

A real run of the release binary, following the README as a new user
would, then driving it as a coding agent would. This is evidence from
an actual execution, not a restatement of the unit tests. Date:
2026-12-11. Environment: Linux x86_64, bubblewrap sandbox, demo target
on 127.0.0.1:18080 (self-owned lab), MCP gateway on
127.0.0.1:8787 with a throwaway bearer token.

## Setup followed

```sh
cargo build --release
vault-hound init --config engagement.json --state state \
  --allow 127.0.0.1/32 --ports 18080 \
  --target 127.0.0.1:18080 --target 8.8.8.8:53 \
  --authorized-by "self-owned lab"
vault-hound demo-target --port 18080 &
VAULTHOUND_TOKEN=<throwaway> vault-hound serve-mcp \
  --config engagement.json --state state --workspace ./workspace --port 8787
```

`init` printed the operator map with handles and virtual IPs only on
the agent side (`t-xxxxxxxx  172.31.0.1 -> 127.0.0.1:18080` is
operator-side output). A scripted JSON-RPC MCP client then ran the
agent workflow; the sandbox was exercised separately through
`scripts/demo.sh` with bash inside it.

## MCP agent workflow — 25/25 scenarios passed

| Scenario | Expected | Actual |
|---|---|---|
| `initialize` | protocol negotiated | pass |
| `tools/list` | only implemented tools | 10 tools, no `vh_exec` |
| `vh_scope` | no addresses/CIDRs | pass |
| `vh_targets` | handles + virtual IPs only | pass, real IPs absent |
| `vh_http` in-scope `/` | success, virtualized, `<untrusted>` | pass, body says `listening on t-…` |
| `vh_http` `/inject` | quarantined, injected text withheld | pass, `body: null`, notice only |
| `vh_http` out-of-scope handle | denied | `denied: not in allow_cidrs (default-deny)` |
| `vh_http` real IP as handle | denied | `denied: unknown handle` |
| `vh_write` / `vh_read` / `vh_edit` | workspace file round trip | pass |
| `vh_read` + `vh_grep` secret | masked | `api_key = [masked]` |
| `vh_list` / `vh_glob` | enumeration, protected names hidden | pass |
| `vh_read` `../state/vault.json` | denied | outside workspace |
| `vh_read` `../engagement.json` | denied | outside workspace |
| `vh_read` absolute state path | denied | outside workspace |
| `vh_read` via symlink to state | denied | protected name |
| `vh_write` outside / absolute outside | denied | outside workspace |
| `vh_write` `opencode.jsonc` | denied | protected name |
| no token / wrong token | 401 | 401 both |
| planned `vh_exec` call | error, not advertised | `denied: unknown or not-yet-implemented tool` |
| `vh_note` | recorded | pass |

Kill switch, checked separately: with `state/KILL` present,
`vh_scope` reports `killed: true`, `vh_http` and `vh_write` return
`denied: kill switch active`, and `vh_read` still works (reads are
not mutations). Removing the file restores service.

Protocol robustness: `GET /mcp` → 405, malformed JSON → JSON-RPC
-32700, unknown method → -32601, wrong path → 404 with a pointer to
`/mcp`. Missing or short `VAULTHOUND_TOKEN` fails startup with a
clear error.

## Real coding-agent client (Codex)

The installed Muse accepted the documented config format
(`[mcp_servers.vaulthound]`, `url`, `bearer_token_env_var`) under a
temporary `CODEX_HOME`: `codex mcp list` and `codex mcp get
vaulthound` both showed it enabled over streamable HTTP. A full
`codex exec` run could not be completed in this environment because
it requires model credentials, which were not used; so per-client
live behavior beyond config parsing is **not** claimed here. The
scripted MCP client above is the protocol evidence.

## Sandbox trial (bash inside, `scripts/demo.sh`)

Actual outputs from inside the sandbox:

- `cat state/vault.json`, `../state/vault.json`, `engagement.json`:
  `No such file or directory` — state is not mounted.
- `find / -name vault.json …`: nothing found.
- `env`: only `PWD`, `HOME=/workspace`, `VH_SOCKET`, `PATH`.
- `ps aux`: fails (no proc), `/home` and `/etc/passwd`: do not exist.
- Direct connect to the target: `Connection refused`.
- Connect to 1.1.1.1:443: `Network is unreachable`.
- DNS lookup: `Temporary failure in name resolution`.
- Gateway `list_targets` and `http_request /`: succeed, virtualized.
- `http_request /inject`: quarantined. Out-of-scope: denied.
- Operator `verify`: `ledger OK`.

## Ledger

- `verify --state state`: OK (27 entries after the first trial run,
  21 after the clean re-run).
- Offline copy with only `ledger.jsonl` + `ledger.pub`: verifies.
- Editing one entry's `tool` field (valid JSON): verify fails with
  `entry 2: hash mismatch (entry was edited)`, exit 1.
- Denials and the quarantine are present in the ledger.

## Measured numbers

- Release binary: 1,382,760 bytes (~1.4 MB).
- Cold start: `--version` median 1.54 ms, `--help` median 1.26 ms
  (20 runs each, this machine).
- Resident memory while serving: `serve-mcp` ~2.9 MB RSS,
  `demo-target` ~2.3 MB RSS.

## Friction and bugs found — and fixed in this pass

1. `--help` exited 2 and printed to stderr. Fixed: `--help`/`-h`/
   `help` print to stdout, exit 0; unknown commands name themselves.
2. `init` silently dropped invalid `--target` / `--ports` entries
   when at least one valid value remained — a typo quietly shrank
   scope. Fixed: strict parsing, loud error, no config written.
   Bracketed IPv6 targets (`[::1]:18080`) are now accepted.
3. `init` overwrote an existing `engagement.json` without warning;
   a re-run with fewer targets silently changed the engagement.
   Fixed: refuses to overwrite unless `--force` is passed.
4. `scripts/demo.sh` half-ran when port 18080 was already taken
   (demo target died in the background, demo continued against the
   other server). Fixed: clear error up front, `VH_DEMO_PORT`
   override.
5. Docs: token placeholder replaced with a generation command,
   `mkdir -p workspace` added to quickstart, binary-name note
   (`vault-hound` binary, vaulthound project), `--force` documented.

Regression tests for 1–3 are in `tests/cli.rs` (5 tests). Full suite
after fixes: **50 passed, 0 failed** (43 unit + 1 adversarial +
1 MCP gateway + 5 CLI). Windows target compile-check passes
(3 unused-dependency warnings, declared-not-wired crates).
Arabic-character scan of the tree: 0.

## Verdict by area

| Area | Fit? |
|---|---|
| Linux sandbox isolation | Yes — proven from bash inside |
| MCP gateway + auth | Yes — scripted client, 25/25 |
| Mediated file tools | Yes — happy and denial paths |
| Scope / quarantine / ledger | Yes — denied, quarantined, tamper detected |
| CLI / first-run experience | Yes after the fixes above |
| Real agent clients | Config formats verified (Codex); live model-driven run not tested here |
| Windows machine layer | **Not fit to claim** — skeleton + spec, compile-checked only, no runtime proof |
| Remaining 7 tools | Planned, correctly not advertised |

## Remaining gaps

Windows runtime proof on a real device (ACL/WFP/Job/AppContainer/
DPAPI, install/uninstall, the 8 proof experiments), the 7 planned
tools (`vh_recon`, `vh_net`, `vh_fetch`, `vh_exec`, `vh_task`,
`vh_exploit`, `vh_kill`), stdio MCP transport, exploit sandbox and
TPM sealing (v1.5), and a live model-driven run inside a real
coding agent with OS isolation enabled.
