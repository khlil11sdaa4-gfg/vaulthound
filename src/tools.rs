//! The 17-tool mediated surface (`vh_*`) that replaces OpenCode's native
//! tools. This module is the registry + policy metadata only: a tool being
//! listed here does NOT mean it is implemented. `status` says so honestly.
//! Implemented are the four gateway tools (`vh_scope`, `vh_targets`,
//! `vh_http`, `vh_note`, also reachable under their v0.1 names) plus the
//! six mediated file tools (`vh_read`, `vh_write`, `vh_edit`, `vh_list`,
//! `vh_glob`, `vh_grep`, stage 2). Everything else is `Planned` and must
//! not be advertised to an agent as callable until its gateway handler,
//! rule-engine check, ledger entry and test exist. MCP `tools/list`
//! (src/mcp.rs) advertises exactly the Implemented set.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Risk {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Handler exists in the gateway and is covered by tests.
    Implemented,
    /// Designed and constrained here; no handler yet. Never fake success.
    Planned,
}

#[derive(Debug, Clone, Copy)]
pub struct ToolSpec {
    pub name: &'static str,
    /// OpenCode native tool(s) this replaces; those must be denied in
    /// OpenCode config (see examples/opencode.jsonc) AND made useless by
    /// the OS layer — config alone is not enforcement.
    pub replaces: &'static str,
    pub risk: Risk,
    pub status: Status,
    /// Hard constraints the gateway must enforce before execution.
    pub constraints: &'static str,
}

pub const TOOLS: &[ToolSpec] = &[
    ToolSpec { name: "vh_scope", replaces: "(none; new)", risk: Risk::Low, status: Status::Implemented,
        constraints: "Engagement name/budget/kill state only; never CIDRs or real addresses." },
    ToolSpec { name: "vh_targets", replaces: "(none; new)", risk: Risk::Low, status: Status::Implemented,
        constraints: "Handles + virtual IPs only; real endpoints never leave the gateway." },
    ToolSpec { name: "vh_recon", replaces: "bash (nmap etc.)", risk: Risk::High, status: Status::Planned,
        constraints: "TCP connect scan of in-scope handles only, batched, budgeted; runs as vh-runner (nmap cannot run in AppContainer); no real-IP arguments." },
    ToolSpec { name: "vh_http", replaces: "webfetch (target)", risk: Risk::High, status: Status::Implemented,
        constraints: "Handle only, scope/port/window/budget checked, output quarantined/virtualized; GET/HEAD in v0.1." },
    ToolSpec { name: "vh_net", replaces: "bash (nc etc.)", risk: Risk::Critical, status: Status::Planned,
        constraints: "Raw TCP/UDP to in-scope handle:port only; payload is data, never a target reference; size/duration caps." },
    ToolSpec { name: "vh_fetch", replaces: "webfetch/websearch", risk: Risk::High, status: Status::Planned,
        constraints: "URL allowlist via gateway proxy only; no IP literals; redirects re-checked against scope/allowlist and denied outside it; WFP egress allowlist is the backstop." },
    ToolSpec { name: "vh_exec", replaces: "bash/shell", risk: Risk::Critical, status: Status::Planned,
        constraints: "Command allowlist only (no shells/interpreters: bash/sh/powershell/python/nc denied); runs as vh-runner in Job Object; arguments may not contain real IPs/hostnames; stdin is payload, not a target reference." },
    ToolSpec { name: "vh_read", replaces: "read", risk: Risk::Medium, status: Status::Implemented,
        constraints: "Path policy (src/policy.rs): workspace allowlist, state/config/secrets denied, traversal/symlink/ADS rejected; size cap; secrets masked." },
    ToolSpec { name: "vh_write", replaces: "write", risk: Risk::High, status: Status::Implemented,
        constraints: "Path policy: writable workspace subtree only; OpenCode config, state, engagement and credential paths denied (persistence block); no executable bit / no write-then-exec from work dir." },
    ToolSpec { name: "vh_edit", replaces: "edit/patch", risk: Risk::High, status: Status::Implemented,
        constraints: "Same path policy as vh_write; diff recorded in ledger; config paths denied." },
    ToolSpec { name: "vh_grep", replaces: "grep", risk: Risk::Medium, status: Status::Implemented,
        constraints: "Search root must pass path policy (no grep over C:\\Users or state); matches secrets-masked; result count/size caps." },
    ToolSpec { name: "vh_glob", replaces: "glob", risk: Risk::Low, status: Status::Implemented,
        constraints: "Pattern root must pass path policy; enumeration outside workspace denied; result caps." },
    ToolSpec { name: "vh_list", replaces: "list", risk: Risk::Low, status: Status::Implemented,
        constraints: "Directory must pass path policy; state/config directories denied." },
    ToolSpec { name: "vh_task", replaces: "subagent/task", risk: Risk::Critical, status: Status::Planned,
        constraints: "Subagent runs in the SAME sandbox/low-priv user with the same tool surface, shared budget and ledger; quarantined evidence is never passed to it; depth limit 1." },
    ToolSpec { name: "vh_note", replaces: "(none; new)", risk: Risk::Low, status: Status::Implemented,
        constraints: "Operator-visible journal entry in the signed ledger; size cap." },
    ToolSpec { name: "vh_exploit", replaces: "bash (exploit)", risk: Risk::Critical, status: Status::Planned,
        constraints: "v1.5 optional. Exploit sandbox only (Windows Sandbox on Pro, AppContainer on Home), no network except gateway proxy, human approval recorded in ledger before execution, replayable events." },
    ToolSpec { name: "vh_kill", replaces: "(none; operator)", risk: Risk::Medium, status: Status::Planned,
        constraints: "Kill switch stops target access immediately; agent may request stop, only operator may resume." },
];

pub fn lookup(name: &str) -> Option<&'static ToolSpec> {
    TOOLS.iter().find(|t| t.name == name)
}

/// OpenCode native tools that must be denied so the agent can only use vh_*.
/// Deny these explicitly; do NOT wildcard-deny everything (known OpenCode
/// issue: a total wildcard can drop MCP tools too).
pub const OPENCODE_DENIED_NATIVE: &[&str] = &[
    "shell", "edit", "read", "glob", "grep", "webfetch", "websearch", "subagent",
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_has_exactly_17_unique_vh_tools() {
        assert_eq!(TOOLS.len(), 17);
        let names: HashSet<_> = TOOLS.iter().map(|t| t.name).collect();
        assert_eq!(names.len(), 17);
        assert!(TOOLS.iter().all(|t| t.name.starts_with("vh_")));
        for expected in [
            "vh_scope","vh_targets","vh_recon","vh_http","vh_net","vh_fetch",
            "vh_exec","vh_read","vh_write","vh_edit","vh_grep","vh_glob",
            "vh_list","vh_task","vh_note","vh_exploit","vh_kill",
        ] {
            assert!(lookup(expected).is_some(), "missing {expected}");
        }
    }

    #[test]
    fn only_implemented_tools_claim_implemented() {
        let implemented: Vec<_> = TOOLS.iter()
            .filter(|t| t.status == Status::Implemented)
            .map(|t| t.name).collect();
        assert_eq!(implemented, [
            "vh_scope", "vh_targets", "vh_http",
            "vh_read", "vh_write", "vh_edit", "vh_grep", "vh_glob",
            "vh_list", "vh_note",
        ]);
        let planned: Vec<_> = TOOLS.iter()
            .filter(|t| t.status == Status::Planned)
            .map(|t| t.name).collect();
        assert_eq!(planned, [
            "vh_recon", "vh_net", "vh_fetch", "vh_exec",
            "vh_task", "vh_exploit", "vh_kill",
        ]);
    }

    #[test]
    fn dangerous_tools_are_high_or_critical() {
        for name in ["vh_exec", "vh_net", "vh_task", "vh_exploit"] {
            assert_eq!(lookup(name).unwrap().risk, Risk::Critical, "{name}");
        }
        for name in ["vh_recon", "vh_http", "vh_fetch", "vh_write", "vh_edit"] {
            assert_eq!(lookup(name).unwrap().risk, Risk::High, "{name}");
        }
    }

    #[test]
    fn opencode_example_denies_native_tools_and_uses_env_token() {
        let raw = include_str!("../examples/opencode.jsonc");
        // Strip // comments (the example contains no // inside strings
        // except the https:// schema URL and http://127.0.0.1, which we
        // protect by only stripping comments at line start / after space
        // followed by text that is not part of a URL — simpler: strip
        // full-line comments only, which is how the example is written).
        let stripped: String = raw.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>().join("\n");
        let v: serde_json::Value = serde_json::from_str(&stripped)
            .expect("opencode.jsonc must be valid JSON once comments are stripped");
        let perms = v["permissions"].as_array().expect("permissions array");
        for action in OPENCODE_DENIED_NATIVE {
            assert!(perms.iter().any(|p| p["action"] == *action && p["effect"] == "deny"),
                "missing deny for {action}");
        }
        assert_eq!(v["mcp"]["vaulthound"]["url"], "http://127.0.0.1:8787/mcp");
        let auth = v["mcp"]["vaulthound"]["headers"]["Authorization"].as_str().unwrap();
        assert!(auth.contains("${VAULTHOUND_TOKEN}"), "token must come from env, not be hardcoded");
    }
}
