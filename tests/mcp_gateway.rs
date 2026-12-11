//! Stage 2 integration: MCP wire protocol over the real gateway, with
//! mediated file tools confined to the workspace and denials ledgered.
#![cfg(unix)]

use serde_json::{json, Value};
use std::path::PathBuf;
use vault_hound::config::{Config, Target};
use vault_hound::gateway::Gateway;
use vault_hound::mcp::McpServer;

fn fixture() -> (PathBuf, McpServer<Gateway>, PathBuf) {
    let base = std::env::temp_dir().join(format!(
        "vh-mcp-test-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let state = base.join("state");
    let workspace = base.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("hello.txt"), "hello workspace\n").unwrap();
    let cfg = Config {
        name: "lab".into(),
        authorized_by: "self-owned lab".into(),
        allow_cidrs: vec!["127.0.0.1/32".into()],
        deny_cidrs: vec![],
        ports: vec![18080],
        window_start_unix: 0,
        window_end_unix: 0,
        budget_total: 200,
        rate_per_min: 60,
        targets: vec![Target {
            host: "127.0.0.1".into(),
            port: 18080,
        }],
    };
    let gw = Gateway::new_with_workspace(cfg, &state, Some(&workspace)).unwrap();
    (base, McpServer::new(gw), state)
}

fn call(server: &mut McpServer<Gateway>, id: u64, name: &str, args: Value) -> Value {
    server
        .handle(&json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": args}
        }))
        .unwrap()
}

#[test]
fn mcp_over_gateway_file_tools_and_denials() {
    let (base, mut server, state) = fixture();

    let init = server
        .handle(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "test", "version": "0"}}
        }))
        .unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "vaulthound");
    assert!(server
        .handle(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .is_none());

    let list = server
        .handle(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}))
        .unwrap();
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 10, "{names:?}");
    assert!(names.contains(&"vh_read") && names.contains(&"vh_grep"));
    assert!(!names.contains(&"vh_exec") && !names.contains(&"vh_fetch"));

    // File tools through MCP: write, read, edit, grep, glob, list.
    let w = call(&mut server, 3, "vh_write",
                 json!({"path": "out.txt", "content": "stage two\n"}));
    assert_eq!(w["result"]["isError"], false, "{w}");
    let r = call(&mut server, 4, "vh_read", json!({"path": "out.txt"}));
    assert!(r["result"]["structuredContent"]["content"]
        .as_str()
        .unwrap()
        .contains("stage two"));
    let e = call(&mut server, 5, "vh_edit",
                 json!({"path": "out.txt", "old_text": "two", "new_text": "2"}));
    assert_eq!(e["result"]["isError"], false, "{e}");
    let g = call(&mut server, 6, "vh_grep", json!({"pattern": "hello"}));
    assert_eq!(g["result"]["isError"], false, "{g}");
    assert!(!g["result"]["structuredContent"]["matches"]
        .as_array()
        .unwrap()
        .is_empty());
    let gl = call(&mut server, 7, "vh_glob", json!({"pattern": "*.txt"}));
    assert_eq!(gl["result"]["isError"], false, "{gl}");
    let li = call(&mut server, 8, "vh_list", json!({"path": "."}));
    assert_eq!(li["result"]["isError"], false, "{li}");

    // Denials: traversal to state, config write, planned tool.
    for (id, name, args) in [
        (9, "vh_read", json!({"path": "../state/vault.json"})),
        (10, "vh_write", json!({"path": "opencode.json", "content": "{}"})),
        (11, "vh_exec", json!({"command": "id"})),
        (12, "vh_read", json!({"path": "/etc/passwd"})),
    ] {
        let resp = call(&mut server, id, name, args);
        assert_eq!(resp["result"]["isError"], true, "{name}: {resp}");
    }

    // Denials (and allows) are in the signed ledger, and it verifies.
    let ledger = std::fs::read_to_string(state.join("ledger.jsonl")).unwrap();
    assert!(ledger.contains("\"tool\":\"vh_read\""), "{ledger}");
    assert!(ledger.contains("\"decision\":\"deny\""), "{ledger}");
    assert!(vault_hound::ledger::verify_state(&state).is_ok());

    let _ = std::fs::remove_dir_all(base);
}
