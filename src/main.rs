#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use vault_hound::config::{Config, Target};
#[cfg(unix)]
use vault_hound::gateway;
#[cfg(unix)]
use vault_hound::ledger;
#[cfg(unix)]
use vault_hound::sandbox;

#[cfg(unix)]
fn usage_text() -> String {
    format!(
        "vault-hound 0.1.0 — OS-isolated gateway for authorized engagements\n\
         \n\
         Operator side (outside the sandbox):\n\
         \x20 vault-hound init --config engagement.json --state state --allow 127.0.0.1/32 --ports 18080 --target 127.0.0.1:18080 --authorized-by self-owned\n\
         \x20 vault-hound serve --config engagement.json --state state --socket /tmp/vh/gw.sock --workspace ./workspace\n\
         \x20 VAULTHOUND_TOKEN=<16+ chars> vault-hound serve-mcp --config engagement.json --state state --workspace ./workspace --port 8787\n\
         \x20 vault-hound sandbox --socket /tmp/vh/gw.sock --workspace ./workspace -- /bin/bash\n\
         \x20 vault-hound verify --state state\n\
         \x20 vault-hound map --config engagement.json --state state   (operator only: real mapping)\n\
         \x20 vault-hound demo-target --port 18080\n\
         \n\
         Agent side (inside the sandbox):\n\
         \x20 /vault-hound agent-call scope_status\n\
         \x20 /vault-hound agent-call list_targets\n\
         \x20 /vault-hound agent-call http_request '{{\"target\":\"t-xxxxxxxx\",\"path\":\"/\"}}'\n\
         \x20 /vault-hound agent-call note '{{\"text\":\"...\"}}'\n\
         \n\
         Authorized use only. Do not use against systems you do not own or\n\
         have written permission to test."
    )
}

#[cfg(unix)]
fn usage() -> ! {
    eprint!("{}", usage_text());
    std::process::exit(2);
}

#[cfg(unix)]
fn opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
#[cfg(unix)]
fn opts(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == name)
        .map(|w| w[1].clone())
        .collect()
}

#[cfg(not(unix))]
fn main() {
    eprintln!("vault-hound: the Windows binary is a skeleton only;                gateway/sandbox are Linux (bubblewrap) in v0.1.                See docs/windows.md — Windows machine layer is NOT runtime-tested.");
    std::process::exit(2);
}

#[cfg(unix)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        usage()
    };
    let rest = &args[1..];
    let result: Result<i32, String> = (|| {
        match cmd {
            "--help" | "-h" | "help" => {
                print!("{}", usage_text());
                Ok(0)
            }
            "init" => {
                let config_path = PathBuf::from(opt(rest, "--config").unwrap_or_else(|| "engagement.json".into()));
                // Refuse to silently overwrite an existing engagement:
                // a re-run with fewer targets would quietly shrink scope.
                if config_path.exists() && !rest.iter().any(|a| a == "--force") {
                    return Err(format!(
                        "config {} already exists; refusing to overwrite it (pass --force to replace it, or choose another --config path)",
                        config_path.display()
                    ));
                }
                let state = PathBuf::from(opt(rest, "--state").unwrap_or_else(|| "state".into()));
                let allow = opts(rest, "--allow");
                // Strict parsing: a typo must fail loudly, never be
                // silently dropped while the rest succeeds.
                let mut ports: Vec<u16> = Vec::new();
                for p in opt(rest, "--ports")
                    .unwrap_or_else(|| "18080".into())
                    .split(',')
                {
                    let p = p.trim();
                    ports.push(
                        p.parse()
                            .map_err(|_| format!("invalid port in --ports: {p:?}"))?,
                    );
                }
                let mut targets: Vec<Target> = Vec::new();
                for t in opts(rest, "--target") {
                    // Accept 127.0.0.1:18080 and [::1]:18080.
                    if let Ok(addr) = t.parse::<std::net::SocketAddr>() {
                        targets.push(Target {
                            host: addr.ip().to_string(),
                            port: addr.port(),
                        });
                        continue;
                    }
                    let (h, p) = t
                        .rsplit_once(':')
                        .ok_or_else(|| format!("invalid --target {t:?}: expected IP:port"))?;
                    targets.push(Target {
                        host: h.trim_matches(|c| c == '[' || c == ']').to_string(),
                        port: p
                            .parse()
                            .map_err(|_| format!("invalid port in --target {t:?}"))?,
                    });
                }
                let cfg = Config {
                    name: opt(rest, "--name").unwrap_or_else(|| "engagement".into()),
                    authorized_by: opt(rest, "--authorized-by").unwrap_or_default(),
                    allow_cidrs: if allow.is_empty() {
                        vec!["127.0.0.1/32".into()]
                    } else {
                        allow
                    },
                    deny_cidrs: opts(rest, "--deny"),
                    ports,
                    window_start_unix: 0,
                    window_end_unix: 0,
                    budget_total: 200,
                    rate_per_min: 60,
                    targets,
                };
                cfg.validate()?;
                std::fs::write(&config_path, serde_json::to_string_pretty(&cfg).unwrap())
                    .map_err(|e| e.to_string())?;
                let gw = gateway::Gateway::new(cfg, &state)?;
                println!("config written: {}", config_path.display());
                println!("state dir: {} (keep this OUTSIDE the sandbox)", state.display());
                println!("operator map:\n{}", gw.operator_map());
                Ok(0)
            }
            "serve" => {
                let cfg = Config::load(&PathBuf::from(
                    opt(rest, "--config").unwrap_or_else(|| "engagement.json".into()),
                ))?;
                let state = PathBuf::from(opt(rest, "--state").unwrap_or_else(|| "state".into()));
                let socket = PathBuf::from(opt(rest, "--socket").unwrap_or_else(|| "/tmp/vault-hound.sock".into()));
                let workspace = PathBuf::from(
                    opt(rest, "--workspace").unwrap_or_else(|| "workspace".into()));
                gateway::serve(cfg, &state, &socket, Some(&workspace))?;
                Ok(0)
            }
            "serve-mcp" => {
                let cfg = Config::load(&PathBuf::from(
                    opt(rest, "--config").unwrap_or_else(|| "engagement.json".into()),
                ))?;
                let state = PathBuf::from(opt(rest, "--state").unwrap_or_else(|| "state".into()));
                let workspace = PathBuf::from(
                    opt(rest, "--workspace").unwrap_or_else(|| "workspace".into()));
                let port: u16 = opt(rest, "--port")
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(8787);
                // Token from environment only; never a CLI argument
                // (visible in ps) and never written to state/ledger.
                let token = std::env::var("VAULTHOUND_TOKEN").map_err(|_| {
                    "VAULTHOUND_TOKEN environment variable is required for serve-mcp".to_string()
                })?;
                gateway::serve_mcp_http(cfg, &state, Some(&workspace), port, token)?;
                Ok(0)
            }
            "sandbox" => {
                let socket = PathBuf::from(opt(rest, "--socket").ok_or("--socket is required")?);
                let workspace = PathBuf::from(opt(rest, "--workspace").unwrap_or_else(|| "workspace".into()));
                let sep = rest.iter().position(|a| a == "--").ok_or("expected -- before the agent command")?;
                let agent_cmd: Vec<String> = rest[sep + 1..].to_vec();
                if agent_cmd.is_empty() {
                    return Err("no agent command after --".into());
                }
                sandbox::run_sandbox(&socket, &workspace, &agent_cmd)
            }
            "agent-call" => {
                let tool = rest.first().ok_or("tool name required")?;
                let call_args: serde_json::Value = match rest.get(1) {
                    Some(s) => serde_json::from_str(s).map_err(|e| format!("args must be JSON: {e}"))?,
                    None => serde_json::json!({}),
                };
                let socket = std::env::var("VH_SOCKET")
                    .unwrap_or_else(|_| sandbox::SOCKET_IN_SANDBOX.to_string());
                let resp = gateway::agent_call(&PathBuf::from(socket), tool, call_args)?;
                println!("{}", serde_json::to_string_pretty(&resp).unwrap());
                Ok(if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                    0
                } else {
                    1
                })
            }
            "verify" => {
                let state = PathBuf::from(opt(rest, "--state").unwrap_or_else(|| "state".into()));
                let n = ledger::verify_state(&state)?;
                println!("ledger OK: {n} entries, hash chain + Ed25519 signatures valid");
                Ok(0)
            }
            "map" => {
                let cfg = Config::load(&PathBuf::from(
                    opt(rest, "--config").unwrap_or_else(|| "engagement.json".into()),
                ))?;
                let state = PathBuf::from(opt(rest, "--state").unwrap_or_else(|| "state".into()));
                let gw = gateway::Gateway::new(cfg, &state)?;
                println!("{}", gw.operator_map());
                Ok(0)
            }
            "demo-target" => {
                let port: u16 = opt(rest, "--port")
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(18080);
                vault_hound::demo::run_demo_target(port)?;
                Ok(0)
            }
            "--version" | "version" => {
                println!("vault-hound 0.1.0");
                Ok(0)
            }
            other => {
                eprintln!("error: unknown command {other:?}\n");
                usage()
            }
        }
    })();
    match result {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}
