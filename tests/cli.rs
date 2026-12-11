//! CLI regression tests from the practical trial (docs/practical-trial.md):
//! --help must succeed, init must not silently drop invalid values or
//! overwrite an existing engagement config.

use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_vault-hound")
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().expect("run binary")
}

fn tmpdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vh-cli-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn help_exits_zero_on_stdout() {
    for flag in ["--help", "-h", "help"] {
        let out = run(&[flag]);
        assert!(out.status.success(), "{flag}: {:?}", out.status);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("serve-mcp"), "{flag} stdout: {stdout}");
    }
}

#[test]
fn unknown_command_names_itself() {
    let out = run(&["frobnicate"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unknown command"), "{stderr}");
    assert!(stderr.contains("frobnicate"), "{stderr}");
}

#[test]
fn init_rejects_invalid_target_and_port_instead_of_dropping_them() {
    let dir = tmpdir("strict");
    let cfg = dir.join("e.json");
    let state = dir.join("state");
    let out = run(&[
        "init",
        "--config", cfg.to_str().unwrap(),
        "--state", state.to_str().unwrap(),
        "--ports", "18080,abc",
        "--target", "127.0.0.1:18080",
        "--target", "garbage",
        "--authorized-by", "self-owned lab",
    ]);
    assert!(!out.status.success());
    assert!(!cfg.exists(), "no config may be written on invalid input");

    let out = run(&[
        "init",
        "--config", cfg.to_str().unwrap(),
        "--state", state.to_str().unwrap(),
        "--ports", "18080",
        "--target", "127.0.0.1:18080",
        "--target", "garbage",
        "--authorized-by", "self-owned lab",
    ]);
    assert!(!out.status.success());
    assert!(!cfg.exists());
}

#[test]
fn init_refuses_to_overwrite_existing_config_without_force() {
    let dir = tmpdir("overwrite");
    let cfg = dir.join("e.json");
    let state = dir.join("state");
    let args = [
        "init",
        "--config", cfg.to_str().unwrap(),
        "--state", state.to_str().unwrap(),
        "--ports", "18080",
        "--target", "127.0.0.1:18080",
        "--authorized-by", "self-owned lab",
    ];
    assert!(run(&args).status.success());
    let second = run(&args);
    assert!(!second.status.success(), "re-init must refuse to overwrite");
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stderr.contains("--force"), "{stderr}");
    let mut forced = args.to_vec();
    forced.push("--force");
    assert!(run(&forced).status.success());
}

#[test]
fn init_accepts_bracketed_ipv6_target() {
    let dir = tmpdir("ipv6");
    let cfg = dir.join("e.json");
    let state = dir.join("state");
    let out = run(&[
        "init",
        "--config", cfg.to_str().unwrap(),
        "--state", state.to_str().unwrap(),
        "--allow", "::1/128",
        "--ports", "18080",
        "--target", "[::1]:18080",
        "--authorized-by", "self-owned lab",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
