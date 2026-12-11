//! Agent sandbox launcher (Linux, bubblewrap).
//!
//! This is the piece CaesarHacks does not have. The coding agent — with its
//! bash, read, and write tools fully enabled — runs inside bubblewrap with:
//!   * user / pid / net / ipc / uts / cgroup namespaces unshared,
//!   * read-only system binds (/usr, /lib, /lib64) and nothing else from the host,
//!   * exactly one writable bind: the agent workspace at /workspace,
//!   * exactly one channel out: the gateway Unix socket at /run/vault-hound.sock,
//!   * a cleared environment, an empty tmpfs /tmp and /proc,
//!   * the vault-hound client binary bound read-only at /vault-hound.
//!
//! The engagement config, state/, vault.json, ledger, evidence and
//! quarantine directories are NOT bound at all — they do not exist in the
//! sandbox mount namespace, so no bash command can read them, and the
//! unshared network namespace means no direct connection to the target
//! (or anywhere) is possible. The gateway socket is the only way out,
//! and the gateway scope-checks and ledgers every request.

use std::path::Path;
use std::process::Command;

pub const SOCKET_IN_SANDBOX: &str = "/run/vault-hound.sock";

/// Build the bubblewrap argument vector. Kept separate from execution so
/// tests can assert that state/config paths never appear in it.
pub fn bwrap_args(socket: &Path, workspace: &Path, client_binary: &Path, cmd: &[String]) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "--unshare-user".into(),
        "--uid".into(),
        "1000".into(),
        "--gid".into(),
        "1000".into(),
        "--unshare-all".into(), // pid, net, ipc, uts, cgroup
        "--hostname".into(),
        "vault-hound".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
        "--clearenv".into(),
        "--setenv".into(),
        "PATH".into(),
        "/usr/bin:/bin".into(),
        "--setenv".into(),
        "HOME".into(),
        "/workspace".into(),
        "--setenv".into(),
        "VH_SOCKET".into(),
        SOCKET_IN_SANDBOX.into(),
    ];
    for dir in ["/usr", "/lib", "/lib64"] {
        if Path::new(dir).exists() {
            a.push("--ro-bind".into());
            a.push(dir.into());
            a.push(dir.into());
        }
    }
    for (src, dst) in [("usr/bin", "/bin"), ("usr/sbin", "/sbin")] {
        a.push("--symlink".into());
        a.push(src.into());
        a.push(dst.into());
    }
    a.extend([
        "--dev".into(),
        "/dev".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        // An empty tmpfs /proc: the host process table (and with it gateway
        // command lines) is not visible. A real procfs mount is refused in
        // some container setups; an empty one is strictly more isolated.
        "--tmpfs".into(),
        "/proc".into(),
        "--dir".into(),
        "/run".into(),
        "--dir".into(),
        "/workspace".into(),
        "--bind".into(),
        workspace.display().to_string(),
        "/workspace".into(),
        "--bind".into(),
        socket.display().to_string(),
        SOCKET_IN_SANDBOX.into(),
        "--ro-bind".into(),
        client_binary.display().to_string(),
        "/vault-hound".into(),
        "--chdir".into(),
        "/workspace".into(),
        // Sandbox root itself read-only; /workspace and /tmp are separate
        // mounts and stay writable, the socket mount stays usable.
        "--remount-ro".into(),
        "/".into(),
        "--".into(),
    ]);
    a.extend(cmd.iter().cloned());
    a
}

pub fn run_sandbox(socket: &Path, workspace: &Path, cmd: &[String]) -> Result<i32, String> {
    if !socket.exists() {
        return Err(format!(
            "gateway socket {} does not exist — start the gateway first",
            socket.display()
        ));
    }
    std::fs::create_dir_all(workspace).map_err(|e| e.to_string())?;
    let client = std::env::current_exe().map_err(|e| e.to_string())?;
    let args = bwrap_args(socket, workspace, &client, cmd);
    let status = Command::new("bwrap")
        .args(&args)
        .status()
        .map_err(|e| format!("cannot run bwrap (bubblewrap): {e}"))?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn state_and_config_never_appear_in_sandbox_args() {
        let args = bwrap_args(
            &PathBuf::from("/tmp/vh/gw.sock"),
            &PathBuf::from("/tmp/vh/workspace"),
            &PathBuf::from("/tmp/vh/vault-hound"),
            &["/bin/bash".into()],
        );
        let joined = args.join(" ");
        for forbidden in ["state", "vault.json", "engagement", "ledger", "evidence", "quarantine"] {
            assert!(
                !joined.contains(forbidden),
                "sandbox args must not reference {forbidden}: {joined}"
            );
        }
        assert!(joined.contains("--unshare-all"));
        assert!(joined.contains("--clearenv"));
        assert!(joined.contains(SOCKET_IN_SANDBOX));
    }
}
