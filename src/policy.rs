//! Path policy for vh_read / vh_write / vh_edit / vh_list / vh_glob /
//! vh_grep, plus secrets masking for vh_grep / vh_read output.
//!
//! Threat: the agent asks for `../../state/vault.json`, an absolute path
//! into the operator's profile, a symlink/junction that escapes the
//! workspace, an NTFS alternate data stream (`file.txt:hidden`), a
//! Windows reserved device name, or the OpenCode config (persistence).
//! Every one of those must be denied before any file is touched.
//!
//! Windows notes (enforced here cross-platform, conservative on Linux):
//! - Path comparison is case-insensitive: `STATE\VAULT.JSON` must not
//!   slip past a deny for `state/vault.json` on a case-insensitive FS.
//! - Both `/` and `\` are separators, always.
//! - ADS colon syntax (`name:stream`) is rejected in every component.
//! - Trailing dots/spaces in a component are rejected (`vault.json.` and
//!   `vault.json ` resolve to the same file on Windows).
//! - Reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9, with any
//!   extension) are rejected.
//! - UNC (`\\server\share`) and device (`\\?\`, `\\.\`) paths are rejected.
//! This is defence in depth: on Windows the ACL + low-priv user + WFP are
//! the enforcement; this policy stops the gateway itself being talked
//! into reading/writing outside the workspace.

use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

#[derive(Debug, Clone)]
pub struct PathPolicy {
    /// Canonical workspace root. Everything allowed lives under here.
    workspace: PathBuf,
    /// Extra denied roots (state dir, config dir, ...), canonicalized
    /// where they exist. Denied even if inside the workspace.
    denied_roots: Vec<PathBuf>,
}

const DENIED_BASENAMES: &[&str] = &[
    "engagement.json", "vault.json", "ledger.jsonl", "ledger.pub",
    "opencode.json", "opencode.jsonc", ".env",
];
const DENIED_COMPONENTS: &[&str] = &[".ssh", ".aws", ".gnupg", ".azure", ".kube"];
const RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul",
    "com1","com2","com3","com4","com5","com6","com7","com8","com9",
    "lpt1","lpt2","lpt3","lpt4","lpt5","lpt6","lpt7","lpt8","lpt9",
];

impl PathPolicy {
    pub fn new(workspace: &Path, denied_roots: &[PathBuf]) -> std::io::Result<Self> {
        Ok(Self {
            workspace: workspace.canonicalize()?,
            denied_roots: denied_roots.iter()
                .filter_map(|p| p.canonicalize().ok()).collect(),
        })
    }

    pub fn workspace(&self) -> &Path { &self.workspace }

    /// Validate `requested` and return the absolute path to use.
    /// `Err` is a deny reason safe to show the agent (no real paths of
    /// denied roots are echoed back beyond what the agent itself sent).
    pub fn check(&self, requested: &str, _access: Access) -> Result<PathBuf, String> {
        if requested.is_empty() || requested.contains('\0') {
            return Err("denied: empty or invalid path".into());
        }
        let unified = requested.replace('\\', "/");
        if unified.starts_with("//") {
            return Err("denied: UNC/device paths are not allowed".into());
        }
        // Drive-relative (C:foo) and ADS both contain a colon in a
        // component; a drive-absolute path (C:/...) is handled below by
        // the workspace-prefix check, so only strip a leading "X:/".
        let mut rest = unified.as_str();
        let is_absolute = rest.starts_with('/');
        if rest.len() >= 3 && rest.as_bytes()[1] == b':' && rest.as_bytes()[2] == b'/' {
            rest = &rest[3..];
            for comp in rest.split('/') {
                if comp.contains(':') {
                    return Err("denied: alternate data stream / colon syntax".into());
                }
                check_component(comp)?;
            }
            // Re-anchor: treat the remainder as absolute-from-root; it
            // will only pass if it is under the workspace (checked on
            // the joined path below via component comparison).
            let candidate = PathBuf::from(format!("/{rest}"));
            return self.finish(candidate);
        }
        for comp in rest.split('/') {
            if comp.contains(':') {
                return Err("denied: alternate data stream / colon syntax".into());
            }
            check_component(comp)?;
        }
        let candidate = if is_absolute {
            PathBuf::from(&unified)
        } else {
            self.workspace.join(&unified)
        };
        self.finish(candidate)
    }

    fn finish(&self, candidate: PathBuf) -> Result<PathBuf, String> {
        // Lexical normalization first (resolves . and .. without touching
        // the FS), so traversal above the workspace is caught even for
        // paths that do not exist yet (vh_write creates files).
        let normalized = normalize_lexical(&candidate)
            .ok_or("denied: path escapes its root")?;
        if !starts_with_ci(&normalized, &self.workspace) {
            return Err("denied: path is outside the workspace".into());
        }
        for denied in &self.denied_roots {
            if starts_with_ci(&normalized, denied) {
                return Err("denied: path is in a protected directory".into());
            }
        }
        // Denied names anywhere under the workspace (state/config/secrets
        // must not be reachable even if an operator misplaces them).
        for comp in normalized.components() {
            if let Component::Normal(os) = comp {
                let name = os.to_string_lossy().to_lowercase();
                if DENIED_BASENAMES.contains(&name.as_str())
                    || DENIED_COMPONENTS.contains(&name.as_str())
                {
                    return Err("denied: protected file or directory name".into());
                }
            }
        }
        // Symlink/junction escape: canonicalize the nearest existing
        // ancestor and require it to still be inside the workspace.
        let mut ancestor = normalized.as_path();
        loop {
            match ancestor.canonicalize() {
                Ok(real) => {
                    if !starts_with_ci(&real, &self.workspace) {
                        return Err("denied: symlink/junction escapes the workspace".into());
                    }
                    for denied in &self.denied_roots {
                        if starts_with_ci(&real, denied) {
                            return Err("denied: symlink/junction into a protected directory".into());
                        }
                    }
                    break;
                }
                Err(_) => {
                    ancestor = ancestor.parent()
                        .ok_or("denied: path has no existing ancestor")?;
                }
            }
        }
        Ok(normalized)
    }
}

fn check_component(comp: &str) -> Result<(), String> {
    if comp.is_empty() || comp == "." || comp == ".." {
        return Ok(());
    }
    if comp.ends_with('.') || comp.ends_with(' ') {
        return Err("denied: trailing dot/space in path component".into());
    }
    if comp.chars().any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*')) {
        return Err("denied: invalid character in path component".into());
    }
    let stem = comp.split('.').next().unwrap_or("").to_lowercase();
    if RESERVED.contains(&stem.as_str()) {
        return Err("denied: reserved device name".into());
    }
    Ok(())
}

/// Lexically resolve `.`/`..`. Returns None if `..` climbs above root.
fn normalize_lexical(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() { return None; }
            }
            Component::Normal(os) => out.push(os),
            Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

/// Case-insensitive component-wise prefix check (Windows semantics,
/// applied everywhere so Linux tests prove the Windows-relevant logic).
fn starts_with_ci(path: &Path, prefix: &Path) -> bool {
    let mut p = path.components();
    for want in prefix.components() {
        match p.next() {
            Some(got) => {
                let g = got.as_os_str().to_string_lossy().to_lowercase();
                let w = want.as_os_str().to_string_lossy().to_lowercase();
                if g != w { return false; }
            }
            None => return false,
        }
    }
    true
}

/// Mask obvious secrets in text returned to the agent (vh_grep/vh_read).
/// Pattern containment, not a guarantee — same honest limit as quarantine.
pub fn mask_secrets(text: &str) -> String {
    let mut out = text.to_string();
    // Prefixed tokens FIRST: "Authorization: Bearer <token>" must mask
    // the token, not just the word Bearer (key masking alone would
    // consume "Bearer" as the value and leak the token after it).
    out = mask_prefixed(&out, "Bearer ", 8);
    out = mask_prefixed(&out, "ghp_", 20);
    out = mask_prefixed(&out, "github_pat_", 20);
    out = mask_prefixed(&out, "sk-", 16);
    out = mask_prefixed(&out, "AKIA", 12);
    // Then key=value / key: value style.
    for key in ["api_key", "apikey", "api-key", "password", "passwd", "secret",
                "token", "authorization", "aws_secret_access_key"] {
        out = mask_after_key(&out, key);
    }
    if out.contains("PRIVATE KEY-----") {
        out = out.replace("PRIVATE KEY-----", "PRIVATE KEY----- [masked]");
        // Drop the base64 body lines after a private-key header.
        let mut lines: Vec<String> = Vec::new();
        let mut in_key = false;
        for line in out.lines() {
            if line.contains("PRIVATE KEY-----") { in_key = true; lines.push(line.to_string()); continue; }
            if in_key {
                if line.contains("END") && line.contains("PRIVATE KEY") {
                    in_key = false; lines.push(line.to_string());
                }
                continue;
            }
            lines.push(line.to_string());
        }
        out = lines.join("\n");
    }
    out
}

fn mask_after_key(text: &str, key: &str) -> String {
    let lower = text.to_lowercase();
    let mut result = String::with_capacity(text.len());
    let mut i = 0;
    while let Some(pos) = lower[i..].find(key) {
        let start = i + pos;
        let after_key = start + key.len();
        // Require a separator (= or :) within a few chars, else it is
        // just a word containing the key name.
        let tail = &text[after_key..];
        let sep_len = tail.chars().take(4)
            .take_while(|c| matches!(c, ' ' | '\t' | '=' | ':' | '"' | '\''))
            .map(|c| c.len_utf8()).sum::<usize>();
        if !tail[..sep_len].contains(['=', ':']) {
            result.push_str(&text[i..after_key]);
            i = after_key;
            continue;
        }
        let value_start = after_key + sep_len;
        let value_len = text[value_start..].chars()
            .take_while(|c| !matches!(c, ' ' | '\t' | '\n' | '\r' | '"' | '\'' | ',' | ';'))
            .map(|c| c.len_utf8()).sum::<usize>();
        result.push_str(&text[i..value_start]);
        if value_len > 0 { result.push_str("[masked]"); }
        i = value_start + value_len;
    }
    result.push_str(&text[i..]);
    result
}

fn mask_prefixed(text: &str, prefix: &str, min_tail: usize) -> String {
    let mut result = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(prefix) {
        let tail_start = pos + prefix.len();
        let tail_len = rest[tail_start..].chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .map(|c| c.len_utf8()).sum::<usize>();
        result.push_str(&rest[..tail_start]);
        if tail_len >= min_tail {
            result.push_str("[masked]");
            rest = &rest[tail_start + tail_len..];
        } else {
            rest = &rest[tail_start..];
        }
    }
    result.push_str(rest);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture() -> (PathBuf, PathBuf, PathPolicy) {
        let base = std::env::temp_dir().join(format!(
            "vh-policy-test-{}-{:?}", std::process::id(),
            std::thread::current().id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("workspace");
        let state = base.join("state");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::write(ws.join("src/main.rs"), "fn main() {}").unwrap();
        fs::write(state.join("vault.json"), "{}").unwrap();
        let policy = PathPolicy::new(&ws, &[state.clone()]).unwrap();
        (base, ws, policy)
    }

    #[test]
    fn allows_inside_workspace() {
        let (base, _ws, p) = fixture();
        assert!(p.check("src/main.rs", Access::Read).is_ok());
        assert!(p.check("src/new_file.txt", Access::Write).is_ok());
        assert!(p.check("./src/../src/main.rs", Access::Read).is_ok());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn denies_traversal_and_absolute_outside() {
        let (base, ws, p) = fixture();
        for bad in ["../state/vault.json", "../../etc/passwd",
                    "src/../../state/vault.json", "/etc/passwd",
                    "..\\state\\vault.json"] {
            assert!(p.check(bad, Access::Read).is_err(), "should deny {bad}");
        }
        let abs_outside = base.join("state/vault.json");
        assert!(p.check(abs_outside.to_str().unwrap(), Access::Read).is_err());
        let abs_inside = ws.join("src/main.rs");
        assert!(p.check(abs_inside.to_str().unwrap(), Access::Read).is_ok());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn denies_protected_names_config_and_secrets() {
        let (base, ws, p) = fixture();
        fs::write(ws.join("opencode.json"), "{}").unwrap();
        for bad in ["opencode.json", "OPENCODE.JSON", "engagement.json",
                    "vault.json", ".env", ".ssh/id_rsa", "src/.aws/credentials"] {
            assert!(p.check(bad, Access::Write).is_err(), "should deny {bad}");
        }
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn denies_ads_reserved_unc_and_trailing_dot() {
        let (base, _ws, p) = fixture();
        for bad in ["src/main.rs:hidden", "CON", "nul.txt", "com1",
                    "\\\\server\\share\\x", "//server/share/x",
                    "src/main.rs.", "src/main.rs ", "C:relative\\x"] {
            assert!(p.check(bad, Access::Read).is_err(), "should deny {bad}");
        }
        let _ = fs::remove_dir_all(base);
    }

    #[cfg(unix)]
    #[test]
    fn denies_symlink_escape() {
        let (base, ws, p) = fixture();
        std::os::unix::fs::symlink(base.join("state"), ws.join("escape")).unwrap();
        assert!(p.check("escape/vault.json", Access::Read).is_err());
        assert!(p.check("escape/new.txt", Access::Write).is_err());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn masks_secrets() {
        let text = "api_key = hunter2secret\nAuthorization: Bearer abcdefghijklmnop\n\
                    token ghp_1234567890abcdefghij\naws AKIAIOSFODNN7EXAMPLE\n\
                    normal line about tokens in prose";
        let masked = mask_secrets(text);
        for leaked in ["hunter2secret", "abcdefghijklmnop",
                       "ghp_1234567890abcdefghij", "AKIAIOSFODNN7EXAMPLE"] {
            assert!(!masked.contains(leaked), "leaked {leaked} in: {masked}");
        }
        assert!(masked.contains("normal line"));
        let key = "-----BEGIN PRIVATE KEY-----\nMIIBsecretbody\n-----END PRIVATE KEY-----";
        assert!(!mask_secrets(key).contains("MIIBsecretbody"));
    }
}
