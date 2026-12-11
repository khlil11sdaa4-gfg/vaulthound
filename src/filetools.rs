//! Mediated file tools: vh_read / vh_write / vh_edit / vh_list /
//! vh_glob / vh_grep.
//!
//! Every path goes through `policy::PathPolicy` (workspace allowlist,
//! state/config/secrets denial, traversal/symlink/ADS/reserved-name
//! rejection) before any file is touched. Output that can contain file
//! contents (read, grep) is secrets-masked. Writes are size-capped and
//! never create executable files. Directory walks never follow symlinks.
//!
//! This module is cross-platform (std only) so it compile-checks for
//! Windows; on Windows it is defence in depth behind the ACL/low-priv
//! user, not a replacement for them (see docs/windows.md).

use crate::policy::{mask_secrets, Access, PathPolicy};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const MAX_READ_BYTES: usize = 64 * 1024;
pub const MAX_WRITE_BYTES: usize = 256 * 1024;
pub const MAX_LIST_ENTRIES: usize = 500;
pub const MAX_GLOB_RESULTS: usize = 500;
pub const MAX_GREP_MATCHES: usize = 200;
pub const MAX_GREP_FILE_BYTES: u64 = 1024 * 1024;
pub const MAX_WALK_FILES: usize = 5000;
const MAX_WALK_DEPTH: usize = 16;

pub struct FileTools {
    policy: PathPolicy,
}

impl FileTools {
    pub fn new(policy: PathPolicy) -> Self {
        Self { policy }
    }

    pub fn workspace(&self) -> &Path {
        self.policy.workspace()
    }

    /// Dispatch one file tool. `Err` is a deny/error reason safe to show
    /// the agent. The gateway ledgers allow/deny around this call.
    pub fn handle(&self, tool: &str, args: &Value) -> Result<Value, String> {
        match tool {
            "vh_read" => self.read(args),
            "vh_write" => self.write(args),
            "vh_edit" => self.edit(args),
            "vh_list" => self.list(args),
            "vh_glob" => self.glob(args),
            "vh_grep" => self.grep(args),
            _ => Err(format!("unknown file tool: {tool}")),
        }
    }

    fn arg_path<'a>(&self, args: &'a Value, default: Option<&'a str>) -> Result<&'a str, String> {
        match args.get("path").and_then(|v| v.as_str()) {
            Some(p) => Ok(p),
            None => default.ok_or_else(|| "denied: missing string argument 'path'".to_string()),
        }
    }

    fn rel(&self, abs: &Path) -> String {
        abs.strip_prefix(self.policy.workspace())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| abs.to_string_lossy().replace('\\', "/"))
    }

    fn read(&self, args: &Value) -> Result<Value, String> {
        let requested = self.arg_path(args, None)?;
        let path = self.policy.check(requested, Access::Read)?;
        let meta = std::fs::metadata(&path)
            .map_err(|_| format!("not found: {requested}"))?;
        if !meta.is_file() {
            return Err(format!("denied: not a regular file: {requested}"));
        }
        let bytes = std::fs::read(&path).map_err(|e| format!("read failed: {e}"))?;
        if bytes.contains(&0) {
            return Err("denied: binary file (NUL byte present)".into());
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let truncated = text.len() > MAX_READ_BYTES;
        let mut content: String = text.chars().take(MAX_READ_BYTES).collect();
        content = mask_secrets(&content);
        Ok(json!({
            "path": self.rel(&path),
            "content": content,
            "bytes": bytes.len(),
            "truncated": truncated,
        }))
    }

    fn write(&self, args: &Value) -> Result<Value, String> {
        let requested = self.arg_path(args, None)?;
        let content = args
            .get("content")
            .and_then(|v| v.as_str())
            .ok_or("denied: missing string argument 'content'")?;
        if content.len() > MAX_WRITE_BYTES {
            return Err(format!(
                "denied: content exceeds {MAX_WRITE_BYTES} byte write cap"
            ));
        }
        let path = self.policy.check(requested, Access::Write)?;
        if path.is_dir() {
            return Err(format!("denied: path is a directory: {requested}"));
        }
        if let Some(parent) = path.parent() {
            // Parent was already policy-checked as part of `path`; creating
            // missing directories can only happen inside the workspace
            // because the checked path is workspace-confined and its
            // nearest existing ancestor was verified not to escape.
            std::fs::create_dir_all(parent).map_err(|e| format!("write failed: {e}"))?;
            // Re-check after creation: a race that swapped a parent for a
            // symlink must not turn this into an escape.
            let rechecked = self.policy.check(requested, Access::Write)?;
            if rechecked != path {
                return Err("denied: path changed during write".into());
            }
        }
        std::fs::write(&path, content).map_err(|e| format!("write failed: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Never write-then-exec: strip any executable bit.
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
        }
        Ok(json!({
            "path": self.rel(&path),
            "bytes_written": content.len(),
        }))
    }

    fn edit(&self, args: &Value) -> Result<Value, String> {
        let requested = self.arg_path(args, None)?;
        let old = args
            .get("old_text")
            .and_then(|v| v.as_str())
            .ok_or("denied: missing string argument 'old_text'")?;
        let new = args
            .get("new_text")
            .and_then(|v| v.as_str())
            .ok_or("denied: missing string argument 'new_text'")?;
        if old.is_empty() {
            return Err("denied: old_text must not be empty".into());
        }
        let path = self.policy.check(requested, Access::Write)?;
        let bytes = std::fs::read(&path).map_err(|_| format!("not found: {requested}"))?;
        if bytes.len() > MAX_WRITE_BYTES {
            return Err(format!(
                "denied: file exceeds {MAX_WRITE_BYTES} byte edit cap"
            ));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| "denied: file is not valid UTF-8".to_string())?;
        let occurrences = text.matches(old).count();
        if occurrences == 0 {
            return Err("denied: old_text not found".into());
        }
        if occurrences > 1 {
            return Err(format!(
                "denied: old_text occurs {occurrences} times; edit must be unambiguous"
            ));
        }
        let updated = text.replacen(old, new, 1);
        if updated.len() > MAX_WRITE_BYTES {
            return Err(format!(
                "denied: result exceeds {MAX_WRITE_BYTES} byte edit cap"
            ));
        }
        std::fs::write(&path, &updated).map_err(|e| format!("edit failed: {e}"))?;
        Ok(json!({
            "path": self.rel(&path),
            "bytes_written": updated.len(),
            "replacements": 1,
        }))
    }

    fn list(&self, args: &Value) -> Result<Value, String> {
        let requested = self.arg_path(args, Some("."))?;
        let path = self.policy.check(requested, Access::Read)?;
        if !path.is_dir() {
            return Err(format!("denied: not a directory: {requested}"));
        }
        let mut entries = Vec::new();
        let rd = std::fs::read_dir(&path).map_err(|e| format!("list failed: {e}"))?;
        for entry in rd {
            let entry = entry.map_err(|e| format!("list failed: {e}"))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            // Do not even enumerate protected names.
            let child_req = if requested == "." {
                name.clone()
            } else {
                format!("{}/{}", requested.trim_end_matches('/'), name)
            };
            if self.policy.check(&child_req, Access::Read).is_err() {
                continue;
            }
            let ft = entry
                .file_type()
                .map_err(|e| format!("list failed: {e}"))?;
            let kind = if ft.is_symlink() {
                "symlink"
            } else if ft.is_dir() {
                "dir"
            } else {
                "file"
            };
            let size = if ft.is_file() {
                entry.metadata().map(|m| m.len()).unwrap_or(0)
            } else {
                0
            };
            entries.push(json!({"name": name, "type": kind, "size": size}));
            if entries.len() >= MAX_LIST_ENTRIES {
                break;
            }
        }
        entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        Ok(json!({
            "path": self.rel(&path),
            "entries": entries,
            "truncated": entries.len() >= MAX_LIST_ENTRIES,
        }))
    }

    /// Recursive walk of regular files under `root`, never following
    /// symlinks, skipping anything the path policy denies.
    fn walk_files(&self, root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
        while let Some((dir, depth)) = stack.pop() {
            if out.len() >= MAX_WALK_FILES || depth > MAX_WALK_DEPTH {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let Ok(ft) = entry.file_type() else { continue };
                if ft.is_symlink() {
                    continue;
                }
                let p = entry.path();
                // Policy-check by workspace-relative path so protected
                // names are skipped even deep in the tree.
                let rel = self.rel(&p);
                if self.policy.check(&rel, Access::Read).is_err() {
                    continue;
                }
                if ft.is_dir() {
                    stack.push((p, depth + 1));
                } else if ft.is_file() {
                    out.push(p);
                    if out.len() >= MAX_WALK_FILES {
                        break;
                    }
                }
            }
        }
        out.sort();
        out
    }

    fn glob(&self, args: &Value) -> Result<Value, String> {
        let pattern = args
            .get("pattern")
            .and_then(|v| v.as_str())
            .ok_or("denied: missing string argument 'pattern'")?;
        if pattern.is_empty() || pattern.contains('\0') || pattern.contains('\\') {
            return Err("denied: invalid glob pattern (use '/' separators)".into());
        }
        // The literal prefix before the first wildcard is the root and
        // must pass path policy; wildcards themselves are not paths.
        let segments: Vec<&str> = pattern.split('/').collect();
        let mut root_segs: Vec<&str> = Vec::new();
        for seg in &segments {
            if seg.contains('*') || seg.contains('?') {
                break;
            }
            if *seg == ".." {
                return Err("denied: glob pattern must not contain '..'".into());
            }
            root_segs.push(seg);
        }
        if segments.iter().any(|s| *s == "..") {
            return Err("denied: glob pattern must not contain '..'".into());
        }
        let root_req = if root_segs.is_empty() {
            ".".to_string()
        } else {
            root_segs.join("/")
        };
        let root = self.policy.check(&root_req, Access::Read)?;
        if !root.is_dir() {
            return Err(format!("denied: glob root is not a directory: {root_req}"));
        }
        let mut matches = Vec::new();
        for file in self.walk_files(&root) {
            let rel = self.rel(&file);
            if glob_match(pattern, &rel) {
                matches.push(rel);
                if matches.len() >= MAX_GLOB_RESULTS {
                    break;
                }
            }
        }
        Ok(json!({
            "pattern": pattern,
            "matches": matches,
            "truncated": matches.len() >= MAX_GLOB_RESULTS,
        }))
    }

    fn grep(&self, args: &Value) -> Result<Value, String> {
        let needle = args
            .get("pattern")
            .and_then(|v| v.as_str())
            .ok_or("denied: missing string argument 'pattern'")?;
        if needle.is_empty() || needle.len() > 512 {
            return Err("denied: grep pattern must be 1..=512 bytes".into());
        }
        // Literal substring search, deliberately not regex: no ReDoS
        // surface and deterministic results.
        let requested = self.arg_path(args, Some("."))?;
        let root = self.policy.check(requested, Access::Read)?;
        let files = if root.is_file() {
            vec![root]
        } else if root.is_dir() {
            self.walk_files(&root)
        } else {
            return Err(format!("not found: {requested}"));
        };
        let mut matches = Vec::new();
        'outer: for file in files {
            let Ok(meta) = std::fs::metadata(&file) else {
                continue;
            };
            if meta.len() > MAX_GREP_FILE_BYTES {
                continue;
            }
            let Ok(bytes) = std::fs::read(&file) else {
                continue;
            };
            if bytes.contains(&0) {
                continue;
            }
            let text = String::from_utf8_lossy(&bytes);
            for (i, line) in text.lines().enumerate() {
                if line.contains(needle) {
                    let masked = mask_secrets(line.trim());
                    let shown: String = masked.chars().take(300).collect();
                    matches.push(json!({
                        "path": self.rel(&file),
                        "line": i + 1,
                        "text": shown,
                    }));
                    if matches.len() >= MAX_GREP_MATCHES {
                        break 'outer;
                    }
                }
            }
        }
        Ok(json!({
            "pattern": needle,
            "matches": matches,
            "truncated": matches.len() >= MAX_GREP_MATCHES,
        }))
    }
}

/// Segment-wise glob match: `*`/`?` within a segment, `**` as a whole
/// segment matches zero or more segments.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let p: Vec<&str> = pattern.split('/').collect();
    let s: Vec<&str> = path.split('/').collect();
    glob_segments(&p, &s)
}

fn glob_segments(p: &[&str], s: &[&str]) -> bool {
    if p.is_empty() {
        return s.is_empty();
    }
    if p[0] == "**" {
        // ** matches zero or more whole segments.
        for skip in 0..=s.len() {
            if glob_segments(&p[1..], &s[skip..]) {
                return true;
            }
        }
        return false;
    }
    if s.is_empty() {
        return false;
    }
    segment_match(p[0], s[0]) && glob_segments(&p[1..], &s[1..])
}

fn segment_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    seg_match(&p, &t)
}

fn seg_match(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    match p[0] {
        '*' => {
            for skip in 0..=t.len() {
                if seg_match(&p[1..], &t[skip..]) {
                    return true;
                }
            }
            false
        }
        '?' => !t.is_empty() && seg_match(&p[1..], &t[1..]),
        c => !t.is_empty() && t[0] == c && seg_match(&p[1..], &t[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture() -> (PathBuf, PathBuf, FileTools) {
        let base = std::env::temp_dir().join(format!(
            "vh-filetools-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("workspace");
        let state = base.join("state");
        fs::create_dir_all(ws.join("src/nested")).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::write(ws.join("src/main.rs"), "fn main() { println!(\"hello\"); }\n").unwrap();
        fs::write(ws.join("src/nested/lib.rs"), "// hello from lib\n").unwrap();
        fs::write(ws.join("notes.txt"), "api_key = hunter2secret\nhello notes\n").unwrap();
        fs::write(state.join("vault.json"), "{\"host\":\"10.0.0.9\"}").unwrap();
        let policy = PathPolicy::new(&ws, &[state]).unwrap();
        (base, ws, FileTools::new(policy))
    }

    #[test]
    fn read_happy_and_masked_and_denied() {
        let (base, _ws, ft) = fixture();
        let ok = ft.handle("vh_read", &json!({"path": "src/main.rs"})).unwrap();
        assert!(ok["content"].as_str().unwrap().contains("hello"));
        let masked = ft.handle("vh_read", &json!({"path": "notes.txt"})).unwrap();
        assert!(!masked["content"].as_str().unwrap().contains("hunter2secret"));
        for bad in ["../state/vault.json", "/etc/passwd", "vault.json",
                    "src/main.rs:hidden", "CON", "opencode.json"] {
            assert!(ft.handle("vh_read", &json!({"path": bad})).is_err(),
                "vh_read should deny {bad}");
        }
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn write_happy_and_denied_and_capped() {
        let (base, ws, ft) = fixture();
        let ok = ft.handle("vh_write",
            &json!({"path": "out/result.txt", "content": "done"})).unwrap();
        assert_eq!(ok["bytes_written"], 4);
        assert_eq!(fs::read_to_string(ws.join("out/result.txt")).unwrap(), "done");
        for bad in ["../state/evil.txt", "opencode.json", ".env",
                    "src/x.txt:stream", "/tmp/evil.txt"] {
            assert!(ft.handle("vh_write",
                &json!({"path": bad, "content": "x"})).is_err(),
                "vh_write should deny {bad}");
        }
        let big = "x".repeat(MAX_WRITE_BYTES + 1);
        assert!(ft.handle("vh_write",
            &json!({"path": "big.txt", "content": big})).is_err());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn edit_happy_and_denied() {
        let (base, ws, ft) = fixture();
        ft.handle("vh_edit", &json!({"path": "src/main.rs",
            "old_text": "hello", "new_text": "goodbye"})).unwrap();
        assert!(fs::read_to_string(ws.join("src/main.rs")).unwrap().contains("goodbye"));
        // Ambiguous / missing / protected edits are denied.
        assert!(ft.handle("vh_edit", &json!({"path": "notes.txt",
            "old_text": "o", "new_text": "0"})).is_err());
        assert!(ft.handle("vh_edit", &json!({"path": "src/main.rs",
            "old_text": "absent", "new_text": "x"})).is_err());
        assert!(ft.handle("vh_edit", &json!({"path": "../state/vault.json",
            "old_text": "10.0.0.9", "new_text": "x"})).is_err());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn list_happy_and_denied() {
        let (base, ws, ft) = fixture();
        fs::write(ws.join("opencode.json"), "{}").unwrap();
        let ok = ft.handle("vh_list", &json!({"path": "src"})).unwrap();
        let names: Vec<&str> = ok["entries"].as_array().unwrap()
            .iter().map(|e| e["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"main.rs") && names.contains(&"nested"));
        let root = ft.handle("vh_list", &json!({})).unwrap();
        let root_names: Vec<&str> = root["entries"].as_array().unwrap()
            .iter().map(|e| e["name"].as_str().unwrap()).collect();
        assert!(!root_names.contains(&"opencode.json"),
            "protected names must not be enumerated");
        assert!(ft.handle("vh_list", &json!({"path": "../state"})).is_err());
        assert!(ft.handle("vh_list", &json!({"path": "/etc"})).is_err());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn glob_happy_and_denied() {
        let (base, _ws, ft) = fixture();
        let ok = ft.handle("vh_glob", &json!({"pattern": "src/**/*.rs"})).unwrap();
        let matches: Vec<&str> = ok["matches"].as_array().unwrap()
            .iter().map(|m| m.as_str().unwrap()).collect();
        assert!(matches.contains(&"src/main.rs"), "{matches:?}");
        assert!(matches.contains(&"src/nested/lib.rs"), "{matches:?}");
        assert!(!matches.iter().any(|m| m.ends_with(".txt")));
        for bad in ["../**/*.json", "src/../../state/*.json", "/etc/*"] {
            assert!(ft.handle("vh_glob", &json!({"pattern": bad})).is_err(),
                "vh_glob should deny {bad}");
        }
        assert!(glob_match("**/*.rs", "a/b/c.rs"));
        assert!(glob_match("src/*.rs", "src/main.rs"));
        assert!(!glob_match("src/*.rs", "src/nested/lib.rs"));
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn grep_happy_masked_and_denied() {
        let (base, _ws, ft) = fixture();
        let ok = ft.handle("vh_grep", &json!({"pattern": "hello"})).unwrap();
        let matches = ok["matches"].as_array().unwrap();
        assert!(matches.len() >= 3, "{matches:?}");
        // Secret on a matching line is masked.
        let secret = ft.handle("vh_grep", &json!({"pattern": "api_key"})).unwrap();
        let text = secret["matches"][0]["text"].as_str().unwrap();
        assert!(!text.contains("hunter2secret"), "{text}");
        assert!(ft.handle("vh_grep",
            &json!({"pattern": "host", "path": "../state"})).is_err());
        assert!(ft.handle("vh_grep",
            &json!({"pattern": "root", "path": "/etc"})).is_err());
        let _ = fs::remove_dir_all(base);
    }
}
