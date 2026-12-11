//! Signed, hash-chained ledger.
//!
//! Every gateway decision — including denials — is appended as one JSON
//! line: seq, timestamp, tool, handle, decision, detail, prev_hash, hash,
//! and an Ed25519 signature over the hash. The signing seed lives only in
//! the gateway state directory (outside the agent sandbox, mode 0600);
//! `verify` needs only ledger.jsonl + ledger.pub, so it can run on another
//! machine. Editing, deleting, or reordering any entry breaks verification.

use crate::{hex_decode, hex_encode, now_unix, os_random, sha256_hex};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub ts_unix: u64,
    pub tool: String,
    pub handle: String,
    pub decision: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
    pub sig: String,
}

fn entry_hash(seq: u64, ts: u64, tool: &str, handle: &str, decision: &str, detail: &str, prev: &str) -> String {
    // Length-prefixed fields so no field-boundary ambiguity is possible.
    let mut buf = Vec::new();
    for field in [
        seq.to_string(),
        ts.to_string(),
        tool.to_string(),
        handle.to_string(),
        decision.to_string(),
        detail.to_string(),
        prev.to_string(),
    ] {
        buf.extend_from_slice(field.len().to_string().as_bytes());
        buf.push(b':');
        buf.extend_from_slice(field.as_bytes());
        buf.push(b'\n');
    }
    sha256_hex(&buf)
}

pub struct Ledger {
    dir: PathBuf,
    signing: SigningKey,
    seq: u64,
    prev_hash: String,
}

impl Ledger {
    /// Open (or create) the ledger in `state_dir`. Creates the Ed25519 seed
    /// on first use. The seed file is operator-only material.
    pub fn open(state_dir: &Path) -> Result<Ledger, String> {
        std::fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
        let key_path = state_dir.join("ledger.key");
        let seed: [u8; 32] = if key_path.exists() {
            let hex = std::fs::read_to_string(&key_path).map_err(|e| e.to_string())?;
            let bytes = hex_decode(hex.trim()).ok_or("ledger.key is not hex")?;
            bytes.try_into().map_err(|_| "ledger.key must be 32 bytes")?
        } else {
            let bytes = os_random(32).map_err(|e| e.to_string())?;
            std::fs::write(&key_path, hex_encode(&bytes)).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
            }
            bytes.try_into().unwrap()
        };
        let signing = SigningKey::from_bytes(&seed);
        let pub_hex = hex_encode(signing.verifying_key().as_bytes());
        std::fs::write(state_dir.join("ledger.pub"), &pub_hex).map_err(|e| e.to_string())?;

        // Resume chain head if a ledger already exists (and verify it first).
        let (seq, prev_hash) = match read_entries(&state_dir.join("ledger.jsonl")) {
            Ok(entries) if !entries.is_empty() => {
                verify_entries(&entries, &pub_hex)?;
                let last = entries.last().unwrap();
                (last.seq + 1, last.hash.clone())
            }
            _ => (0, "genesis".to_string()),
        };
        Ok(Ledger {
            dir: state_dir.to_path_buf(),
            signing,
            seq,
            prev_hash,
        })
    }

    pub fn append(&mut self, tool: &str, handle: &str, decision: &str, detail: &str) -> Result<Entry, String> {
        let ts = now_unix();
        let hash = entry_hash(self.seq, ts, tool, handle, decision, detail, &self.prev_hash);
        let sig = self.signing.sign(hash.as_bytes());
        let entry = Entry {
            seq: self.seq,
            ts_unix: ts,
            tool: tool.into(),
            handle: handle.into(),
            decision: decision.into(),
            detail: detail.into(),
            prev_hash: self.prev_hash.clone(),
            hash: hash.clone(),
            sig: hex_encode(&sig.to_bytes()),
        };
        let line = serde_json::to_string(&entry).map_err(|e| e.to_string())?;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("ledger.jsonl"))
            .map_err(|e| e.to_string())?;
        writeln!(f, "{line}").map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        self.seq += 1;
        self.prev_hash = hash;
        Ok(entry)
    }
}

pub fn read_entries(path: &Path) -> Result<Vec<Entry>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let e: Entry = serde_json::from_str(line)
            .map_err(|err| format!("ledger line {} is not valid JSON: {err}", i + 1))?;
        out.push(e);
    }
    Ok(out)
}

pub fn verify_entries(entries: &[Entry], pub_hex: &str) -> Result<(), String> {
    let pub_bytes = hex_decode(pub_hex.trim()).ok_or("ledger.pub is not hex")?;
    let pub_arr: [u8; 32] = pub_bytes.try_into().map_err(|_| "ledger.pub must be 32 bytes")?;
    let verifying = VerifyingKey::from_bytes(&pub_arr).map_err(|e| e.to_string())?;
    let mut prev = "genesis".to_string();
    for (i, e) in entries.iter().enumerate() {
        if e.seq != i as u64 {
            return Err(format!("entry {i}: seq {} out of order (deleted or reordered entry?)", e.seq));
        }
        if e.prev_hash != prev {
            return Err(format!("entry {i}: prev_hash mismatch (chain broken)"));
        }
        let expect = entry_hash(e.seq, e.ts_unix, &e.tool, &e.handle, &e.decision, &e.detail, &e.prev_hash);
        if expect != e.hash {
            return Err(format!("entry {i}: hash mismatch (entry was edited)"));
        }
        let sig_bytes = hex_decode(&e.sig).ok_or_else(|| format!("entry {i}: sig is not hex"))?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| format!("entry {i}: sig must be 64 bytes"))?;
        verifying
            .verify(e.hash.as_bytes(), &Signature::from_bytes(&sig_arr))
            .map_err(|_| format!("entry {i}: Ed25519 signature invalid"))?;
        prev = e.hash.clone();
    }
    Ok(())
}

/// Verify a state directory using only ledger.jsonl + ledger.pub.
pub fn verify_state(state_dir: &Path) -> Result<usize, String> {
    let entries = read_entries(&state_dir.join("ledger.jsonl"))?;
    let pub_hex = std::fs::read_to_string(state_dir.join("ledger.pub"))
        .map_err(|e| format!("cannot read ledger.pub: {e}"))?;
    verify_entries(&entries, &pub_hex)?;
    Ok(entries.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vh-ledger-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn append_and_verify() {
        let dir = temp_state("ok");
        let mut l = Ledger::open(&dir).unwrap();
        l.append("http_request", "t-abc", "allow", "GET /").unwrap();
        l.append("http_request", "t-abc", "deny", "port 22 not authorized").unwrap();
        drop(l);
        assert_eq!(verify_state(&dir).unwrap(), 2);
    }

    #[test]
    fn edited_entry_fails_verify() {
        let dir = temp_state("tamper");
        let mut l = Ledger::open(&dir).unwrap();
        l.append("http_request", "t-abc", "allow", "GET /").unwrap();
        l.append("note", "t-abc", "allow", "hello").unwrap();
        drop(l);
        let path = dir.join("ledger.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replacen("hello", "HELLO", 1)).unwrap();
        assert!(verify_state(&dir).is_err());
    }

    #[test]
    fn deleted_entry_fails_verify() {
        let dir = temp_state("delete");
        let mut l = Ledger::open(&dir).unwrap();
        for i in 0..3 {
            l.append("note", "t-abc", "allow", &format!("n{i}")).unwrap();
        }
        drop(l);
        let path = dir.join("ledger.jsonl");
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        std::fs::write(&path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        assert!(verify_state(&dir).is_err());
    }

    #[test]
    fn reopening_resumes_chain() {
        let dir = temp_state("resume");
        {
            let mut l = Ledger::open(&dir).unwrap();
            l.append("note", "-", "allow", "first").unwrap();
        }
        {
            let mut l = Ledger::open(&dir).unwrap();
            let e = l.append("note", "-", "allow", "second").unwrap();
            assert_eq!(e.seq, 1);
        }
        assert_eq!(verify_state(&dir).unwrap(), 2);
    }

    #[test]
    fn wrong_pubkey_fails_verify() {
        let dir = temp_state("wrongkey");
        let mut l = Ledger::open(&dir).unwrap();
        l.append("note", "-", "allow", "x").unwrap();
        drop(l);
        let other = temp_state("wrongkey2");
        let _l2 = Ledger::open(&other).unwrap();
        let other_pub = std::fs::read_to_string(other.join("ledger.pub")).unwrap();
        let entries = read_entries(&dir.join("ledger.jsonl")).unwrap();
        assert!(verify_entries(&entries, &other_pub).is_err());
    }
}
