pub mod config;
pub mod demo;
pub mod filetools;
#[cfg(unix)]
pub mod gateway;
pub mod ledger;
pub mod mcp;
pub mod policy;
pub mod quarantine;
pub mod rule;
#[cfg(unix)]
pub mod sandbox;
pub mod tools;

/// Windows machine-layer skeleton (WFP / Job Object / ACL / service /
/// AppContainer / DPAPI). Compiled only on Windows; NOT runtime-tested —
/// see docs/windows.md. Every function returns an error on failure;
/// nothing here fakes success.
#[cfg(windows)]
pub mod win;

use sha2::{Digest, Sha256};

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Read `n` random bytes from the OS. Used for the ledger signing seed;
/// the seed never leaves the gateway state directory.
pub fn os_random(n: usize) -> std::io::Result<Vec<u8>> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut f = std::fs::File::open("/dev/urandom")?;
        let mut buf = vec![0u8; n];
        f.read_exact(&mut buf)?;
        Ok(buf)
    }
    #[cfg(not(unix))]
    {
        // Windows: seed generation must use CNG/DPAPI (src/win/acl.rs),
        // never a file fallback. Fail loudly until that is wired in.
        let _ = n;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "os_random is not implemented on this platform yet",
        ))
    }
}

pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}
