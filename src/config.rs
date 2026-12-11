use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;

/// Operator-only engagement configuration. This file lives OUTSIDE the
/// agent sandbox and is never bind-mounted into it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub name: String,
    pub authorized_by: String,
    /// CIDRs the gateway may connect to, e.g. ["127.0.0.1/32"].
    pub allow_cidrs: Vec<String>,
    #[serde(default)]
    pub deny_cidrs: Vec<String>,
    pub ports: Vec<u16>,
    /// Unix seconds; 0 = no lower bound.
    #[serde(default)]
    pub window_start_unix: u64,
    /// Unix seconds; 0 = no upper bound.
    #[serde(default)]
    pub window_end_unix: u64,
    #[serde(default = "default_budget")]
    pub budget_total: u64,
    #[serde(default = "default_rate")]
    pub rate_per_min: u64,
    /// Real endpoints. The agent only ever sees handles for these.
    pub targets: Vec<Target>,
}

fn default_budget() -> u64 {
    200
}
fn default_rate() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
        let cfg: Config =
            serde_json::from_str(&text).map_err(|e| format!("invalid config JSON: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.authorized_by.trim().is_empty() {
            return Err("authorized_by must name who authorized this engagement".into());
        }
        if self.allow_cidrs.is_empty() {
            return Err("allow_cidrs must not be empty (default-deny)".into());
        }
        for c in self.allow_cidrs.iter().chain(self.deny_cidrs.iter()) {
            parse_cidr(c).ok_or_else(|| format!("invalid CIDR: {c}"))?;
        }
        if self.ports.is_empty() {
            return Err("ports must not be empty".into());
        }
        if self.targets.is_empty() {
            return Err("at least one target is required".into());
        }
        for t in &self.targets {
            t.host
                .parse::<IpAddr>()
                .map_err(|_| format!("target host must be an IP literal in v0.1: {}", t.host))?;
        }
        Ok(())
    }
}

/// Parse "a.b.c.d/n" or "::1/n" into (network address bits, prefix len, is_v6).
pub fn parse_cidr(s: &str) -> Option<(u128, u32, bool)> {
    let (addr, prefix) = s.split_once('/')?;
    let ip: IpAddr = addr.parse().ok()?;
    let prefix: u32 = prefix.parse().ok()?;
    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return None;
            }
            Some((u32::from(v4) as u128, prefix, false))
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return None;
            }
            Some((u128::from(v6), prefix, true))
        }
    }
}

pub fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net, prefix, is_v6)) = parse_cidr(cidr) else {
        return false;
    };
    let (bits, width) = match ip {
        IpAddr::V4(v4) if !is_v6 => (u32::from(v4) as u128, 32u32),
        IpAddr::V6(v6) if is_v6 => (u128::from(v6), 128u32),
        _ => return false,
    };
    if prefix == 0 {
        return true;
    }
    let shift = width - prefix;
    (bits >> shift) == (net >> shift)
}
