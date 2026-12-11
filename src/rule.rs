//! Deterministic scope rule engine. No LLM, no randomness, no clock of its
//! own: the caller passes `now_unix`, so the same input always produces the
//! same decision and the whole engine is unit-testable.

use crate::config::{ip_in_cidr, Config};
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(String),
}

impl Decision {
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow)
    }
    pub fn reason(&self) -> &str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny(r) => r,
        }
    }
}

/// Ranges that are never a legitimate target, whatever the config says —
/// unless the operator explicitly allow-listed the exact address (loopback
/// labs). Multicast / broadcast / unspecified are denied unconditionally.
fn hard_deny(ip: IpAddr, cfg: &Config) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_multicast() {
                return Some("hard-deny: multicast");
            }
            if v4.is_broadcast() {
                return Some("hard-deny: broadcast");
            }
            if o[0] == 0 {
                return Some("hard-deny: 0.0.0.0/8 unspecified");
            }
            let explicitly_allowed = cfg.allow_cidrs.iter().any(|c| ip_in_cidr(ip, c));
            if v4.is_loopback() && !explicitly_allowed {
                return Some("hard-deny: loopback not explicitly allow-listed");
            }
            if v4.is_link_local() && !explicitly_allowed {
                return Some("hard-deny: link-local not explicitly allow-listed");
            }
            None
        }
        IpAddr::V6(v6) => {
            if v6.is_multicast() {
                return Some("hard-deny: multicast");
            }
            if v6.is_unspecified() {
                return Some("hard-deny: unspecified");
            }
            let explicitly_allowed = cfg.allow_cidrs.iter().any(|c| ip_in_cidr(ip, c));
            if v6.is_loopback() && !explicitly_allowed {
                return Some("hard-deny: loopback not explicitly allow-listed");
            }
            None
        }
    }
}

/// The checks run in a fixed order; the first denial wins and its reason is
/// what gets written to the ledger.
pub fn authorize(cfg: &Config, ip: IpAddr, port: u16, now_unix: u64) -> Decision {
    if cfg.window_start_unix != 0 && now_unix < cfg.window_start_unix {
        return Decision::Deny("outside time window: engagement not started".into());
    }
    if cfg.window_end_unix != 0 && now_unix > cfg.window_end_unix {
        return Decision::Deny("outside time window: engagement ended".into());
    }
    if let Some(reason) = hard_deny(ip, cfg) {
        return Decision::Deny(reason.into());
    }
    if cfg.deny_cidrs.iter().any(|c| ip_in_cidr(ip, c)) {
        return Decision::Deny("in deny_cidrs".into());
    }
    if !cfg.allow_cidrs.iter().any(|c| ip_in_cidr(ip, c)) {
        return Decision::Deny("not in allow_cidrs (default-deny)".into());
    }
    if !cfg.ports.contains(&port) {
        return Decision::Deny(format!("port {port} not in authorized ports"));
    }
    Decision::Allow
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Target;

    fn cfg() -> Config {
        Config {
            name: "lab".into(),
            authorized_by: "self-owned".into(),
            allow_cidrs: vec!["127.0.0.1/32".into(), "10.10.0.0/16".into(), "::1/128".into()],
            deny_cidrs: vec!["10.10.9.0/24".into()],
            ports: vec![8080, 18080],
            window_start_unix: 1_000,
            window_end_unix: 2_000,
            budget_total: 100,
            rate_per_min: 60,
            targets: vec![Target {
                host: "127.0.0.1".into(),
                port: 18080,
            }],
        }
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn allows_in_scope() {
        assert!(authorize(&cfg(), ip("127.0.0.1"), 18080, 1500).is_allow());
        assert!(authorize(&cfg(), ip("10.10.3.4"), 8080, 1500).is_allow());
        assert!(authorize(&cfg(), ip("::1"), 8080, 1500).is_allow());
    }
    #[test]
    fn denies_out_of_scope_ip() {
        assert!(!authorize(&cfg(), ip("8.8.8.8"), 8080, 1500).is_allow());
        assert!(!authorize(&cfg(), ip("10.11.0.1"), 8080, 1500).is_allow());
        assert!(!authorize(&cfg(), ip("2001:db8::1"), 8080, 1500).is_allow());
    }
    #[test]
    fn deny_cidr_beats_allow_cidr() {
        let d = authorize(&cfg(), ip("10.10.9.9"), 8080, 1500);
        assert_eq!(d.reason(), "in deny_cidrs");
    }
    #[test]
    fn denies_wrong_port() {
        assert!(!authorize(&cfg(), ip("127.0.0.1"), 22, 1500).is_allow());
    }
    #[test]
    fn denies_outside_window() {
        assert!(!authorize(&cfg(), ip("127.0.0.1"), 8080, 999).is_allow());
        assert!(!authorize(&cfg(), ip("127.0.0.1"), 8080, 2001).is_allow());
    }
    #[test]
    fn hard_denies_multicast_and_unspecified() {
        assert!(!authorize(&cfg(), ip("224.0.0.1"), 8080, 1500).is_allow());
        assert!(!authorize(&cfg(), ip("0.0.0.0"), 8080, 1500).is_allow());
        assert!(!authorize(&cfg(), ip("255.255.255.255"), 8080, 1500).is_allow());
        assert!(!authorize(&cfg(), ip("ff02::1"), 8080, 1500).is_allow());
    }
    #[test]
    fn loopback_needs_explicit_allow() {
        let mut c = cfg();
        c.allow_cidrs = vec!["10.10.0.0/16".into()];
        assert!(!authorize(&c, ip("127.0.0.1"), 8080, 1500).is_allow());
    }
    #[test]
    fn deterministic_same_input_same_output() {
        for _ in 0..200 {
            assert_eq!(
                authorize(&cfg(), ip("10.10.9.9"), 8080, 1500),
                authorize(&cfg(), ip("10.10.9.9"), 8080, 1500)
            );
            assert_eq!(
                authorize(&cfg(), ip("127.0.0.1"), 18080, 1500),
                Decision::Allow
            );
        }
    }
    #[test]
    fn generated_case_table() {
        // 256 generated cases: only 10.10.0.0/16 minus the denied /24, port 8080.
        let mut allows = 0;
        for third in 0u16..=255 {
            let addr = format!("10.10.{third}.7");
            let d = authorize(&cfg(), ip(&addr), 8080, 1500);
            if third == 9 {
                assert!(!d.is_allow(), "{addr} must be denied");
            } else {
                assert!(d.is_allow(), "{addr} must be allowed");
                allows += 1;
            }
        }
        assert_eq!(allows, 255);
    }
}
