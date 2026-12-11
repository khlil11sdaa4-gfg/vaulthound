//! AppContainer profile skeleton for untrusted/exploit tasks.
//! NOT runtime-tested on Windows. Spec: docs/windows.md.
//!
//! Known obstacles encoded in the design (docs/windows.md):
//! - AppContainer blocks loopback by default: reaching the gateway
//!   proxy on 127.0.0.1 needs a WFP permit for the package SID on the
//!   proxy port plus a loopback exemption — do not assume it works.
//! - nmap and similar raw-socket tools cannot run in AppContainer;
//!   recon runs as the low-privilege `vh-runner` user instead.
//! - No network capabilities are granted here. Adding
//!   internetClient/privateNetworkClient capabilities would punch a
//!   hole in the WFP default-block story and needs explicit review.

use super::{wide, Result};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Isolation::*;
use windows::Win32::Security::PSID;

/// RAII AppContainer profile. Creating a profile needs no admin for the
/// calling user, but the resulting package SID only becomes an
/// enforcement identity once WFP filters and ACLs reference it.
pub struct AppContainerProfile {
    name: String,
    sid: PSID,
}

impl AppContainerProfile {
    pub fn create(name: &str, display_name: &str, description: &str) -> Result<Self> {
        let name_w = wide(name);
        let display_w = wide(display_name);
        let desc_w = wide(description);
        // No capabilities: default-deny network/filesystem/registry.
        let sid = unsafe {
            CreateAppContainerProfile(
                windows::core::PCWSTR(name_w.as_ptr()),
                windows::core::PCWSTR(display_w.as_ptr()),
                windows::core::PCWSTR(desc_w.as_ptr()),
                None,
            )?
        };
        Ok(Self { name: name.to_string(), sid })
    }

    pub fn derive_sid(name: &str) -> Result<PSID> {
        let name_w = wide(name);
        unsafe {
            DeriveAppContainerSidFromAppContainerName(windows::core::PCWSTR(name_w.as_ptr()))
        }
    }

    pub fn sid(&self) -> PSID {
        self.sid
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for AppContainerProfile {
    fn drop(&mut self) {
        // Profile deletion is an uninstall action, not a per-run one:
        // filters/ACLs may still reference the package SID. Only free
        // the SID memory here; delete_profile() is explicit.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.sid.0)));
        }
    }
}

/// Explicit uninstall step. Must run after WFP filters and ACLs that
/// reference the package SID are removed, or they become orphaned
/// references to a SID that no longer resolves.
pub fn delete_profile(name: &str) -> Result<()> {
    let name_w = wide(name);
    unsafe { DeleteAppContainerProfile(windows::core::PCWSTR(name_w.as_ptr())) }
}
