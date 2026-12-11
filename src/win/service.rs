//! Windows service identity skeleton. NOT runtime-tested on Windows.
//! Spec: docs/windows.md C1.
//!
//! The gateway service must run under a dedicated low-privilege
//! account (virtual service account `NT SERVICE\vaulthound` preferred,
//! or a dedicated local service user), NEVER LocalSystem by default:
//! LocalSystem is effectively full machine control, so a gateway bug
//! or compromise would become SYSTEM — the opposite of least
//! privilege, and it would make the ACL deny on state meaningless
//! against the gateway itself. Elevation is for install only:
//! create the account/service, set ACLs, register WFP objects.
//! `windows-service` 0.8 is declared for the service dispatcher in a
//! later step; this module currently only queries service state.

use super::{wide, Result};
use windows::Win32::System::Services::*;

/// Preferred service account. A virtual service account needs no
/// password management and gets its own SID for ACLs.
pub const SERVICE_ACCOUNT: &str = "NT SERVICE\\vaulthound";
pub const SERVICE_NAME: &str = "vaulthound";
/// Low-privilege user that actually runs agent/tool processes.
pub const RUNNER_USER: &str = "vh-runner";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceState {
    pub current_state: u32,
    pub process_id: u32,
}

/// Query the vaulthound service. Read-only; needs no elevation.
pub fn query_service_state() -> Result<ServiceState> {
    unsafe {
        let scm = OpenSCManagerW(
            windows::core::PCWSTR::null(),
            windows::core::PCWSTR::null(),
            SC_MANAGER_CONNECT,
        )?;
        let name_w = wide(SERVICE_NAME);
        let svc_result = OpenServiceW(
            scm,
            windows::core::PCWSTR(name_w.as_ptr()),
            SERVICE_QUERY_STATUS,
        );
        let svc = match svc_result {
            Ok(s) => s,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                return Err(e);
            }
        };
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed: u32 = 0;
        let buf = core::slice::from_raw_parts_mut(
            &mut status as *mut _ as *mut u8,
            core::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        );
        let result = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            Some(buf),
            &mut needed,
        );
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        result?;
        Ok(ServiceState {
            current_state: status.dwCurrentState.0,
            process_id: status.dwProcessId,
        })
    }
}
