//! ACL design for the state directory + DPAPI sealing of the ledger key.
//! NOT runtime-tested on Windows. Spec: docs/windows.md C1/C6.
//!
//! State ACL intent (SDDL below): inheritance OFF (protected DACL),
//! full control for the dedicated service account and SYSTEM (for
//! backup/recovery by the OS, not for the agent), explicit DENY for
//! the interactive operator user and for `vh-runner`. An explicit deny
//! ACE beats an allow ACE for the same SID, which is what makes
//! "agent reads state\vault.json" fail even if some group allow leaks in.
//! SIDs are passed in as strings by the installer after it creates the
//! accounts — never hardcode a SID from a dev machine.

use super::{wide, Result};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::*;
use windows::Win32::Security::Cryptography::*;
use windows::Win32::Security::*;

/// Build the SDDL for the state directory.
/// `service_sid`, `interactive_sid`, `runner_sid` are SID strings
/// (e.g. "S-1-5-21-...") resolved at install time.
/// D:P = protected DACL (no inheritance); A = allow, D = deny;
/// OICI = inherit to child objects/containers; FA = full access.
pub fn state_dir_sddl(service_sid: &str, interactive_sid: &str, runner_sid: &str) -> String {
    format!(
        "D:P(A;OICI;FA;;;{service_sid})(A;OICI;FA;;;SY)\
         (D;OICI;FA;;;{interactive_sid})(D;OICI;FA;;;{runner_sid})"
    )
}

/// Apply an SDDL DACL to a directory. Requires the caller to hold
/// WRITE_DAC on the object (installer, elevated once). Errors are
/// propagated — a failed ACL set must abort install, never be ignored,
/// or the whole machine-layer claim is void.
pub fn apply_sddl_dacl(path: &str, sddl: &str) -> Result<()> {
    let sddl_w = wide(sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            windows::core::PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
    }
    // Extract the DACL from the descriptor and set it, protected.
    let mut dacl_present = windows::core::BOOL(0);
    let mut dacl_defaulted = windows::core::BOOL(0);
    let mut dacl: *mut ACL = core::ptr::null_mut();
    let result = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    let path_w = wide(path);
    let set_result = result.and_then(|_| unsafe {
        let code = SetNamedSecurityInfoW(
            windows::core::PCWSTR(path_w.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(dacl),
            None,
        );
        if code.0 == 0 {
            Ok(())
        } else {
            Err(windows::core::Error::from_hresult(windows::core::HRESULT(
                (code.0 as i32) | (7 << 16) | (1 << 31),
            )))
        }
    });
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    set_result
}

/// Seal bytes (the Ed25519 ledger seed) with DPAPI. Scope is the
/// service account by default: `CRYPTPROTECT_LOCAL_MACHINE` is NOT set,
/// so only that account on that machine can unseal. That is the point —
/// copying the sealed blob to the agent's account/machine yields nothing.
/// TPM sealing is v1.5; DPAPI is v1 (see docs/windows.md).
pub fn dpapi_seal(plaintext: &[u8]) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &input,
            windows::core::PCWSTR::null(),
            None,
            None,
            None,
            0, // no LOCAL_MACHINE, no UI
            &mut output,
        )?;
        let sealed = core::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut core::ffi::c_void)));
        Ok(sealed)
    }
}

pub fn dpapi_unseal(sealed: &[u8]) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: sealed.len() as u32,
        pbData: sealed.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(&input, None, None, None, None, 0, &mut output)?;
        let plain = core::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        // Best-effort wipe of the DPAPI buffer before freeing it.
        core::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut core::ffi::c_void)));
        Ok(plain)
    }
}
