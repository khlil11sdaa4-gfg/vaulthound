//! Windows machine-layer skeleton. NOT runtime-tested: no Windows
//! machine was available when this was written; it is cross-checked
//! with `cargo check --target x86_64-pc-windows-gnu` only. See
//! docs/windows.md for the spec and the acceptance tests that must pass
//! on a real normal Windows device (Home and Pro) before any claim.
//!
//! Design rule: the gateway never runs as LocalSystem by default.
//! A dedicated low-privilege service account owns state; elevation is
//! needed once at install time (create user/service, set ACLs, register
//! WFP provider/filters). See docs/windows.md "LocalSystem problem".

pub mod acl;
pub mod appcontainer;
pub mod job;
pub mod service;
pub mod wfp;

pub use windows::core::{Error, Result};

/// UTF-16 NUL-terminated string for Win32 `*W` APIs.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// WFP APIs return a Win32 error code (0 = success), not an HRESULT.
pub(crate) fn check_win32(code: u32, what: &str) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(Error::from_hresult(windows::core::HRESULT(
            // HRESULT_FROM_WIN32
            (code as i32) | (7 << 16) | (1 << 31),
        )))
        .map_err(|e| {
            let _ = what;
            e
        })
    }
}
