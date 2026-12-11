//! WFP scope enforcer skeleton. NOT runtime-tested on Windows.
//! Spec + arbitration/loopback/DNS/cleanup design: docs/windows.md C3.
//!
//! Privilege reality: opening the WFP engine and adding provider /
//! sublayer / filters requires administrator (or the WFP security
//! descriptor granting access). That is an install-time, elevated-once
//! operation. The gateway service itself must NOT run as LocalSystem
//! just to manage filters; install registers persistent filters, the
//! service only reads state. Dynamic-session filters vanish when the
//! session closes — useful for kill-switch cleanup, wrong for the
//! persistent default-block. This module supports both explicitly.

use super::{check_win32, wide, Result};
use windows::core::GUID;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Security::{PSID, SID};

/// Fixed provider/sublayer GUIDs so uninstall and `netsh wfp show state`
/// can find exactly our objects. Clear provider name also helps EDR
/// triage: signed binary + named provider, not anonymous filters.
pub const PROVIDER_KEY: GUID =
    GUID::from_u128(0x7661_756c_7468_6f75_6e64_0000_0000_0001);
pub const SUBLAYER_KEY: GUID =
    GUID::from_u128(0x7661_756c_7468_6f75_6e64_0000_0000_0002);

pub struct WfpEngine {
    handle: HANDLE,
}

impl WfpEngine {
    /// `dynamic = true`: objects added in this session are removed when
    /// it closes (kill-switch friendly). `dynamic = false`: persistent
    /// objects survive reboot and must be removed by uninstall.
    pub fn open(dynamic: bool) -> Result<Self> {
        let mut session = FWPM_SESSION0::default();
        if dynamic {
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        }
        let mut handle = HANDLE::default();
        let code = unsafe {
            FwpmEngineOpen0(
                windows::core::PCWSTR::null(),
                10, // RPC_C_AUTHN_WINNT
                None,
                Some(&session),
                &mut handle,
            )
        };
        check_win32(code, "FwpmEngineOpen0")?;
        Ok(Self { handle })
    }

    pub fn ensure_provider_and_sublayer(&self, sublayer_weight: u16) -> Result<()> {
        let provider_name = wide("vaulthound");
        let provider_desc = wide("Vault Hound scope enforcement (authorized engagements)");
        let provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: windows::core::PWSTR(provider_name.as_ptr() as *mut u16),
                description: windows::core::PWSTR(provider_desc.as_ptr() as *mut u16),
            },
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            ..Default::default()
        };
        // FWP_E_ALREADY_EXISTS (0x80320009) is success for idempotent install.
        let code = unsafe { FwpmProviderAdd0(self.handle, &provider, None) };
        if code != 0 && code != 0x8032_0009 {
            check_win32(code, "FwpmProviderAdd0")?;
        }
        let sub_name = wide("vaulthound scope");
        let mut provider_key = PROVIDER_KEY;
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: windows::core::PWSTR(sub_name.as_ptr() as *mut u16),
                description: windows::core::PWSTR::null(),
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut provider_key,
            weight: sublayer_weight,
            ..Default::default()
        };
        let code = unsafe { FwpmSubLayerAdd0(self.handle, &sublayer, None) };
        if code != 0 && code != 0x8032_0009 {
            check_win32(code, "FwpmSubLayerAdd0")?;
        }
        Ok(())
    }

    fn add_filter(
        &self,
        name: &str,
        layer: GUID,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        action: FWP_ACTION_TYPE,
        weight_u8: u8,
        persistent: bool,
    ) -> Result<u64> {
        let name_w = wide(name);
        let mut provider_key = PROVIDER_KEY;
        let mut weight = FWP_VALUE0::default();
        weight.r#type = FWP_UINT8;
        weight.Anonymous.uint8 = weight_u8;
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: windows::core::PWSTR(name_w.as_ptr() as *mut u16),
                description: windows::core::PWSTR::null(),
            },
            flags: if persistent {
                FWPM_FILTER_FLAG_PERSISTENT
            } else {
                FWPM_FILTER_FLAGS(0)
            },
            providerKey: &mut provider_key,
            layerKey: layer,
            subLayerKey: SUBLAYER_KEY,
            weight,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 { r#type: action, ..Default::default() },
            ..Default::default()
        };
        let mut id: u64 = 0;
        let code = unsafe { FwpmFilterAdd0(self.handle, &filter, None, Some(&mut id)) };
        check_win32(code, "FwpmFilterAdd0")?;
        Ok(id)
    }

    /// Default-block egress for an AppContainer package SID on both ALE
    /// connect layers. Permit filters for the proxy must use a higher
    /// weight in the same sublayer (see docs/windows.md arbitration).
    pub fn add_block_for_package_sid(&self, sid: PSID, persistent: bool) -> Result<Vec<u64>> {
        let mut ids = Vec::new();
        for layer in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
            let mut cond = [package_condition(sid)];
            ids.push(self.add_filter(
                "vaulthound default block (package)",
                layer, &mut cond, FWP_ACTION_BLOCK, 1, persistent,
            )?);
        }
        Ok(ids)
    }

    /// Block bind/listen for a package SID (ALE_RESOURCE_ASSIGNMENT).
    /// Without this the runner could bind a local port and wait for
    /// inbound connections, sidestepping connect-only thinking.
    pub fn add_bind_block_for_package_sid(&self, sid: PSID, persistent: bool) -> Result<Vec<u64>> {
        let mut ids = Vec::new();
        for layer in [
            FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
            FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
        ] {
            let mut cond = [package_condition(sid)];
            ids.push(self.add_filter(
                "vaulthound bind block (package)",
                layer, &mut cond, FWP_ACTION_BLOCK, 1, persistent,
            )?);
        }
        Ok(ids)
    }

    /// Permit one in-scope IPv4 CIDR:port for a package SID. `addr`/`mask`
    /// are host-order u32s as WFP expects for FWP_V4_ADDR_AND_MASK.
    /// Weight 15 > default-block weight 1, so the permit is evaluated
    /// first inside our sublayer; other sublayers (Windows Firewall)
    /// still arbitrate by sublayer weight — see docs/windows.md.
    pub fn add_permit_v4_for_package_sid(
        &self, sid: PSID, addr: u32, mask: u32, port: u16, persistent: bool,
    ) -> Result<u64> {
        let mut addr_mask = Box::new(FWP_V4_ADDR_AND_MASK { addr, mask });
        let mut conds = [
            package_condition(sid),
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS_V4,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_V4_ADDR_MASK,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut *addr_mask,
                    },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                },
            },
        ];
        self.add_filter(
            "vaulthound permit in-scope v4 (package)",
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            &mut conds, FWP_ACTION_PERMIT, 15, persistent,
        )
    }

    /// Default-block egress for a low-privilege user SID (`vh-runner`).
    /// ALE_USER_ID conditions take a security descriptor, not a bare SID;
    /// building that descriptor correctly is exactly the kind of detail
    /// that must be verified on a real Windows device, so this returns
    /// an explicit error instead of installing a filter that might
    /// match nothing (a silent no-op block would be worse than none:
    /// it would look enforced in `netsh wfp show state`).
    pub fn add_block_for_user_sid(&self, _sid: *mut SID, _persistent: bool) -> Result<Vec<u64>> {
        Err(windows::core::Error::from_hresult(windows::core::HRESULT(
            -2147467263, // E_NOTIMPL
        )))
    }

    pub fn delete_filter(&self, id: u64) -> Result<()> {
        let code = unsafe { FwpmFilterDeleteById0(self.handle, id) };
        check_win32(code, "FwpmFilterDeleteById0")
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        unsafe {
            let _ = FwpmEngineClose0(self.handle);
        }
    }
}

fn package_condition(sid: PSID) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_PACKAGE_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_SID,
            Anonymous: FWP_CONDITION_VALUE0_0 { sid: sid.0 as *mut SID },
        },
    }
}
