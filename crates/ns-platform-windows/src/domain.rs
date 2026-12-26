use ns_model::{HostName, OsError};
use ns_platform::{OpCtx, SystemData};
use windows::Win32::NetworkManagement::NetManagement::{
    NETSETUP_JOIN_STATUS, NetApiBufferFree, NetGetJoinInformation, NetSetupDomainName,
};
use windows::Win32::Networking::ActiveDirectory::{DOMAIN_CONTROLLER_INFOW, DsGetDcNameW};
use windows::core::{PCWSTR, PWSTR};

use crate::helpers::wide_ptr_to_string;

const DS_IP_REQUIRED: u32 = 0x0000_0200;
const DS_RETURN_DNS_NAME: u32 = 0x4000_0000;

pub fn collect_domain_controller(cx: &OpCtx) -> Result<SystemData, OsError> {
    if cx.is_cancelled() {
        return Err(OsError::cancelled("domain_controller"));
    }

    let mut name_buf = PWSTR::null();
    let mut status = NETSETUP_JOIN_STATUS::default();
    let rc = unsafe { NetGetJoinInformation(PCWSTR::null(), &mut name_buf, &mut status) };
    if !name_buf.is_null() {
        unsafe {
            let _ = NetApiBufferFree(Some(name_buf.0.cast()));
        }
    }
    if rc != 0 {
        return Err(OsError::new(
            "NetGetJoinInformation",
            rc as i32,
            ns_model::OsErrorKind::Other,
        ));
    }

    if status != NetSetupDomainName {
        return Ok(SystemData::DomainController {
            domain_joined: false,
            dc_found: None,
            dc_tcp_ok: None,
            dc_address: None,
        });
    }

    let mut dc_info: *mut DOMAIN_CONTROLLER_INFOW = std::ptr::null_mut();
    let dc_rc = unsafe {
        DsGetDcNameW(
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            DS_RETURN_DNS_NAME | DS_IP_REQUIRED,
            &mut dc_info,
        )
    };
    if dc_rc != 0 || dc_info.is_null() {
        return Ok(SystemData::DomainController {
            domain_joined: true,
            dc_found: Some(false),
            dc_tcp_ok: Some(false),
            dc_address: None,
        });
    }

    let addr_opt = unsafe {
        let info = &*dc_info;
        wide_ptr_to_string(info.DomainControllerAddress)
            .or_else(|| wide_ptr_to_string(info.DomainControllerName))
    };
    unsafe {
        let _ = NetApiBufferFree(Some(dc_info.cast()));
    }

    let Some(raw_addr) = addr_opt else {
        return Ok(SystemData::DomainController {
            domain_joined: true,
            dc_found: Some(false),
            dc_tcp_ok: Some(false),
            dc_address: None,
        });
    };
    let clean = raw_addr.trim_start_matches('\\').trim().to_owned();
    if clean.is_empty() {
        return Ok(SystemData::DomainController {
            domain_joined: true,
            dc_found: Some(false),
            dc_tcp_ok: Some(false),
            dc_address: None,
        });
    }

    Ok(SystemData::DomainController {
        domain_joined: true,
        dc_found: Some(true),
        dc_tcp_ok: None,
        dc_address: Some(HostName(clean)),
    })
}
