use std::net::IpAddr;

use ns_model::{HostName, OsError, SensitiveIp, TcpResultKind};
use ns_platform::{DnsRecordType, DnsRequest, OpCtx, SystemData, TcpRequest};
use windows::Win32::NetworkManagement::NetManagement::{
    NETSETUP_JOIN_STATUS, NetApiBufferFree, NetGetJoinInformation, NetSetupDomainName,
};
use windows::Win32::Networking::ActiveDirectory::{DOMAIN_CONTROLLER_INFOW, DsGetDcNameW};
use windows::core::{PCWSTR, PWSTR};

use crate::dns::dns_query;
use crate::helpers::wide_ptr_to_string;
use crate::tcp::tcp_connect;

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
        });
    };
    let clean = raw_addr.trim_start_matches('\\').trim().to_owned();

    let dc_ip = if let Ok(ip) = clean.parse::<IpAddr>() {
        Some(ip)
    } else {
        let req = DnsRequest {
            name: HostName(clean),
            record_type: DnsRecordType::A,
            server: None,
            iface_index: None,
            bypass_cache: true,
            timeout_ms: 3000,
            attempt: 0,
        };
        dns_query(req, cx)
            .ok()
            .and_then(|o| o.addrs.into_iter().next().map(|ip| ip.0))
    };

    let Some(ip) = dc_ip else {
        return Ok(SystemData::DomainController {
            domain_joined: true,
            dc_found: Some(true),
            dc_tcp_ok: Some(false),
        });
    };

    let mut tcp_ok = false;
    for port in [389u16, 88u16, 445u16] {
        if cx.is_cancelled() {
            break;
        }
        let req = TcpRequest {
            target: SensitiveIp(ip),
            port,
            source_iface: None,
            timeout_ms: 3000,
            attempt: 0,
        };
        if let Ok(out) = tcp_connect(req, cx)
            && out.outcome == TcpResultKind::Ok
        {
            tcp_ok = true;
            break;
        }
    }

    Ok(SystemData::DomainController {
        domain_joined: true,
        dc_found: Some(true),
        dc_tcp_ok: Some(tcp_ok),
    })
}
