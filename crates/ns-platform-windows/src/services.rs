use ns_model::{OsError, OsErrorKind};
use ns_platform::SystemData;
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
};
use windows::core::PCWSTR;

use crate::helpers::to_wide_null;
use crate::inventory::collect_adapters;

const ERROR_ACCESS_DENIED_I32: i32 = 5;
const ERROR_SERVICE_DOES_NOT_EXIST_U32: u32 = 1060;

pub fn collect_services() -> Result<SystemData, OsError> {
    let has_wifi_adapter = collect_adapters()
        .map(|list| list.iter().any(|a| !a.is_ndis_filter && a.if_type == 71))
        .unwrap_or(false);

    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| {
            let code = e.code().0;
            let kind = if (code as u32) == 0x8007_0005 || code == ERROR_ACCESS_DENIED_I32 {
                OsErrorKind::AccessDenied
            } else {
                OsErrorKind::Other
            };
            OsError::new("OpenSCManagerW", code, kind)
        })?;

    let mut targets: Vec<&'static str> = vec!["Dhcp", "Dnscache"];
    if has_wifi_adapter {
        targets.push("WlanSvc");
    }

    let mut stopped = Vec::new();
    for name in targets {
        let wide = to_wide_null(name);
        match unsafe { OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS) } {
            Ok(svc) => {
                let mut status = SERVICE_STATUS::default();
                let ok = unsafe { QueryServiceStatus(svc, &mut status) }.is_ok();
                let _ = unsafe { CloseServiceHandle(svc) };
                if ok && status.dwCurrentState != SERVICE_RUNNING {
                    stopped.push(name.to_owned());
                }
            }
            Err(e) => {
                let raw = (e.code().0 as u32) & 0xFFFF;
                if raw != ERROR_SERVICE_DOES_NOT_EXIST_U32 {
                    // При отказе в доступе не выдумываем остановку службы.
                    continue;
                }
            }
        }
    }

    let _ = unsafe { CloseServiceHandle(scm) };
    Ok(SystemData::Services { stopped })
}
