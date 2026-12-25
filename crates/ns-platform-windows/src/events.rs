use ns_model::OsError;
use ns_platform::{OpCtx, SystemData};
use windows::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection,
};
use windows::core::PCWSTR;

use crate::helpers::to_wide_null;

fn has_recent_event(channel: &str, xpath: &str, cx: &OpCtx) -> bool {
    if cx.is_cancelled() {
        return false;
    }
    let rem_ms = cx.remaining().as_millis() as u64;
    if rem_ms == 0 {
        return false;
    }
    let timeout_ms = rem_ms.min(1_000) as u32;

    let ch_w = to_wide_null(channel);
    let q_w = to_wide_null(xpath);
    let flags = EvtQueryChannelPath.0 | EvtQueryReverseDirection.0;
    let Ok(query_handle) =
        (unsafe { EvtQuery(None, PCWSTR(ch_w.as_ptr()), PCWSTR(q_w.as_ptr()), flags) })
    else {
        // Отказ доступа или отсутствие канала обрабатываются безопасно.
        return false;
    };

    let mut events = [0isize; 1];
    let mut returned = 0u32;
    let found = unsafe { EvtNext(query_handle, &mut events, timeout_ms, 0, &mut returned) }.is_ok()
        && returned > 0;

    if found && events[0] != 0 {
        unsafe {
            let _ = EvtClose(windows::Win32::System::EventLog::EVT_HANDLE(events[0]));
        }
    }
    unsafe {
        let _ = EvtClose(query_handle);
    }
    found
}

/// Языконезависимое чтение критичных сетевых событий за последние 30 минут (1 800 000 мс).
pub fn collect_events(cx: &OpCtx) -> Result<SystemData, OsError> {
    if cx.is_cancelled() {
        return Err(OsError::cancelled("events"));
    }

    let ip_conflict = has_recent_event(
        "System",
        "*[System[Provider[@Name='Tcpip'] and (EventID=4198 or EventID=4199) and TimeCreated[timediff(@SystemTime) <= 1800000]]]",
        cx,
    );

    let dhcp_error = has_recent_event(
        "System",
        "*[System[(Provider[@Name='Microsoft-Windows-DHCP-Client'] or Provider[@Name='Dhcp']) and (Level=1 or Level=2 or EventID=1001 or EventID=1002 or EventID=1003 or EventID=1006) and TimeCreated[timediff(@SystemTime) <= 1800000]]]",
        cx,
    ) || has_recent_event(
        "Microsoft-Windows-Dhcp-Client/Admin",
        "*[System[(Level=1 or Level=2 or EventID=1001 or EventID=1002 or EventID=1003 or EventID=1006 or EventID=50036) and TimeCreated[timediff(@SystemTime) <= 1800000]]]",
        cx,
    );

    let driver_error = has_recent_event(
        "System",
        "*[System[(Level=1 or Level=2) and (Provider[@Name='NDIS'] or EventID=10400 or EventID=10402 or EventID=5002 or EventID=5005 or EventID=5007) and TimeCreated[timediff(@SystemTime) <= 1800000]]]",
        cx,
    );

    let policy_block = has_recent_event(
        "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
        "*[System[(EventID=2006 or EventID=5152 or EventID=5157) and TimeCreated[timediff(@SystemTime) <= 1800000]]]",
        cx,
    );

    Ok(SystemData::Events {
        ip_conflict,
        dhcp_error,
        driver_error,
        policy_block,
    })
}
