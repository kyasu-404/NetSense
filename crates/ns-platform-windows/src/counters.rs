use std::time::{Duration, Instant};

use ns_model::{Luid, OsError, OsErrorKind};
use ns_platform::{OpCtx, SystemData};
use windows::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;

fn read_iface_errors(iface: Luid) -> Result<u64, OsError> {
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: iface.0 },
        ..Default::default()
    };
    let rc = unsafe { GetIfEntry2(&mut row) };
    if rc.0 != 0 {
        let kind = if rc.0 == 1168 {
            OsErrorKind::NotFound
        } else {
            OsErrorKind::Other
        };
        return Err(OsError::new("GetIfEntry2", rc.0 as i32, kind));
    }
    Ok(row
        .InErrors
        .saturating_add(row.OutErrors)
        .saturating_add(row.InDiscards)
        .saturating_add(row.OutDiscards))
}

/// Два чтения счётчиков ошибок интерфейса с интервалом 3 с (C17).
pub fn collect_counters_delta(iface: Luid, cx: &OpCtx) -> Result<SystemData, OsError> {
    if cx.is_cancelled() {
        return Err(OsError::cancelled("counters_delta"));
    }
    let e1 = read_iface_errors(iface)?;

    let wait_until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < wait_until {
        if cx.is_cancelled() {
            return Err(OsError::cancelled("counters_delta"));
        }
        if cx.remaining().is_zero() {
            return Err(OsError::timeout("counters_delta"));
        }
        let step = wait_until
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(100));
        std::thread::sleep(step);
    }

    let e2 = read_iface_errors(iface)?;
    let errors_delta = e2.saturating_sub(e1);
    Ok(SystemData::CountersDelta {
        errors_delta,
        errors_growing: errors_delta > 0,
    })
}
