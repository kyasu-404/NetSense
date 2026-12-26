#[cfg(windows)]
mod counters;
#[cfg(windows)]
mod ctrlc;
#[cfg(windows)]
mod devices;
#[cfg(windows)]
mod dns;
#[cfg(windows)]
mod domain;
#[cfg(windows)]
mod events;
#[cfg(windows)]
mod helpers;
#[cfg(windows)]
mod icmp;
#[cfg(windows)]
mod inventory;
#[cfg(windows)]
mod ncsi;
#[cfg(windows)]
mod routes;
#[cfg(windows)]
mod services;
#[cfg(windows)]
mod tcp;
#[cfg(windows)]
mod wifi;
#[cfg(windows)]
mod winhttp;

use std::net::IpAddr;

use ns_model::{Luid, OsError, UrlValue};
use ns_platform::{
    CancellationToken, DnsOutcome, DnsRequest, HttpOutcome, HttpRequest, IcmpReply, IcmpRequest,
    Inventory, OpCtx, Platform, ProxyChoice, ProxyConfig, Route, SystemData, SystemQuery,
    TcpOutcome, TcpRequest,
};

#[derive(Debug, Default)]
pub struct WindowsPlatform;

impl WindowsPlatform {
    pub fn new() -> Self {
        Self
    }
}

pub fn install_ctrl_c_handler(cancel: CancellationToken) {
    #[cfg(windows)]
    ctrlc::install_ctrl_c_handler(cancel);
    #[cfg(not(windows))]
    let _ = cancel;
}

pub fn show_gui_fallback_messagebox(reason: &str) {
    #[cfg(windows)]
    {
        use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
        use windows::core::PCWSTR;

        let title = helpers::to_wide_null("NetSense — ошибка инициализации графики");
        let text = helpers::to_wide_null(&format!(
            "Не удалось создать окно графического интерфейса.\n\nПричина: {reason}\n\nИспользуйте консольную версию: netsense-cli.exe"
        ));
        let _ = unsafe {
            MessageBoxW(
                None,
                PCWSTR(text.as_ptr()),
                PCWSTR(title.as_ptr()),
                MB_OK | MB_ICONERROR,
            )
        };
    }
    #[cfg(not(windows))]
    eprintln!("GUI fallback MessageBox: {reason}");
}

#[cfg(windows)]
pub fn os_version_string() -> String {
    use windows::Win32::System::SystemInformation::OSVERSIONINFOW;

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn RtlGetVersion(version_information: *mut OSVERSIONINFOW) -> i32;
    }

    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    let status = unsafe { RtlGetVersion(&mut info) };
    if status == 0 {
        format!(
            "{}.{}.{}",
            info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber
        )
    } else {
        "unknown".to_owned()
    }
}

#[cfg(not(windows))]
pub fn os_version_string() -> String {
    "non-windows".to_owned()
}

#[cfg(windows)]
pub fn parse_http_date_skew_s(date_header: &str, now_unix_s: i64) -> Option<i64> {
    winhttp::parse_http_date_skew_s(date_header, now_unix_s)
}

#[cfg(windows)]
impl Platform for WindowsPlatform {
    fn inventory(&self, cx: &OpCtx) -> Result<Inventory, OsError> {
        if cx.is_cancelled() {
            return Err(OsError::cancelled("inventory"));
        }
        inventory::collect_inventory()
    }

    fn best_interface(&self, dst: IpAddr, cx: &OpCtx) -> Result<Luid, OsError> {
        if cx.is_cancelled() {
            return Err(OsError::cancelled("best_interface"));
        }
        routes::best_interface_luid(dst)
    }

    fn best_route(&self, dst: IpAddr, iface: Option<Luid>, cx: &OpCtx) -> Result<Route, OsError> {
        if cx.is_cancelled() {
            return Err(OsError::cancelled("best_route"));
        }
        routes::query_best_route(dst, iface)
    }

    fn proxy_config(&self, cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        if cx.is_cancelled() {
            return Err(OsError::cancelled("proxy_config"));
        }
        winhttp::read_proxy_config()
    }

    fn proxy_for_url(&self, url: &UrlValue, cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        winhttp::proxy_for_url(url, cx)
    }

    fn icmp_echo(&self, req: IcmpRequest, cx: &OpCtx) -> Result<IcmpReply, OsError> {
        icmp::icmp_echo(req, cx)
    }

    fn tcp_connect(&self, req: TcpRequest, cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        tcp::tcp_connect(req, cx)
    }

    fn dns_query(&self, req: DnsRequest, cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        dns::dns_query(req, cx)
    }

    fn http_get(&self, req: HttpRequest, cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        winhttp::http_get(req, cx)
    }

    fn system_info(&self, what: SystemQuery, cx: &OpCtx) -> Result<SystemData, OsError> {
        if cx.is_cancelled() {
            return Err(OsError::cancelled("system_info"));
        }
        match what {
            SystemQuery::DeviceStates => devices::collect_device_states(),
            SystemQuery::Ncsi => ncsi::collect_ncsi(),
            SystemQuery::NcsiProbeOverride => ncsi::collect_ncsi_override(),
            SystemQuery::Neighbors { iface } => {
                let mut entries = inventory::collect_neighbors()?;
                if let Some(target) = iface {
                    entries.retain(|e| e.iface == target);
                }
                Ok(SystemData::Neighbors { entries })
            }
            SystemQuery::Wifi { iface } => wifi::collect_wifi(iface),
            SystemQuery::Services => services::collect_services(),
            SystemQuery::Events => events::collect_events(cx),
            SystemQuery::CountersDelta { iface } => counters::collect_counters_delta(iface, cx),
            SystemQuery::DomainController => domain::collect_domain_controller(cx),
        }
    }
}

#[cfg(not(windows))]
impl Platform for WindowsPlatform {
    fn inventory(&self, _cx: &OpCtx) -> Result<Inventory, OsError> {
        Err(OsError::unavailable("windows_only"))
    }
    fn best_route(
        &self,
        _dst: IpAddr,
        _iface: Option<Luid>,
        _cx: &OpCtx,
    ) -> Result<Route, OsError> {
        Err(OsError::unavailable("windows_only"))
    }
    fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        Err(OsError::unavailable("windows_only"))
    }
    fn proxy_for_url(&self, _url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        Err(OsError::unavailable("windows_only"))
    }
    fn icmp_echo(&self, _req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
        Err(OsError::unavailable("windows_only"))
    }
    fn tcp_connect(&self, _req: TcpRequest, _cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        Err(OsError::unavailable("windows_only"))
    }
    fn dns_query(&self, _req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        Err(OsError::unavailable("windows_only"))
    }
    fn http_get(&self, _req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        Err(OsError::unavailable("windows_only"))
    }
    fn system_info(&self, _what: SystemQuery, _cx: &OpCtx) -> Result<SystemData, OsError> {
        Err(OsError::unavailable("windows_only"))
    }
}

pub fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.iter().all(|&b| b == 0) {
        return None;
    }
    Some(
        bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

pub fn ip_in_prefix(addr: IpAddr, net: IpAddr, prefix_len: u8) -> bool {
    match (addr, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            if prefix_len == 0 {
                return true;
            }
            if prefix_len >= 32 {
                return a == n;
            }
            let mask = !0u32 << (32 - prefix_len);
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            if prefix_len == 0 {
                return true;
            }
            if prefix_len >= 128 {
                return a == n;
            }
            let mask = !0u128 << (128 - prefix_len);
            (u128::from(a) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(windows)]
pub fn local_utc_offset_seconds() -> i64 {
    use windows::Win32::System::SystemInformation::{GetLocalTime, GetSystemTime};

    let utc = unsafe { GetSystemTime() };
    let loc = unsafe { GetLocalTime() };
    let to_secs = |st: windows::Win32::Foundation::SYSTEMTIME| -> i64 {
        days_from_civil(st.wYear as i64, st.wMonth as u32, st.wDay as u32) * 86_400
            + (st.wHour as i64) * 3_600
            + (st.wMinute as i64) * 60
            + (st.wSecond as i64)
    };
    let diff = to_secs(loc) - to_secs(utc);
    ((diff + if diff >= 0 { 30 } else { -30 }) / 60) * 60
}

#[cfg(not(windows))]
pub fn local_utc_offset_seconds() -> i64 {
    0
}

#[cfg(windows)]
pub fn format_now_local_ru() -> String {
    use windows::Win32::System::SystemInformation::GetLocalTime;

    let st = unsafe { GetLocalTime() };
    format!(
        "{:02}.{:02}.{:04} {:02}:{:02}:{:02}",
        st.wDay, st.wMonth, st.wYear, st.wHour, st.wMinute, st.wSecond
    )
}

#[cfg(not(windows))]
pub fn format_now_local_ru() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = now_s.div_euclid(86_400);
    let sod = now_s.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{d:02}.{m:02}.{y:04} {:02}:{:02}:{:02}",
        sod / 3_600,
        (sod % 3_600) / 60,
        sod % 60
    )
}

/// Переводит ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) в локальный формат `DD.MM.YYYY HH:MM:SS`
/// с заданным смещением часового пояса в секундах.
pub fn format_iso8601_with_offset_ru(iso_utc: &str, offset_secs: i64) -> String {
    let bytes = iso_utc.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return iso_utc.to_owned();
    }
    let (Ok(year), Ok(month), Ok(day), Ok(hour), Ok(min), Ok(sec)) = (
        iso_utc[0..4].parse::<i64>(),
        iso_utc[5..7].parse::<u32>(),
        iso_utc[8..10].parse::<u32>(),
        iso_utc[11..13].parse::<i64>(),
        iso_utc[14..16].parse::<i64>(),
        iso_utc[17..19].parse::<i64>(),
    ) else {
        return iso_utc.to_owned();
    };
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return iso_utc.to_owned();
    }
    let utc_secs = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + min * 60 + sec;
    let loc_secs = utc_secs + offset_secs;
    let days = loc_secs.div_euclid(86_400);
    let sod = loc_secs.rem_euclid(86_400);
    let (ly, lm, ld) = civil_from_days(days);
    format!(
        "{ld:02}.{lm:02}.{ly:04} {:02}:{:02}:{:02}",
        sod / 3_600,
        (sod % 3_600) / 60,
        sod % 60
    )
}

pub fn format_iso8601_utc_to_local_ru(iso_utc: &str) -> String {
    format_iso8601_with_offset_ru(iso_utc, local_utc_offset_seconds())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_mac_and_skips_empty_or_zero() {
        assert_eq!(format_mac(&[]), None);
        assert_eq!(format_mac(&[0, 0, 0, 0, 0, 0]), None);
        assert_eq!(
            format_mac(&[0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]),
            Some("00:1A:2B:3C:4D:5E".to_owned())
        );
    }

    #[test]
    fn checks_ip_prefix_membership() {
        assert!(ip_in_prefix(
            "192.168.1.1".parse().unwrap(),
            "192.168.1.10".parse().unwrap(),
            24
        ));
        assert!(!ip_in_prefix(
            "192.168.2.1".parse().unwrap(),
            "192.168.1.10".parse().unwrap(),
            24
        ));
        assert!(ip_in_prefix(
            "2001:db8::1".parse().unwrap(),
            "2001:db8::42".parse().unwrap(),
            64
        ));
        assert!(!ip_in_prefix(
            "2001:db9::1".parse().unwrap(),
            "2001:db8::42".parse().unwrap(),
            64
        ));
    }

    #[cfg(windows)]
    #[test]
    fn parses_http_date_header_skew() {
        // 1970-01-01 00:00:10 GMT vs now=0 -> +10s
        assert_eq!(
            parse_http_date_skew_s("Thu, 01 Jan 1970 00:00:10 GMT", 0),
            Some(10)
        );
        assert_eq!(parse_http_date_skew_s("not-a-date", 0), None);
    }

    #[test]
    fn formats_iso8601_utc_with_timezone_offset_and_rollovers() {
        // +03:00 rollover to next day
        assert_eq!(
            format_iso8601_with_offset_ru("2026-12-26T22:49:55Z", 3 * 3600),
            "27.12.2026 01:49:55"
        );
        // -05:00 rollback to previous year
        assert_eq!(
            format_iso8601_with_offset_ru("2026-01-01T01:15:00Z", -5 * 3600),
            "31.12.2025 20:15:00"
        );
        // +05:30 half-hour zone
        assert_eq!(
            format_iso8601_with_offset_ru("2026-12-26T12:49:55Z", 5 * 3600 + 30 * 60),
            "26.12.2026 18:19:55"
        );
        // Unparseable timestamp passes through unchanged
        assert_eq!(
            format_iso8601_with_offset_ru("not-iso", 3 * 3600),
            "not-iso"
        );
    }
}
