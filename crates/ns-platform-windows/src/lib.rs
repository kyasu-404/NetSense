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
}
