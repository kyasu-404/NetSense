#[cfg(windows)]
mod devices;
#[cfg(windows)]
mod helpers;
#[cfg(windows)]
mod inventory;
#[cfg(windows)]
mod routes;

use std::net::IpAddr;

use ns_model::{Luid, OsError, UrlValue};
use ns_platform::{
    DnsOutcome, DnsRequest, HttpOutcome, HttpRequest, IcmpReply, IcmpRequest, Inventory, OpCtx,
    Platform, ProxyChoice, ProxyConfig, Route, SystemData, SystemQuery, TcpOutcome, TcpRequest,
};

#[derive(Debug, Default)]
pub struct WindowsPlatform;

impl WindowsPlatform {
    pub fn new() -> Self {
        Self
    }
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

    fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
        Err(OsError::unavailable("proxy_config_implemented_in_m3"))
    }

    fn proxy_for_url(&self, _url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
        Err(OsError::unavailable("proxy_for_url_implemented_in_m3"))
    }

    fn icmp_echo(&self, _req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
        Err(OsError::unavailable("icmp_echo_implemented_in_m3"))
    }

    fn tcp_connect(&self, _req: TcpRequest, _cx: &OpCtx) -> Result<TcpOutcome, OsError> {
        Err(OsError::unavailable("tcp_connect_implemented_in_m3"))
    }

    fn dns_query(&self, _req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
        Err(OsError::unavailable("dns_query_implemented_in_m3"))
    }

    fn http_get(&self, _req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
        Err(OsError::unavailable("http_get_implemented_in_m3"))
    }

    fn system_info(&self, what: SystemQuery, cx: &OpCtx) -> Result<SystemData, OsError> {
        if cx.is_cancelled() {
            return Err(OsError::cancelled("system_info"));
        }
        match what {
            SystemQuery::DeviceStates => devices::collect_device_states(),
            SystemQuery::Neighbors { iface } => {
                let mut entries = inventory::collect_neighbors()?;
                if let Some(target) = iface {
                    entries.retain(|e| e.iface == target);
                }
                Ok(SystemData::Neighbors { entries })
            }
            _ => Err(OsError::unavailable("system_info_implemented_in_m3_m6")),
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
}
