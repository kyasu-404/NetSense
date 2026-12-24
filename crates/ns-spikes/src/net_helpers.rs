#[cfg(windows)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

pub const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

#[derive(Debug, Clone, Serialize)]
pub struct AdapterInfo {
    pub adapter_name: String,
    pub friendly_name: String,
    pub description: String,
    pub if_index: u32,
    pub luid: u64,
    pub if_type: u32,
    pub oper_status: i32,
    pub is_up: bool,
    pub is_loopback: bool,
    pub ipv4_addrs: Vec<String>,
    pub ipv6_addrs: Vec<String>,
    pub gateways_v4: Vec<String>,
    pub dns_v4: Vec<String>,
    pub dns_v6: Vec<String>,
}

impl AdapterInfo {
    pub fn first_ipv4(&self) -> Option<std::net::Ipv4Addr> {
        self.ipv4_addrs.iter().find_map(|s| s.parse().ok())
    }

    pub fn first_gateway_v4(&self) -> Option<std::net::Ipv4Addr> {
        self.gateways_v4.iter().find_map(|s| s.parse().ok())
    }
}

#[cfg(windows)]
pub fn list_adapters() -> Result<Vec<AdapterInfo>, String> {
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DNS_SERVER_ADDRESS_XP,
        IP_ADAPTER_GATEWAY_ADDRESS_LH, IP_ADAPTER_UNICAST_ADDRESS_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    let flags =
        GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_ALL_INTERFACES;
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u8> = vec![0; size as usize];

    for _ in 0..4 {
        let ptr = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let ret =
            unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(ptr), &mut size) };
        if ret == ERROR_SUCCESS.0 {
            let mut result = Vec::new();
            let mut cur = ptr as *const IP_ADAPTER_ADDRESSES_LH;
            while !cur.is_null() {
                let a = unsafe { &*cur };
                let if_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
                let luid = unsafe { a.Luid.Value };
                let adapter_name = if a.AdapterName.is_null() {
                    String::new()
                } else {
                    unsafe { a.AdapterName.to_string().unwrap_or_default() }
                };
                let friendly_name = if a.FriendlyName.is_null() {
                    String::new()
                } else {
                    unsafe { a.FriendlyName.to_string().unwrap_or_default() }
                };
                let description = if a.Description.is_null() {
                    String::new()
                } else {
                    unsafe { a.Description.to_string().unwrap_or_default() }
                };

                let mut ipv4_addrs = Vec::new();
                let mut ipv6_addrs = Vec::new();
                let mut u: *const IP_ADAPTER_UNICAST_ADDRESS_LH = a.FirstUnicastAddress;
                while !u.is_null() {
                    let ua = unsafe { &*u };
                    if let Some(ip) =
                        sockaddr_to_ip(ua.Address.lpSockaddr, ua.Address.iSockaddrLength)
                    {
                        match ip {
                            IpAddr::V4(v4) => ipv4_addrs.push(v4.to_string()),
                            IpAddr::V6(v6) => ipv6_addrs.push(v6.to_string()),
                        }
                    }
                    u = ua.Next as *const _;
                }

                let mut gateways_v4 = Vec::new();
                let mut g: *const IP_ADAPTER_GATEWAY_ADDRESS_LH = a.FirstGatewayAddress;
                while !g.is_null() {
                    let ga = unsafe { &*g };
                    if let Some(IpAddr::V4(v4)) =
                        sockaddr_to_ip(ga.Address.lpSockaddr, ga.Address.iSockaddrLength)
                    {
                        gateways_v4.push(v4.to_string());
                    }
                    g = ga.Next as *const _;
                }

                let mut dns_v4 = Vec::new();
                let mut dns_v6 = Vec::new();
                let mut d: *const IP_ADAPTER_DNS_SERVER_ADDRESS_XP = a.FirstDnsServerAddress;
                while !d.is_null() {
                    let da = unsafe { &*d };
                    if let Some(ip) =
                        sockaddr_to_ip(da.Address.lpSockaddr, da.Address.iSockaddrLength)
                    {
                        match ip {
                            IpAddr::V4(v4) => dns_v4.push(v4.to_string()),
                            IpAddr::V6(v6) => dns_v6.push(v6.to_string()),
                        }
                    }
                    d = da.Next as *const _;
                }

                let is_loopback = a.IfType == IF_TYPE_SOFTWARE_LOOPBACK;
                let is_up = a.OperStatus == IfOperStatusUp;

                result.push(AdapterInfo {
                    adapter_name,
                    friendly_name,
                    description,
                    if_index,
                    luid,
                    if_type: a.IfType,
                    oper_status: a.OperStatus.0,
                    is_up,
                    is_loopback,
                    ipv4_addrs,
                    ipv6_addrs,
                    gateways_v4,
                    dns_v4,
                    dns_v6,
                });

                cur = a.Next as *const IP_ADAPTER_ADDRESSES_LH;
            }
            return Ok(result);
        } else if ret == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(size as usize, 0);
        } else {
            return Err(format!("GetAdaptersAddresses failed with error {ret}"));
        }
    }

    Err("GetAdaptersAddresses kept returning ERROR_BUFFER_OVERFLOW".to_owned())
}

#[cfg(not(windows))]
pub fn list_adapters() -> Result<Vec<AdapterInfo>, String> {
    Err("Windows API unavailable on this platform".to_owned())
}

#[cfg(windows)]
pub fn sockaddr_to_ip(
    sockaddr: *const windows::Win32::Networking::WinSock::SOCKADDR,
    len: i32,
) -> Option<IpAddr> {
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};

    if sockaddr.is_null() || len < 2 {
        return None;
    }
    let family = unsafe { (*sockaddr).sa_family };
    if family == AF_INET && len as usize >= std::mem::size_of::<SOCKADDR_IN>() {
        let sin = unsafe { &*(sockaddr.cast::<SOCKADDR_IN>()) };
        let bytes = unsafe { sin.sin_addr.S_un.S_addr.to_ne_bytes() };
        Some(IpAddr::V4(Ipv4Addr::from(bytes)))
    } else if family == AF_INET6 && len as usize >= std::mem::size_of::<SOCKADDR_IN6>() {
        let sin6 = unsafe { &*(sockaddr.cast::<SOCKADDR_IN6>()) };
        let bytes = unsafe { sin6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

#[cfg(windows)]
pub fn utf16_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[cfg(windows)]
pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
pub fn wide_ptr_to_string(ptr: windows::core::PWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { ptr.to_string().ok() }.filter(|s| !s.is_empty())
}
