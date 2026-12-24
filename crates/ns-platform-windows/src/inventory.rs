use ns_model::{
    AdapterKind, DadState, HostName, IfIndex, Luid, MacAddr, NeighborState, OsError, OsErrorKind,
    SensitiveIp,
};
use ns_platform::{AdapterRecord, AddressEntry, Inventory, NeighborEntry, Route};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_INCLUDE_GATEWAYS,
    GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses, GetIfEntry2, GetIpForwardTable2, GetIpNetTable2,
    IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
    IP_ADAPTER_DHCP_ENABLED, IP_ADAPTER_DNS_SERVER_ADDRESS_XP, IP_ADAPTER_GATEWAY_ADDRESS_LH,
    IP_ADAPTER_UNICAST_ADDRESS_LH, MIB_IF_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPNET_TABLE2,
};
use windows::Win32::NetworkManagement::Ndis::{
    IfOperStatusUp, MediaConnectStateConnected, NET_IF_ADMIN_STATUS_UP, TUNNEL_TYPE_NONE,
};
use windows::Win32::Networking::WinSock::{
    AF_UNSPEC, IpDadStateDeprecated, IpDadStateDuplicate, IpDadStateInvalid, IpDadStatePreferred,
    IpDadStateTentative, NlnsDelay, NlnsIncomplete, NlnsPermanent, NlnsProbe, NlnsReachable,
    NlnsStale, NlnsUnreachable,
};

use crate::format_mac;
use crate::helpers::{sockaddr_inet_to_ip, sockaddr_to_ip};

fn map_dad(state: windows::Win32::Networking::WinSock::NL_DAD_STATE) -> DadState {
    match state {
        s if s == IpDadStatePreferred => DadState::Preferred,
        s if s == IpDadStateDuplicate => DadState::Duplicate,
        s if s == IpDadStateTentative => DadState::Tentative,
        s if s == IpDadStateDeprecated => DadState::Deprecated,
        s if s == IpDadStateInvalid => DadState::Invalid,
        _ => DadState::Other,
    }
}

fn map_neighbor_state(
    state: windows::Win32::Networking::WinSock::NL_NEIGHBOR_STATE,
) -> NeighborState {
    match state {
        s if s == NlnsReachable => NeighborState::Reachable,
        s if s == NlnsStale => NeighborState::Stale,
        s if s == NlnsDelay => NeighborState::Delay,
        s if s == NlnsProbe => NeighborState::Probe,
        s if s == NlnsPermanent => NeighborState::Permanent,
        s if s == NlnsIncomplete => NeighborState::Incomplete,
        s if s == NlnsUnreachable => NeighborState::Unreachable,
        _ => NeighborState::Unknown,
    }
}

pub fn classify_adapter(
    if_type: u32,
    tunnel_type_none: bool,
    is_hardware: bool,
    description: &str,
) -> (AdapterKind, bool /* is_tunnel */) {
    if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
        return (AdapterKind::Loopback, false);
    }
    if !tunnel_type_none || if_type == IF_TYPE_TUNNEL {
        return (AdapterKind::Vpn, true);
    }
    if if_type == IF_TYPE_PROP_VIRTUAL && !is_hardware {
        let lower = description.to_ascii_lowercase();
        let looks_vpn = lower.contains("tunnel")
            || lower.contains("wintun")
            || lower.contains("wireguard")
            || lower.contains("vpn")
            || lower.contains("tap-windows");
        if looks_vpn {
            return (AdapterKind::Vpn, true);
        }
        return (AdapterKind::Virtual, false);
    }
    if is_hardware {
        (AdapterKind::Physical, false)
    } else {
        (AdapterKind::Virtual, false)
    }
}

pub fn collect_adapters() -> Result<Vec<AdapterRecord>, OsError> {
    let flags =
        GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_ALL_INTERFACES;
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u8> = vec![0; size as usize];

    for _ in 0..4 {
        let ptr = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let ret =
            unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(ptr), &mut size) };
        if ret == ERROR_SUCCESS.0 {
            let mut adapters = Vec::new();
            let mut cur: *const IP_ADAPTER_ADDRESSES_LH = ptr;
            while !cur.is_null() {
                let a = unsafe { &*cur };
                let if_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
                let luid_raw = unsafe { a.Luid.Value };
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
                let dns_suffix = if a.DnsSuffix.is_null() {
                    None
                } else {
                    unsafe { a.DnsSuffix.to_string().ok() }
                        .filter(|s| !s.is_empty())
                        .map(HostName)
                };

                let mac_len = (a.PhysicalAddressLength as usize).min(a.PhysicalAddress.len());
                let mac = format_mac(&a.PhysicalAddress[..mac_len]).map(MacAddr);

                let adapter_flags = unsafe { a.Anonymous2.Flags };
                let dhcp_on = (adapter_flags & IP_ADAPTER_DHCP_ENABLED) != 0;

                let dhcp_server =
                    sockaddr_to_ip(a.Dhcpv4Server.lpSockaddr, a.Dhcpv4Server.iSockaddrLength)
                        .filter(|ip| !ip.is_unspecified())
                        .map(SensitiveIp);

                let mut addresses = Vec::new();
                let mut lease_valid: Option<bool> = None;
                let mut u: *const IP_ADAPTER_UNICAST_ADDRESS_LH = a.FirstUnicastAddress;
                while !u.is_null() {
                    let ua = unsafe { &*u };
                    if let Some(ip) =
                        sockaddr_to_ip(ua.Address.lpSockaddr, ua.Address.iSockaddrLength)
                    {
                        if ip.is_ipv4() && dhcp_on && ua.LeaseLifetime > 0 {
                            lease_valid = Some(true);
                        }
                        addresses.push(AddressEntry {
                            addr: SensitiveIp(ip),
                            prefix_len: ua.OnLinkPrefixLength,
                            dad_state: map_dad(ua.DadState),
                        });
                    }
                    u = ua.Next;
                }

                // Отфильтровываем 0.0.0.0 / :: шлюзы (вывод M0 для Wintun/TUN).
                let mut gateways = Vec::new();
                let mut g: *const IP_ADAPTER_GATEWAY_ADDRESS_LH = a.FirstGatewayAddress;
                while !g.is_null() {
                    let ga = unsafe { &*g };
                    if let Some(ip) =
                        sockaddr_to_ip(ga.Address.lpSockaddr, ga.Address.iSockaddrLength)
                        && !ip.is_unspecified()
                    {
                        gateways.push(SensitiveIp(ip));
                    }
                    g = ga.Next;
                }

                let mut dns_servers = Vec::new();
                let mut d: *const IP_ADAPTER_DNS_SERVER_ADDRESS_XP = a.FirstDnsServerAddress;
                while !d.is_null() {
                    let da = unsafe { &*d };
                    if let Some(ip) =
                        sockaddr_to_ip(da.Address.lpSockaddr, da.Address.iSockaddrLength)
                        && !ip.is_unspecified()
                    {
                        dns_servers.push(SensitiveIp(ip));
                    }
                    d = da.Next;
                }

                // C02: обогащаем запись через GetIfEntry2 (Admin/Oper/Media, FilterInterface, HardwareInterface, ошибки).
                let mut row = MIB_IF_ROW2 {
                    InterfaceLuid: a.Luid,
                    ..Default::default()
                };
                let if_res = unsafe { GetIfEntry2(&mut row) };
                let (
                    is_ndis_filter,
                    is_hardware,
                    admin_up,
                    oper_up,
                    media_up,
                    mtu,
                    link_speed_bps,
                    errors_in,
                    errors_out,
                    tunnel_type_none,
                ) = if if_res == ERROR_SUCCESS {
                    let bf = row.InterfaceAndOperStatusFlags._bitfield;
                    let is_hw = (bf & 0x01) != 0;
                    let is_filter = (bf & 0x02) != 0;
                    let speed = Some(row.TransmitLinkSpeed).filter(|&s| s > 0 && s != u64::MAX);
                    (
                        is_filter,
                        is_hw,
                        row.AdminStatus == NET_IF_ADMIN_STATUS_UP,
                        row.OperStatus == IfOperStatusUp,
                        row.MediaConnectState == MediaConnectStateConnected,
                        row.Mtu,
                        speed,
                        row.InErrors,
                        row.OutErrors,
                        row.TunnelType == TUNNEL_TYPE_NONE,
                    )
                } else {
                    let oper = a.OperStatus == IfOperStatusUp;
                    let speed = Some(a.TransmitLinkSpeed).filter(|&s| s > 0 && s != u64::MAX);
                    (
                        false,
                        false,
                        oper,
                        oper,
                        oper,
                        a.Mtu,
                        speed,
                        0,
                        0,
                        a.TunnelType == TUNNEL_TYPE_NONE,
                    )
                };

                let (kind, is_tunnel) =
                    classify_adapter(a.IfType, tunnel_type_none, is_hardware, &description);

                adapters.push(AdapterRecord {
                    luid: Luid(luid_raw),
                    if_index: IfIndex(if_index),
                    friendly_name,
                    description,
                    if_type: a.IfType,
                    kind,
                    is_tunnel,
                    is_ndis_filter,
                    admin_up,
                    oper_up,
                    media_up,
                    dhcp_on,
                    dhcp_server,
                    lease_valid,
                    ipv4_metric: Some(a.Ipv4Metric),
                    ipv6_metric: Some(a.Ipv6Metric),
                    mac,
                    mtu,
                    link_speed_bps,
                    errors_in,
                    errors_out,
                    addresses,
                    gateways,
                    dns_servers,
                    dns_suffix,
                });

                cur = a.Next;
            }
            return Ok(adapters);
        } else if ret == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(size as usize, 0);
        } else {
            let kind = if ret == 5 {
                OsErrorKind::AccessDenied
            } else {
                OsErrorKind::Other
            };
            return Err(OsError::new("GetAdaptersAddresses", ret as i32, kind));
        }
    }

    Err(OsError::new(
        "GetAdaptersAddresses",
        ERROR_BUFFER_OVERFLOW.0 as i32,
        OsErrorKind::Other,
    ))
}

pub fn collect_routes(adapters: &[AdapterRecord]) -> Result<Vec<Route>, OsError> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let err = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
    if err != ERROR_SUCCESS || table.is_null() {
        return Err(OsError::new(
            "GetIpForwardTable2",
            err.0 as i32,
            OsErrorKind::Other,
        ));
    }

    let mut routes = Vec::new();
    let num = unsafe { (*table).NumEntries as usize };
    if num > 0 {
        let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), num) };
        for r in rows {
            let Some(dst) = sockaddr_inet_to_ip(&r.DestinationPrefix.Prefix) else {
                continue;
            };
            let next_hop = sockaddr_inet_to_ip(&r.NextHop)
                .filter(|ip| !ip.is_unspecified())
                .map(SensitiveIp);
            let luid = Luid(unsafe { r.InterfaceLuid.Value });
            let adapter = adapters.iter().find(|a| a.luid == luid);
            let via_tunnel = adapter.is_some_and(|a| a.is_tunnel);
            let gw_in_prefix = next_hop.and_then(|gw| {
                adapter.map(|a| {
                    a.addresses
                        .iter()
                        .any(|e| crate::ip_in_prefix(gw.0, e.addr.0, e.prefix_len))
                })
            });
            routes.push(Route {
                iface: luid,
                destination: SensitiveIp(dst),
                prefix_len: r.DestinationPrefix.PrefixLength,
                next_hop,
                metric: r.Metric,
                via_tunnel,
                gw_in_prefix,
            });
        }
    }
    unsafe { FreeMibTable(table.cast()) };
    Ok(routes)
}

pub fn collect_neighbors() -> Result<Vec<NeighborEntry>, OsError> {
    let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    let err = unsafe { GetIpNetTable2(AF_UNSPEC, &mut table) };
    if err != ERROR_SUCCESS || table.is_null() {
        return Err(OsError::new(
            "GetIpNetTable2",
            err.0 as i32,
            OsErrorKind::Other,
        ));
    }

    let mut entries = Vec::new();
    let num = unsafe { (*table).NumEntries as usize };
    if num > 0 {
        let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), num) };
        for r in rows {
            let Some(ip) = sockaddr_inet_to_ip(&r.Address) else {
                continue;
            };
            let mac_len = (r.PhysicalAddressLength as usize).min(r.PhysicalAddress.len());
            let mac = format_mac(&r.PhysicalAddress[..mac_len]).map(MacAddr);
            entries.push(NeighborEntry {
                iface: Luid(unsafe { r.InterfaceLuid.Value }),
                ip: SensitiveIp(ip),
                mac,
                state: map_neighbor_state(r.State),
            });
        }
    }
    unsafe { FreeMibTable(table.cast()) };
    Ok(entries)
}

pub fn collect_inventory() -> Result<Inventory, OsError> {
    let adapters = collect_adapters()?;
    let routes = collect_routes(&adapters).unwrap_or_default();
    let neighbors = collect_neighbors().unwrap_or_default();
    Ok(Inventory {
        adapters,
        routes,
        neighbors,
    })
}
