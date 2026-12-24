use std::net::IpAddr;

use ns_model::{Luid, OsError, OsErrorKind, SensitiveIp};
use ns_platform::Route;
use windows::Win32::Foundation::{ERROR_NETWORK_UNREACHABLE, ERROR_NOT_FOUND, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, GetBestInterfaceEx, GetBestRoute2, GetIfEntry2, MIB_IF_ROW2,
    MIB_IPFORWARD_ROW2,
};
use windows::Win32::NetworkManagement::Ndis::{NET_LUID_LH, TUNNEL_TYPE_NONE};
use windows::Win32::Networking::WinSock::{SOCKADDR, SOCKADDR_INET};

use crate::helpers::{ip_to_sockaddr_inet, sockaddr_inet_to_ip, utf16_slice_to_string};
use crate::inventory::classify_adapter;

/// Определяет предполагаемый лучший интерфейс через `GetBestInterfaceEx` → `ConvertInterfaceIndexToLuid`.
/// По уточнению пользователя M0→M1, этот вызов выполняется перед `GetBestRoute2`.
pub fn best_interface_luid(dst: IpAddr) -> Result<Luid, OsError> {
    let dest = ip_to_sockaddr_inet(dst);
    let mut best_if_index: u32 = 0;
    let ret = unsafe {
        GetBestInterfaceEx(
            (&dest as *const SOCKADDR_INET).cast::<SOCKADDR>(),
            &mut best_if_index,
        )
    };
    if ret != ERROR_SUCCESS.0 {
        let kind = if ret == ERROR_NOT_FOUND.0 || ret == ERROR_NETWORK_UNREACHABLE.0 {
            OsErrorKind::NotFound
        } else {
            OsErrorKind::Other
        };
        return Err(OsError::new("GetBestInterfaceEx", ret as i32, kind));
    }

    let mut luid = NET_LUID_LH::default();
    let cv = unsafe { ConvertInterfaceIndexToLuid(best_if_index, &mut luid) };
    if cv != ERROR_SUCCESS {
        return Err(OsError::new(
            "ConvertInterfaceIndexToLuid",
            cv.0 as i32,
            OsErrorKind::Other,
        ));
    }
    Ok(Luid(unsafe { luid.Value }))
}

/// Запрашивает лучший маршрут через `GetBestRoute2`.
/// Если `iface` не задан, сначала вызывает `GetBestInterfaceEx` → `ConvertInterfaceIndexToLuid`.
pub fn query_best_route(dst: IpAddr, iface: Option<Luid>) -> Result<Route, OsError> {
    let target_luid = match iface {
        Some(l) => l,
        None => best_interface_luid(dst)?,
    };
    let luid_struct = NET_LUID_LH {
        Value: target_luid.0,
    };
    let dest = ip_to_sockaddr_inet(dst);
    let mut best_row = MIB_IPFORWARD_ROW2::default();
    let mut best_src = SOCKADDR_INET::default();

    let err = unsafe {
        GetBestRoute2(
            Some(&luid_struct),
            0,
            None,
            &dest,
            0,
            &mut best_row,
            &mut best_src,
        )
    };
    if err != ERROR_SUCCESS {
        let kind = if err == ERROR_NOT_FOUND || err == ERROR_NETWORK_UNREACHABLE {
            OsErrorKind::NotFound
        } else {
            OsErrorKind::Other
        };
        return Err(OsError::new("GetBestRoute2", err.0 as i32, kind));
    }

    let route_luid = Luid(unsafe { best_row.InterfaceLuid.Value });
    let dst_prefix = sockaddr_inet_to_ip(&best_row.DestinationPrefix.Prefix).unwrap_or(match dst {
        IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    });
    let next_hop = sockaddr_inet_to_ip(&best_row.NextHop)
        .filter(|ip| !ip.is_unspecified())
        .map(SensitiveIp);

    let mut if_row = MIB_IF_ROW2 {
        InterfaceLuid: best_row.InterfaceLuid,
        ..Default::default()
    };
    let via_tunnel = if unsafe { GetIfEntry2(&mut if_row) } == ERROR_SUCCESS {
        let is_hw = (if_row.InterfaceAndOperStatusFlags._bitfield & 0x01) != 0;
        let desc = utf16_slice_to_string(&if_row.Description);
        let (_, tunnel) = classify_adapter(
            if_row.Type,
            if_row.TunnelType == TUNNEL_TYPE_NONE,
            is_hw,
            &desc,
        );
        tunnel
    } else {
        false
    };

    Ok(Route {
        iface: route_luid,
        destination: SensitiveIp(dst_prefix),
        prefix_len: best_row.DestinationPrefix.PrefixLength,
        next_hop,
        metric: best_row.Metric,
        via_tunnel,
        gw_in_prefix: None,
    })
}
