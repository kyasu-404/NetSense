use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKADDR_INET,
};

pub fn sockaddr_to_ip_and_scope(sockaddr: *const SOCKADDR, len: i32) -> Option<(IpAddr, u32)> {
    if sockaddr.is_null() || len < 2 {
        return None;
    }
    let family = unsafe { std::ptr::addr_of!((*sockaddr).sa_family).read_unaligned() };
    if family == AF_INET && len as usize >= std::mem::size_of::<SOCKADDR_IN>() {
        let sin = unsafe { sockaddr.cast::<SOCKADDR_IN>().read_unaligned() };
        let bytes = unsafe { sin.sin_addr.S_un.S_addr.to_ne_bytes() };
        Some((IpAddr::V4(Ipv4Addr::from(bytes)), 0))
    } else if family == AF_INET6 && len as usize >= std::mem::size_of::<SOCKADDR_IN6>() {
        let sin6 = unsafe { sockaddr.cast::<SOCKADDR_IN6>().read_unaligned() };
        let bytes = unsafe { sin6.sin6_addr.u.Byte };
        let scope_id = unsafe { sin6.Anonymous.sin6_scope_id };
        Some((IpAddr::V6(Ipv6Addr::from(bytes)), scope_id))
    } else {
        None
    }
}

pub fn sockaddr_to_ip(sockaddr: *const SOCKADDR, len: i32) -> Option<IpAddr> {
    sockaddr_to_ip_and_scope(sockaddr, len).map(|(ip, _)| ip)
}

pub fn sockaddr_inet_to_ip(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    let family = unsafe { sa.si_family };
    if family == AF_INET {
        let bytes = unsafe { sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes() };
        Some(IpAddr::V4(Ipv4Addr::from(bytes)))
    } else if family == AF_INET6 {
        let bytes = unsafe { sa.Ipv6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

pub fn ip_to_sockaddr_inet(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(v4) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            },
        },
        IpAddr::V6(v6) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: Default::default(),
            },
        },
    }
}

pub fn utf16_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn wide_ptr_to_string(ptr: windows::core::PWSTR) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { ptr.to_string().ok() }.filter(|s| !s.is_empty())
}

pub fn ip_and_scope_to_luid(
    ip: IpAddr,
    scope_id: u32,
    adapters: &[ns_platform::AdapterRecord],
) -> Option<ns_model::Luid> {
    if ip.is_unspecified() {
        return None;
    }
    if let IpAddr::V6(v6) = ip
        && v6.is_unicast_link_local()
        && scope_id != 0
    {
        return adapters
            .iter()
            .find(|a| a.if_index.0 == scope_id && a.addresses.iter().any(|e| e.addr.0 == ip))
            .or_else(|| adapters.iter().find(|a| a.if_index.0 == scope_id))
            .map(|a| a.luid);
    }
    adapters
        .iter()
        .find(|a| a.addresses.iter().any(|e| e.addr.0 == ip))
        .map(|a| a.luid)
}

fn dad_priority(state: ns_model::DadState) -> Option<u8> {
    match state {
        ns_model::DadState::Preferred => Some(0),
        ns_model::DadState::Deprecated => Some(1),
        ns_model::DadState::Other => Some(2),
        ns_model::DadState::Tentative => Some(3),
        ns_model::DadState::Duplicate | ns_model::DadState::Invalid => None,
    }
}

fn pick_by_dad<T, F>(addresses: &[ns_platform::AddressEntry], mut extract: F) -> Option<T>
where
    F: FnMut(IpAddr) -> Option<T>,
{
    addresses
        .iter()
        .filter_map(|e| {
            let prio = dad_priority(e.dad_state)?;
            let val = extract(e.addr.0)?;
            Some((prio, val))
        })
        .min_by_key(|(prio, _)| *prio)
        .map(|(_, val)| val)
}

pub fn select_source_addr_for_target(
    adapters: &[ns_platform::AdapterRecord],
    source_iface: Option<ns_model::Luid>,
    explicit_src: Option<IpAddr>,
    target: IpAddr,
) -> Option<(IpAddr, u32, ns_model::Luid)> {
    if let Some(src) = explicit_src {
        if src.is_ipv4() != target.is_ipv4() || src.is_unspecified() {
            return None;
        }
        match (src, target) {
            (IpAddr::V6(src_v6), IpAddr::V6(dst_v6))
                if src_v6.is_unicast_link_local() != dst_v6.is_unicast_link_local()
                    || src_v6.is_multicast()
                    || src_v6.is_loopback() != dst_v6.is_loopback() =>
            {
                return None;
            }
            (IpAddr::V4(src_v4), IpAddr::V4(dst_v4))
                if src_v4.is_multicast() || src_v4.is_loopback() != dst_v4.is_loopback() =>
            {
                return None;
            }
            _ => {}
        }
        let adapter = match source_iface {
            Some(luid) => adapters.iter().find(|a| {
                a.luid == luid
                    && a.addresses
                        .iter()
                        .any(|e| e.addr.0 == src && dad_priority(e.dad_state).is_some())
            })?,
            None => adapters
                .iter()
                .filter_map(|a| {
                    let prio = a
                        .addresses
                        .iter()
                        .filter(|e| e.addr.0 == src)
                        .filter_map(|e| dad_priority(e.dad_state))
                        .min()?;
                    Some((prio, a))
                })
                .min_by_key(|(prio, _)| *prio)
                .map(|(_, a)| a)?,
        };
        let scope_id = match src {
            IpAddr::V6(v6) if v6.is_unicast_link_local() => adapter.if_index.0,
            _ => 0,
        };
        return Some((src, scope_id, adapter.luid));
    }

    let luid = source_iface?;
    let adapter = adapters.iter().find(|a| a.luid == luid)?;
    match target {
        IpAddr::V4(_) => {
            let preferred = pick_by_dad(&adapter.addresses, |ip| match ip {
                IpAddr::V4(v4) if !v4.is_unspecified() && !v4.is_link_local() => Some(v4),
                _ => None,
            });
            let fallback = pick_by_dad(&adapter.addresses, |ip| match ip {
                IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
                _ => None,
            });
            preferred
                .or(fallback)
                .map(|v4| (IpAddr::V4(v4), 0, adapter.luid))
        }
        IpAddr::V6(dst_v6) if dst_v6.is_unicast_link_local() => {
            pick_by_dad(&adapter.addresses, |ip| match ip {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => Some(v6),
                _ => None,
            })
            .map(|v6| (IpAddr::V6(v6), adapter.if_index.0, adapter.luid))
        }
        IpAddr::V6(_) => {
            let global = pick_by_dad(&adapter.addresses, |ip| match ip {
                IpAddr::V6(v6)
                    if !v6.is_unspecified()
                        && !v6.is_loopback()
                        && !v6.is_unicast_link_local()
                        && !v6.is_multicast()
                        && !v6.is_unique_local() =>
                {
                    Some(v6)
                }
                _ => None,
            });
            let ula = pick_by_dad(&adapter.addresses, |ip| match ip {
                IpAddr::V6(v6) if v6.is_unique_local() => Some(v6),
                _ => None,
            });
            global.or(ula).map(|v6| (IpAddr::V6(v6), 0, adapter.luid))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ns_model::{AdapterKind, DadState, IfIndex, Luid, SensitiveIp};
    use ns_platform::{AdapterRecord, AddressEntry};

    fn make_adapter(luid: u64, if_idx: u32, addrs: &[&str]) -> AdapterRecord {
        AdapterRecord {
            luid: Luid(luid),
            if_index: IfIndex(if_idx),
            friendly_name: format!("eth{if_idx}"),
            description: String::new(),
            if_type: 6,
            kind: AdapterKind::Physical,
            is_tunnel: false,
            is_ndis_filter: false,
            admin_up: true,
            oper_up: true,
            media_up: true,
            dhcp_on: false,
            dhcp_server: None,
            lease_valid: None,
            ipv4_metric: None,
            ipv6_metric: None,
            mac: None,
            mtu: 1500,
            link_speed_bps: None,
            errors_in: 0,
            errors_out: 0,
            addresses: addrs
                .iter()
                .map(|s| AddressEntry {
                    addr: SensitiveIp(s.parse().unwrap()),
                    prefix_len: 64,
                    dad_state: DadState::Preferred,
                })
                .collect(),
            gateways: vec![],
            dns_servers: vec![],
            dns_suffix: None,
        }
    }

    #[test]
    fn select_source_returns_none_when_selected_adapter_lacks_target_family() {
        let adapters = vec![make_adapter(1, 10, &["192.168.1.5"])];
        let v6_target: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(
            select_source_addr_for_target(&adapters, Some(Luid(1)), None, v6_target),
            None
        );
    }

    #[test]
    fn select_source_respects_ipv6_link_local_vs_global_and_scope_id() {
        let adapters = vec![make_adapter(1, 12, &["fe80::10", "2001:db8::10"])];
        let ll_dst: IpAddr = "fe80::1".parse().unwrap();
        let glob_dst: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(
            select_source_addr_for_target(&adapters, Some(Luid(1)), None, ll_dst),
            Some(("fe80::10".parse().unwrap(), 12, Luid(1)))
        );
        assert_eq!(
            select_source_addr_for_target(&adapters, Some(Luid(1)), None, glob_dst),
            Some(("2001:db8::10".parse().unwrap(), 0, Luid(1)))
        );
    }

    #[test]
    fn ip_and_scope_to_luid_disambiguates_duplicate_ipv6_link_local_by_scope_id() {
        let adapters = vec![
            make_adapter(100, 5, &["fe80::1"]),
            make_adapter(200, 9, &["fe80::1"]),
        ];
        let ll: IpAddr = "fe80::1".parse().unwrap();
        assert_eq!(ip_and_scope_to_luid(ll, 9, &adapters), Some(Luid(200)));
        assert_eq!(ip_and_scope_to_luid(ll, 5, &adapters), Some(Luid(100)));
    }

    #[test]
    fn select_source_prefers_non_apipa_ipv4_and_falls_back_to_apipa() {
        let both = vec![make_adapter(1, 4, &["169.254.10.2", "192.168.1.50"])];
        let only_apipa = vec![make_adapter(2, 5, &["169.254.10.2"])];
        let target: IpAddr = "1.1.1.1".parse().unwrap();
        assert_eq!(
            select_source_addr_for_target(&both, Some(Luid(1)), None, target),
            Some(("192.168.1.50".parse().unwrap(), 0, Luid(1)))
        );
        assert_eq!(
            select_source_addr_for_target(&only_apipa, Some(Luid(2)), None, target),
            Some(("169.254.10.2".parse().unwrap(), 0, Luid(2)))
        );
    }

    #[test]
    fn select_source_prefers_global_ipv6_over_ula() {
        let both = vec![make_adapter(1, 7, &["fd00::10", "2001:db8::20"])];
        let only_ula = vec![make_adapter(2, 8, &["fd00::10"])];
        let target: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(
            select_source_addr_for_target(&both, Some(Luid(1)), None, target),
            Some(("2001:db8::20".parse().unwrap(), 0, Luid(1)))
        );
        assert_eq!(
            select_source_addr_for_target(&only_ula, Some(Luid(2)), None, target),
            Some(("fd00::10".parse().unwrap(), 0, Luid(2)))
        );
    }

    #[test]
    fn select_source_validates_explicit_src_family_and_adapter_membership() {
        let adapters = vec![
            make_adapter(1, 10, &["192.168.1.5", "fe80::10"]),
            make_adapter(2, 20, &["10.0.0.2"]),
        ];
        let v4_dst: IpAddr = "1.1.1.1".parse().unwrap();
        let v6_ll_dst: IpAddr = "fe80::1".parse().unwrap();

        assert_eq!(
            select_source_addr_for_target(
                &adapters,
                Some(Luid(1)),
                Some("192.168.1.5".parse().unwrap()),
                v6_ll_dst
            ),
            None
        );
        assert_eq!(
            select_source_addr_for_target(
                &adapters,
                Some(Luid(1)),
                Some("10.0.0.2".parse().unwrap()),
                v4_dst
            ),
            None
        );
        assert_eq!(
            select_source_addr_for_target(
                &adapters,
                Some(Luid(1)),
                Some("0.0.0.0".parse().unwrap()),
                v4_dst
            ),
            None
        );
        assert_eq!(
            select_source_addr_for_target(
                &adapters,
                Some(Luid(1)),
                Some("fe80::10".parse().unwrap()),
                v6_ll_dst
            ),
            Some(("fe80::10".parse().unwrap(), 10, Luid(1)))
        );
        assert_eq!(
            select_source_addr_for_target(
                &adapters,
                None,
                Some("10.0.0.2".parse().unwrap()),
                v4_dst
            ),
            Some(("10.0.0.2".parse().unwrap(), 0, Luid(2)))
        );
        assert_eq!(
            select_source_addr_for_target(
                &adapters,
                None,
                Some("203.0.113.5".parse().unwrap()),
                v4_dst
            ),
            None
        );
        assert_eq!(
            select_source_addr_for_target(&adapters, None, None, v4_dst),
            None
        );
    }

    #[test]
    fn ip_and_scope_to_luid_handles_unmatched_scope_and_unspecified() {
        let adapters = vec![
            make_adapter(100, 5, &["fe80::1"]),
            make_adapter(200, 9, &["fe80::1"]),
        ];
        let ll: IpAddr = "fe80::1".parse().unwrap();
        assert_eq!(ip_and_scope_to_luid(ll, 99, &adapters), None);
        assert_eq!(ip_and_scope_to_luid(ll, 0, &adapters), Some(Luid(100)));
        assert_eq!(
            ip_and_scope_to_luid(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 5, &adapters),
            None
        );
    }

    #[test]
    fn sockaddr_to_ip_and_scope_extracts_v4_and_v6_scope_id() {
        let sin = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes([192, 0, 2, 1]),
                },
            },
            sin_zero: [0; 8],
        };
        assert_eq!(
            sockaddr_to_ip_and_scope(
                (&sin as *const SOCKADDR_IN).cast::<SOCKADDR>(),
                std::mem::size_of::<SOCKADDR_IN>() as i32
            ),
            Some((IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 0))
        );

        let ll: Ipv6Addr = "fe80::42".parse().unwrap();
        let sin6 = SOCKADDR_IN6 {
            sin6_family: AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: IN6_ADDR {
                u: IN6_ADDR_0 { Byte: ll.octets() },
            },
            Anonymous: windows::Win32::Networking::WinSock::SOCKADDR_IN6_0 { sin6_scope_id: 17 },
        };
        assert_eq!(
            sockaddr_to_ip_and_scope(
                (&sin6 as *const SOCKADDR_IN6).cast::<SOCKADDR>(),
                std::mem::size_of::<SOCKADDR_IN6>() as i32
            ),
            Some((IpAddr::V6(ll), 17))
        );
        assert_eq!(sockaddr_to_ip_and_scope(std::ptr::null(), 28), None);
        assert_eq!(
            sockaddr_to_ip_and_scope((&sin6 as *const SOCKADDR_IN6).cast::<SOCKADDR>(), 4),
            None
        );
    }

    fn make_adapter_with_dad(luid: u64, if_idx: u32, addrs: &[(&str, DadState)]) -> AdapterRecord {
        let mut a = make_adapter(luid, if_idx, &[]);
        a.addresses = addrs
            .iter()
            .map(|(s, dad)| AddressEntry {
                addr: SensitiveIp(s.parse().unwrap()),
                prefix_len: 64,
                dad_state: *dad,
            })
            .collect();
        a
    }

    #[test]
    fn select_source_rejects_explicit_src_scope_mismatch() {
        let adapters = vec![make_adapter(
            1,
            10,
            &["fe80::10", "2001:db8::10", "fd00::10"],
        )];
        let ll_dst: IpAddr = "fe80::1".parse().unwrap();
        let glob_dst: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        let ula_dst: IpAddr = "fd00::1".parse().unwrap();

        assert_eq!(
            select_source_addr_for_target(
                &adapters,
                Some(Luid(1)),
                Some("fe80::10".parse().unwrap()),
                glob_dst
            ),
            None
        );
        assert_eq!(
            select_source_addr_for_target(
                &adapters,
                Some(Luid(1)),
                Some("fe80::10".parse().unwrap()),
                ula_dst
            ),
            None
        );
        assert_eq!(
            select_source_addr_for_target(
                &adapters,
                Some(Luid(1)),
                Some("2001:db8::10".parse().unwrap()),
                ll_dst
            ),
            None
        );
        assert_eq!(
            select_source_addr_for_target(
                &adapters,
                Some(Luid(1)),
                Some("fd00::10".parse().unwrap()),
                ll_dst
            ),
            None
        );
        assert_eq!(
            select_source_addr_for_target(
                &adapters,
                Some(Luid(1)),
                Some("2001:db8::10".parse().unwrap()),
                glob_dst
            ),
            Some(("2001:db8::10".parse().unwrap(), 0, Luid(1)))
        );
        assert_eq!(
            select_source_addr_for_target(
                &adapters,
                Some(Luid(1)),
                Some("fe80::10".parse().unwrap()),
                ll_dst
            ),
            Some(("fe80::10".parse().unwrap(), 10, Luid(1)))
        );
    }

    #[test]
    fn select_source_prioritizes_preferred_dad_state_and_skips_duplicate_or_invalid() {
        let v4_dst: IpAddr = "1.1.1.1".parse().unwrap();
        let v6_glob_dst: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        let v6_ll_dst: IpAddr = "fe80::1".parse().unwrap();

        let v4_mixed = vec![make_adapter_with_dad(
            1,
            10,
            &[
                ("192.168.1.5", DadState::Deprecated),
                ("192.168.1.6", DadState::Preferred),
            ],
        )];
        assert_eq!(
            select_source_addr_for_target(&v4_mixed, Some(Luid(1)), None, v4_dst),
            Some(("192.168.1.6".parse().unwrap(), 0, Luid(1)))
        );

        let v4_dup_and_apipa = vec![make_adapter_with_dad(
            2,
            11,
            &[
                ("192.168.1.5", DadState::Duplicate),
                ("169.254.10.2", DadState::Preferred),
            ],
        )];
        assert_eq!(
            select_source_addr_for_target(&v4_dup_and_apipa, Some(Luid(2)), None, v4_dst),
            Some(("169.254.10.2".parse().unwrap(), 0, Luid(2)))
        );

        let v4_only_dup = vec![make_adapter_with_dad(
            3,
            12,
            &[("192.168.1.5", DadState::Duplicate)],
        )];
        assert_eq!(
            select_source_addr_for_target(&v4_only_dup, Some(Luid(3)), None, v4_dst),
            None
        );

        let v6_mixed = vec![make_adapter_with_dad(
            4,
            13,
            &[
                ("2001:db8::1", DadState::Deprecated),
                ("2001:db8::2", DadState::Tentative),
                ("2001:db8::3", DadState::Preferred),
                ("fe80::1", DadState::Deprecated),
                ("fe80::2", DadState::Preferred),
            ],
        )];
        assert_eq!(
            select_source_addr_for_target(&v6_mixed, Some(Luid(4)), None, v6_glob_dst),
            Some(("2001:db8::3".parse().unwrap(), 0, Luid(4)))
        );
        assert_eq!(
            select_source_addr_for_target(&v6_mixed, Some(Luid(4)), None, v6_ll_dst),
            Some(("fe80::2".parse().unwrap(), 13, Luid(4)))
        );

        let v6_dup_glob_pref_ula = vec![make_adapter_with_dad(
            5,
            14,
            &[
                ("2001:db8::1", DadState::Duplicate),
                ("fd00::10", DadState::Preferred),
            ],
        )];
        assert_eq!(
            select_source_addr_for_target(&v6_dup_glob_pref_ula, Some(Luid(5)), None, v6_glob_dst),
            Some(("fd00::10".parse().unwrap(), 0, Luid(5)))
        );

        let v6_only_deprecated = vec![make_adapter_with_dad(
            6,
            15,
            &[("2001:db8::9", DadState::Deprecated)],
        )];
        assert_eq!(
            select_source_addr_for_target(&v6_only_deprecated, Some(Luid(6)), None, v6_glob_dst),
            Some(("2001:db8::9".parse().unwrap(), 0, Luid(6)))
        );

        let explicit_dup = vec![
            make_adapter_with_dad(7, 16, &[("10.0.0.1", DadState::Duplicate)]),
            make_adapter_with_dad(8, 17, &[("10.0.0.2", DadState::Deprecated)]),
            make_adapter_with_dad(9, 18, &[("10.0.0.2", DadState::Preferred)]),
        ];
        assert_eq!(
            select_source_addr_for_target(
                &explicit_dup,
                Some(Luid(7)),
                Some("10.0.0.1".parse().unwrap()),
                v4_dst
            ),
            None
        );
        assert_eq!(
            select_source_addr_for_target(
                &explicit_dup,
                None,
                Some("10.0.0.2".parse().unwrap()),
                v4_dst
            ),
            Some(("10.0.0.2".parse().unwrap(), 0, Luid(9)))
        );
    }
}
