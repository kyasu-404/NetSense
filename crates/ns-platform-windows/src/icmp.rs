use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ns_model::{Luid, OsError, OsErrorKind, SensitiveIp};
use ns_platform::{AdapterRecord, IcmpReply, IcmpRequest, OpCtx};
use windows::Win32::Foundation::GetLastError;
use windows::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_FLAG_DF, IP_OPTION_INFORMATION, IP_PACKET_TOO_BIG,
    IP_SUCCESS, Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex,
};
use windows::Win32::Networking::WinSock::{
    AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6, SOCKADDR_IN6_0,
};

use crate::helpers::select_source_addr_for_target;
use crate::inventory::collect_adapters;

pub fn icmp_echo(req: IcmpRequest, cx: &OpCtx) -> Result<IcmpReply, OsError> {
    if cx.is_cancelled() {
        return Err(OsError::cancelled("icmp_echo"));
    }
    let remaining_ms = cx.remaining().as_millis() as u64;
    if remaining_ms == 0 {
        return Err(OsError::timeout("icmp_echo"));
    }
    let timeout_ms = (req.timeout_ms as u64).min(remaining_ms).max(50) as u32;

    let adapters = if req.source_iface.is_some() || req.source_ip.is_some() {
        collect_adapters().unwrap_or_default()
    } else {
        Vec::new()
    };
    let bound = select_source_addr_for_target(
        &adapters,
        req.source_iface,
        req.source_ip.map(|s| s.0),
        req.target.0,
    );
    let confirmed_iface = bound.map(|(_, _, luid)| luid);

    match req.target.0 {
        IpAddr::V4(dst) => icmp_v4(dst, bound, confirmed_iface, &req, timeout_ms),
        IpAddr::V6(dst) => icmp_v6(dst, bound, confirmed_iface, &adapters, &req, timeout_ms),
    }
}

const IP_TTL_EXPIRED_TRANSIT_U32: u32 = 11013;

fn icmp_v4(
    dst: Ipv4Addr,
    bound: Option<(IpAddr, u32, Luid)>,
    confirmed_iface: Option<Luid>,
    req: &IcmpRequest,
    timeout_ms: u32,
) -> Result<IcmpReply, OsError> {
    let handle = unsafe { IcmpCreateFile() }.map_err(|e| {
        let code = e.code().0;
        let kind = if (code as u32) == 0x8007_0005 || code == 5 {
            OsErrorKind::AccessDenied
        } else {
            OsErrorKind::Other
        };
        OsError::new("IcmpCreateFile", code, kind)
    })?;

    let payload_len = req.payload_size.max(1) as usize;
    let payload = vec![0x42u8; payload_len];
    let reply_size = (std::mem::size_of::<ICMP_ECHO_REPLY>() + payload_len + 64) as u32;
    let mut reply_buf = vec![0u8; reply_size as usize];

    let src_u32 = match bound {
        Some((IpAddr::V4(v4), _, _)) => u32::from_ne_bytes(v4.octets()),
        _ => 0,
    };
    let dst_u32 = u32::from_ne_bytes(dst.octets());

    let opts = IP_OPTION_INFORMATION {
        Ttl: req.ttl.unwrap_or(64),
        Tos: 0,
        Flags: if req.dont_fragment {
            IP_FLAG_DF as u8
        } else {
            0
        },
        OptionsSize: 0,
        OptionsData: std::ptr::null_mut(),
    };
    let use_opts = req.dont_fragment || req.ttl.is_some();

    let replies = unsafe {
        IcmpSendEcho2Ex(
            handle,
            None,
            None,
            None,
            src_u32,
            dst_u32,
            payload.as_ptr().cast(),
            payload.len() as u16,
            use_opts.then_some(&opts),
            reply_buf.as_mut_ptr().cast(),
            reply_size,
            timeout_ms,
        )
    };
    let last_err = if replies == 0 {
        unsafe { GetLastError().0 }
    } else {
        0
    };
    let _ = unsafe { IcmpCloseHandle(handle) };

    if replies > 0 {
        let rep = unsafe { &*(reply_buf.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
        let responder = SensitiveIp(IpAddr::V4(Ipv4Addr::from(rep.Address.to_ne_bytes())));
        let replied = rep.Status == IP_SUCCESS;
        let too_big = rep.Status == IP_PACKET_TOO_BIG;
        let ttl_expired = rep.Status == IP_TTL_EXPIRED_TRANSIT_U32;
        return Ok(IcmpReply {
            replied,
            too_big,
            rtt_ms: (replied || ttl_expired).then_some(rep.RoundTripTime),
            responder: Some(responder),
            path_iface: confirmed_iface,
        });
    }

    Ok(IcmpReply {
        replied: false,
        too_big: last_err == IP_PACKET_TOO_BIG,
        rtt_ms: None,
        responder: None,
        path_iface: confirmed_iface,
    })
}

fn icmp_v6(
    dst: Ipv6Addr,
    bound: Option<(IpAddr, u32, Luid)>,
    confirmed_iface: Option<Luid>,
    adapters: &[AdapterRecord],
    req: &IcmpRequest,
    timeout_ms: u32,
) -> Result<IcmpReply, OsError> {
    let handle = unsafe { Icmp6CreateFile() }
        .map_err(|e| OsError::new("Icmp6CreateFile", e.code().0, OsErrorKind::Other))?;

    let payload_len = req.payload_size.max(1) as usize;
    let payload = vec![0x42u8; payload_len];
    let reply_size = (std::mem::size_of::<ICMPV6_ECHO_REPLY_LH>() + payload_len + 64) as u32;
    let mut reply_buf = vec![0u8; reply_size as usize];

    let (src_v6, src_scope_id) = match bound {
        Some((IpAddr::V6(v6), scope_id, _)) => (v6, scope_id),
        _ => (Ipv6Addr::UNSPECIFIED, 0),
    };
    let dst_scope_id = if dst.is_unicast_link_local() {
        confirmed_iface
            .or(req.source_iface)
            .and_then(|luid| adapters.iter().find(|a| a.luid == luid))
            .map(|a| a.if_index.0)
            .unwrap_or(0)
    } else {
        0
    };
    let src_sa = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: src_v6.octets(),
            },
        },
        Anonymous: SOCKADDR_IN6_0 {
            sin6_scope_id: src_scope_id,
        },
    };
    let dst_sa = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 { Byte: dst.octets() },
        },
        Anonymous: SOCKADDR_IN6_0 {
            sin6_scope_id: dst_scope_id,
        },
    };

    let opts = IP_OPTION_INFORMATION {
        Ttl: req.ttl.unwrap_or(64),
        Tos: 0,
        Flags: if req.dont_fragment {
            IP_FLAG_DF as u8
        } else {
            0
        },
        OptionsSize: 0,
        OptionsData: std::ptr::null_mut(),
    };
    let use_opts = req.dont_fragment || req.ttl.is_some();

    let replies = unsafe {
        Icmp6SendEcho2(
            handle,
            None,
            None,
            None,
            &src_sa,
            &dst_sa,
            payload.as_ptr().cast(),
            payload.len() as u16,
            use_opts.then_some(&opts),
            reply_buf.as_mut_ptr().cast(),
            reply_size,
            timeout_ms,
        )
    };
    let last_err = if replies == 0 {
        unsafe { GetLastError().0 }
    } else {
        0
    };
    let _ = unsafe { IcmpCloseHandle(handle) };

    if replies > 0 {
        let rep = unsafe { &*(reply_buf.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>()) };
        let sin6_addr = unsafe { std::ptr::addr_of!(rep.Address.sin6_addr).read_unaligned() };
        let bytes: [u8; 16] = sin6_addr
            .iter()
            .flat_map(|w| w.to_ne_bytes())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap_or([0; 16]);
        let responder = SensitiveIp(IpAddr::V6(Ipv6Addr::from(bytes)));
        let replied = rep.Status == IP_SUCCESS;
        let too_big = rep.Status == IP_PACKET_TOO_BIG;
        let ttl_expired = rep.Status == IP_TTL_EXPIRED_TRANSIT_U32;
        return Ok(IcmpReply {
            replied,
            too_big,
            rtt_ms: (replied || ttl_expired).then_some(rep.RoundTripTime),
            responder: Some(responder),
            path_iface: confirmed_iface,
        });
    }

    Ok(IcmpReply {
        replied: false,
        too_big: last_err == IP_PACKET_TOO_BIG,
        rtt_ms: None,
        responder: None,
        path_iface: confirmed_iface,
    })
}
