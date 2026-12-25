use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::time::{Duration, Instant};

use ns_model::{OsError, SensitiveIp, TcpResultKind};
use ns_platform::{OpCtx, TcpOutcome, TcpRequest};
use socket2::{Domain, Protocol, Socket, Type};
use windows::Win32::Networking::WinSock::{
    IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, POLLERR, POLLHUP, POLLOUT, SO_ERROR,
    SOCKET, SOL_SOCKET, WSAPOLL_EVENT_FLAGS, WSAPOLLFD, WSAPoll, getsockopt, setsockopt,
};

use crate::helpers::ip_to_luid_from_adapters;
use crate::inventory::collect_adapters;

pub fn tcp_connect(req: TcpRequest, cx: &OpCtx) -> Result<TcpOutcome, OsError> {
    if cx.is_cancelled() {
        return Err(OsError::cancelled("tcp_connect"));
    }
    let remaining = cx.remaining();
    if remaining.is_zero() {
        return Err(OsError::timeout("tcp_connect"));
    }
    let timeout = Duration::from_millis(req.timeout_ms as u64).min(remaining);
    let started = Instant::now();

    let is_v4 = req.target.0.is_ipv4();
    let domain = if is_v4 { Domain::IPV4 } else { Domain::IPV6 };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)).map_err(|e| {
        OsError::new(
            "socket",
            e.raw_os_error().unwrap_or(-1),
            ns_model::OsErrorKind::Other,
        )
    })?;
    let raw = SOCKET(sock.as_raw_socket() as usize);

    let adapters = collect_adapters().unwrap_or_default();
    if let Some(sel_luid) = req.source_iface
        && let Some(a) = adapters.iter().find(|a| a.luid == sel_luid)
    {
        if is_v4 {
            let if_be = a.if_index.0.to_be().to_ne_bytes();
            let _ = unsafe { setsockopt(raw, IPPROTO_IP.0, IP_UNICAST_IF, Some(&if_be)) };
            if let Some(src_ip) = a.addresses.iter().find_map(|e| match e.addr.0 {
                IpAddr::V4(v4) if !v4.is_unspecified() => Some(IpAddr::V4(v4)),
                _ => None,
            }) {
                let _ = sock.bind(&SocketAddr::new(src_ip, 0).into());
            }
        } else {
            let if_ne = a.if_index.0.to_ne_bytes();
            let _ = unsafe { setsockopt(raw, IPPROTO_IPV6.0, IPV6_UNICAST_IF, Some(&if_ne)) };
            if let Some(src_ip) = a.addresses.iter().find_map(|e| match e.addr.0 {
                IpAddr::V6(v6) if !v6.is_unspecified() => Some(IpAddr::V6(v6)),
                _ => None,
            }) {
                let _ = sock.bind(&SocketAddr::new(src_ip, 0).into());
            }
        }
    }

    let _ = sock.set_nonblocking(true);
    let target_sa = SocketAddr::new(req.target.0, req.port);
    let outcome = match sock.connect(&target_sa.into()) {
        Ok(()) => TcpResultKind::Ok,
        Err(e) => {
            let code = e.raw_os_error().unwrap_or(0);
            if e.kind() == std::io::ErrorKind::WouldBlock || code == 10035 {
                let deadline = started + timeout;
                loop {
                    if cx.is_cancelled() {
                        return Err(OsError::cancelled("tcp_connect"));
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        break TcpResultKind::Timeout;
                    }
                    let wait_ms =
                        deadline.saturating_duration_since(now).as_millis().min(50) as i32;
                    let mut pfd = WSAPOLLFD {
                        fd: raw,
                        events: POLLOUT,
                        revents: WSAPOLL_EVENT_FLAGS(0),
                    };
                    let pr = unsafe { WSAPoll(&mut pfd, 1, wait_ms.max(1)) };
                    if pr > 0 && (pfd.revents.0 & (POLLOUT.0 | POLLERR.0 | POLLHUP.0)) != 0 {
                        let mut so_err: i32 = 0;
                        let mut len = std::mem::size_of::<i32>() as i32;
                        let _ = unsafe {
                            getsockopt(
                                raw,
                                SOL_SOCKET,
                                SO_ERROR,
                                windows::core::PSTR((&mut so_err as *mut i32).cast()),
                                &mut len,
                            )
                        };
                        break map_wsa_error(so_err);
                    } else if pr < 0 {
                        break map_wsa_error(
                            std::io::Error::last_os_error()
                                .raw_os_error()
                                .unwrap_or(10051),
                        );
                    }
                }
            } else {
                map_wsa_error(code)
            }
        }
    };

    let local_ip = sock
        .local_addr()
        .ok()
        .and_then(|a| a.as_socket())
        .map(|sa| sa.ip())
        .filter(|ip| {
            *ip != IpAddr::V4(Ipv4Addr::UNSPECIFIED) && *ip != IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        });
    let path_iface = local_ip
        .and_then(|ip| ip_to_luid_from_adapters(ip, &adapters))
        .or(req.source_iface);

    Ok(TcpOutcome {
        outcome,
        rtt_ms: (outcome == TcpResultKind::Ok || outcome == TcpResultKind::Refused)
            .then_some(started.elapsed().as_millis() as u32),
        path_iface,
        local_ip: local_ip.map(SensitiveIp),
    })
}

fn map_wsa_error(code: i32) -> TcpResultKind {
    match code {
        0 => TcpResultKind::Ok,
        10061 => TcpResultKind::Refused,
        10060 => TcpResultKind::Timeout,
        10051 | 10065 | 10064 => TcpResultKind::Unreachable,
        10013 => TcpResultKind::Denied,
        _ => TcpResultKind::Unreachable,
    }
}
