use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use crate::report::{SpikeReport, SubCheck};

#[derive(Debug, Clone)]
pub struct IfaceBindOptions {
    pub target: SocketAddr,
    pub icmp_target: Option<Ipv4Addr>,
    pub http_url: String,
    pub no_external: bool,
    pub timeout_ms: u64,
}

#[cfg(windows)]
fn tcp_bind_and_probe(
    adapter_ip: Ipv4Addr,
    if_index: u32,
    target: SocketAddrV4,
    timeout_ms: u64,
) -> serde_json::Value {
    use std::os::windows::io::AsRawSocket;
    use std::time::Instant;

    use socket2::{Domain, Protocol, Socket, Type};
    use windows::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, POLLERR, POLLHUP, POLLOUT, SO_ERROR, SOCKET, SOL_SOCKET,
        WSAPOLLFD, WSAPoll, getsockopt, setsockopt,
    };

    let t0 = Instant::now();
    let sock = match Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
        Ok(s) => s,
        Err(e) => {
            return serde_json::json!({ "ok": false, "stage": "socket_new", "error": e.to_string() });
        }
    };

    // На Windows IP_UNICAST_IF для IPv4 принимает индекс в сетевом порядке байт (big-endian).
    let if_be = if_index.to_be().to_ne_bytes();
    let raw = SOCKET(sock.as_raw_socket() as usize);
    let sr = unsafe { setsockopt(raw, IPPROTO_IP.0, IP_UNICAST_IF, Some(&if_be)) };
    let unicast_if_ok = sr == 0;
    let unicast_if_err = if unicast_if_ok {
        serde_json::Value::Null
    } else {
        serde_json::json!(std::io::Error::last_os_error().raw_os_error())
    };

    if let Err(e) = sock.bind(&SocketAddr::V4(SocketAddrV4::new(adapter_ip, 0)).into()) {
        return serde_json::json!({
            "ok": false,
            "stage": "bind",
            "ip_unicast_if_ok": unicast_if_ok,
            "ip_unicast_if_err": unicast_if_err,
            "error": e.to_string(),
        });
    }

    let _ = sock.set_nonblocking(true);
    let connect_res = sock.connect(&SocketAddr::V4(target).into());
    let outcome;
    let mut so_error_code = 0i32;

    match connect_res {
        Ok(()) => outcome = "ok".to_owned(),
        Err(e) => {
            let code = e.raw_os_error().unwrap_or(0);
            if e.kind() == std::io::ErrorKind::WouldBlock || code == 10035 {
                let mut pfd = WSAPOLLFD {
                    fd: raw,
                    events: POLLOUT,
                    revents: windows::Win32::Networking::WinSock::WSAPOLL_EVENT_FLAGS(0),
                };
                let pr = unsafe { WSAPoll(&mut pfd, 1, timeout_ms as i32) };
                if pr > 0 && (pfd.revents.0 & (POLLOUT.0 | POLLERR.0 | POLLHUP.0)) != 0 {
                    let mut len = std::mem::size_of::<i32>() as i32;
                    let _ = unsafe {
                        getsockopt(
                            raw,
                            SOL_SOCKET,
                            SO_ERROR,
                            windows::core::PSTR((&mut so_error_code as *mut i32).cast()),
                            &mut len,
                        )
                    };
                    outcome = match so_error_code {
                        0 => "ok".to_owned(),
                        10061 => "refused".to_owned(),
                        10060 => "timeout".to_owned(),
                        10051 => "unreachable".to_owned(),
                        10013 => "denied".to_owned(),
                        c => format!("os_error_{c}"),
                    };
                } else if pr == 0 {
                    outcome = "timeout".to_owned();
                } else {
                    outcome = format!(
                        "poll_error_{}",
                        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
                    );
                }
            } else {
                outcome = format!("connect_error_{code}");
            }
        }
    }

    let local_ip = sock
        .local_addr()
        .ok()
        .and_then(|a| a.as_socket())
        .map(|sa| sa.ip().to_string());
    let local_matches = local_ip.as_deref() == Some(&adapter_ip.to_string());

    serde_json::json!({
        "ok": unicast_if_ok && local_matches,
        "ip_unicast_if_ok": unicast_if_ok,
        "ip_unicast_if_err": unicast_if_err,
        "local_ip": local_ip,
        "local_matches": local_matches,
        "target": target.to_string(),
        "outcome": outcome,
        "so_error": so_error_code,
        "elapsed_ms": t0.elapsed().as_millis() as u64,
    })
}

#[cfg(windows)]
fn icmp_bind_and_probe(src: Ipv4Addr, dst: Ipv4Addr, timeout_ms: u32) -> serde_json::Value {
    use std::time::Instant;

    use windows::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex,
    };

    let t0 = Instant::now();
    let handle = match unsafe { IcmpCreateFile() } {
        Ok(h) => h,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "stage": "IcmpCreateFile",
                "error": e.to_string(),
            });
        }
    };

    let payload = b"netsense-m0";
    let reply_size = (std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 32) as u32;
    let mut reply_buf = vec![0u8; reply_size as usize];

    let src_u32 = u32::from_ne_bytes(src.octets());
    let dst_u32 = u32::from_ne_bytes(dst.octets());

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
            None,
            reply_buf.as_mut_ptr().cast(),
            reply_size,
            timeout_ms,
        )
    };
    let last_err = if replies == 0 {
        unsafe { windows::Win32::Foundation::GetLastError().0 }
    } else {
        0
    };
    let _ = unsafe { IcmpCloseHandle(handle) };

    let (status, rtt_ms) = if replies > 0 {
        let rep = unsafe { &*(reply_buf.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
        (Some(rep.Status), Some(rep.RoundTripTime))
    } else {
        (None, None)
    };

    // Ошибка прав/невалидного параметра — это Fail API. Обычный тайм-аут ICMP (11010) допустим для молчащего шлюза.
    let api_ok = replies > 0 || last_err == 11010 || last_err == 11003;
    serde_json::json!({
        "ok": api_ok,
        "src": src.to_string(),
        "dst": dst.to_string(),
        "replies": replies,
        "reply_status": status,
        "rtt_ms": rtt_ms,
        "last_error": last_err,
        "elapsed_ms": t0.elapsed().as_millis() as u64,
    })
}

#[cfg(windows)]
pub fn run(opts: &IfaceBindOptions) -> SpikeReport {
    use std::time::Instant;

    use crate::net_helpers::list_adapters;
    use crate::spikes::c09_dns::run_dns_query_ex;
    use crate::spikes::winhttp_tls_pac::perform_http_get;

    let mut checks = Vec::new();
    let adapters = match list_adapters() {
        Ok(a) => a,
        Err(e) => {
            checks.push(SubCheck::fail(
                "iface.single_adapter_bind",
                "Привязка TCP/ICMP/DNS к адаптеру",
                0,
                format!("Ошибка GetAdaptersAddresses: {e}"),
                serde_json::json!({ "error": e }),
            ));
            return SpikeReport::from_checks(
                "IFACE",
                "Выбор интерфейса (TCP, ICMP, DNS, WinHTTP)",
                checks,
            );
        }
    };

    let active: Vec<_> = adapters
        .iter()
        .filter(|a| a.is_up && !a.is_loopback && a.first_ipv4().is_some())
        .take(4)
        .collect();

    if active.is_empty() {
        checks.push(SubCheck::not_verified(
            "iface.single_adapter_bind",
            "Привязка TCP/ICMP/DNS к адаптеру",
            0,
            "Нет активных IPv4-адаптеров (не loopback)",
            "Включите сетевой адаптер с IPv4-адресом и повторите запуск",
            serde_json::json!({}),
        ));
        return SpikeReport::from_checks(
            "IFACE",
            "Выбор интерфейса (TCP, ICMP, DNS, WinHTTP)",
            checks,
        );
    }

    let t0 = Instant::now();
    let mut per_adapter = Vec::new();
    let mut all_ok = true;

    for a in &active {
        let ip = a.first_ipv4().unwrap();
        let gw = a.first_gateway_v4().filter(|g| !g.is_unspecified());
        let icmp_dst = opts.icmp_target.or(gw).unwrap_or_else(|| {
            if opts.no_external {
                ip
            } else {
                Ipv4Addr::new(1, 1, 1, 1)
            }
        });
        let tcp_target = if opts.no_external {
            SocketAddrV4::new(gw.unwrap_or(ip), 80)
        } else {
            match opts.target {
                SocketAddr::V4(v4) => v4,
                SocketAddr::V6(_) => SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443),
            }
        };

        let tcp_val = tcp_bind_and_probe(ip, a.if_index, tcp_target, opts.timeout_ms.min(2000));
        let icmp_val = icmp_bind_and_probe(ip, icmp_dst, opts.timeout_ms.min(1000) as u32);
        let dns_val = if opts.no_external {
            serde_json::json!({ "ok": true, "skipped": "no_external" })
        } else {
            // Передаём только InterfaceIndex с pDnsServerList = NULL (их комбинация в DnsQueryEx даёт ERROR_INVALID_PARAMETER = 87).
            let d = run_dns_query_ex(
                "www.msftconnecttest.com",
                None,
                a.if_index,
                opts.timeout_ms.min(2500),
                None,
            );
            serde_json::json!({
                "ok": d.status != 87,
                "iface_index": a.if_index,
                "status": d.status,
                "addrs": d.addrs,
                "timed_out": d.timed_out,
                "cancel_called": d.cancel_called,
                "cancel_to_callback_ms": d.cancel_to_callback_ms,
                "elapsed_ms": d.elapsed_ms,
            })
        };

        let this_ok = tcp_val["ok"].as_bool().unwrap_or(false)
            && icmp_val["ok"].as_bool().unwrap_or(false)
            && dns_val["ok"].as_bool().unwrap_or(false);
        if !this_ok {
            all_ok = false;
        }

        per_adapter.push(serde_json::json!({
            "friendly_name": a.friendly_name,
            "if_index": a.if_index,
            "ipv4": ip.to_string(),
            "gateway_v4": gw.map(|g| g.to_string()),
            "tcp": tcp_val,
            "icmp": icmp_val,
            "dns": dns_val,
        }));
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    if all_ok {
        checks.push(SubCheck::pass(
            "iface.single_adapter_bind",
            "Привязка TCP (IP_UNICAST_IF+bind), ICMP (sourceaddress) и DNS (InterfaceIndex)",
            elapsed_ms,
            format!(
                "Проверено {} активных адаптеров без ошибок API",
                active.len()
            ),
            serde_json::json!({ "adapters": per_adapter }),
        ));
    } else {
        checks.push(SubCheck::fail(
            "iface.single_adapter_bind",
            "Привязка TCP (IP_UNICAST_IF+bind), ICMP (sourceaddress) и DNS (InterfaceIndex)",
            elapsed_ms,
            "Один или несколько вызовов привязки завершились ошибкой API",
            serde_json::json!({ "adapters": per_adapter }),
        ));
    }

    if opts.no_external {
        checks.push(SubCheck::not_verified(
            "iface.winhttp_connection_info",
            "Фактический путь WinHTTP через WINHTTP_OPTION_CONNECTION_INFO",
            0,
            "Пропущено из-за --no-external",
            "Запустите без --no-external: ns-spikes.exe iface-bind",
            serde_json::json!({ "url": opts.http_url }),
        ));
    } else {
        let h = perform_http_get(&opts.http_url, opts.timeout_ms.max(4000), false);
        let matched = h.local_ip.as_ref().and_then(|lip| {
            adapters
                .iter()
                .find(|a| a.ipv4_addrs.contains(lip) || a.ipv6_addrs.contains(lip))
                .map(|a| format!("{} (if_index={})", a.friendly_name, a.if_index))
        });
        if h.local_ip.is_some() && matched.is_some() {
            checks.push(SubCheck::pass(
                "iface.winhttp_connection_info",
                "Фактический путь WinHTTP через WINHTTP_OPTION_CONNECTION_INFO",
                h.elapsed_ms,
                format!(
                    "local_ip={:?}, remote_ip={:?}, adapter={:?}",
                    h.local_ip, h.remote_ip, matched
                ),
                serde_json::json!({
                    "url": opts.http_url,
                    "http_status": h.status_code,
                    "local_ip": h.local_ip,
                    "remote_ip": h.remote_ip,
                    "matched_adapter": matched,
                    "winhttp_error": h.error_code,
                }),
            ));
        } else {
            checks.push(SubCheck::fail(
                "iface.winhttp_connection_info",
                "Фактический путь WinHTTP через WINHTTP_OPTION_CONNECTION_INFO",
                h.elapsed_ms,
                format!(
                    "Не удалось сопоставить local_ip={:?} с адаптером (http_status={:?}, err={:?})",
                    h.local_ip, h.status_code, h.error_code
                ),
                serde_json::json!({
                    "url": opts.http_url,
                    "http_status": h.status_code,
                    "local_ip": h.local_ip,
                    "remote_ip": h.remote_ip,
                    "winhttp_error": h.error_code,
                    "error": h.error_msg,
                }),
            ));
        }
    }

    if active.len() >= 2 && all_ok {
        checks.push(SubCheck::pass(
            "iface.multi_adapter_selection",
            "Выбор между 2+ активными адаптерами",
            0,
            format!("На этом ПК проверено {} активных адаптера", active.len()),
            serde_json::json!({ "active_count": active.len() }),
        ));
    } else if active.len() < 2 {
        checks.push(SubCheck::not_verified(
            "iface.multi_adapter_selection",
            "Выбор между 2+ активными адаптерами",
            0,
            format!("Активных IPv4-адаптеров: {} (требуется >= 2)", active.len()),
            "Подключите второй активный интерфейс (например Ethernet + Wi-Fi или VPN) и запустите: ns-spikes.exe iface-bind",
            serde_json::json!({ "active_count": active.len() }),
        ));
    } else {
        checks.push(SubCheck::fail(
            "iface.multi_adapter_selection",
            "Выбор между 2+ активными адаптерами",
            0,
            "При >= 2 активных адаптерах были ошибки привязки",
            serde_json::json!({ "active_count": active.len() }),
        ));
    }

    SpikeReport::from_checks(
        "IFACE",
        "Выбор интерфейса (TCP, ICMP, DNS, WinHTTP)",
        checks,
    )
}

#[cfg(not(windows))]
pub fn run(_opts: &IfaceBindOptions) -> SpikeReport {
    SpikeReport::from_checks(
        "IFACE",
        "Выбор интерфейса (TCP, ICMP, DNS, WinHTTP)",
        vec![SubCheck::not_verified(
            "iface.single_adapter_bind",
            "Выбор интерфейса",
            0,
            "Пробник доступен только на Windows",
            "Запустите ns-spikes.exe iface-bind на Windows 10/11 x64",
            serde_json::json!({}),
        )],
    )
}
