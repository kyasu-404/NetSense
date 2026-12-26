use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ns_model::{
    AdapterObs, CheckId, CheckResult, CheckStatus, DadState, DnsOutcomeKind, Family, HostName,
    IpPrefixObs, Luid, NeighborState, Observation, OsError, OsErrorKind, PathInfo, ProxyId,
    ResultId, Scope, SensitiveIp, TargetId, TcpResultKind, Timestamp, TlsErrorKind, UrlValue, Via,
};
use ns_platform::{
    AdapterRecord, DnsRecordType, DnsRequest, HttpRequest, IcmpRequest, Inventory, OpCtx, Platform,
    SystemData, SystemQuery, TcpRequest, is_private_or_local_ip,
};

fn status_from_err(err: &OsError) -> CheckStatus {
    match err.kind {
        OsErrorKind::Cancelled => CheckStatus::Cancelled,
        OsErrorKind::Timeout => CheckStatus::Failed,
        OsErrorKind::AccessDenied
        | OsErrorKind::Unsupported
        | OsErrorKind::MissingInReplay
        | OsErrorKind::PolicyBlocked
        | OsErrorKind::Panic
        | OsErrorKind::InvalidParam => CheckStatus::Unavailable,
        OsErrorKind::NotFound | OsErrorKind::Other => CheckStatus::Failed,
    }
}

fn is_apipa(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.is_link_local())
}

fn is_global_v6(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_unicast_link_local()
                && !v6.is_unique_local()
                && !v6.is_multicast()
        }
        IpAddr::V4(_) => false,
    }
}

pub fn to_adapter_obs(a: &AdapterRecord) -> AdapterObs {
    let addresses = a
        .addresses
        .iter()
        .map(|e| IpPrefixObs {
            addr: e.addr,
            prefix_len: e.prefix_len,
            dad_state: e.dad_state,
            is_apipa: is_apipa(e.addr.0),
            is_global_v6: is_global_v6(e.addr.0),
        })
        .collect();
    // Фильтрация 0.0.0.0/:: шлюзов на туннелях (вывод M0: IcmpSendEcho2Ex даёт 1214 на 0.0.0.0).
    let gateways = a
        .gateways
        .iter()
        .copied()
        .filter(|g| !g.0.is_unspecified())
        .collect();
    AdapterObs {
        luid: a.luid,
        if_index: a.if_index,
        kind: a.kind,
        is_tunnel: a.is_tunnel,
        admin_up: a.admin_up,
        oper_up: a.oper_up,
        media_up: a.media_up,
        dhcp_on: a.dhcp_on,
        lease_valid: a.lease_valid,
        mac: a.mac.clone(),
        mtu: a.mtu,
        link_speed_bps: a.link_speed_bps,
        addresses,
        gateways,
        dns_servers: a.dns_servers.clone(),
        dns_suffix: a.dns_suffix.clone(),
    }
}

/// Отфильтровывает NDIS-фильтры (Npcap, Kaspersky, WFP, QoS) — вывод M0.
pub fn filter_real_adapters(inv: &Inventory) -> Vec<&AdapterRecord> {
    inv.adapters.iter().filter(|a| !a.is_ndis_filter).collect()
}

pub fn check_c01_inventory(id: String, inv: &Inventory, duration_ms: u32) -> CheckResult {
    let adapters: Vec<AdapterObs> = filter_real_adapters(inv)
        .into_iter()
        .map(to_adapter_obs)
        .collect();
    let has_dup = adapters.iter().any(|a| {
        a.addresses
            .iter()
            .any(|addr| addr.dad_state == DadState::Duplicate)
    });
    CheckResult {
        id: ResultId(id),
        check: CheckId::C01,
        scope: Scope::default(),
        path: PathInfo::default(),
        started: Timestamp(0),
        duration_ms,
        timeout_ms: 2000,
        status: if has_dup {
            CheckStatus::Warning
        } else {
            CheckStatus::Ok
        },
        observation: Observation::Adapters { adapters },
        os_error: None,
        depends_on: vec![],
    }
}

pub fn check_c02_adapter_states(id: String, inv: &Inventory) -> Vec<CheckResult> {
    filter_real_adapters(inv)
        .into_iter()
        .enumerate()
        .map(|(i, a)| CheckResult {
            id: ResultId(format!("{id}_{i}")),
            check: CheckId::C02,
            scope: Scope {
                iface: Some(a.luid),
                ..Default::default()
            },
            path: PathInfo {
                iface: Some(a.luid),
                ..Default::default()
            },
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 1000,
            status: if a.oper_up {
                CheckStatus::Ok
            } else {
                CheckStatus::Warning
            },
            observation: Observation::AdapterState {
                luid: a.luid,
                admin_up: a.admin_up,
                oper_up: a.oper_up,
                media_up: a.media_up,
                mtu: a.mtu,
                is_tunnel: a.is_tunnel,
                link_speed_bps: a.link_speed_bps,
                errors_in: a.errors_in,
                errors_out: a.errors_out,
            },
            os_error: None,
            depends_on: vec![],
        })
        .collect()
}

pub fn check_c03_device_states(id: String, platform: &dyn Platform, cx: &OpCtx) -> CheckResult {
    match platform.system_info(SystemQuery::DeviceStates, cx) {
        Ok(SystemData::DeviceStates {
            disabled_count,
            faulty_count,
            problem_codes,
            ..
        }) => CheckResult {
            id: ResultId(id),
            check: CheckId::C03,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 2000,
            status: if faulty_count > 0 || disabled_count > 0 {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            observation: Observation::DeviceStates {
                disabled_count,
                faulty_count,
                problem_codes,
            },
            os_error: None,
            depends_on: vec![],
        },
        Ok(_) => CheckResult {
            id: ResultId(id),
            check: CheckId::C03,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 2000,
            status: CheckStatus::Unavailable,
            observation: Observation::None,
            os_error: Some(OsError::unavailable("device_states_unexpected_variant")),
            depends_on: vec![],
        },
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C03,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 2000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

pub fn check_c04_best_route(
    id: String,
    dst: IpAddr,
    iface: Option<Luid>,
    target_id: Option<TargetId>,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> CheckResult {
    let family = match dst {
        IpAddr::V4(_) => Family::V4,
        IpAddr::V6(_) => Family::V6,
    };
    let scope = Scope {
        iface,
        family: Some(family),
        target: target_id,
        via: Via::Direct,
    };
    match platform.best_route(dst, iface, cx) {
        Ok(r) => {
            let next_hop = r.next_hop.filter(|ip| !ip.0.is_unspecified());
            CheckResult {
                id: ResultId(id),
                check: CheckId::C04,
                scope,
                path: PathInfo {
                    iface: Some(r.iface),
                    local: None,
                    remote: Some(SensitiveIp(dst)),
                    next_hop,
                },
                started: Timestamp(0),
                duration_ms: 0,
                timeout_ms: 1000,
                status: CheckStatus::Ok,
                observation: Observation::Route {
                    found: true,
                    has_gateway: next_hop.is_some(),
                    via_tunnel: r.via_tunnel,
                    gw_in_prefix: r.gw_in_prefix,
                    next_hop,
                    metric: Some(r.metric),
                },
                os_error: None,
                depends_on: vec![],
            }
        }
        Err(e) if e.kind == OsErrorKind::NotFound => CheckResult {
            id: ResultId(id),
            check: CheckId::C04,
            scope,
            path: PathInfo {
                iface,
                local: None,
                remote: Some(SensitiveIp(dst)),
                next_hop: None,
            },
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 1000,
            status: CheckStatus::Failed,
            observation: Observation::Route {
                found: false,
                has_gateway: false,
                via_tunnel: false,
                gw_in_prefix: None,
                next_hop: None,
                metric: None,
            },
            os_error: Some(e),
            depends_on: vec![],
        },
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C04,
            scope,
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 1000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

pub fn check_c05_neighbor(
    id: String,
    iface: Luid,
    gw: SensitiveIp,
    inv: &Inventory,
) -> CheckResult {
    let state = inv
        .neighbors
        .iter()
        .find(|n| n.iface == iface && n.ip == gw)
        .map(|n| n.state)
        .unwrap_or(NeighborState::Unknown);
    let status = match state {
        NeighborState::Reachable
        | NeighborState::Stale
        | NeighborState::Delay
        | NeighborState::Probe
        | NeighborState::Permanent => CheckStatus::Ok,
        NeighborState::Unreachable | NeighborState::Incomplete => CheckStatus::Failed,
        NeighborState::Unknown => CheckStatus::Unavailable,
    };
    let family = match gw.0 {
        IpAddr::V4(_) => Family::V4,
        IpAddr::V6(_) => Family::V6,
    };
    CheckResult {
        id: ResultId(id),
        check: CheckId::C05,
        scope: Scope {
            iface: Some(iface),
            family: Some(family),
            target: Some(TargetId(gw.to_string())),
            via: Via::Direct,
        },
        path: PathInfo {
            iface: Some(iface),
            local: None,
            remote: Some(gw),
            next_hop: Some(gw),
        },
        started: Timestamp(0),
        duration_ms: 0,
        timeout_ms: 1000,
        status,
        observation: Observation::Neighbor { ip: gw, state },
        os_error: None,
        depends_on: vec![],
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PingProbe {
    pub seq: u8,
    pub responder: Option<SensitiveIp>,
    pub rtt_ms: Option<u32>,
    pub replied: bool,
    pub error: Option<OsError>,
}

pub fn ping_probes(
    id: String,
    target: SensitiveIp,
    iface: Option<Luid>,
    source_ip: Option<SensitiveIp>,
    count: u8,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> (CheckResult, Vec<PingProbe>) {
    let family = match target.0 {
        IpAddr::V4(_) => Family::V4,
        IpAddr::V6(_) => Family::V6,
    };
    let mut sent = 0u32;
    let mut received = 0u32;
    let mut rtt_sum = 0u64;
    let mut path_iface = None;
    let mut last_err = None;
    let mut probes = Vec::with_capacity(count as usize);

    for attempt in 0..count {
        if cx.is_cancelled() {
            last_err = Some(OsError::cancelled("icmp_echo"));
            break;
        }
        let req = IcmpRequest {
            target,
            source_iface: iface,
            source_ip,
            payload_size: 32,
            dont_fragment: false,
            ttl: None,
            timeout_ms: 1000,
            attempt,
        };
        match platform.icmp_echo(req, cx) {
            Ok(rep) => {
                sent += 1;
                if rep.path_iface.is_some() {
                    path_iface = rep.path_iface;
                }
                if rep.replied {
                    received += 1;
                    rtt_sum += rep.rtt_ms.unwrap_or(0) as u64;
                }
                probes.push(PingProbe {
                    seq: attempt + 1,
                    responder: rep.responder,
                    rtt_ms: rep.rtt_ms,
                    replied: rep.replied,
                    error: None,
                });
            }
            Err(e) => {
                probes.push(PingProbe {
                    seq: attempt + 1,
                    responder: None,
                    rtt_ms: None,
                    replied: false,
                    error: Some(e.clone()),
                });
                last_err = Some(e);
                break;
            }
        }
    }

    let loss_pct = ((sent - received) * 100).checked_div(sent).map(|v| v as u8);
    let status = if sent == 0 {
        last_err
            .as_ref()
            .map(status_from_err)
            .unwrap_or(CheckStatus::Unavailable)
    } else if received > 0 {
        if loss_pct.unwrap_or(0) >= 20 && sent >= 10 {
            CheckStatus::Warning
        } else {
            CheckStatus::Ok
        }
    } else {
        CheckStatus::Failed
    };

    let result = CheckResult {
        id: ResultId(id),
        check: CheckId::C06,
        scope: Scope {
            iface,
            family: Some(family),
            target: Some(TargetId(target.to_string())),
            via: Via::Direct,
        },
        path: PathInfo {
            iface: path_iface,
            local: source_ip,
            remote: Some(target),
            next_hop: None,
        },
        started: Timestamp(0),
        duration_ms: 0,
        timeout_ms: 1000,
        status,
        observation: Observation::Icmp {
            sent,
            received,
            loss_pct,
            avg_rtt_ms: if received > 0 {
                Some((rtt_sum / received as u64) as u32)
            } else {
                None
            },
        },
        os_error: last_err,
        depends_on: vec![],
    };
    (result, probes)
}

pub fn check_c06_icmp(
    id: String,
    target: SensitiveIp,
    iface: Option<Luid>,
    source_ip: Option<SensitiveIp>,
    count: u8,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> CheckResult {
    ping_probes(id, target, iface, source_ip, count, platform, cx).0
}

pub fn check_c07_proxy_config(id: String, platform: &dyn Platform, cx: &OpCtx) -> CheckResult {
    match platform.proxy_config(cx) {
        Ok(cfg) => CheckResult {
            id: ResultId(id),
            check: CheckId::C07,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 5000,
            status: CheckStatus::Ok,
            observation: Observation::ProxyConfig {
                auto_detect: cfg.auto_detect,
                pac_url: cfg.pac_url,
                proxy: cfg.proxy,
                proxy_port: cfg.proxy_port,
                proxy_bypass: cfg.proxy_bypass,
                winhttp_proxy: cfg.winhttp_proxy,
                proxy_required: cfg.proxy_required,
            },
            os_error: None,
            depends_on: vec![],
        },
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C07,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 5000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

pub fn check_c07_pac_resolve(
    id: String,
    url: &UrlValue,
    no_external: bool,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> CheckResult {
    if no_external {
        return CheckResult {
            id: ResultId(id),
            check: CheckId::C07,
            scope: Scope {
                target: Some(TargetId(url.0.clone())),
                ..Default::default()
            },
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 5000,
            status: CheckStatus::NotRun,
            observation: Observation::ProxyResolution {
                applies: false,
                proxy_url: None,
                proxy_host: None,
                proxy_port: None,
                pac_error: false,
                skipped_no_external: true,
            },
            os_error: None,
            depends_on: vec![],
        };
    }
    match platform.proxy_for_url(url, cx) {
        Ok(choice) => CheckResult {
            id: ResultId(id),
            check: CheckId::C07,
            scope: Scope {
                target: Some(TargetId(url.0.clone())),
                ..Default::default()
            },
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 5000,
            status: if choice.pac_error {
                CheckStatus::Failed
            } else {
                CheckStatus::Ok
            },
            observation: Observation::ProxyResolution {
                applies: choice.applies,
                proxy_url: choice.proxy_url,
                proxy_host: choice.proxy_host,
                proxy_port: choice.proxy_port,
                pac_error: choice.pac_error,
                skipped_no_external: false,
            },
            os_error: None,
            depends_on: vec![],
        },
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C07,
            scope: Scope {
                target: Some(TargetId(url.0.clone())),
                ..Default::default()
            },
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 5000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

fn merge_dns_outcomes(
    a_res: Result<ns_platform::DnsOutcome, OsError>,
    aaaa_res: Result<ns_platform::DnsOutcome, OsError>,
) -> (Result<ns_platform::DnsOutcome, OsError>, Option<Family>) {
    let any_err_cancelled = matches!(&a_res, Err(e) if e.kind == OsErrorKind::Cancelled)
        || matches!(&aaaa_res, Err(e) if e.kind == OsErrorKind::Cancelled);
    let (a_ok, aaaa_ok, other_err) = match (a_res, aaaa_res) {
        (Ok(a), Ok(aaaa)) => (Some(a), Some(aaaa), None),
        (Ok(a), Err(e)) => (Some(a), None, Some(e)),
        (Err(e), Ok(aaaa)) => (None, Some(aaaa), Some(e)),
        (Err(e_a), Err(e_aaaa)) => {
            if e_a.kind == OsErrorKind::Cancelled {
                return (Err(e_a), None);
            }
            if e_aaaa.kind == OsErrorKind::Cancelled {
                return (Err(e_aaaa), None);
            }
            return (Err(e_a), None);
        }
    };

    let mut addrs_v4 = Vec::new();
    let mut addrs_v6 = Vec::new();
    for out in [a_ok.as_ref(), aaaa_ok.as_ref()].into_iter().flatten() {
        for &ip in &out.addrs {
            let dst = if ip.0.is_ipv4() {
                &mut addrs_v4
            } else {
                &mut addrs_v6
            };
            if !dst.contains(&ip) {
                dst.push(ip);
            }
        }
    }
    let has_v4 = !addrs_v4.is_empty();
    let has_v6 = !addrs_v6.is_empty();
    let family = match (has_v4, has_v6) {
        (true, false) => Some(Family::V4),
        (false, true) => Some(Family::V6),
        _ => None,
    };
    let mut addrs = addrs_v4;
    addrs.extend(addrs_v6);

    let (outcome, rcode) = if let Some(o) = [a_ok.as_ref(), aaaa_ok.as_ref()]
        .into_iter()
        .flatten()
        .find(|o| o.outcome == DnsOutcomeKind::Resolved && !o.addrs.is_empty())
    {
        (DnsOutcomeKind::Resolved, o.rcode)
    } else if let Some(o) = [a_ok.as_ref(), aaaa_ok.as_ref()]
        .into_iter()
        .flatten()
        .find(|o| o.outcome == DnsOutcomeKind::Nxdomain)
    {
        (DnsOutcomeKind::Nxdomain, o.rcode)
    } else if any_err_cancelled
        || [a_ok.as_ref(), aaaa_ok.as_ref()]
            .into_iter()
            .flatten()
            .any(|o| o.outcome == DnsOutcomeKind::Cancelled)
    {
        (DnsOutcomeKind::Cancelled, None)
    } else if let Some(o) = [a_ok.as_ref(), aaaa_ok.as_ref()]
        .into_iter()
        .flatten()
        .find(|o| o.outcome != DnsOutcomeKind::Resolved)
    {
        (o.outcome, o.rcode)
    } else if let Some(e) = other_err {
        return (Err(e), None);
    } else {
        let first = a_ok
            .as_ref()
            .or(aaaa_ok.as_ref())
            .expect("at least one DNS outcome present");
        (first.outcome, first.rcode)
    };

    let path_iface = a_ok
        .as_ref()
        .and_then(|o| o.path_iface)
        .or_else(|| aaaa_ok.as_ref().and_then(|o| o.path_iface));

    (
        Ok(ns_platform::DnsOutcome {
            outcome,
            rcode,
            addrs,
            path_iface,
        }),
        family,
    )
}

fn run_dns_a_and_aaaa(
    name: &HostName,
    server: Option<SensitiveIp>,
    iface_index: Option<u32>,
    bypass_cache: bool,
    timeout_ms: u32,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> (Result<ns_platform::DnsOutcome, OsError>, Option<Family>) {
    let req_a = DnsRequest {
        name: name.clone(),
        record_type: DnsRecordType::A,
        server,
        iface_index,
        bypass_cache,
        timeout_ms,
        attempt: 0,
    };
    let req_aaaa = DnsRequest {
        name: name.clone(),
        record_type: DnsRecordType::Aaaa,
        server,
        iface_index,
        bypass_cache,
        timeout_ms,
        attempt: 0,
    };

    let (a_res, aaaa_res) = if platform.is_replay() {
        (
            platform.dns_query(req_a, cx),
            platform.dns_query(req_aaaa, cx),
        )
    } else {
        std::thread::scope(|s| {
            let h_a = s.spawn(|| platform.dns_query(req_a, cx));
            let h_aaaa = s.spawn(|| platform.dns_query(req_aaaa, cx));
            let r_a = h_a
                .join()
                .unwrap_or_else(|_| Err(OsError::panic_err("dns_a_panic")));
            let r_aaaa = h_aaaa
                .join()
                .unwrap_or_else(|_| Err(OsError::panic_err("dns_aaaa_panic")));
            (r_a, r_aaaa)
        })
    };

    merge_dns_outcomes(a_res, aaaa_res)
}

/// C08: системное разрешение имён без кеша (`pDnsServerList = NULL`).
/// Поправка v0.3.1: без выбора адаптера `InterfaceIndex = 0`, с выбором — индекс выбранного адаптера.
pub fn check_c08_dns_system(
    id: String,
    name: &HostName,
    is_target: bool,
    selected_iface: Option<(Luid, u32)>,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> CheckResult {
    let iface_index = selected_iface.map(|(_, idx)| idx).unwrap_or(0);
    let (res, family) = run_dns_a_and_aaaa(
        name,
        None,
        if iface_index > 0 {
            Some(iface_index)
        } else {
            None
        },
        true,
        4000,
        platform,
        cx,
    );
    let scope = Scope {
        iface: selected_iface.map(|(l, _)| l),
        family,
        target: Some(TargetId(name.0.clone())),
        via: Via::Direct,
    };
    match res {
        Ok(out) => {
            let public_name_private_ip = !is_target
                && !out.addrs.is_empty()
                && out.addrs.iter().all(|ip| is_private_or_local_ip(ip.0));
            let status = match out.outcome {
                DnsOutcomeKind::Resolved | DnsOutcomeKind::Nxdomain => CheckStatus::Ok,
                DnsOutcomeKind::Cancelled => CheckStatus::Cancelled,
                DnsOutcomeKind::Timeout
                | DnsOutcomeKind::Servfail
                | DnsOutcomeKind::Refused
                | DnsOutcomeKind::NoServer
                | DnsOutcomeKind::Failed => CheckStatus::Failed,
            };
            CheckResult {
                id: ResultId(id),
                check: CheckId::C08,
                scope,
                path: PathInfo {
                    iface: out.path_iface.or_else(|| selected_iface.map(|(l, _)| l)),
                    local: None,
                    remote: None,
                    next_hop: None,
                },
                started: Timestamp(0),
                duration_ms: 0,
                timeout_ms: 4000,
                status,
                observation: Observation::DnsSystem {
                    name: name.clone(),
                    is_target,
                    outcome: out.outcome,
                    rcode: out.rcode,
                    addrs: out.addrs,
                    public_name_private_ip,
                    iface_index,
                },
                os_error: None,
                depends_on: vec![],
            }
        }
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C08,
            scope,
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 4000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

/// C09: прямой запрос к конкретному DNS-серверу (`pDnsServerList = [server]`, `InterfaceIndex = 0`).
/// Поправка v0.3.1 (решение M0):
/// - Предполагаемый интерфейс определяется через `best_interface(server)`.
/// - `path.iface` ВСЕГДА `None` и `route_confirmed = false`, поэтому успех C09 через другой адаптер
///   НЕ подтверждает исправность выбранного адаптера.
pub fn check_c09_dns_direct(
    id: String,
    name: &HostName,
    server: SensitiveIp,
    server_is_tunnel: bool,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> CheckResult {
    let estimated_iface = platform.best_interface(server.0, cx).ok();
    let (res, family) = run_dns_a_and_aaaa(name, Some(server), None, true, 2000, platform, cx);
    let scope = Scope {
        iface: None,
        family,
        target: Some(TargetId(server.to_string())),
        via: Via::Direct,
    };
    match res {
        Ok(out) => {
            let status = match out.outcome {
                DnsOutcomeKind::Resolved | DnsOutcomeKind::Nxdomain => CheckStatus::Ok,
                DnsOutcomeKind::Cancelled => CheckStatus::Cancelled,
                _ => CheckStatus::Failed,
            };
            CheckResult {
                id: ResultId(id),
                check: CheckId::C09,
                scope,
                // Критичное правило v0.3.1: маршрут C09 НЕ подтверждён!
                path: PathInfo {
                    iface: None,
                    local: None,
                    remote: Some(server),
                    next_hop: None,
                },
                started: Timestamp(0),
                duration_ms: 0,
                timeout_ms: 2000,
                status,
                observation: Observation::DnsDirect {
                    name: name.clone(),
                    server,
                    server_is_local: is_private_or_local_ip(server.0),
                    server_is_tunnel,
                    estimated_iface,
                    route_confirmed: false,
                    outcome: out.outcome,
                    rcode: out.rcode,
                    addrs: out.addrs,
                },
                os_error: None,
                depends_on: vec![],
            }
        }
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C09,
            scope,
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 2000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

#[allow(clippy::too_many_arguments)]
pub fn check_c10_tcp(
    id: String,
    target: SensitiveIp,
    port: u16,
    iface: Option<Luid>,
    is_control: bool,
    is_user_target: bool,
    is_unc_445: bool,
    target_id: TargetId,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> CheckResult {
    let family = match target.0 {
        IpAddr::V4(_) => Family::V4,
        IpAddr::V6(_) => Family::V6,
    };
    let req = TcpRequest {
        target,
        port,
        source_iface: iface,
        timeout_ms: 3000,
        attempt: 0,
    };
    let scope = Scope {
        iface,
        family: Some(family),
        target: Some(target_id),
        via: Via::Direct,
    };
    match platform.tcp_connect(req, cx) {
        Ok(out) => {
            let status = match out.outcome {
                TcpResultKind::Ok => CheckStatus::Ok,
                TcpResultKind::Refused
                | TcpResultKind::Timeout
                | TcpResultKind::Unreachable
                | TcpResultKind::Denied => CheckStatus::Failed,
            };
            CheckResult {
                id: ResultId(id),
                check: CheckId::C10,
                scope,
                path: PathInfo {
                    iface: out.path_iface,
                    local: out.local_ip,
                    remote: Some(target),
                    next_hop: None,
                },
                started: Timestamp(0),
                duration_ms: out.rtt_ms.unwrap_or(0),
                timeout_ms: 3000,
                status,
                observation: Observation::Tcp {
                    target,
                    port,
                    is_control,
                    is_user_target,
                    is_unc_445,
                    outcome: out.outcome,
                    rtt_ms: out.rtt_ms,
                },
                os_error: None,
                depends_on: vec![],
            }
        }
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C10,
            scope,
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 3000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

fn url_literal_or_hint_family(url: &str) -> Option<Family> {
    if let Some(host) = ns_platform::url_host(url) {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Some(match ip {
                IpAddr::V4(_) => Family::V4,
                IpAddr::V6(_) => Family::V6,
            });
        }
        let host_lower = host.to_ascii_lowercase();
        if host_lower.starts_with("ipv6.") || host_lower.contains(".ipv6.") {
            return Some(Family::V6);
        }
    }
    Some(Family::V4)
}

#[allow(clippy::too_many_arguments)]
pub fn check_c11_http(
    id: String,
    url: &UrlValue,
    proxy_url: Option<&UrlValue>,
    is_control_http: bool,
    is_control_https: bool,
    is_user_target: bool,
    expected_body: Option<&str>,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> CheckResult {
    let via = match proxy_url {
        Some(p) => Via::Proxy(ProxyId(p.0.clone())),
        None => Via::Direct,
    };
    let family = url_literal_or_hint_family(&url.0);
    let mut scope = Scope {
        iface: None,
        family,
        target: Some(TargetId(url.0.clone())),
        via,
    };
    if is_control_https && !url.0.to_ascii_lowercase().starts_with("https://") {
        return CheckResult {
            id: ResultId(id),
            check: CheckId::C11,
            scope,
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 8000,
            status: CheckStatus::Unavailable,
            observation: Observation::None,
            os_error: Some(OsError::invalid_param(
                "control_https_requires_https_scheme",
            )),
            depends_on: vec![],
        };
    }
    let req = HttpRequest {
        url: url.clone(),
        via_proxy: proxy_url.cloned(),
        timeout_ms: 8000,
        attempt: 0,
    };
    match platform.http_get(req, cx) {
        Ok(out) => {
            scope.family = out
                .remote_ip
                .or(out.local_ip)
                .map(|ip| match ip.0 {
                    IpAddr::V4(_) => Family::V4,
                    IpAddr::V6(_) => Family::V6,
                })
                .or(scope.family);
            let control_match = if is_control_http {
                match (out.status_code, out.body.as_deref(), expected_body) {
                    (Some(200), Some(body), Some(exp)) if !out.redirect => {
                        Some(body.trim() == exp.trim())
                    }
                    _ => Some(false),
                }
            } else {
                None
            };
            let ok = if is_control_http {
                control_match == Some(true)
            } else if is_control_https {
                out.tls_error == TlsErrorKind::None && out.status_code.is_some()
            } else if is_user_target {
                out.tls_error == TlsErrorKind::None
                    && out.status_code.is_some_and(|c| (200..300).contains(&c))
            } else {
                out.status_code.is_some()
            };
            CheckResult {
                id: ResultId(id),
                check: CheckId::C11,
                scope,
                path: PathInfo {
                    iface: out.path_iface,
                    local: out.local_ip,
                    remote: out.remote_ip,
                    next_hop: None,
                },
                started: Timestamp(0),
                duration_ms: 0,
                timeout_ms: 8000,
                status: if ok {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Failed
                },
                observation: Observation::Http {
                    url: url.clone(),
                    is_control_http,
                    is_control_https,
                    is_user_target,
                    via_proxy: proxy_url.is_some(),
                    status_code: out.status_code,
                    control_match,
                    redirect: out.redirect,
                    tls_error: out.tls_error,
                    proxy_connect: out.proxy_connect,
                    date_skew_s: out.date_skew_s,
                    location_header: out.location_header,
                },
                os_error: None,
                depends_on: vec![],
            }
        }
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C11,
            scope,
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 8000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

pub fn check_c12_ncsi(id: String, platform: &dyn Platform, cx: &OpCtx) -> Vec<CheckResult> {
    match platform.system_info(SystemQuery::Ncsi, cx) {
        Ok(SystemData::Ncsi { states }) => states
            .into_iter()
            .enumerate()
            .map(|(i, (iface, internet))| CheckResult {
                id: ResultId(format!("{id}_{i}")),
                check: CheckId::C12,
                scope: Scope {
                    iface: Some(iface),
                    ..Default::default()
                },
                path: PathInfo {
                    iface: Some(iface),
                    ..Default::default()
                },
                started: Timestamp(0),
                duration_ms: 0,
                timeout_ms: 2000,
                status: if internet {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Warning
                },
                observation: Observation::Ncsi { iface, internet },
                os_error: None,
                depends_on: vec![],
            })
            .collect(),
        Ok(_) => vec![],
        Err(e) => vec![CheckResult {
            id: ResultId(id),
            check: CheckId::C12,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 2000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        }],
    }
}

pub fn check_c13_clock_skew(id: String, http_results: &[CheckResult]) -> Option<CheckResult> {
    for r in http_results {
        if let Observation::Http {
            date_skew_s: Some(skew_s),
            ..
        } = &r.observation
        {
            return Some(CheckResult {
                id: ResultId(id),
                check: CheckId::C13,
                scope: r.scope.clone(),
                path: r.path.clone(),
                started: Timestamp(0),
                duration_ms: 0,
                timeout_ms: 0,
                status: if skew_s.abs() > 300 {
                    CheckStatus::Warning
                } else {
                    CheckStatus::Ok
                },
                observation: Observation::ClockSkew { skew_s: *skew_s },
                os_error: None,
                depends_on: vec![r.id.clone()],
            });
        }
    }
    None
}

pub fn check_c14_wifi(id: String, iface: Luid, platform: &dyn Platform, cx: &OpCtx) -> CheckResult {
    match platform.system_info(SystemQuery::Wifi { iface }, cx) {
        Ok(SystemData::Wifi {
            ssid,
            rssi_dbm,
            channel,
            location_denied,
        }) => CheckResult {
            id: ResultId(id),
            check: CheckId::C14,
            scope: Scope {
                iface: Some(iface),
                ..Default::default()
            },
            path: PathInfo {
                iface: Some(iface),
                ..Default::default()
            },
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 3000,
            status: if location_denied {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            observation: Observation::Wifi {
                iface,
                ssid,
                rssi_dbm,
                channel,
                location_denied,
            },
            os_error: None,
            depends_on: vec![],
        },
        Ok(_) => CheckResult {
            id: ResultId(id),
            check: CheckId::C14,
            scope: Scope {
                iface: Some(iface),
                ..Default::default()
            },
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 3000,
            status: CheckStatus::Unavailable,
            observation: Observation::None,
            os_error: Some(OsError::unavailable("wifi")),
            depends_on: vec![],
        },
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C14,
            scope: Scope {
                iface: Some(iface),
                ..Default::default()
            },
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 3000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

pub fn check_c15_services(id: String, platform: &dyn Platform, cx: &OpCtx) -> CheckResult {
    match platform.system_info(SystemQuery::Services, cx) {
        Ok(SystemData::Services { stopped }) => CheckResult {
            id: ResultId(id),
            check: CheckId::C15,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 2000,
            status: if stopped.is_empty() {
                CheckStatus::Ok
            } else {
                CheckStatus::Failed
            },
            observation: Observation::Services { stopped },
            os_error: None,
            depends_on: vec![],
        },
        Ok(_) => CheckResult {
            id: ResultId(id),
            check: CheckId::C15,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 2000,
            status: CheckStatus::Unavailable,
            observation: Observation::None,
            os_error: Some(OsError::unavailable("services")),
            depends_on: vec![],
        },
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C15,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 2000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

pub fn check_c16_events(id: String, platform: &dyn Platform, cx: &OpCtx) -> CheckResult {
    match platform.system_info(SystemQuery::Events, cx) {
        Ok(SystemData::Events {
            ip_conflict,
            dhcp_error,
            driver_error,
            policy_block,
        }) => CheckResult {
            id: ResultId(id),
            check: CheckId::C16,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 5000,
            status: if ip_conflict || dhcp_error || driver_error || policy_block {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            observation: Observation::Events {
                ip_conflict,
                dhcp_error,
                driver_error,
                policy_block,
            },
            os_error: None,
            depends_on: vec![],
        },
        Ok(_) => CheckResult {
            id: ResultId(id),
            check: CheckId::C16,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 5000,
            status: CheckStatus::Unavailable,
            observation: Observation::None,
            os_error: Some(OsError::unavailable("events")),
            depends_on: vec![],
        },
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C16,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 5000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

pub fn check_c17_counters_delta(
    id: String,
    iface: Luid,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> CheckResult {
    match platform.system_info(SystemQuery::CountersDelta { iface }, cx) {
        Ok(SystemData::CountersDelta {
            errors_delta,
            errors_growing,
        }) => CheckResult {
            id: ResultId(id),
            check: CheckId::C17,
            scope: Scope {
                iface: Some(iface),
                ..Default::default()
            },
            path: PathInfo {
                iface: Some(iface),
                ..Default::default()
            },
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 4000,
            status: if errors_growing {
                CheckStatus::Warning
            } else {
                CheckStatus::Ok
            },
            observation: Observation::CountersDelta {
                iface,
                errors_delta,
                errors_growing,
            },
            os_error: None,
            depends_on: vec![],
        },
        Ok(_) => CheckResult {
            id: ResultId(id),
            check: CheckId::C17,
            scope: Scope {
                iface: Some(iface),
                ..Default::default()
            },
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 4000,
            status: CheckStatus::Unavailable,
            observation: Observation::None,
            os_error: Some(OsError::unavailable("counters_delta")),
            depends_on: vec![],
        },
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C17,
            scope: Scope {
                iface: Some(iface),
                ..Default::default()
            },
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 4000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtuProbe {
    pub payload_size: u16,
    pub total_bytes: u32,
    pub replied: bool,
    pub too_big: bool,
    pub rtt_ms: Option<u32>,
    pub error: Option<OsError>,
}

pub fn path_mtu_probes(
    id: String,
    target: SensitiveIp,
    iface: Option<Luid>,
    iface_mtu: u32,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> (CheckResult, Vec<MtuProbe>) {
    let header = match target.0 {
        IpAddr::V4(_) => 28u32,
        IpAddr::V6(_) => 48u32,
    };
    let small_payload = 548u16; // 576 IPv4 packet
    let full_payload = iface_mtu.saturating_sub(header).min(u16::MAX as u32) as u16;
    let mut probes = Vec::new();

    let mut probe = |size: u16| -> Option<(bool, bool)> {
        let req = IcmpRequest {
            target,
            source_iface: iface,
            source_ip: None,
            payload_size: size,
            dont_fragment: true,
            ttl: None,
            timeout_ms: 1000,
            attempt: 0,
        };
        match platform.icmp_echo(req, cx) {
            Ok(r) => {
                probes.push(MtuProbe {
                    payload_size: size,
                    total_bytes: size as u32 + header,
                    replied: r.replied,
                    too_big: r.too_big,
                    rtt_ms: r.rtt_ms,
                    error: None,
                });
                Some((r.replied, r.too_big))
            }
            Err(e) => {
                probes.push(MtuProbe {
                    payload_size: size,
                    total_bytes: size as u32 + header,
                    replied: false,
                    too_big: false,
                    rtt_ms: None,
                    error: Some(e),
                });
                None
            }
        }
    };

    let (small_ok, _) = match probe(small_payload) {
        Some(v) => v,
        None => {
            return (
                CheckResult {
                    id: ResultId(id),
                    check: CheckId::C18,
                    scope: Scope {
                        iface,
                        target: Some(TargetId(target.to_string())),
                        ..Default::default()
                    },
                    path: PathInfo {
                        iface,
                        remote: Some(target),
                        ..Default::default()
                    },
                    started: Timestamp(0),
                    duration_ms: 0,
                    timeout_ms: 15000,
                    status: CheckStatus::Unavailable,
                    observation: Observation::PathMtu {
                        iface_mtu,
                        small_ok: None,
                        full_ok: None,
                        max_ok: None,
                        too_big: None,
                        large_fails: None,
                    },
                    os_error: None,
                    depends_on: vec![],
                },
                probes,
            );
        }
    };

    if !small_ok {
        return (
            CheckResult {
                id: ResultId(id),
                check: CheckId::C18,
                scope: Scope {
                    iface,
                    target: Some(TargetId(target.to_string())),
                    ..Default::default()
                },
                path: PathInfo {
                    iface,
                    remote: Some(target),
                    ..Default::default()
                },
                started: Timestamp(0),
                duration_ms: 0,
                timeout_ms: 15000,
                status: CheckStatus::Unavailable,
                observation: Observation::PathMtu {
                    iface_mtu,
                    small_ok: Some(false),
                    full_ok: None,
                    max_ok: None,
                    too_big: Some(false),
                    large_fails: None,
                },
                os_error: None,
                depends_on: vec![],
            },
            probes,
        );
    }

    let (full_ok, full_too_big) = probe(full_payload).unwrap_or((false, false));
    let mut best_payload = small_payload;
    let mut any_too_big = full_too_big;

    // Уточняем максимальный Path MTU двоичным поиском одинаково в live и replay.
    if !full_ok && full_payload > small_payload + 1 {
        let mut lo = small_payload;
        let mut hi = full_payload.saturating_sub(1);
        for _ in 0..10 {
            if lo >= hi || cx.is_cancelled() || cx.remaining().is_zero() {
                break;
            }
            let mid = lo + (hi - lo).div_ceil(2);
            let Some((ok, too_big)) = probe(mid) else {
                break;
            };
            if too_big {
                any_too_big = true;
            }
            if ok {
                best_payload = mid;
                lo = mid;
            } else {
                hi = mid.saturating_sub(1);
            }
        }
    }

    (
        CheckResult {
            id: ResultId(id),
            check: CheckId::C18,
            scope: Scope {
                iface,
                target: Some(TargetId(target.to_string())),
                ..Default::default()
            },
            path: PathInfo {
                iface,
                remote: Some(target),
                ..Default::default()
            },
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 15000,
            status: if full_ok {
                CheckStatus::Ok
            } else {
                CheckStatus::Warning
            },
            observation: Observation::PathMtu {
                iface_mtu,
                small_ok: Some(true),
                full_ok: Some(full_ok),
                max_ok: if full_ok {
                    Some(iface_mtu)
                } else {
                    Some(best_payload as u32 + header)
                },
                too_big: Some(any_too_big),
                large_fails: Some(!full_ok),
            },
            os_error: None,
            depends_on: vec![],
        },
        probes,
    )
}

pub fn check_c18_path_mtu(
    id: String,
    target: SensitiveIp,
    iface: Option<Luid>,
    iface_mtu: u32,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> CheckResult {
    path_mtu_probes(id, target, iface, iface_mtu, platform, cx).0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceHop {
    pub ttl: u8,
    pub responder: Option<SensitiveIp>,
    pub rtt_ms: Option<u32>,
    pub reached: bool,
}

pub fn trace_route_hops(
    id: String,
    target: SensitiveIp,
    iface: Option<Luid>,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> (CheckResult, Vec<TraceHop>) {
    let mut hops_vec = Vec::new();
    let mut hops = 0u32;
    let mut reached = false;
    let mut silent_streak = 0u32;

    for ttl in 1..=30u8 {
        if cx.is_cancelled() || cx.remaining().is_zero() {
            break;
        }
        let req = IcmpRequest {
            target,
            source_iface: iface,
            source_ip: None,
            payload_size: 32,
            dont_fragment: false,
            ttl: Some(ttl),
            timeout_ms: 800,
            attempt: 0,
        };
        match platform.icmp_echo(req, cx) {
            Ok(rep) => {
                hops = ttl as u32;
                let hop_reached = rep.responder == Some(target) && rep.replied;
                let has_responder = rep.responder.is_some();
                hops_vec.push(TraceHop {
                    ttl,
                    responder: rep.responder,
                    rtt_ms: rep.rtt_ms,
                    reached: hop_reached,
                });
                if hop_reached {
                    reached = true;
                    break;
                }
                if has_responder {
                    silent_streak = 0;
                } else {
                    silent_streak += 1;
                    if ttl >= 3 && silent_streak >= 5 {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }

    let result = CheckResult {
        id: ResultId(id),
        check: CheckId::C19,
        scope: Scope {
            iface,
            target: Some(TargetId(target.to_string())),
            ..Default::default()
        },
        path: PathInfo {
            iface,
            remote: Some(target),
            ..Default::default()
        },
        started: Timestamp(0),
        duration_ms: 0,
        timeout_ms: 25000,
        status: if reached {
            CheckStatus::Ok
        } else {
            CheckStatus::Warning
        },
        observation: Observation::Trace { hops, reached },
        os_error: None,
        depends_on: vec![],
    };
    (result, hops_vec)
}

pub fn check_c19_trace(
    id: String,
    target: SensitiveIp,
    iface: Option<Luid>,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> CheckResult {
    trace_route_hops(id, target, iface, platform, cx).0
}

pub fn complete_c20_domain_controller(
    id: String,
    discovery: Result<SystemData, OsError>,
    platform: &dyn Platform,
    cx: &OpCtx,
) -> CheckResult {
    match discovery {
        Ok(SystemData::DomainController {
            domain_joined,
            dc_found,
            mut dc_tcp_ok,
            dc_address,
        }) => {
            let mut terminal_err: Option<OsError> = None;
            if domain_joined
                && dc_found == Some(true)
                && dc_tcp_ok.is_none()
                && let Some(addr) = dc_address
            {
                let mut addrs: Vec<IpAddr> = Vec::new();
                if let Ok(ip) = addr.0.parse::<IpAddr>() {
                    addrs.push(ip);
                } else {
                    for rtype in [DnsRecordType::A, DnsRecordType::Aaaa] {
                        if !addrs.is_empty() {
                            break;
                        }
                        if cx.is_cancelled() {
                            terminal_err = Some(OsError::cancelled("c20_dns"));
                            break;
                        }
                        let req = DnsRequest {
                            name: addr.clone(),
                            record_type: rtype,
                            server: None,
                            iface_index: None,
                            bypass_cache: true,
                            timeout_ms: 3000,
                            attempt: 0,
                        };
                        match platform.dns_query(req, cx) {
                            Ok(out) => {
                                addrs.extend(out.addrs.into_iter().map(|s| s.0));
                            }
                            Err(e) => {
                                if matches!(
                                    e.kind,
                                    OsErrorKind::PolicyBlocked | OsErrorKind::Cancelled
                                ) {
                                    terminal_err = Some(e);
                                    break;
                                }
                            }
                        }
                    }
                }

                if terminal_err.is_none() {
                    if addrs.is_empty() {
                        dc_tcp_ok = Some(false);
                    } else {
                        let mut tcp_ok = false;
                        'probe: for ip in addrs {
                            for port in [389u16, 88u16, 445u16] {
                                if cx.is_cancelled() {
                                    terminal_err = Some(OsError::cancelled("c20_tcp"));
                                    break 'probe;
                                }
                                let req = TcpRequest {
                                    target: SensitiveIp(ip),
                                    port,
                                    source_iface: None,
                                    timeout_ms: 3000,
                                    attempt: 0,
                                };
                                match platform.tcp_connect(req, cx) {
                                    Ok(out) if out.outcome == TcpResultKind::Ok => {
                                        tcp_ok = true;
                                        break 'probe;
                                    }
                                    Ok(_) => {}
                                    Err(e) => {
                                        if e.kind == OsErrorKind::Cancelled {
                                            terminal_err = Some(e);
                                            break 'probe;
                                        }
                                        if e.kind == OsErrorKind::PolicyBlocked {
                                            terminal_err = Some(e);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        if tcp_ok {
                            terminal_err = None;
                            dc_tcp_ok = Some(true);
                        } else if terminal_err.is_none() {
                            dc_tcp_ok = Some(false);
                        }
                    }
                }
            }

            if let Some(err) = terminal_err {
                return CheckResult {
                    id: ResultId(id),
                    check: CheckId::C20,
                    scope: Scope::default(),
                    path: PathInfo::default(),
                    started: Timestamp(0),
                    duration_ms: 0,
                    timeout_ms: 8000,
                    status: status_from_err(&err),
                    observation: Observation::DomainController {
                        domain_joined,
                        dc_found,
                        dc_tcp_ok,
                    },
                    os_error: Some(err),
                    depends_on: vec![],
                };
            }

            let status = if !domain_joined {
                CheckStatus::NotApplicable
            } else if dc_found == Some(true) && dc_tcp_ok == Some(true) {
                CheckStatus::Ok
            } else {
                CheckStatus::Failed
            };
            CheckResult {
                id: ResultId(id),
                check: CheckId::C20,
                scope: Scope::default(),
                path: PathInfo::default(),
                started: Timestamp(0),
                duration_ms: 0,
                timeout_ms: 8000,
                status,
                observation: Observation::DomainController {
                    domain_joined,
                    dc_found,
                    dc_tcp_ok,
                },
                os_error: None,
                depends_on: vec![],
            }
        }
        Ok(_) => CheckResult {
            id: ResultId(id),
            check: CheckId::C20,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 8000,
            status: CheckStatus::Unavailable,
            observation: Observation::None,
            os_error: Some(OsError::unavailable("domain_controller")),
            depends_on: vec![],
        },
        Err(e) => CheckResult {
            id: ResultId(id),
            check: CheckId::C20,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 8000,
            status: status_from_err(&e),
            observation: Observation::None,
            os_error: Some(e),
            depends_on: vec![],
        },
    }
}

pub fn check_c20_domain_controller(id: String, platform: &dyn Platform, cx: &OpCtx) -> CheckResult {
    let discovery = platform.system_info(SystemQuery::DomainController, cx);
    complete_c20_domain_controller(id, discovery, platform, cx)
}

pub fn default_control_ipv4() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
}

pub fn default_control_ipv6() -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use ns_platform::{
        CancellationToken, DnsOutcome, HttpOutcome, IcmpReply, ProxyChoice, ProxyConfig, Route,
        TcpOutcome,
    };

    use super::*;

    struct HonestNonePathPlatform {
        http_called: AtomicBool,
    }

    impl Platform for HonestNonePathPlatform {
        fn inventory(&self, _cx: &OpCtx) -> Result<Inventory, OsError> {
            unimplemented!()
        }
        fn best_route(
            &self,
            _dst: IpAddr,
            _iface: Option<Luid>,
            _cx: &OpCtx,
        ) -> Result<Route, OsError> {
            unimplemented!()
        }
        fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
            unimplemented!()
        }
        fn proxy_for_url(&self, _url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
            unimplemented!()
        }
        fn icmp_echo(&self, _req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
            Ok(IcmpReply {
                replied: true,
                too_big: false,
                rtt_ms: Some(5),
                responder: Some(SensitiveIp("192.168.1.1".parse().unwrap())),
                path_iface: None,
            })
        }
        fn tcp_connect(&self, _req: TcpRequest, _cx: &OpCtx) -> Result<TcpOutcome, OsError> {
            Ok(TcpOutcome {
                outcome: TcpResultKind::Ok,
                rtt_ms: Some(12),
                path_iface: None,
                local_ip: None,
            })
        }
        fn dns_query(&self, _req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
            unimplemented!()
        }
        fn http_get(&self, _req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
            self.http_called.store(true, Ordering::SeqCst);
            Ok(HttpOutcome {
                status_code: Some(200),
                body: Some("ok".to_owned()),
                redirect: false,
                location_header: None,
                date_skew_s: None,
                tls_error: TlsErrorKind::None,
                proxy_connect: ns_model::ProxyConnectKind::None,
                path_iface: None,
                local_ip: None,
                remote_ip: None,
            })
        }
        fn system_info(&self, _what: SystemQuery, _cx: &OpCtx) -> Result<SystemData, OsError> {
            unimplemented!()
        }
    }

    #[test]
    fn c06_and_c10_do_not_fabricate_path_iface_when_platform_returns_none() {
        let plat = HonestNonePathPlatform {
            http_called: AtomicBool::new(false),
        };
        let cx = OpCtx::with_timeout(Duration::from_secs(5), CancellationToken::new());
        let target = SensitiveIp("192.168.1.1".parse().unwrap());

        let icmp_res = check_c06_icmp("c06_t".into(), target, Some(Luid(1)), None, 1, &plat, &cx);
        assert_eq!(icmp_res.path.iface, None);

        let tcp_res = check_c10_tcp(
            "c10_t".into(),
            target,
            443,
            Some(Luid(1)),
            false,
            true,
            false,
            TargetId("192.168.1.1:443".into()),
            &plat,
            &cx,
        );
        assert_eq!(tcp_res.path.iface, None);
    }

    #[test]
    fn c11_control_https_rejects_plain_http_scheme() {
        let plat = HonestNonePathPlatform {
            http_called: AtomicBool::new(false),
        };
        let cx = OpCtx::with_timeout(Duration::from_secs(5), CancellationToken::new());
        let url = UrlValue("http://ya.ru/".to_owned());

        let res = check_c11_http(
            "c11_bad".into(),
            &url,
            None,
            false,
            true,
            false,
            None,
            &plat,
            &cx,
        );
        assert_eq!(res.status, CheckStatus::Unavailable);
        assert_eq!(res.observation, Observation::None);
        assert_eq!(
            res.os_error.as_ref().map(|e| e.kind),
            Some(OsErrorKind::InvalidParam)
        );
        assert!(!plat.http_called.load(Ordering::SeqCst));
    }

    #[test]
    fn merge_dns_outcomes_preserves_cancelled_over_other_failures() {
        let mk_out = |outcome: DnsOutcomeKind| DnsOutcome {
            outcome,
            rcode: None,
            addrs: vec![],
            path_iface: None,
        };

        let (res, fam) = merge_dns_outcomes(
            Err(OsError::timeout("dns_a")),
            Err(OsError::cancelled("dns_aaaa")),
        );
        assert_eq!(res.unwrap_err().kind, OsErrorKind::Cancelled);
        assert_eq!(fam, None);

        let (res, _) = merge_dns_outcomes(
            Ok(mk_out(DnsOutcomeKind::Failed)),
            Ok(mk_out(DnsOutcomeKind::Cancelled)),
        );
        assert_eq!(res.unwrap().outcome, DnsOutcomeKind::Cancelled);

        let (res, _) = merge_dns_outcomes(
            Ok(mk_out(DnsOutcomeKind::Timeout)),
            Err(OsError::cancelled("dns_aaaa")),
        );
        assert_eq!(res.unwrap().outcome, DnsOutcomeKind::Cancelled);

        let (res, _) = merge_dns_outcomes(
            Ok(mk_out(DnsOutcomeKind::Resolved)),
            Ok(mk_out(DnsOutcomeKind::Cancelled)),
        );
        assert_eq!(res.unwrap().outcome, DnsOutcomeKind::Cancelled);

        let (res, _) = merge_dns_outcomes(
            Ok(mk_out(DnsOutcomeKind::Resolved)),
            Err(OsError::cancelled("dns_aaaa")),
        );
        assert_eq!(res.unwrap().outcome, DnsOutcomeKind::Cancelled);
    }

    #[test]
    fn merge_dns_outcomes_does_not_let_empty_nodata_mask_failure() {
        let mk_out = |outcome: DnsOutcomeKind| DnsOutcome {
            outcome,
            rcode: None,
            addrs: vec![],
            path_iface: None,
        };

        let (res, fam) = merge_dns_outcomes(
            Ok(mk_out(DnsOutcomeKind::Resolved)),
            Ok(mk_out(DnsOutcomeKind::Timeout)),
        );
        assert_eq!(res.unwrap().outcome, DnsOutcomeKind::Timeout);
        assert_eq!(fam, None);

        let (res, fam) = merge_dns_outcomes(
            Ok(mk_out(DnsOutcomeKind::Resolved)),
            Err(OsError::timeout("dns_aaaa")),
        );
        assert_eq!(res.unwrap_err().kind, OsErrorKind::Timeout);
        assert_eq!(fam, None);

        let (res, fam) = merge_dns_outcomes(
            Ok(mk_out(DnsOutcomeKind::Resolved)),
            Ok(mk_out(DnsOutcomeKind::Resolved)),
        );
        assert_eq!(res.unwrap().outcome, DnsOutcomeKind::Resolved);
        assert_eq!(fam, None);
    }

    #[test]
    fn url_family_hint_checks_host_only_not_path_or_query() {
        assert_eq!(
            url_literal_or_hint_family("http://example.com/ipv6.txt"),
            Some(Family::V4)
        );
        assert_eq!(
            url_literal_or_hint_family("https://example.com/check?ref=ipv6.example.com"),
            Some(Family::V4)
        );
        assert_eq!(
            url_literal_or_hint_family("http://myipv6.example.com/connecttest.txt"),
            Some(Family::V4)
        );
        assert_eq!(
            url_literal_or_hint_family("http://ipv6.msftconnecttest.com/connecttest.txt"),
            Some(Family::V6)
        );
        assert_eq!(
            url_literal_or_hint_family("http://IPV6.msftconnecttest.com/connecttest.txt"),
            Some(Family::V6)
        );
        assert_eq!(
            url_literal_or_hint_family("http://probe.ipv6.corp.local/check"),
            Some(Family::V6)
        );
        assert_eq!(
            url_literal_or_hint_family("http://[2001:db8::1]/ipv4.txt"),
            Some(Family::V6)
        );
        assert_eq!(
            url_literal_or_hint_family("http://1.1.1.1/ipv6.txt"),
            Some(Family::V4)
        );
    }

    #[test]
    fn c11_control_http_trims_expected_body_with_registry_whitespace() {
        let plat = HonestNonePathPlatform {
            http_called: AtomicBool::new(false),
        };
        let cx = OpCtx::with_timeout(Duration::from_secs(5), CancellationToken::new());
        let url = UrlValue("http://ncsi.corp.local/probe.txt".to_owned());

        let res = check_c11_http(
            "c11_ctrl_trim".into(),
            &url,
            None,
            true,
            false,
            false,
            Some("  ok \r\n"),
            &plat,
            &cx,
        );
        assert_eq!(res.status, CheckStatus::Ok);
        assert!(matches!(
            res.observation,
            Observation::Http {
                control_match: Some(true),
                ..
            }
        ));
    }

    struct CountingIcmpPlatform {
        calls: std::sync::atomic::AtomicUsize,
        mtu_ceiling: u32,
        fail_attempt: Option<u8>,
    }

    impl Platform for CountingIcmpPlatform {
        fn inventory(&self, _cx: &OpCtx) -> Result<Inventory, OsError> {
            unimplemented!()
        }
        fn best_route(
            &self,
            _dst: IpAddr,
            _iface: Option<Luid>,
            _cx: &OpCtx,
        ) -> Result<Route, OsError> {
            unimplemented!()
        }
        fn proxy_config(&self, _cx: &OpCtx) -> Result<ProxyConfig, OsError> {
            unimplemented!()
        }
        fn proxy_for_url(&self, _url: &UrlValue, _cx: &OpCtx) -> Result<ProxyChoice, OsError> {
            unimplemented!()
        }
        fn icmp_echo(&self, req: IcmpRequest, _cx: &OpCtx) -> Result<IcmpReply, OsError> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            if req.dont_fragment {
                let total = req.payload_size as u32 + 28;
                if total <= self.mtu_ceiling {
                    return Ok(IcmpReply {
                        replied: true,
                        too_big: false,
                        rtt_ms: Some(4),
                        responder: Some(req.target),
                        path_iface: req.source_iface,
                    });
                }
                return Ok(IcmpReply {
                    replied: false,
                    too_big: true,
                    rtt_ms: None,
                    responder: None,
                    path_iface: req.source_iface,
                });
            }
            if self.fail_attempt == Some(req.attempt) {
                return Ok(IcmpReply {
                    replied: false,
                    too_big: false,
                    rtt_ms: None,
                    responder: None,
                    path_iface: req.source_iface,
                });
            }
            Ok(IcmpReply {
                replied: true,
                too_big: false,
                rtt_ms: Some(10 + idx as u32),
                responder: Some(req.target),
                path_iface: req.source_iface,
            })
        }
        fn tcp_connect(&self, _req: TcpRequest, _cx: &OpCtx) -> Result<TcpOutcome, OsError> {
            unimplemented!()
        }
        fn dns_query(&self, _req: DnsRequest, _cx: &OpCtx) -> Result<DnsOutcome, OsError> {
            unimplemented!()
        }
        fn http_get(&self, _req: HttpRequest, _cx: &OpCtx) -> Result<HttpOutcome, OsError> {
            unimplemented!()
        }
        fn system_info(&self, _what: SystemQuery, _cx: &OpCtx) -> Result<SystemData, OsError> {
            unimplemented!()
        }
    }

    #[test]
    fn ping_probes_collects_each_attempt_in_single_network_pass() {
        let plat = CountingIcmpPlatform {
            calls: std::sync::atomic::AtomicUsize::new(0),
            mtu_ceiling: 1500,
            fail_attempt: Some(1),
        };
        let cx = OpCtx::with_timeout(Duration::from_secs(5), CancellationToken::new());
        let target = SensitiveIp("1.1.1.1".parse().unwrap());

        let (res, probes) = ping_probes("tool_ping".into(), target, None, None, 4, &plat, &cx);
        assert_eq!(plat.calls.load(Ordering::SeqCst), 4);
        assert_eq!(probes.len(), 4);
        assert_eq!(probes[0].seq, 1);
        assert!(probes[0].replied);
        assert_eq!(probes[0].rtt_ms, Some(10));
        assert_eq!(probes[1].seq, 2);
        assert!(!probes[1].replied);
        assert_eq!(probes[1].rtt_ms, None);
        assert_eq!(res.status, CheckStatus::Ok);
        assert!(matches!(
            res.observation,
            Observation::Icmp {
                sent: 4,
                received: 3,
                loss_pct: Some(25),
                ..
            }
        ));
    }

    #[test]
    fn path_mtu_probes_records_every_tested_size_in_single_network_pass() {
        let plat = CountingIcmpPlatform {
            calls: std::sync::atomic::AtomicUsize::new(0),
            mtu_ceiling: 1400,
            fail_attempt: None,
        };
        let cx = OpCtx::with_timeout(Duration::from_secs(5), CancellationToken::new());
        let target = SensitiveIp("1.1.1.1".parse().unwrap());

        let (res, probes) = path_mtu_probes("tool_mtu".into(), target, None, 1500, &plat, &cx);
        assert_eq!(probes.len(), plat.calls.load(Ordering::SeqCst));
        assert!(probes.len() >= 3);
        assert_eq!(probes[0].total_bytes, 576);
        assert!(probes[0].replied);
        assert_eq!(probes[1].total_bytes, 1500);
        assert!(!probes[1].replied);
        assert!(probes[1].too_big);
        assert!(matches!(
            res.observation,
            Observation::PathMtu {
                iface_mtu: 1500,
                max_ok: Some(1400),
                too_big: Some(true),
                ..
            }
        ));
    }
}
