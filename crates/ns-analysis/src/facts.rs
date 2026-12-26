use std::net::IpAddr;
use std::ops::Not;

use ns_model::{
    AdapterKind, AdapterObs, CheckResult, CheckStatus, DadState, DiagConfig, DnsOutcomeKind,
    Family, Luid, NeighborState, Observation, ProxyConnectKind, ResultId, SensitiveIp, TargetSpec,
    TcpResultKind, TlsErrorKind, Tri,
};

/// Идентификаторы `CheckResult.id`, сгруппированные по категориям фактов.
#[derive(Debug, Clone, Default)]
pub struct FactEvidence {
    pub adapter: Vec<ResultId>,
    pub device_states: Vec<ResultId>,
    pub route: Vec<ResultId>,
    pub control_route: Vec<ResultId>,
    pub gw_neigh_ok: Vec<ResultId>,
    pub gw_neigh_fail: Vec<ResultId>,
    pub gw_icmp_ok: Vec<ResultId>,
    pub gw_icmp_fail: Vec<ResultId>,
    pub ext_tcp_ok: Vec<ResultId>,
    pub ext_tcp_fail: Vec<ResultId>,
    pub policy_denied: Vec<ResultId>,
    pub tgt_tcp: Vec<ResultId>,
    pub sys_dns_ok: Vec<ResultId>,
    pub sys_dns_fail: Vec<ResultId>,
    pub tgt_dns: Vec<ResultId>,
    pub proxy_cfg: Vec<ResultId>,
    pub pac: Vec<ResultId>,
    pub proxy_http: Vec<ResultId>,
    pub control_http: Vec<ResultId>,
    pub https: Vec<ResultId>,
    pub tgt_http: Vec<ResultId>,
    pub ncsi: Vec<ResultId>,
    pub clock: Vec<ResultId>,
    pub wifi: Vec<ResultId>,
    pub services: Vec<ResultId>,
    pub events: Vec<ResultId>,
    pub counters: Vec<ResultId>,
    pub mtu: Vec<ResultId>,
    pub dc: Vec<ResultId>,
    pub v4: Vec<ResultId>,
    pub v6: Vec<ResultId>,
}

impl FactEvidence {
    pub fn sort_and_dedup(&mut self) {
        let lists = [
            &mut self.adapter,
            &mut self.device_states,
            &mut self.route,
            &mut self.control_route,
            &mut self.gw_neigh_ok,
            &mut self.gw_neigh_fail,
            &mut self.gw_icmp_ok,
            &mut self.gw_icmp_fail,
            &mut self.ext_tcp_ok,
            &mut self.ext_tcp_fail,
            &mut self.policy_denied,
            &mut self.tgt_tcp,
            &mut self.sys_dns_ok,
            &mut self.sys_dns_fail,
            &mut self.tgt_dns,
            &mut self.proxy_cfg,
            &mut self.pac,
            &mut self.proxy_http,
            &mut self.control_http,
            &mut self.https,
            &mut self.tgt_http,
            &mut self.ncsi,
            &mut self.clock,
            &mut self.wifi,
            &mut self.services,
            &mut self.events,
            &mut self.counters,
            &mut self.mtu,
            &mut self.dc,
            &mut self.v4,
            &mut self.v6,
        ];
        for list in lists {
            list.sort();
            list.dedup();
        }
    }
}

#[derive(Debug, Clone)]
pub struct DnsServerFact {
    pub server: SensitiveIp,
    pub is_local: bool,
    pub is_tunnel: bool,
    pub estimated_iface: Option<Luid>,
    pub route_confirmed: bool,
    pub ok: Tri,
    pub result_id: ResultId,
}

/// Типизированный снимок фактов (раздел 8.1) для оценки правил H01–H23.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub iface: Option<Luid>,
    pub family: Option<Family>,
    pub target_id: Option<String>,
    pub target_is_set: bool,
    pub target_is_name: bool,
    pub target_is_url: bool,
    pub target_is_unc: bool,
    pub external_allowed: bool,
    pub selected_adapter_mode: bool,

    // adapter
    pub selected: Tri,
    pub admin_up: Tri,
    pub device_error: Tri,
    pub oper_up: Tri,
    pub media_up: Tri,
    pub is_tunnel: Tri,
    pub errors_growing: Tri,

    // address
    pub dhcp_on: Tri,
    pub apipa: Tri,
    pub ip_usable: Tri,
    pub lease_valid: Tri,
    pub ip_duplicate: Tri,
    pub gw_in_prefix: Tri,

    // route
    pub route_found: Tri,
    pub control_route_found: Tri,
    pub has_gateway: Tri,
    pub via_tunnel: Tri,

    // neighbor & icmp
    pub gw_neigh_reachable: Tri,
    pub gw_neigh_failed: Tri,
    pub gw_icmp_ok: Tri,
    pub gw_loss_pct: Option<u8>,
    pub gw_icmp_sent: u32,
    pub gw_icmp_received: u32,

    // transport
    pub ext_ok_count: usize,
    pub ext_fail_count: usize,
    pub ext_missing_count: usize,
    pub ext_total_expected: usize,
    pub beyond_gw_ok: Tri,
    pub tgt_tcp: Option<TcpResultKind>,
    pub tgt_tcp_ok: Tri,

    // dns
    pub sys_ok_count: usize,
    pub sys_fail_count: usize,
    pub sys_missing_count: usize,
    pub tgt_name_resolved: Tri,
    pub tgt_name_nxdomain: Tri,
    pub tgt_name_failed: Tri,
    pub dns_servers: Vec<DnsServerFact>,
    pub all_dns_servers_external: bool,
    pub public_name_private_ip: Tri,

    // proxy
    pub proxy_applies: Tri,
    pub proxy_required: Tri,
    pub proxy_connect: ProxyConnectKind,
    pub proxy_status: Option<u16>,
    pub pac_error: Tri,
    pub proxy_path_ok: Tri,

    // tls & http
    pub tls_error: Option<TlsErrorKind>,
    pub control_http_match: Tri,
    pub control_http_mismatch: Tri,
    pub control_http_redirect: Tri,
    pub control_http_failed: Tri,
    pub web_ok: Tri,
    pub tgt_http_status: Option<u16>,
    pub tgt_http_redirect: bool,
    pub tgt_http_via_proxy: bool,
    pub connection_established: Tri,

    // misc
    pub clock_skew_s: Option<i64>,
    pub policy_denied: Tri,
    pub policy_event: Tri,
    pub ip_conflict_event: Tri,
    pub dhcp_event: Tri,
    pub driver_event: Tri,
    pub service_stopped: Tri,
    pub rssi_dbm: Option<i32>,
    pub mtu_too_big: Tri,
    pub mtu_small_ok: Tri,
    pub mtu_full_ok: Tri,
    pub mtu_large_fails: Tri,
    pub v4_ok: Tri,
    pub v6_ok: Tri,
    pub v6_global: Tri,
    pub ncsi_internet: Tri,
    pub domain_joined: Tri,
    pub dc_found: Tri,
    pub dc_tcp_ok: Tri,
    pub cancelled: bool,
    pub has_unavailable_critical: bool,

    // ссылки на доказательства / опровержения (CheckResult.id)
    pub evidence_ids: Vec<ResultId>,
    pub fact_evidence: FactEvidence,
}

impl Facts {
    pub fn ext_ok(&self) -> Tri {
        if self.ext_ok_count >= 1 {
            Tri::True
        } else if self.ext_missing_count > 0 {
            Tri::Unknown
        } else if self.ext_fail_count >= 1 {
            Tri::False
        } else {
            Tri::Unknown
        }
    }

    pub fn ext_fail_eq_3(&self) -> Tri {
        if self.ext_fail_count >= 3 && self.ext_ok_count == 0 {
            Tri::True
        } else if self.ext_ok_count > 0 {
            Tri::False
        } else if self.ext_fail_count > 0 && self.ext_missing_count > 0 {
            // T28: 2 отказа + 1 не выполнена → Unknown!
            Tri::Unknown
        } else if self.ext_fail_count == 0 && self.ext_missing_count == 0 {
            Tri::Unknown
        } else {
            Tri::False
        }
    }

    pub fn ext_fail_ge_2(&self) -> Tri {
        if self.ext_fail_count >= 2 {
            Tri::True
        } else if self.ext_fail_count + self.ext_missing_count >= 2 {
            Tri::Unknown
        } else {
            Tri::False
        }
    }

    pub fn ext_ok_ge_2(&self) -> Tri {
        if self.ext_ok_count >= 2 {
            Tri::True
        } else if self.ext_ok_count + self.ext_missing_count >= 2 {
            Tri::Unknown
        } else {
            Tri::False
        }
    }

    pub fn local_path_ok(&self) -> Tri {
        let proxy_ok = Tri::from_bool(self.proxy_connect == ProxyConnectKind::Ok);
        Tri::any([
            self.ext_ok(),
            self.gw_icmp_ok,
            self.gw_neigh_reachable,
            proxy_ok,
        ])
    }

    pub fn sys_dns_down(&self) -> Tri {
        if self.sys_ok_count >= 1 {
            Tri::False
        } else if self.sys_fail_count >= 2 {
            Tri::True
        } else {
            Tri::Unknown
        }
    }

    pub fn tunnel_dns_failed(&self) -> Tri {
        let tunnel_servers: Vec<_> = self.dns_servers.iter().filter(|d| d.is_tunnel).collect();
        if tunnel_servers.is_empty() {
            return Tri::Unknown;
        }
        Tri::any(tunnel_servers.into_iter().map(|d| d.ok.not()))
    }
}

fn matches_iface(selected: Option<Luid>, result: &CheckResult) -> bool {
    match selected {
        None => true,
        Some(target_luid) => result.path.iface == Some(target_luid),
    }
}

fn tcp_outcome_rank(outcome: TcpResultKind) -> u8 {
    match outcome {
        TcpResultKind::Ok => 5,
        TcpResultKind::Refused => 4,
        TcpResultKind::Denied => 3,
        TcpResultKind::Timeout => 2,
        TcpResultKind::Unreachable => 1,
    }
}

/// Извлекает факты для выбранного адаптера (или системного пути, если `selected_adapter` = `None`).
pub fn extract_facts(
    results: &[CheckResult],
    config: &DiagConfig,
    cancelled: bool,
) -> (Facts, bool /* selected_adapter_unverified */) {
    let mut f = Facts {
        iface: config.selected_adapter,
        family: Some(Family::V4),
        target_id: config.target.as_ref().map(|t| t.target_id()),
        target_is_set: config.target.is_some(),
        target_is_name: config.target.as_ref().is_some_and(|t| !t.is_ip_literal()),
        target_is_url: matches!(config.target, Some(TargetSpec::Url { .. })),
        target_is_unc: matches!(config.target, Some(TargetSpec::UncShare { .. })),
        external_allowed: config.external_probes_allowed(),
        selected_adapter_mode: config.selected_adapter.is_some(),
        proxy_connect: ProxyConnectKind::None,
        ext_total_expected: if config.external_probes_allowed() {
            config.ipv4_targets.len()
        } else {
            0
        },
        cancelled,
        ..Default::default()
    };

    let mut selected_adapter_unverified = false;
    let mut v4_any_ok = false;
    let mut v4_any_fail = false;
    let mut v6_any_ok = false;
    let mut v6_any_fail = false;
    let mut target_saw_v4 = false;
    let mut target_saw_v6 = false;
    let mut target_saw_dual = false;
    let mut control_route: Option<(bool, bool, bool, Option<bool>)> = None;
    let mut target_routes: Vec<(bool, bool, bool, Option<bool>)> = Vec::new();
    let mut saw_proxy_cfg = false;
    let mut saw_static_proxy = false;
    let mut saw_static_proxy_bypass = false;
    let mut saw_pac_skipped = false;
    let mut saw_pac_applies_true = false;
    let mut saw_pac_applies_false = false;
    let mut saw_http_via_proxy = false;
    let mut saw_task_http_direct = false;
    let mut sys_target_dns_ok = 0usize;
    let mut tgt_dns_ok_ids: Vec<ResultId> = Vec::new();
    let mut all_configured_dns_external = true;
    let mut saw_any_configured_dns = false;

    // 1. C01: Адаптеры и адресация
    for r in results {
        if let Observation::Adapters { adapters } = &r.observation {
            let chosen = if let Some(sel) = config.selected_adapter {
                adapters.iter().find(|a| a.luid == sel)
            } else {
                adapters
                    .iter()
                    .find(|a| a.oper_up && a.kind != AdapterKind::Loopback)
                    .or_else(|| adapters.iter().find(|a| a.kind != AdapterKind::Loopback))
            };
            if let Some(a) = chosen {
                f.iface = Some(a.luid);
                f.selected = Tri::True;
                f.admin_up = Tri::from_bool(a.admin_up);
                f.oper_up = Tri::from_bool(a.oper_up);
                f.media_up = Tri::from_bool(a.media_up);
                f.is_tunnel = Tri::from_bool(a.is_tunnel);
                f.dhcp_on = Tri::from_bool(a.dhcp_on);
                f.lease_valid = Tri::from_option(a.lease_valid);

                let v4_addrs: Vec<_> = a.addresses.iter().filter(|e| e.addr.0.is_ipv4()).collect();
                let has_apipa = v4_addrs.iter().any(|e| e.is_apipa);
                let has_usable_v4 = v4_addrs.iter().any(|e| {
                    !e.is_apipa && e.dad_state != DadState::Duplicate && !e.addr.0.is_unspecified()
                });
                let has_dup = a
                    .addresses
                    .iter()
                    .any(|e| e.dad_state == DadState::Duplicate);
                let has_global_v6 = a.addresses.iter().any(|e| e.is_global_v6);

                f.apipa = Tri::from_bool(has_apipa);
                f.ip_usable = Tri::from_bool(has_usable_v4);
                f.ip_duplicate = Tri::from_bool(has_dup);
                f.v6_global = Tri::from_bool(has_global_v6);

                for d in &a.dns_servers {
                    saw_any_configured_dns = true;
                    if is_local_dns_server(d.0, a) {
                        all_configured_dns_external = false;
                    }
                }
                f.fact_evidence.adapter.push(r.id.clone());
                f.evidence_ids.push(r.id.clone());
            }
        }
    }
    f.all_dns_servers_external = saw_any_configured_dns && all_configured_dns_external;

    let sel_luid = config.selected_adapter;

    // 2. Остальные проверки
    for r in results {
        match &r.observation {
            Observation::DeviceStates { faulty_count, .. } => {
                if *faulty_count > 0 && f.admin_up == Tri::False {
                    f.device_error = Tri::True;
                } else if r.status == CheckStatus::Ok && f.device_error == Tri::Unknown {
                    f.device_error = Tri::from_bool(*faulty_count > 0);
                }
                f.fact_evidence.device_states.push(r.id.clone());
            }
            Observation::Route {
                found,
                has_gateway,
                via_tunnel,
                gw_in_prefix,
                ..
            } => {
                if sel_luid.is_none() || r.scope.iface == sel_luid || r.path.iface == sel_luid {
                    let entry = (*found, *has_gateway, *via_tunnel, *gw_in_prefix);
                    if r.scope.target.is_some() {
                        target_routes.push(entry);
                        match r.scope.family {
                            Some(Family::V4) => target_saw_v4 = true,
                            Some(Family::V6) => target_saw_v6 = true,
                            None => target_saw_dual = true,
                        }
                        f.fact_evidence.route.push(r.id.clone());
                    } else {
                        control_route = Some(entry);
                        f.fact_evidence.control_route.push(r.id.clone());
                    }
                    f.evidence_ids.push(r.id.clone());
                }
            }
            Observation::Neighbor { state, .. } => {
                if matches_iface(sel_luid, r) {
                    match state {
                        NeighborState::Reachable
                        | NeighborState::Stale
                        | NeighborState::Delay
                        | NeighborState::Probe
                        | NeighborState::Permanent => {
                            f.gw_neigh_reachable = Tri::True;
                            f.fact_evidence.gw_neigh_ok.push(r.id.clone());
                        }
                        NeighborState::Unreachable | NeighborState::Incomplete => {
                            f.gw_neigh_failed = Tri::True;
                            f.fact_evidence.gw_neigh_fail.push(r.id.clone());
                        }
                        NeighborState::Unknown => {}
                    }
                    f.evidence_ids.push(r.id.clone());
                }
            }
            Observation::Icmp {
                sent,
                received,
                loss_pct,
                ..
            } => {
                // Игнорируем ICMP до пользовательской цели при подсчёте ICMP шлюза.
                let is_target_icmp = config.target.as_ref().is_some_and(|t| {
                    r.scope
                        .target
                        .as_ref()
                        .is_some_and(|st| st.0 == t.target_id())
                });
                if !is_target_icmp && matches_iface(sel_luid, r) {
                    f.gw_icmp_sent = f.gw_icmp_sent.max(*sent);
                    f.gw_icmp_received = f.gw_icmp_received.max(*received);
                    if *sent > 0 {
                        f.gw_icmp_ok = Tri::from_bool(*received > 0);
                        f.gw_loss_pct = *loss_pct;
                        if *received > 0 {
                            f.fact_evidence.gw_icmp_ok.push(r.id.clone());
                        } else {
                            f.fact_evidence.gw_icmp_fail.push(r.id.clone());
                        }
                    }
                    f.evidence_ids.push(r.id.clone());
                }
            }
            Observation::ProxyConfig {
                proxy,
                proxy_bypass,
                winhttp_proxy,
                proxy_required,
                ..
            } => {
                saw_proxy_cfg = true;
                f.proxy_required = Tri::from_bool(*proxy_required);
                if proxy.is_some() || winhttp_proxy.is_some() {
                    saw_static_proxy = true;
                    if !proxy_bypass.is_empty() {
                        saw_static_proxy_bypass = true;
                    }
                }
                f.fact_evidence.proxy_cfg.push(r.id.clone());
            }
            Observation::ProxyResolution {
                applies,
                pac_error,
                skipped_no_external,
                ..
            } => {
                if *skipped_no_external {
                    saw_pac_skipped = true;
                } else {
                    if *applies {
                        saw_pac_applies_true = true;
                    } else {
                        saw_pac_applies_false = true;
                    }
                    if *pac_error {
                        f.pac_error = Tri::True;
                    } else if f.pac_error == Tri::Unknown {
                        f.pac_error = Tri::False;
                    }
                }
                f.fact_evidence.pac.push(r.id.clone());
                f.evidence_ids.push(r.id.clone());
            }
            Observation::DnsSystem {
                is_target,
                outcome,
                public_name_private_ip,
                ..
            } => {
                if matches_iface(sel_luid, r) {
                    if *is_target {
                        f.fact_evidence.tgt_dns.push(r.id.clone());
                        match r.scope.family {
                            Some(Family::V4) => target_saw_v4 = true,
                            Some(Family::V6) => target_saw_v6 = true,
                            None => target_saw_dual = true,
                        }
                        match outcome {
                            DnsOutcomeKind::Resolved => {
                                f.tgt_name_resolved = Tri::True;
                                f.tgt_name_nxdomain = Tri::False;
                                f.tgt_name_failed = Tri::False;
                                sys_target_dns_ok += 1;
                                tgt_dns_ok_ids.push(r.id.clone());
                            }
                            DnsOutcomeKind::Nxdomain => {
                                f.tgt_name_nxdomain = Tri::True;
                                f.tgt_name_resolved = Tri::False;
                                f.tgt_name_failed = Tri::False;
                                // NXDOMAIN подтверждает работоспособность DNS-сервера!
                                f.sys_ok_count += 1;
                                f.fact_evidence.sys_dns_ok.push(r.id.clone());
                            }
                            DnsOutcomeKind::Timeout
                            | DnsOutcomeKind::Servfail
                            | DnsOutcomeKind::Refused
                            | DnsOutcomeKind::NoServer
                            | DnsOutcomeKind::Failed => {
                                f.tgt_name_failed = Tri::True;
                                f.sys_fail_count += 1;
                                f.fact_evidence.sys_dns_fail.push(r.id.clone());
                            }
                            DnsOutcomeKind::Cancelled => f.sys_missing_count += 1,
                        }
                    } else {
                        match outcome {
                            DnsOutcomeKind::Resolved | DnsOutcomeKind::Nxdomain => {
                                f.sys_ok_count += 1;
                                f.fact_evidence.sys_dns_ok.push(r.id.clone());
                                if *public_name_private_ip {
                                    f.public_name_private_ip = Tri::True;
                                }
                            }
                            DnsOutcomeKind::Timeout
                            | DnsOutcomeKind::Servfail
                            | DnsOutcomeKind::Refused
                            | DnsOutcomeKind::NoServer
                            | DnsOutcomeKind::Failed => {
                                f.sys_fail_count += 1;
                                f.fact_evidence.sys_dns_fail.push(r.id.clone());
                            }
                            DnsOutcomeKind::Cancelled => f.sys_missing_count += 1,
                        }
                    }
                    f.evidence_ids.push(r.id.clone());
                } else if sel_luid.is_some() {
                    selected_adapter_unverified = true;
                }
            }
            Observation::DnsDirect {
                server,
                server_is_local,
                server_is_tunnel,
                estimated_iface,
                route_confirmed,
                outcome,
                ..
            } => {
                // Поправка v0.3.1 (T36):
                // Если адаптер выбран и маршрут C09 НЕ подтверждён (path.iface = None, route_confirmed = false),
                // успех C09 через другой адаптер НЕ должен подтверждать выбранный адаптер и НЕ должен влиять на H09!
                let same_iface = match sel_luid {
                    None => true,
                    Some(sel) => *route_confirmed && r.path.iface == Some(sel),
                };
                let ok = match outcome {
                    DnsOutcomeKind::Resolved | DnsOutcomeKind::Nxdomain => Tri::True,
                    DnsOutcomeKind::Timeout
                    | DnsOutcomeKind::Servfail
                    | DnsOutcomeKind::Refused
                    | DnsOutcomeKind::NoServer
                    | DnsOutcomeKind::Failed => Tri::False,
                    DnsOutcomeKind::Cancelled => Tri::Unknown,
                };
                if same_iface
                    || (!*route_confirmed && ok == Tri::False && estimated_iface == &sel_luid)
                {
                    f.dns_servers.push(DnsServerFact {
                        server: *server,
                        is_local: *server_is_local,
                        is_tunnel: *server_is_tunnel,
                        estimated_iface: *estimated_iface,
                        route_confirmed: *route_confirmed,
                        ok,
                        result_id: r.id.clone(),
                    });
                } else if sel_luid.is_some() {
                    selected_adapter_unverified = true;
                }
            }
            Observation::Tcp {
                target,
                is_control,
                is_user_target,
                outcome,
                ..
            } => {
                let on_path = matches_iface(sel_luid, r);
                if on_path {
                    if *outcome == TcpResultKind::Denied {
                        f.policy_denied = Tri::True;
                        f.fact_evidence.policy_denied.push(r.id.clone());
                    }
                    if *is_user_target {
                        f.fact_evidence.tgt_tcp.push(r.id.clone());
                        match r.scope.family {
                            Some(Family::V4) => target_saw_v4 = true,
                            Some(Family::V6) => target_saw_v6 = true,
                            None => target_saw_dual = true,
                        }
                        if f.tgt_tcp
                            .is_none_or(|cur| tcp_outcome_rank(*outcome) > tcp_outcome_rank(cur))
                        {
                            f.tgt_tcp = Some(*outcome);
                            f.tgt_tcp_ok = Tri::from_bool(*outcome == TcpResultKind::Ok);
                        }
                    }
                    if *is_control {
                        let fam = r.scope.family.unwrap_or(match target.0 {
                            std::net::IpAddr::V4(_) => Family::V4,
                            std::net::IpAddr::V6(_) => Family::V6,
                        });
                        match fam {
                            Family::V4 => {
                                f.fact_evidence.v4.push(r.id.clone());
                                match outcome {
                                    TcpResultKind::Ok => {
                                        f.ext_ok_count += 1;
                                        f.beyond_gw_ok = Tri::True;
                                        v4_any_ok = true;
                                        f.fact_evidence.ext_tcp_ok.push(r.id.clone());
                                    }
                                    TcpResultKind::Refused
                                    | TcpResultKind::Timeout
                                    | TcpResultKind::Unreachable
                                    | TcpResultKind::Denied => {
                                        f.ext_fail_count += 1;
                                        v4_any_fail = true;
                                        f.fact_evidence.ext_tcp_fail.push(r.id.clone());
                                    }
                                }
                            }
                            Family::V6 => {
                                f.fact_evidence.v6.push(r.id.clone());
                                match outcome {
                                    TcpResultKind::Ok => v6_any_ok = true,
                                    _ => v6_any_fail = true,
                                }
                            }
                        }
                    }
                    f.evidence_ids.push(r.id.clone());
                } else if sel_luid.is_some() && (*is_control || *is_user_target) {
                    selected_adapter_unverified = true;
                }
            }
            Observation::Http {
                is_control_http,
                is_control_https,
                is_user_target,
                via_proxy,
                status_code,
                control_match,
                redirect,
                tls_error,
                proxy_connect,
                date_skew_s,
                ..
            } => {
                let on_path = matches_iface(sel_luid, r);
                if on_path {
                    if *via_proxy {
                        saw_http_via_proxy = true;
                        f.proxy_connect = *proxy_connect;
                        f.fact_evidence.proxy_http.push(r.id.clone());
                        if let Some(code) = status_code {
                            f.proxy_status = Some(*code);
                            if (200..400).contains(code) {
                                f.proxy_path_ok = Tri::True;
                            }
                        }
                    } else if *is_user_target {
                        saw_task_http_direct = true;
                    }
                    if *status_code == Some(407) {
                        saw_http_via_proxy = true;
                        f.proxy_status = Some(407);
                        f.fact_evidence.proxy_http.push(r.id.clone());
                    }
                    if *tls_error != TlsErrorKind::None || status_code.is_some() {
                        f.connection_established = Tri::True;
                    }
                    if let Some(skew) = date_skew_s {
                        f.clock_skew_s = Some(*skew);
                        f.fact_evidence.clock.push(r.id.clone());
                    }
                    if *is_control_http {
                        f.fact_evidence.control_http.push(r.id.clone());
                        if *control_match == Some(true) {
                            f.control_http_match = Tri::True;
                            f.web_ok = Tri::True;
                            match r.scope.family {
                                Some(Family::V4) => {
                                    v4_any_ok = true;
                                    f.fact_evidence.v4.push(r.id.clone());
                                }
                                Some(Family::V6) => {
                                    v6_any_ok = true;
                                    f.fact_evidence.v6.push(r.id.clone());
                                }
                                None => {}
                            }
                        } else if *redirect {
                            f.control_http_redirect = Tri::True;
                        } else if *via_proxy && matches!(status_code, Some(407 | 502 | 503 | 504)) {
                            // 407/502/503/504 от самого прокси — это не captive portal (H14),
                            // а статус прокси (H11).
                            f.control_http_failed = Tri::True;
                        } else if status_code.is_some() {
                            f.control_http_mismatch = Tri::True;
                        } else {
                            f.control_http_failed = Tri::True;
                            match r.scope.family {
                                Some(Family::V4) => {
                                    v4_any_fail = true;
                                    f.fact_evidence.v4.push(r.id.clone());
                                }
                                Some(Family::V6) => {
                                    v6_any_fail = true;
                                    f.fact_evidence.v6.push(r.id.clone());
                                }
                                None => {}
                            }
                        }
                    }
                    if *is_control_https {
                        f.fact_evidence.https.push(r.id.clone());
                        if *tls_error != TlsErrorKind::None {
                            f.tls_error = Some(*tls_error);
                        } else if status_code.is_some() {
                            f.web_ok = Tri::True;
                            match r.scope.family {
                                Some(Family::V4) => {
                                    v4_any_ok = true;
                                    f.fact_evidence.v4.push(r.id.clone());
                                }
                                Some(Family::V6) => {
                                    v6_any_ok = true;
                                    f.fact_evidence.v6.push(r.id.clone());
                                }
                                None => {}
                            }
                            if f.tls_error.is_none() {
                                f.tls_error = Some(TlsErrorKind::None);
                            }
                        } else {
                            match r.scope.family {
                                Some(Family::V4) => {
                                    v4_any_fail = true;
                                    f.fact_evidence.v4.push(r.id.clone());
                                }
                                Some(Family::V6) => {
                                    v6_any_fail = true;
                                    f.fact_evidence.v6.push(r.id.clone());
                                }
                                None => {}
                            }
                        }
                    }
                    if *is_user_target {
                        f.fact_evidence.tgt_http.push(r.id.clone());
                        match r.scope.family {
                            Some(Family::V4) => target_saw_v4 = true,
                            Some(Family::V6) => target_saw_v6 = true,
                            None => target_saw_dual = true,
                        }
                        f.tgt_http_status = *status_code;
                        f.tgt_http_redirect = *redirect;
                        f.tgt_http_via_proxy = *via_proxy;
                        if *tls_error != TlsErrorKind::None {
                            f.tls_error = Some(*tls_error);
                        } else if status_code.is_some() {
                            f.tls_error = Some(TlsErrorKind::None);
                        }
                    }
                    f.evidence_ids.push(r.id.clone());
                } else if sel_luid.is_some() {
                    selected_adapter_unverified = true;
                }
            }
            Observation::Ncsi { iface, internet } => {
                if sel_luid.is_none() || Some(*iface) == sel_luid || f.iface == Some(*iface) {
                    f.ncsi_internet = Tri::from_bool(*internet);
                    f.fact_evidence.ncsi.push(r.id.clone());
                    f.evidence_ids.push(r.id.clone());
                }
            }
            Observation::ClockSkew { skew_s } => {
                f.clock_skew_s = Some(*skew_s);
                f.fact_evidence.clock.push(r.id.clone());
            }
            Observation::Wifi { rssi_dbm, .. } => {
                if matches_iface(sel_luid, r) {
                    f.rssi_dbm = *rssi_dbm;
                    f.fact_evidence.wifi.push(r.id.clone());
                }
            }
            Observation::Services { stopped } => {
                f.service_stopped = Tri::from_bool(!stopped.is_empty());
                f.fact_evidence.services.push(r.id.clone());
            }
            Observation::Events {
                ip_conflict,
                dhcp_error,
                driver_error,
                policy_block,
            } => {
                if *ip_conflict {
                    f.ip_conflict_event = Tri::True;
                }
                if *dhcp_error {
                    f.dhcp_event = Tri::True;
                }
                if *driver_error {
                    f.driver_event = Tri::True;
                }
                if *policy_block {
                    f.policy_event = Tri::True;
                }
                f.fact_evidence.events.push(r.id.clone());
            }
            Observation::CountersDelta { errors_growing, .. } => {
                if matches_iface(sel_luid, r) {
                    f.errors_growing = Tri::from_bool(*errors_growing);
                    f.fact_evidence.counters.push(r.id.clone());
                }
            }
            Observation::PathMtu {
                small_ok,
                full_ok,
                too_big,
                large_fails,
                ..
            } => {
                f.mtu_small_ok = Tri::from_option(*small_ok);
                f.mtu_full_ok = Tri::from_option(*full_ok);
                f.mtu_too_big = Tri::from_option(*too_big);
                f.mtu_large_fails = Tri::from_option(*large_fails);
                f.fact_evidence.mtu.push(r.id.clone());
            }
            Observation::DomainController {
                domain_joined,
                dc_found,
                dc_tcp_ok,
            } => {
                f.domain_joined = Tri::from_bool(*domain_joined);
                f.dc_found = Tri::from_option(*dc_found);
                f.dc_tcp_ok = Tri::from_option(*dc_tcp_ok);
                f.fact_evidence.dc.push(r.id.clone());
            }
            Observation::None => {
                // Учитываем отсутствующие/недоступные контрольные пробы (например T28!).
                if matches!(
                    r.status,
                    CheckStatus::NotRun | CheckStatus::Unavailable | CheckStatus::Cancelled
                ) {
                    match r.check {
                        ns_model::CheckId::C10
                            if r.scope
                                .target
                                .as_ref()
                                .is_some_and(|t| t.0.ends_with(":443")) =>
                        {
                            f.ext_missing_count += 1;
                            f.has_unavailable_critical = true;
                        }
                        ns_model::CheckId::C08 => {
                            f.sys_missing_count += 1;
                            f.has_unavailable_critical = true;
                        }
                        ns_model::CheckId::C11 => {
                            f.has_unavailable_critical = true;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    f.proxy_applies = if saw_pac_applies_true {
        Tri::True
    } else if f.target_is_set
        && saw_static_proxy
        && saw_static_proxy_bypass
        && saw_task_http_direct
        && !f.tgt_http_via_proxy
    {
        Tri::False
    } else if saw_http_via_proxy {
        Tri::True
    } else if saw_static_proxy && saw_static_proxy_bypass && saw_task_http_direct {
        Tri::False
    } else if saw_static_proxy {
        Tri::True
    } else if saw_pac_skipped {
        Tri::Unknown
    } else if saw_pac_applies_false || saw_proxy_cfg {
        Tri::False
    } else {
        Tri::Unknown
    };

    if let Some((found, _, _, _)) = control_route {
        f.control_route_found = Tri::from_bool(found);
    }

    let chosen_route = if f.target_is_set && !target_routes.is_empty() {
        let any_found = target_routes.iter().any(|(found, _, _, _)| *found);
        let picked = target_routes
            .iter()
            .copied()
            .find(|(found, _, via_tun, _)| *found && *via_tun)
            .or_else(|| {
                target_routes
                    .iter()
                    .copied()
                    .find(|(found, _, _, _)| *found)
            })
            .or_else(|| target_routes.first().copied());
        picked.map(|(_, has_gw, via_tun, gw_in_pfx)| (any_found, has_gw, via_tun, gw_in_pfx))
    } else {
        f.fact_evidence
            .route
            .extend(f.fact_evidence.control_route.iter().cloned());
        control_route
    };
    if let Some((found, has_gw, via_tun, gw_in_pfx)) = chosen_route {
        f.route_found = Tri::from_bool(found);
        f.has_gateway = Tri::from_bool(has_gw);
        f.via_tunnel = Tri::from_bool(via_tun);
        if let Some(g) = gw_in_pfx {
            f.gw_in_prefix = Tri::from_bool(g);
        }
    }

    // Если контрольный HTTP не сработал, но цель — HTTPS и TCP прошёл, не перетираем явный сбой.
    if sys_target_dns_ok > 0 && f.sys_ok_count == 0 {
        f.sys_ok_count = sys_target_dns_ok;
        f.fact_evidence.sys_dns_ok.extend(tgt_dns_ok_ids);
    }

    if v4_any_ok {
        f.v4_ok = Tri::True;
    } else if v4_any_fail {
        f.v4_ok = Tri::False;
    }
    if v6_any_ok {
        f.v6_ok = Tri::True;
    } else if v6_any_fail {
        f.v6_ok = Tri::False;
    }

    f.family = if f.target_is_set && (target_saw_v4 || target_saw_v6 || target_saw_dual) {
        if target_saw_dual || (target_saw_v4 && target_saw_v6) {
            None
        } else if target_saw_v6 {
            Some(Family::V6)
        } else {
            Some(Family::V4)
        }
    } else {
        let saw_ctrl_v4 = v4_any_ok || v4_any_fail;
        let saw_ctrl_v6 = v6_any_ok || v6_any_fail;
        if saw_ctrl_v4 && saw_ctrl_v6 {
            None
        } else if saw_ctrl_v6 {
            Some(Family::V6)
        } else {
            Some(Family::V4)
        }
    };

    // Если контрольные внешние TCP-пробы отсутствуют полностью, учитываем недостающие до expected (T28).
    if f.ext_total_expected > 0 {
        let seen = f.ext_ok_count + f.ext_fail_count + f.ext_missing_count;
        if seen < f.ext_total_expected {
            f.ext_missing_count += f.ext_total_expected - seen;
        }
    }

    // Если proxy_required и proxy_connect == Ok, путь через прокси считается доступным.
    if f.proxy_applies == Tri::True
        && f.proxy_connect == ProxyConnectKind::Ok
        && f.proxy_status.is_some_and(|c| c != 407 && c < 500)
    {
        f.proxy_path_ok = Tri::True;
    }

    // Гарантируем детерминированный порядок доказательств независимо от порядка выполнения задач.
    f.evidence_ids.sort();
    f.evidence_ids.dedup();
    f.fact_evidence.sort_and_dedup();

    (f, selected_adapter_unverified)
}

fn ip_in_prefix(addr: IpAddr, net: IpAddr, prefix_len: u8) -> bool {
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

fn is_local_dns_server(ip: IpAddr, adapter: &AdapterObs) -> bool {
    ip.is_unspecified()
        || is_private_ip(ip)
        || adapter.gateways.iter().any(|g| g.0 == ip)
        || adapter.addresses.iter().any(|e| {
            !e.addr.0.is_unspecified()
                && e.prefix_len > 0
                && ip_in_prefix(ip, e.addr.0, e.prefix_len)
        })
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unicast_link_local() || v6.is_unique_local(),
    }
}
