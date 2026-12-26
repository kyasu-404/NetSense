#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ns_checks::{
    check_c01_inventory, check_c02_adapter_states, check_c03_device_states, check_c04_best_route,
    check_c05_neighbor, check_c06_icmp, check_c07_pac_resolve, check_c07_proxy_config,
    check_c08_dns_system, check_c09_dns_direct, check_c10_tcp, check_c11_http, check_c12_ncsi,
    check_c13_clock_skew, check_c16_events, check_c17_counters_delta, check_c18_path_mtu,
    check_c19_trace, complete_c20_domain_controller, compute_reach_levels, default_control_ipv4,
    default_control_ipv6, filter_real_adapters,
};
use ns_model::{
    CheckId, CheckResult, CheckStatus, DiagConfig, DnsOutcomeKind, Family, HostName, Luid, MsgKey,
    Observation, OsError, PathInfo, ReachLevel, ResultId, RunMode, Scenario, Scope, SensitiveIp,
    TargetId, TargetSpec, TcpResultKind, Timestamp, UrlValue, Via,
};
use ns_platform::{
    CancellationToken, EgressPolicy, NonCancellablePool, OpCtx, Platform, SystemData, SystemQuery,
};

#[derive(Debug, Clone)]
pub struct PhaseProgress {
    pub phase: &'static str,
    pub completed: bool,
    pub results_so_far: usize,
}

#[derive(Clone, Default)]
pub struct RunnerOptions {
    pub shuffle_seed: Option<u64>,
    pub pool: Option<Arc<NonCancellablePool>>,
}

#[derive(Debug, Clone)]
pub struct RunOutput {
    pub results: Vec<CheckResult>,
    pub reach: ReachLevel,
    pub adapter_reach: Option<ReachLevel>,
    pub limitations: Vec<MsgKey>,
    pub cancelled: bool,
    pub policy_violations: u32,
}

fn panic_result(id: String, check: CheckId, scope: Scope, api: &'static str) -> CheckResult {
    CheckResult {
        id: ResultId(id),
        check,
        scope,
        path: PathInfo::default(),
        started: Timestamp(0),
        duration_ms: 0,
        timeout_ms: 0,
        status: CheckStatus::Unavailable,
        observation: Observation::None,
        os_error: Some(OsError::panic_err(api)),
        depends_on: vec![],
    }
}

fn run_guarded<F: FnOnce() -> CheckResult>(id: String, check: CheckId, f: F) -> CheckResult {
    catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|_| panic_result(id, check, Scope::default(), "check_panic"))
}

fn batch_panic_fallback(
    fallback_entries: &[(String, Scope)],
    check: CheckId,
    default_id: &'static str,
    api: &'static str,
) -> Vec<CheckResult> {
    if fallback_entries.is_empty() {
        vec![panic_result(
            default_id.to_owned(),
            check,
            Scope::default(),
            api,
        )]
    } else {
        fallback_entries
            .iter()
            .map(|(id, scope)| panic_result(id.clone(), check, scope.clone(), api))
            .collect()
    }
}

struct BatchSpec<'a, F> {
    run: F,
    fallback: &'a [(String, Scope)],
    check: CheckId,
    default_id: &'static str,
    panic_api: &'static str,
}

fn run_two_batches_guarded<F1, F2>(
    sequential: bool,
    first: BatchSpec<'_, F1>,
    second: BatchSpec<'_, F2>,
) -> (Vec<CheckResult>, Vec<CheckResult>)
where
    F1: FnOnce() -> Vec<CheckResult> + Send,
    F2: FnOnce() -> Vec<CheckResult> + Send,
{
    let BatchSpec {
        run: f1,
        fallback: fb1,
        check: c1,
        default_id: id1,
        panic_api: api1,
    } = first;
    let BatchSpec {
        run: f2,
        fallback: fb2,
        check: c2,
        default_id: id2,
        panic_api: api2,
    } = second;

    if sequential {
        let r1 = catch_unwind(AssertUnwindSafe(f1))
            .unwrap_or_else(|_| batch_panic_fallback(fb1, c1, id1, api1));
        let r2 = catch_unwind(AssertUnwindSafe(f2))
            .unwrap_or_else(|_| batch_panic_fallback(fb2, c2, id2, api2));
        (r1, r2)
    } else {
        std::thread::scope(|s| {
            let h1 = s.spawn(f1);
            let h2 = s.spawn(f2);
            let r1 = h1
                .join()
                .unwrap_or_else(|_| batch_panic_fallback(fb1, c1, id1, api1));
            let r2 = h2
                .join()
                .unwrap_or_else(|_| batch_panic_fallback(fb2, c2, id2, api2));
            (r1, r2)
        })
    }
}

fn cancelled_result(id: String, check: CheckId) -> CheckResult {
    CheckResult {
        id: ResultId(id),
        check,
        scope: Scope::default(),
        path: PathInfo::default(),
        started: Timestamp(0),
        duration_ms: 0,
        timeout_ms: 0,
        status: CheckStatus::Cancelled,
        observation: Observation::None,
        os_error: Some(OsError::cancelled("cancelled")),
        depends_on: vec![],
    }
}

fn shuffle_deterministic<T>(slice: &mut [T], seed: u64) {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let len = slice.len();
    for i in (1..len).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let j = (state as usize) % (i + 1);
        slice.swap(i, j);
    }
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

fn phase_ctx(budget_ms: u32, total_deadline: Instant, cancel: &CancellationToken) -> OpCtx {
    let phase_dl = Instant::now() + Duration::from_millis(budget_ms as u64);
    OpCtx {
        deadline: phase_dl.min(total_deadline),
        cancel: cancel.clone(),
    }
}

fn run_parallel_bounded<T, R, F>(
    items: Vec<T>,
    max_concurrency: usize,
    sequential: bool,
    f: F,
) -> Vec<R>
where
    T: Send,
    R: Send,
    F: Fn(T) -> R + Sync,
{
    if items.is_empty() {
        return Vec::new();
    }
    if sequential || max_concurrency <= 1 || items.len() == 1 {
        return items.into_iter().map(f).collect();
    }
    let workers = max_concurrency.min(items.len());
    let queue = Mutex::new(items.into_iter().enumerate());
    let out: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::new());

    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let next = queue.lock().unwrap_or_else(|e| e.into_inner()).next();
                    let Some((idx, item)) = next else {
                        break;
                    };
                    let res = f(item);
                    out.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((idx, res));
                }
            });
        }
    });

    let mut collected = out.into_inner().unwrap_or_else(|e| e.into_inner());
    collected.sort_by_key(|(idx, _)| *idx);
    collected.into_iter().map(|(_, r)| r).collect()
}

fn make_policy<P: Platform + 'static>(
    platform: Arc<P>,
    config: &DiagConfig,
) -> Arc<EgressPolicy<Arc<P>>> {
    let mut hosts = Vec::new();
    let mut ips = Vec::new();
    if let Some(tgt) = &config.target {
        if let Some(ip) = tgt.host_ip() {
            ips.push(ip);
        } else {
            hosts.push(tgt.host_str().to_owned());
        }
    }
    Arc::new(EgressPolicy::new(platform, config.no_external, hosts, ips))
}

fn run_in_pool<T, F>(
    pool: &NonCancellablePool,
    is_replay: bool,
    op_key: &str,
    cx: &OpCtx,
    f: F,
) -> Result<T, OsError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, OsError> + Send + 'static,
{
    if is_replay {
        f()
    } else {
        pool.run(op_key, cx, f)
    }
}

pub fn run_diagnostics<P, F>(
    raw_platform: Arc<P>,
    config: &DiagConfig,
    cancel: CancellationToken,
    opts: RunnerOptions,
    on_progress: F,
) -> RunOutput
where
    P: Platform + 'static,
    F: Fn(PhaseProgress) + Send + Sync,
{
    let is_replay = raw_platform.is_replay();
    let policy = make_policy(raw_platform, config);
    let platform: &dyn Platform = policy.as_ref();
    let pool = opts
        .pool
        .unwrap_or_else(|| Arc::new(NonCancellablePool::new()));

    let mut results: Vec<CheckResult> = Vec::new();
    let mut limitations = Vec::new();
    let is_cancelled_now = |res: &[CheckResult]| -> bool {
        cancel.is_cancelled()
            || (is_replay && platform.replay_cancelled() && res.iter().any(|r| {
                r.status == CheckStatus::Cancelled
                    || matches!(&r.os_error, Some(e) if e.kind == ns_model::OsErrorKind::Cancelled)
            }))
    };
    let ext_allowed = config.external_probes_allowed();
    if config.no_external {
        limitations.push(MsgKey::LimitationNoExternal);
    }

    let budgets = &config.phase_budgets_ms;
    let total_budget_ms = match config.mode {
        RunMode::Quick => budgets.quick_total_ms,
        RunMode::Extended => budgets.extended_total_ms,
    };
    let total_deadline = Instant::now() + Duration::from_millis(total_budget_ms as u64);
    let p0_cx = phase_ctx(budgets.p0_ms, total_deadline, &cancel);

    if cancel.is_cancelled() {
        results.push(cancelled_result("c01".into(), CheckId::C01));
        return RunOutput {
            results,
            reach: ReachLevel::None,
            adapter_reach: config.selected_adapter.map(|_| ReachLevel::None),
            limitations,
            cancelled: true,
            policy_violations: policy.blocked_calls().len() as u32,
        };
    }

    // --- P0: Инвентаризация (C01–C04, настройки прокси) ---
    let inv = match platform.inventory(&p0_cx) {
        Ok(i) => i,
        Err(e) => {
            results.push(CheckResult {
                id: ResultId("c01".into()),
                check: CheckId::C01,
                scope: Scope::default(),
                path: PathInfo::default(),
                started: Timestamp(0),
                duration_ms: 0,
                timeout_ms: budgets.p0_ms,
                status: if e.kind == ns_model::OsErrorKind::Cancelled {
                    CheckStatus::Cancelled
                } else {
                    CheckStatus::Unavailable
                },
                observation: Observation::None,
                os_error: Some(e),
                depends_on: vec![],
            });
            return RunOutput {
                results,
                reach: ReachLevel::None,
                adapter_reach: config.selected_adapter.map(|_| ReachLevel::None),
                limitations,
                cancelled: cancel.is_cancelled() || platform.replay_cancelled(),
                policy_violations: policy.blocked_calls().len() as u32,
            };
        }
    };

    results.push(check_c01_inventory("c01".into(), &inv, 0));
    results.extend(check_c02_adapter_states("c02".into(), &inv));

    // C03 — неотменяемый вызов (через NonCancellablePool на живой системе).
    let policy_c03 = Arc::clone(&policy);
    let c03_cx = p0_cx.clone();
    let c03_res = run_in_pool(&pool, is_replay, "c03_device_states", &p0_cx, move || {
        Ok(check_c03_device_states(
            "c03".into(),
            policy_c03.as_ref(),
            &c03_cx,
        ))
    })
    .unwrap_or_else(|e| CheckResult {
        id: ResultId("c03".into()),
        check: CheckId::C03,
        scope: Scope::default(),
        path: PathInfo::default(),
        started: Timestamp(0),
        duration_ms: 0,
        timeout_ms: 2000,
        status: CheckStatus::Unavailable,
        observation: Observation::None,
        os_error: Some(e),
        depends_on: vec![],
    });
    results.push(c03_res);

    let real_adapters = filter_real_adapters(&inv);
    let selected_adapter_info = config
        .selected_adapter
        .and_then(|luid| real_adapters.iter().find(|a| a.luid == luid).copied());
    let selected_iface_pair: Option<(Luid, u32)> =
        selected_adapter_info.map(|a| (a.luid, a.if_index.0));

    // C04 — лучший маршрут к цели или к контрольной цели.
    let target_ip_literal = config.target.as_ref().and_then(|t| t.host_ip());
    let route_dst = if let Some(ip) = target_ip_literal {
        Some((ip, config.target.as_ref().map(|t| TargetId(t.target_id()))))
    } else if ext_allowed {
        Some((default_control_ipv4(), None))
    } else {
        // Для LAN без цели проверяем маршрут до первого локального шлюза, если он есть.
        let gw = selected_adapter_info
            .and_then(|a| a.gateways.iter().find(|g| !g.0.is_unspecified()).copied())
            .or_else(|| {
                real_adapters
                    .iter()
                    .find(|a| a.oper_up)
                    .and_then(|a| a.gateways.iter().find(|g| !g.0.is_unspecified()).copied())
            });
        gw.map(|g| (g.0, None))
    };

    if let Some((dst, tid)) = route_dst {
        let r = run_guarded("c04_primary".into(), CheckId::C04, || {
            check_c04_best_route(
                "c04_primary".into(),
                dst,
                config.selected_adapter,
                tid,
                platform,
                &p0_cx,
            )
        });
        results.push(r);
    }

    // Чтение настроек прокси (без PAC!) разрешено всегда.
    let proxy_cfg_res = run_guarded("c07_cfg".into(), CheckId::C07, || {
        check_c07_proxy_config("c07_cfg".into(), platform, &p0_cx)
    });
    let (proxy_has_pac, proxy_static_url, proxy_bypass) = match &proxy_cfg_res.observation {
        Observation::ProxyConfig {
            auto_detect,
            pac_url,
            proxy,
            proxy_port,
            proxy_bypass,
            winhttp_proxy,
            ..
        } => {
            let has_pac = *auto_detect || pac_url.is_some();
            let static_url = proxy
                .as_ref()
                .or(winhttp_proxy.as_ref())
                .map(|h| UrlValue(format!("http://{}:{}", h.0, proxy_port.unwrap_or(8080))));
            (has_pac, static_url, proxy_bypass.clone())
        }
        _ => (false, None, Vec::new()),
    };
    results.push(proxy_cfg_res);

    // Определяем возможный корпоративный override NCSI, если задан.
    let (control_http_url, control_http_body) =
        match platform.system_info(SystemQuery::NcsiProbeOverride, &p0_cx) {
            Ok(SystemData::NcsiProbeOverride {
                url: Some(u),
                expected_body: Some(b),
            }) => (u, b),
            _ => (
                config.control_http_url.clone(),
                config.control_http_expected_body.clone(),
            ),
        };

    on_progress(PhaseProgress {
        phase: "P0",
        completed: true,
        results_so_far: results.len(),
    });

    if is_cancelled_now(&results) {
        let levels =
            compute_reach_levels(&results, config.target.as_ref(), config.selected_adapter);
        return RunOutput {
            results,
            reach: levels.host,
            adapter_reach: levels.selected_adapter,
            limitations,
            cancelled: true,
            policy_violations: policy.blocked_calls().len() as u32,
        };
    }

    // --- P1: C05 (ARP/NDP) и C06 (ICMP шлюза) ---
    let p1_cx = phase_ctx(budgets.p1_ms, total_deadline, &cancel);
    let icmp_count: u8 = if config.mode == RunMode::Extended {
        10
    } else {
        3
    };
    let mut p1_adapters: Vec<_> = match selected_adapter_info {
        Some(a) => vec![a],
        None => real_adapters
            .iter()
            .filter(|a| a.oper_up && a.kind != ns_model::AdapterKind::Loopback)
            .copied()
            .collect(),
    };
    if let Some(seed) = opts.shuffle_seed {
        shuffle_deterministic(&mut p1_adapters, seed);
    }

    let mut any_gw_icmp_silent = false;
    for a in &p1_adapters {
        let valid_gws: Vec<SensitiveIp> = a
            .gateways
            .iter()
            .copied()
            .filter(|g| !g.0.is_unspecified())
            .collect();
        for (gi, gw) in valid_gws.iter().enumerate() {
            results.push(check_c05_neighbor(
                format!("c05_{}_{gi}", a.luid.0),
                a.luid,
                *gw,
                &inv,
            ));
            let src_ip = match gw.0 {
                IpAddr::V4(_) => a
                    .addresses
                    .iter()
                    .find(|e| e.addr.0.is_ipv4())
                    .map(|e| e.addr),
                IpAddr::V6(gw_v6) if gw_v6.is_unicast_link_local() => a
                    .addresses
                    .iter()
                    .find(|e| matches!(e.addr.0, IpAddr::V6(v6) if v6.is_unicast_link_local()))
                    .map(|e| e.addr),
                IpAddr::V6(_) => a
                    .addresses
                    .iter()
                    .find(|e| matches!(e.addr.0, IpAddr::V6(v6) if !v6.is_unicast_link_local()))
                    .map(|e| e.addr),
            };
            let icmp_res = run_guarded(format!("c06_{}_{gi}", a.luid.0), CheckId::C06, || {
                check_c06_icmp(
                    format!("c06_{}_{gi}", a.luid.0),
                    *gw,
                    Some(a.luid),
                    src_ip,
                    icmp_count,
                    platform,
                    &p1_cx,
                )
            });
            if matches!(icmp_res.observation, Observation::Icmp { received: 0, .. }) {
                any_gw_icmp_silent = true;
            }
            results.push(icmp_res);
        }
    }

    // Если цель — IP-хост без порта (HOST) и не UNC, проверим ICMP до цели.
    if let Some(TargetSpec::Host { .. }) = &config.target
        && let Some(ip) = target_ip_literal
    {
        let res = run_guarded("c06_target".into(), CheckId::C06, || {
            let mut r = check_c06_icmp(
                "c06_target".into(),
                SensitiveIp(ip),
                config.selected_adapter,
                None,
                icmp_count,
                platform,
                &p1_cx,
            );
            r.scope.target = config.target.as_ref().map(|t| TargetId(t.target_id()));
            r
        });
        results.push(res);
    }

    on_progress(PhaseProgress {
        phase: "P1",
        completed: true,
        results_so_far: results.len(),
    });

    if is_cancelled_now(&results) {
        let levels =
            compute_reach_levels(&results, config.target.as_ref(), config.selected_adapter);
        return RunOutput {
            results,
            reach: levels.host,
            adapter_reach: levels.selected_adapter,
            limitations,
            cancelled: true,
            policy_violations: policy.blocked_calls().len() as u32,
        };
    }

    // --- P2: C08 (системный DNS) и C10 (TCP connect) с раздельными бюджетами ---
    let p2_dns_cx = phase_ctx(budgets.p2_ms, total_deadline, &cancel);
    let p2_tcp_cx = phase_ctx(budgets.p2_ms, total_deadline, &cancel);
    let mut dns_failed = false;
    let mut target_resolved_ips: Vec<IpAddr> = target_ip_literal.into_iter().collect();

    let mut dns_tasks: Vec<(String, HostName, bool)> = Vec::new();
    if let Some(tgt) = &config.target
        && !tgt.is_ip_literal()
    {
        dns_tasks.push((
            "c08_target".into(),
            HostName(tgt.host_str().to_owned()),
            true,
        ));
    }
    if ext_allowed {
        for (i, name) in config.dns_names.iter().enumerate() {
            dns_tasks.push((format!("c08_ctrl_{i}"), name.clone(), false));
        }
    }
    if let Some(seed) = opts.shuffle_seed {
        shuffle_deterministic(&mut dns_tasks, seed ^ 0xA5A5_5A5A);
    }

    // Независимые числовые TCP-пробы (контрольные IPv4 + числовая цель пользователя).
    let mut ip_tcp_tasks: Vec<(String, SensitiveIp, u16, bool, bool, bool, TargetId)> = Vec::new();
    if ext_allowed {
        for (i, ip) in config.ipv4_targets.iter().enumerate() {
            ip_tcp_tasks.push((
                format!("c10_v4_{i}"),
                *ip,
                443,
                true,
                false,
                false,
                TargetId(format!("{}:443", ip.0)),
            ));
        }
    }
    if let (Some(tgt), Some(ip)) = (&config.target, target_ip_literal) {
        let port = match tgt {
            TargetSpec::Host { .. } => 443,
            TargetSpec::HostPort { port, .. } | TargetSpec::Url { port, .. } => *port,
            TargetSpec::UncShare { .. } => 445,
        };
        let is_unc = matches!(tgt, TargetSpec::UncShare { .. });
        ip_tcp_tasks.push((
            "c10_target".into(),
            SensitiveIp(ip),
            port,
            false,
            true,
            is_unc,
            TargetId(tgt.target_id()),
        ));
    }
    if let Some(seed) = opts.shuffle_seed {
        shuffle_deterministic(&mut ip_tcp_tasks, seed ^ 0x5A5A_A5A5);
    }

    let dns_fallback: Vec<(String, Scope)> = dns_tasks
        .iter()
        .map(|(id, name, _)| {
            (
                id.clone(),
                Scope {
                    iface: config.selected_adapter,
                    family: None,
                    target: Some(TargetId(name.0.clone())),
                    via: Via::Direct,
                },
            )
        })
        .collect();
    let ip_tcp_fallback: Vec<(String, Scope)> = ip_tcp_tasks
        .iter()
        .map(|(id, ip, _, _, _, _, tid)| {
            let family = match ip.0 {
                IpAddr::V4(_) => Family::V4,
                IpAddr::V6(_) => Family::V6,
            };
            (
                id.clone(),
                Scope {
                    iface: config.selected_adapter,
                    family: Some(family),
                    target: Some(tid.clone()),
                    via: Via::Direct,
                },
            )
        })
        .collect();

    let run_dns_batch = || {
        run_parallel_bounded(dns_tasks, 8, is_replay, |(id, name, is_target)| {
            run_guarded(id.clone(), CheckId::C08, || {
                check_c08_dns_system(
                    id,
                    &name,
                    is_target,
                    selected_iface_pair,
                    platform,
                    &p2_dns_cx,
                )
            })
        })
    };
    let run_ip_tcp_batch = || {
        run_parallel_bounded(
            ip_tcp_tasks,
            8,
            is_replay,
            |(id, ip, port, is_ctrl, is_user, is_unc, tid)| {
                run_guarded(id.clone(), CheckId::C10, || {
                    check_c10_tcp(
                        id,
                        ip,
                        port,
                        config.selected_adapter,
                        is_ctrl,
                        is_user,
                        is_unc,
                        tid,
                        platform,
                        &p2_tcp_cx,
                    )
                })
            },
        )
    };

    let (dns_results, ip_tcp_results) = run_two_batches_guarded(
        is_replay,
        BatchSpec {
            run: run_dns_batch,
            fallback: &dns_fallback,
            check: CheckId::C08,
            default_id: "c08_batch",
            panic_api: "dns_batch_panic",
        },
        BatchSpec {
            run: run_ip_tcp_batch,
            fallback: &ip_tcp_fallback,
            check: CheckId::C10,
            default_id: "c10_batch",
            panic_api: "tcp_batch_panic",
        },
    );

    for r in dns_results {
        if let Observation::DnsSystem {
            is_target,
            outcome,
            addrs,
            ..
        } = &r.observation
        {
            if *is_target && *outcome == DnsOutcomeKind::Resolved {
                let mut v4s = Vec::new();
                let mut v6s = Vec::new();
                for ip in addrs {
                    match ip.0 {
                        IpAddr::V4(_) if v4s.len() < 2 && !v4s.contains(&ip.0) => v4s.push(ip.0),
                        IpAddr::V6(_) if v6s.len() < 2 && !v6s.contains(&ip.0) => v6s.push(ip.0),
                        _ => {}
                    }
                }
                target_resolved_ips = v4s;
                target_resolved_ips.extend(v6s);
            }
            if !matches!(outcome, DnsOutcomeKind::Resolved | DnsOutcomeKind::Nxdomain) {
                dns_failed = true;
            }
        }
        results.push(r);
    }

    // Отдельный маршрут к цели для доменных имён (независимо от того, запускался ли c04_primary).
    if let Some(tgt) = &config.target
        && !tgt.is_ip_literal()
        && !target_resolved_ips.is_empty()
    {
        let target_route_cx = phase_ctx(budgets.p2_ms, total_deadline, &cancel);
        let tid = TargetId(tgt.target_id());
        let first_v4 = target_resolved_ips.iter().copied().find(|ip| ip.is_ipv4());
        let first_v6 = target_resolved_ips.iter().copied().find(|ip| ip.is_ipv6());
        let route_ips: Vec<IpAddr> = [first_v4, first_v6].into_iter().flatten().collect();
        for (i, ip) in route_ips.into_iter().enumerate() {
            let id = if i == 0 {
                "c04_target".to_owned()
            } else {
                "c04_target_alt".to_owned()
            };
            let tid_c = tid.clone();
            let r = run_guarded(id.clone(), CheckId::C04, || {
                check_c04_best_route(
                    id,
                    ip,
                    config.selected_adapter,
                    Some(tid_c),
                    platform,
                    &target_route_cx,
                )
            });
            results.push(r);
        }
    }

    let mut direct_tcp_failed = false;
    let mut record_tcp_result = |r: CheckResult| {
        if matches!(
            r.observation,
            Observation::Tcp {
                outcome: TcpResultKind::Timeout
                    | TcpResultKind::Refused
                    | TcpResultKind::Unreachable
                    | TcpResultKind::Denied,
                ..
            }
        ) {
            direct_tcp_failed = true;
        }
        if let Observation::Tcp {
            is_unc_445: true,
            outcome: TcpResultKind::Ok,
            ..
        } = &r.observation
        {
            limitations.push(MsgKey::LimitationUncShareOnly445);
        }
        results.push(r);
    };

    for r in ip_tcp_results {
        record_tcp_result(r);
    }

    // TCP до доменной цели: свежий бюджет, до 2 адресов каждого семейства (fallback на второй адрес при отказе первого).
    if let Some(tgt) = &config.target
        && !tgt.is_ip_literal()
        && !target_resolved_ips.is_empty()
    {
        let target_tcp_cx = phase_ctx(budgets.p2_ms, total_deadline, &cancel);
        let port = match tgt {
            TargetSpec::Host { .. } => 443,
            TargetSpec::HostPort { port, .. } | TargetSpec::Url { port, .. } => *port,
            TargetSpec::UncShare { .. } => 445,
        };
        let is_unc = matches!(tgt, TargetSpec::UncShare { .. });
        let tid = TargetId(tgt.target_id());

        let v4_ips: Vec<IpAddr> = target_resolved_ips
            .iter()
            .copied()
            .filter(|ip| ip.is_ipv4())
            .collect();
        let v6_ips: Vec<IpAddr> = target_resolved_ips
            .iter()
            .copied()
            .filter(|ip| ip.is_ipv6())
            .collect();
        let mut family_groups: Vec<Vec<IpAddr>> = Vec::new();
        if !v4_ips.is_empty() {
            family_groups.push(v4_ips);
        }
        if !v6_ips.is_empty() {
            family_groups.push(v6_ips);
        }

        let family_results = run_parallel_bounded(family_groups, 2, is_replay, |ips| {
            let mut out = Vec::new();
            for ip in ips {
                let tid_c = tid.clone();
                let r = run_guarded("c10_target".into(), CheckId::C10, || {
                    check_c10_tcp(
                        "c10_target".into(),
                        SensitiveIp(ip),
                        port,
                        config.selected_adapter,
                        false,
                        true,
                        is_unc,
                        tid_c,
                        platform,
                        &target_tcp_cx,
                    )
                });
                let ok = matches!(
                    r.observation,
                    Observation::Tcp {
                        outcome: TcpResultKind::Ok,
                        ..
                    }
                );
                out.push(r);
                if ok {
                    break;
                }
            }
            out
        });

        let mut emit_idx = 0usize;
        for group in family_results {
            for mut r in group {
                r.id = ResultId(if emit_idx == 0 {
                    "c10_target".to_owned()
                } else {
                    format!("c10_target_{emit_idx}")
                });
                emit_idx += 1;
                record_tcp_result(r);
            }
        }
    }
    let target_resolved_ip: Option<IpAddr> = target_resolved_ips.first().copied();

    on_progress(PhaseProgress {
        phase: "P2",
        completed: true,
        results_so_far: results.len(),
    });

    if is_cancelled_now(&results) {
        let levels =
            compute_reach_levels(&results, config.target.as_ref(), config.selected_adapter);
        return RunOutput {
            results,
            reach: levels.host,
            adapter_reach: levels.selected_adapter,
            limitations,
            cancelled: true,
            policy_violations: policy.blocked_calls().len() as u32,
        };
    }

    // --- P3: PAC, C11 HTTP(S), C12 NCSI, C13 расхождение времени ---
    let p3_cx = phase_ctx(budgets.p3_ms, total_deadline, &cancel);
    let mut http_tasks: Vec<(String, UrlValue, bool, bool, bool, Option<String>)> = Vec::new();
    if ext_allowed {
        http_tasks.push((
            "c11_ctrl_http".into(),
            control_http_url.clone(),
            true,
            false,
            false,
            Some(control_http_body.clone()),
        ));
        for (i, u) in config.control_https_urls.iter().enumerate() {
            http_tasks.push((
                format!("c11_ctrl_https_{i}"),
                u.clone(),
                false,
                true,
                false,
                None,
            ));
        }
    }
    if let Some(TargetSpec::Url { raw, .. }) = &config.target {
        http_tasks.push(("c11_target".into(), raw.clone(), false, false, true, None));
    }

    let mut proxy_by_url: BTreeMap<String, Option<UrlValue>> = BTreeMap::new();
    let mut pac_direct_urls: BTreeSet<String> = BTreeSet::new();
    let static_proxy_for = |u: &UrlValue| -> Option<UrlValue> {
        proxy_static_url
            .as_ref()
            .filter(|_| !ns_platform::proxy_bypass_matches(&u.0, &proxy_bypass))
            .cloned()
    };

    if proxy_has_pac {
        let mut unique_urls: Vec<UrlValue> = Vec::new();
        for (_, u, _, _, _, _) in &http_tasks {
            if !unique_urls.contains(u) {
                unique_urls.push(u.clone());
            }
        }
        if unique_urls.is_empty() {
            let pac_res = run_guarded("c07_pac".into(), CheckId::C07, || {
                check_c07_pac_resolve(
                    "c07_pac".into(),
                    &control_http_url,
                    config.no_external,
                    platform,
                    &p3_cx,
                )
            });
            results.push(pac_res);
        } else {
            let pac_tasks: Vec<(String, UrlValue)> = unique_urls
                .into_iter()
                .enumerate()
                .map(|(i, u)| {
                    let id = if i == 0 {
                        "c07_pac".into()
                    } else {
                        format!("c07_pac_{i}")
                    };
                    (id, u)
                })
                .collect();
            let pac_results = run_parallel_bounded(pac_tasks, 8, is_replay, |(id, u)| {
                let r = run_guarded(id.clone(), CheckId::C07, || {
                    check_c07_pac_resolve(id, &u, config.no_external, platform, &p3_cx)
                });
                (u, r)
            });
            for (u, pac_res) in pac_results {
                let chosen = match &pac_res.observation {
                    Observation::ProxyResolution {
                        applies: true,
                        proxy_url: Some(p),
                        ..
                    } => Some(p.clone()),
                    Observation::ProxyResolution {
                        applies: false,
                        pac_error: false,
                        skipped_no_external: false,
                        ..
                    } => {
                        pac_direct_urls.insert(u.0.clone());
                        None
                    }
                    _ => static_proxy_for(&u),
                };
                proxy_by_url.insert(u.0, chosen);
                results.push(pac_res);
            }
        }
    } else {
        for (_, u, _, _, _, _) in &http_tasks {
            proxy_by_url
                .entry(u.0.clone())
                .or_insert_with(|| static_proxy_for(u));
        }
    }

    let http_results = run_parallel_bounded(
        http_tasks,
        8,
        is_replay,
        |(id, u, is_ch, is_cs, is_user, exp)| {
            let p_for_url = proxy_by_url.get(&u.0).and_then(|o| o.as_ref());
            run_guarded(id.clone(), CheckId::C11, || {
                check_c11_http(
                    id,
                    &u,
                    p_for_url,
                    is_ch,
                    is_cs,
                    is_user,
                    exp.as_deref(),
                    platform,
                    &p3_cx,
                )
            })
        },
    );
    for r in &http_results {
        if matches!(
            r.observation,
            Observation::Http {
                redirect: true,
                is_user_target: true,
                ..
            }
        ) {
            limitations.push(MsgKey::LimitationUrlRedirectNotFollowed);
        }
        if matches!(
            r.observation,
            Observation::Http {
                status_code: Some(401),
                is_user_target: true,
                ..
            }
        ) {
            limitations.push(MsgKey::LimitationUrlAuthRequired);
        }
    }

    // C13 — расхождение времени из заголовков Date.
    if let Some(c13) = check_c13_clock_skew("c13".into(), &http_results) {
        results.push(c13);
    }
    results.extend(http_results);

    // C12 — NCSI (неотменяемый вызов).
    let policy_c12 = Arc::clone(&policy);
    let c12_cx = p3_cx.clone();
    let ncsi_res = run_in_pool(&pool, is_replay, "c12_ncsi", &p3_cx, move || {
        Ok(check_c12_ncsi("c12".into(), policy_c12.as_ref(), &c12_cx))
    })
    .unwrap_or_default();
    results.extend(ncsi_res);

    on_progress(PhaseProgress {
        phase: "P3",
        completed: true,
        results_so_far: results.len(),
    });

    if is_cancelled_now(&results) {
        let levels =
            compute_reach_levels(&results, config.target.as_ref(), config.selected_adapter);
        return RunOutput {
            results,
            reach: levels.host,
            adapter_reach: levels.selected_adapter,
            limitations,
            cancelled: true,
            policy_violations: policy.blocked_calls().len() as u32,
        };
    }

    // --- P4: Уточнения (C09 по каждому DNS-серверу, повторный путь через прокси) ---
    let p4_cx = phase_ctx(budgets.p4_ms, total_deadline, &cancel);
    let need_c09 =
        dns_failed || config.mode == RunMode::Extended || config.scenario == Scenario::Lan;
    if need_c09 {
        let probe_name = config
            .target
            .as_ref()
            .filter(|t| !t.is_ip_literal())
            .map(|t| HostName(t.host_str().to_owned()))
            .or_else(|| {
                if ext_allowed {
                    config.dns_names.first().cloned()
                } else {
                    real_adapters.iter().find_map(|a| a.dns_suffix.clone())
                }
            });
        if let Some(name) = probe_name {
            let mut seen_servers = Vec::new();
            let dns_adapters: Vec<_> = match selected_adapter_info {
                Some(a) => vec![a],
                None => real_adapters.clone(),
            };
            let mut c09_tasks = Vec::new();
            for a in dns_adapters {
                for &srv in &a.dns_servers {
                    if seen_servers.contains(&srv) {
                        continue;
                    }
                    seen_servers.push(srv);
                    let id = format!("c09_{}", seen_servers.len());
                    c09_tasks.push((id, srv, a.is_tunnel));
                }
            }
            let ran_any_c09 = !c09_tasks.is_empty();
            let c09_results = run_parallel_bounded(c09_tasks, 8, is_replay, |(id, srv, is_tun)| {
                run_guarded(id.clone(), CheckId::C09, || {
                    check_c09_dns_direct(id, &name, srv, is_tun, platform, &p4_cx)
                })
            });
            results.extend(c09_results);
            if ran_any_c09 {
                limitations.push(MsgKey::LimitationC09UnconfirmedPath);
            }
        }
    }

    // Если прямой TCP отказал и настроен прокси (и мы ещё не пробовали его), проверим контрольный URL через прокси.
    let control_http_proxy = proxy_by_url
        .get(&control_http_url.0)
        .and_then(|o| o.as_ref());
    let control_fallback_proxy = if pac_direct_urls.contains(&control_http_url.0) {
        None
    } else {
        static_proxy_for(&control_http_url)
    };
    if direct_tcp_failed
        && ext_allowed
        && control_http_proxy.is_none()
        && let Some(proxy_url) = control_fallback_proxy.as_ref()
    {
        let r = run_guarded("c11_retry_proxy".into(), CheckId::C11, || {
            check_c11_http(
                "c11_retry_proxy".into(),
                &control_http_url,
                Some(proxy_url),
                true,
                false,
                false,
                Some(&control_http_body),
                platform,
                &p4_cx,
            )
        });
        results.push(r);
    }

    // При молчании ICMP шлюза проверяем наличие TCP-проверки за шлюзом (C10 уже выполнен в P2).
    let _ = any_gw_icmp_silent;

    // --- Расширенный режим (IPv6-сравнение и C14–C20, общий лимит 120 с) ---
    if config.mode == RunMode::Extended && !is_cancelled_now(&results) {
        let has_global_v6 = inv.adapters.iter().any(|a| {
            !a.is_ndis_filter && a.oper_up && a.addresses.iter().any(|e| is_global_v6(e.addr.0))
        });
        if has_global_v6 && ext_allowed && !is_cancelled_now(&results) {
            let v6_cx = phase_ctx(5_000, total_deadline, &cancel);
            for (i, ip6) in config.ipv6_targets.iter().enumerate() {
                if is_cancelled_now(&results) {
                    break;
                }
                let id = format!("c10_v6_{i}");
                let r = run_guarded(id.clone(), CheckId::C10, || {
                    check_c10_tcp(
                        id,
                        *ip6,
                        443,
                        config.selected_adapter,
                        true,
                        false,
                        false,
                        TargetId(format!("[{}]:443", ip6.0)),
                        platform,
                        &v6_cx,
                    )
                });
                results.push(r);
            }
            if !is_cancelled_now(&results) {
                let v6_http_cx = phase_ctx(8_000, total_deadline, &cancel);
                let v6_url = &config.control_ipv6_http_url;
                let v6_proxy = if let Some(existing) = proxy_by_url.get(&v6_url.0) {
                    existing.clone()
                } else if proxy_has_pac {
                    let pac_res = run_guarded("c07_pac_v6".into(), CheckId::C07, || {
                        check_c07_pac_resolve(
                            "c07_pac_v6".into(),
                            v6_url,
                            config.no_external,
                            platform,
                            &v6_http_cx,
                        )
                    });
                    let chosen = match &pac_res.observation {
                        Observation::ProxyResolution {
                            applies: true,
                            proxy_url: Some(p),
                            ..
                        } => Some(p.clone()),
                        Observation::ProxyResolution {
                            applies: false,
                            pac_error: false,
                            skipped_no_external: false,
                            ..
                        } => None,
                        _ => static_proxy_for(v6_url),
                    };
                    results.push(pac_res);
                    chosen
                } else {
                    static_proxy_for(v6_url)
                };
                let r6 = run_guarded("c11_ctrl_v6".into(), CheckId::C11, || {
                    check_c11_http(
                        "c11_ctrl_v6".into(),
                        v6_url,
                        v6_proxy.as_ref(),
                        true,
                        false,
                        false,
                        Some(&control_http_body),
                        platform,
                        &v6_http_cx,
                    )
                });
                results.push(r6);
            }
        }

        // C14 Wi-Fi (неотменяемый wlanapi -> через pool)
        for a in &p1_adapters {
            if is_cancelled_now(&results) {
                break;
            }
            let c14_cx = phase_ctx(3_000, total_deadline, &cancel);
            let luid = a.luid;
            let id = format!("c14_{}", luid.0);
            let policy_c = Arc::clone(&policy);
            let pool_key = format!("c14_{}", luid.0);
            let r = run_guarded(id.clone(), CheckId::C14, || {
                let c14_inner = c14_cx.clone();
                match run_in_pool(&pool, is_replay, &pool_key, &c14_cx, move || {
                    policy_c.system_info(SystemQuery::Wifi { iface: luid }, &c14_inner)
                }) {
                    Ok(SystemData::Wifi {
                        ssid,
                        rssi_dbm,
                        channel,
                        location_denied,
                    }) => {
                        if location_denied {
                            CheckResult {
                                id: ResultId(id),
                                check: CheckId::C14,
                                scope: Scope {
                                    iface: Some(luid),
                                    ..Default::default()
                                },
                                path: PathInfo {
                                    iface: Some(luid),
                                    ..Default::default()
                                },
                                started: Timestamp(0),
                                duration_ms: 0,
                                timeout_ms: 3000,
                                status: CheckStatus::Warning,
                                observation: Observation::Wifi {
                                    iface: luid,
                                    ssid,
                                    rssi_dbm,
                                    channel,
                                    location_denied,
                                },
                                os_error: None,
                                depends_on: vec![],
                            }
                        } else {
                            CheckResult {
                                id: ResultId(id),
                                check: CheckId::C14,
                                scope: Scope {
                                    iface: Some(luid),
                                    ..Default::default()
                                },
                                path: PathInfo {
                                    iface: Some(luid),
                                    ..Default::default()
                                },
                                started: Timestamp(0),
                                duration_ms: 0,
                                timeout_ms: 3000,
                                status: CheckStatus::Ok,
                                observation: Observation::Wifi {
                                    iface: luid,
                                    ssid,
                                    rssi_dbm,
                                    channel,
                                    location_denied,
                                },
                                os_error: None,
                                depends_on: vec![],
                            }
                        }
                    }
                    Ok(_) => CheckResult {
                        id: ResultId(id),
                        check: CheckId::C14,
                        scope: Scope {
                            iface: Some(luid),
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
                            iface: Some(luid),
                            ..Default::default()
                        },
                        path: PathInfo::default(),
                        started: Timestamp(0),
                        duration_ms: 0,
                        timeout_ms: 3000,
                        status: if e.kind == ns_model::OsErrorKind::Cancelled {
                            CheckStatus::Cancelled
                        } else {
                            CheckStatus::Unavailable
                        },
                        observation: Observation::None,
                        os_error: Some(e),
                        depends_on: vec![],
                    },
                }
            });
            if matches!(
                r.observation,
                Observation::Wifi {
                    location_denied: true,
                    ..
                }
            ) && !limitations.contains(&MsgKey::LimitationWifiLocationDenied)
            {
                limitations.push(MsgKey::LimitationWifiLocationDenied);
            }
            results.push(r);
        }

        // C17 Счётчики ошибок (параллельно по адаптерам, чтобы не ждать 3 с * N последовательно)
        if !is_cancelled_now(&results) && !p1_adapters.is_empty() {
            let c17_cx = phase_ctx(4_000, total_deadline, &cancel);
            let c17_tasks: Vec<_> = p1_adapters.iter().map(|a| a.luid).collect();
            let c17_results = run_parallel_bounded(c17_tasks, 8, is_replay, |luid| {
                let id = format!("c17_{}", luid.0);
                run_guarded(id.clone(), CheckId::C17, || {
                    check_c17_counters_delta(id, luid, platform, &c17_cx)
                })
            });
            results.extend(c17_results);
        }

        // C15 Службы (неотменяемый SCM -> через pool)
        if !is_cancelled_now(&results) {
            let c15_cx = phase_ctx(2_000, total_deadline, &cancel);
            let policy_c = Arc::clone(&policy);
            let r = run_guarded("c15".into(), CheckId::C15, || {
                let c15_inner = c15_cx.clone();
                match run_in_pool(&pool, is_replay, "c15_services", &c15_cx, move || {
                    policy_c.system_info(SystemQuery::Services, &c15_inner)
                }) {
                    Ok(SystemData::Services { stopped }) => CheckResult {
                        id: ResultId("c15".into()),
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
                        id: ResultId("c15".into()),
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
                        id: ResultId("c15".into()),
                        check: CheckId::C15,
                        scope: Scope::default(),
                        path: PathInfo::default(),
                        started: Timestamp(0),
                        duration_ms: 0,
                        timeout_ms: 2000,
                        status: if e.kind == ns_model::OsErrorKind::Cancelled {
                            CheckStatus::Cancelled
                        } else {
                            CheckStatus::Unavailable
                        },
                        observation: Observation::None,
                        os_error: Some(e),
                        depends_on: vec![],
                    },
                }
            });
            results.push(r);
        }

        // C16 События (EvtNext имеет собственный тайм-аут)
        if !is_cancelled_now(&results) {
            let c16_cx = phase_ctx(5_000, total_deadline, &cancel);
            let r = run_guarded("c16".into(), CheckId::C16, || {
                check_c16_events("c16".into(), platform, &c16_cx)
            });
            results.push(r);
        }

        // C18 Path MTU (15 с) и C19 Traceroute (25 с)
        let mtu_target = target_resolved_ip.unwrap_or_else(|| {
            if ext_allowed {
                default_control_ipv4()
            } else {
                default_control_ipv6()
            }
        });
        let iface_mtu = p1_adapters.first().map(|a| a.mtu).unwrap_or(1500);
        if (ext_allowed || target_resolved_ip.is_some()) && !is_cancelled_now(&results) {
            let c18_cx = phase_ctx(15_000, total_deadline, &cancel);
            let r18 = run_guarded("c18".into(), CheckId::C18, || {
                check_c18_path_mtu(
                    "c18".into(),
                    SensitiveIp(mtu_target),
                    config.selected_adapter,
                    iface_mtu,
                    platform,
                    &c18_cx,
                )
            });
            results.push(r18);
        }
        if (ext_allowed || target_resolved_ip.is_some()) && !is_cancelled_now(&results) {
            let c19_cx = phase_ctx(25_000, total_deadline, &cancel);
            let r19 = run_guarded("c19".into(), CheckId::C19, || {
                check_c19_trace(
                    "c19".into(),
                    SensitiveIp(mtu_target),
                    config.selected_adapter,
                    platform,
                    &c19_cx,
                )
            });
            results.push(r19);
        }

        // C20 Контроллер домена (неотменяемый DsGetDcNameW -> через pool; активные DNS/TCP зонды -> через platform/policy)
        if !is_cancelled_now(&results) {
            let c20_cx = phase_ctx(8_000, total_deadline, &cancel);
            let policy_c = Arc::clone(&policy);
            let r = run_guarded("c20".into(), CheckId::C20, || {
                let c20_inner = c20_cx.clone();
                let discovery = run_in_pool(&pool, is_replay, "c20_dc", &c20_cx, move || {
                    policy_c.system_info(SystemQuery::DomainController, &c20_inner)
                });
                complete_c20_domain_controller("c20".into(), discovery, platform, &c20_cx)
            });
            results.push(r);
        }
    }

    on_progress(PhaseProgress {
        phase: "P4",
        completed: true,
        results_so_far: results.len(),
    });

    // В режиме replay отмечаем наличие незаписанных вызовов явным ограничением (сами они уже имеют статус Unavailable).
    let levels = compute_reach_levels(&results, config.target.as_ref(), config.selected_adapter);
    RunOutput {
        results,
        reach: levels.host,
        adapter_reach: levels.selected_adapter,
        limitations,
        cancelled: cancel.is_cancelled() || platform.replay_cancelled(),
        policy_violations: policy.blocked_calls().len() as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ns_model::OsErrorKind;

    #[test]
    fn batch_thread_panic_outside_run_guarded_emits_unavailable_panic_results() {
        let dns_fallback = vec![
            (
                "c08_ctrl_0".to_owned(),
                Scope {
                    iface: Some(Luid(1)),
                    family: None,
                    target: Some(TargetId("example.com".to_owned())),
                    via: Via::Direct,
                },
            ),
            (
                "c08_ctrl_1".to_owned(),
                Scope {
                    iface: Some(Luid(1)),
                    family: None,
                    target: Some(TargetId("ya.ru".to_owned())),
                    via: Via::Direct,
                },
            ),
        ];
        let tcp_fallback = vec![(
            "c10_v4_0".to_owned(),
            Scope {
                iface: Some(Luid(1)),
                family: Some(Family::V4),
                target: Some(TargetId("1.1.1.1:443".to_owned())),
                via: Via::Direct,
            },
        )];
        let tcp_ok = CheckResult {
            id: ResultId("c10_v4_0".to_owned()),
            check: CheckId::C10,
            scope: tcp_fallback[0].1.clone(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 5,
            timeout_ms: 3000,
            status: CheckStatus::Ok,
            observation: Observation::None,
            os_error: None,
            depends_on: vec![],
        };

        let (dns_res, tcp_res) = run_two_batches_guarded(
            false,
            BatchSpec {
                run: || -> Vec<CheckResult> { panic!("unexpected batch panic") },
                fallback: &dns_fallback,
                check: CheckId::C08,
                default_id: "c08_batch",
                panic_api: "dns_batch_panic",
            },
            BatchSpec {
                run: || vec![tcp_ok.clone()],
                fallback: &tcp_fallback,
                check: CheckId::C10,
                default_id: "c10_batch",
                panic_api: "tcp_batch_panic",
            },
        );

        assert_eq!(dns_res.len(), 2);
        for (res, (expected_id, expected_scope)) in dns_res.iter().zip(&dns_fallback) {
            assert_eq!(res.id, ResultId(expected_id.clone()));
            assert_eq!(res.check, CheckId::C08);
            assert_eq!(&res.scope, expected_scope);
            assert_eq!(res.status, CheckStatus::Unavailable);
            assert_eq!(res.observation, Observation::None);
            let err = res.os_error.as_ref().expect("panic os_error");
            assert_eq!(err.kind, OsErrorKind::Panic);
            assert_eq!(err.api, "dns_batch_panic");
        }
        assert_eq!(tcp_res.len(), 1);
        assert_eq!(tcp_res[0].status, CheckStatus::Ok);
    }

    #[test]
    fn batch_panic_with_empty_fallback_and_sequential_mode_emits_default_panic_result() {
        let (first, second) = run_two_batches_guarded(
            true,
            BatchSpec {
                run: || -> Vec<CheckResult> { panic!("seq panic 1") },
                fallback: &[],
                check: CheckId::C08,
                default_id: "c08_batch",
                panic_api: "dns_batch_panic",
            },
            BatchSpec {
                run: || -> Vec<CheckResult> { panic!("seq panic 2") },
                fallback: &[],
                check: CheckId::C10,
                default_id: "c10_batch",
                panic_api: "tcp_batch_panic",
            },
        );

        assert_eq!(first.len(), 1);
        assert_eq!(first[0].id, ResultId("c08_batch".to_owned()));
        assert_eq!(first[0].check, CheckId::C08);
        assert_eq!(first[0].status, CheckStatus::Unavailable);
        assert_eq!(
            first[0].os_error.as_ref().map(|e| e.kind),
            Some(OsErrorKind::Panic)
        );

        assert_eq!(second.len(), 1);
        assert_eq!(second[0].id, ResultId("c10_batch".to_owned()));
        assert_eq!(second[0].check, CheckId::C10);
        assert_eq!(second[0].status, CheckStatus::Unavailable);
        assert_eq!(
            second[0].os_error.as_ref().map(|e| e.kind),
            Some(OsErrorKind::Panic)
        );
    }
}
