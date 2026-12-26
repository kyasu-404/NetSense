use std::collections::{BTreeMap, BTreeSet};
use std::ops::Not;

use ns_model::{
    CheckResult, Confidence, DiagConfig, DiagnosisReport, Hypothesis, HypothesisState, Layer,
    MsgKey, OverallStatus, ProxyConnectKind, ReachLevel, RuleId, Scenario, Strength, TargetSpec,
    TcpResultKind, TlsErrorKind, Tri,
};

use crate::facts::{Facts, extract_facts};
use crate::rules::{RuleSpec, rules_catalog};

struct EvalInput {
    require: Tri,
    signs: Vec<(Tri, Strength, &'static str)>,
    refute: Tri,
    weaken: Tri,
    need_for_high: Tri,
}

fn weaken_one(c: Confidence) -> Confidence {
    match c {
        Confidence::High => Confidence::Medium,
        Confidence::Medium | Confidence::Low => Confidence::Low,
    }
}

fn compute_confidence(input: &EvalInput, max: Confidence) -> Option<Confidence> {
    let mut has_direct = false;
    let mut char_groups: BTreeSet<&'static str> = BTreeSet::new();
    let mut has_indirect = false;

    for &(pred, strength, group) in &input.signs {
        if pred != Tri::True {
            continue;
        }
        match strength {
            Strength::Direct => has_direct = true,
            Strength::Characteristic => {
                char_groups.insert(group);
            }
            Strength::Indirect => has_indirect = true,
        }
    }

    let base = if has_direct || char_groups.len() >= 2 {
        Confidence::High
    } else if !char_groups.is_empty() {
        Confidence::Medium
    } else if has_indirect {
        Confidence::Low
    } else {
        return None;
    };

    let mut conf = base;
    if input.need_for_high == Tri::Unknown && conf == Confidence::High {
        conf = Confidence::Medium;
    }
    if input.weaken == Tri::True {
        conf = weaken_one(conf);
    }
    Some(conf.min(max))
}

fn eval_rule_input(id: RuleId, f: &Facts) -> EvalInput {
    match id {
        RuleId::H01 => EvalInput {
            require: f.selected,
            signs: vec![
                (f.admin_up.not(), Strength::Direct, "adapter"),
                (f.device_error, Strength::Direct, "adapter"),
            ],
            refute: f.oper_up,
            weaken: Tri::False,
            need_for_high: Tri::True,
        },
        RuleId::H02 => EvalInput {
            require: f.selected.and(f.admin_up),
            signs: vec![(f.media_up.not(), Strength::Direct, "adapter")],
            refute: f.oper_up,
            weaken: Tri::False,
            need_for_high: Tri::True,
        },
        RuleId::H03 => EvalInput {
            require: f.oper_up.and(f.dhcp_on),
            signs: vec![
                (f.apipa, Strength::Direct, "address"),
                (f.ip_usable.not(), Strength::Characteristic, "address"),
                (f.dhcp_event, Strength::Characteristic, "events"),
            ],
            refute: f.ip_usable.and(f.lease_valid),
            weaken: Tri::False,
            need_for_high: Tri::True,
        },
        RuleId::H04 => EvalInput {
            require: f.oper_up,
            signs: vec![
                (f.ip_duplicate, Strength::Direct, "address"),
                (f.ip_conflict_event, Strength::Characteristic, "events"),
                (
                    f.gw_in_prefix.not().and(f.gw_icmp_ok.not()),
                    Strength::Characteristic,
                    "route",
                ),
            ],
            refute: Tri::False,
            weaken: f.beyond_gw_ok,
            need_for_high: Tri::True,
        },
        RuleId::H05 => EvalInput {
            require: Tri::all([
                f.ip_usable,
                f.route_found,
                f.has_gateway,
                f.via_tunnel.not(),
            ]),
            signs: vec![
                (f.gw_neigh_failed, Strength::Direct, "neighbor"),
                (f.gw_icmp_ok.not(), Strength::Indirect, "icmp"),
                (f.ext_ok().not(), Strength::Indirect, "transport"),
            ],
            refute: Tri::any([f.beyond_gw_ok, f.gw_icmp_ok, f.gw_neigh_reachable]),
            weaken: Tri::False,
            need_for_high: Tri::True,
        },
        RuleId::H06 => EvalInput {
            require: Tri::from_bool(f.target_is_set || f.external_allowed),
            signs: vec![(f.route_found.not(), Strength::Direct, "route")],
            refute: f.route_found,
            weaken: Tri::False,
            need_for_high: Tri::True,
        },
        RuleId::H07 => {
            let tgt_fail = Tri::from_bool(matches!(
                f.tgt_tcp,
                Some(TcpResultKind::Timeout | TcpResultKind::Unreachable)
            ));
            let refute = if f.target_is_set {
                Tri::from_bool(f.tgt_tcp == Some(TcpResultKind::Ok))
            } else {
                f.ext_ok()
            };
            EvalInput {
                require: f.route_found.and(f.via_tunnel),
                signs: vec![
                    (tgt_fail, Strength::Characteristic, "transport"),
                    (f.ext_fail_ge_2(), Strength::Characteristic, "transport"),
                    (f.tunnel_dns_failed(), Strength::Characteristic, "dns"),
                ],
                refute,
                weaken: Tri::False,
                need_for_high: Tri::True,
            }
        }
        RuleId::H08 => {
            let h08_route_found = if f.control_route_found == Tri::Unknown {
                f.route_found
            } else {
                f.control_route_found
            };
            EvalInput {
                require: Tri::all([
                    Tri::from_bool(f.external_allowed),
                    h08_route_found,
                    f.local_path_ok(),
                    f.proxy_applies.not(),
                    f.ext_fail_eq_3(),
                ]),
                signs: vec![
                    (f.ext_fail_eq_3(), Strength::Characteristic, "transport"),
                    (f.control_http_failed, Strength::Characteristic, "http"),
                    (f.ncsi_internet.not(), Strength::Indirect, "ncsi"),
                ],
                refute: f.web_ok,
                weaken: Tri::False,
                need_for_high: Tri::True,
            }
        }
        RuleId::H09 => EvalInput {
            require: f.local_path_ok(),
            signs: vec![(f.sys_dns_down(), Strength::Direct, "dns")],
            refute: Tri::from_bool(f.sys_ok_count >= 1),
            weaken: f.proxy_path_ok,
            need_for_high: Tri::True,
        },
        RuleId::H10 => {
            let any_server_down = Tri::any(f.dns_servers.iter().map(|s| s.ok.not()));
            let any_server_checked = !f.dns_servers.is_empty();
            EvalInput {
                require: Tri::from_bool(any_server_checked),
                signs: vec![(any_server_down, Strength::Direct, "dns")],
                refute: if any_server_checked && f.dns_servers.iter().all(|s| s.ok == Tri::True) {
                    Tri::True
                } else {
                    Tri::False
                },
                weaken: Tri::False,
                need_for_high: Tri::True,
            }
        }
        RuleId::H11 => {
            let p_conn_fail = Tri::from_bool(matches!(
                f.proxy_connect,
                ProxyConnectKind::Refused | ProxyConnectKind::Timeout | ProxyConnectKind::Dns
            ));
            let p_5xx = Tri::from_bool(matches!(f.proxy_status, Some(502..=504)));
            let p_407 = Tri::from_bool(f.proxy_status == Some(407));
            EvalInput {
                require: f.proxy_applies,
                signs: vec![
                    (p_conn_fail, Strength::Direct, "proxy"),
                    (p_5xx, Strength::Characteristic, "proxy"),
                    (f.pac_error, Strength::Characteristic, "proxy"),
                    (p_407, Strength::Indirect, "proxy"),
                ],
                refute: f.proxy_path_ok,
                weaken: Tri::False,
                need_for_high: Tri::True,
            }
        }
        RuleId::H12 => {
            let name_ok_or_ip = if !f.target_is_set {
                Tri::False
            } else if f.target_is_name {
                f.tgt_name_resolved
            } else {
                Tri::True
            };
            let tcp_refused = Tri::from_bool(f.tgt_tcp == Some(TcpResultKind::Refused));
            let tcp_timeout = Tri::from_bool(f.tgt_tcp == Some(TcpResultKind::Timeout));
            let refute = Tri::from_bool(
                f.tgt_tcp == Some(TcpResultKind::Ok)
                    || (f.tgt_http_via_proxy && f.tgt_http_status.is_some()),
            );
            EvalInput {
                require: Tri::all([
                    Tri::from_bool(f.target_is_set),
                    name_ok_or_ip,
                    f.route_found,
                ]),
                signs: vec![
                    (tcp_refused, Strength::Direct, "transport"),
                    (tcp_timeout, Strength::Characteristic, "transport"),
                ],
                refute,
                weaken: f.via_tunnel,
                need_for_high: Tri::True,
            }
        }
        RuleId::H13 => {
            let has_tls_err = Tri::from_bool(matches!(
                f.tls_error,
                Some(
                    TlsErrorKind::Date
                        | TlsErrorKind::Name
                        | TlsErrorKind::Ca
                        | TlsErrorKind::Revoked
                        | TlsErrorKind::Other
                )
            ));
            let bad_clock = Tri::from_bool(f.clock_skew_s.is_some_and(|s| s.abs() > 300));
            let refute = Tri::from_bool(f.tls_error == Some(TlsErrorKind::None));
            EvalInput {
                require: f.connection_established,
                signs: vec![
                    (has_tls_err, Strength::Direct, "tls"),
                    (bad_clock, Strength::Characteristic, "time"),
                ],
                refute,
                weaken: Tri::False,
                need_for_high: Tri::True,
            }
        }
        RuleId::H14 => {
            let ctl_ran = Tri::any([
                f.control_http_match,
                f.control_http_mismatch,
                f.control_http_redirect,
            ]);
            EvalInput {
                require: ctl_ran,
                signs: vec![
                    (
                        f.control_http_mismatch.or(f.control_http_redirect),
                        Strength::Characteristic,
                        "http",
                    ),
                    (f.public_name_private_ip, Strength::Indirect, "dns"),
                ],
                refute: f.control_http_match,
                weaken: Tri::False,
                need_for_high: Tri::True,
            }
        }
        RuleId::H15 => {
            // H15 требует неуспешной проверки НА ПУТИ ЗАДАЧИ (T30: при обязательном прокси прямой путь не является путём задачи!).
            let has_task_path_failure = Tri::from_bool(
                f.policy_denied == Tri::True
                    || (f.policy_event == Tri::True
                        && (f.ext_fail_count > 0 || f.tgt_tcp == Some(TcpResultKind::Denied))),
            );
            let same_op_ok = if f.proxy_applies == Tri::True && f.proxy_status == Some(407) {
                // В T30 прямые соединения запрещены, но путь задачи — через прокси.
                Tri::False
            } else {
                Tri::False
            };
            let req = if f.proxy_applies == Tri::True
                && f.proxy_status == Some(407)
                && f.tgt_tcp != Some(TcpResultKind::Denied)
            {
                Tri::False
            } else {
                has_task_path_failure
            };
            EvalInput {
                require: req,
                signs: vec![
                    (f.policy_denied, Strength::Characteristic, "transport"),
                    (f.policy_event, Strength::Characteristic, "events"),
                ],
                refute: same_op_ok,
                weaken: Tri::False,
                need_for_high: Tri::True,
            }
        }
        RuleId::H16 => {
            let weak_rssi = Tri::from_bool(f.rssi_dbm.is_some_and(|r| r <= -75));
            let high_loss = Tri::from_bool(
                f.gw_icmp_sent >= 10
                    && f.gw_icmp_received >= 1
                    && f.gw_loss_pct.is_some_and(|p| p >= 20),
            );
            EvalInput {
                require: f.oper_up,
                signs: vec![
                    (f.errors_growing, Strength::Characteristic, "adapter"),
                    (weak_rssi, Strength::Characteristic, "radio"),
                    (high_loss, Strength::Indirect, "icmp"),
                ],
                refute: Tri::False,
                weaken: Tri::False,
                need_for_high: Tri::True,
            }
        }
        RuleId::H17 => EvalInput {
            require: f.mtu_small_ok,
            signs: vec![
                (f.mtu_too_big, Strength::Direct, "mtu"),
                (
                    f.mtu_large_fails.and(f.mtu_too_big.not()),
                    Strength::Characteristic,
                    "mtu",
                ),
            ],
            refute: f.mtu_full_ok,
            weaken: Tri::False,
            need_for_high: Tri::True,
        },
        RuleId::H18 => {
            let both_checked = f.v4_ok != Tri::Unknown && f.v6_ok != Tri::Unknown;
            let one_failed = if both_checked {
                f.v4_ok.xor(f.v6_ok)
            } else {
                Tri::Unknown
            };
            EvalInput {
                require: f.v6_global.and(Tri::from_bool(both_checked)),
                signs: vec![(one_failed, Strength::Direct, "transport")],
                refute: f.v4_ok.and(f.v6_ok),
                weaken: Tri::False,
                need_for_high: Tri::True,
            }
        }
        RuleId::H19 => EvalInput {
            require: f.ncsi_internet.not(),
            signs: vec![
                (f.ext_ok_ge_2(), Strength::Direct, "transport"),
                (f.web_ok, Strength::Direct, "http"),
            ],
            refute: f.ncsi_internet,
            weaken: Tri::False,
            need_for_high: Tri::True,
        },
        RuleId::H20 => {
            let has_dep_fail = Tri::from_bool(
                f.service_stopped == Tri::True
                    || f.driver_event == Tri::True
                    || f.device_error == Tri::True,
            );
            EvalInput {
                require: has_dep_fail,
                signs: vec![
                    (f.service_stopped, Strength::Direct, "service"),
                    (f.driver_event, Strength::Characteristic, "events"),
                ],
                refute: Tri::False,
                weaken: Tri::False,
                need_for_high: Tri::True,
            }
        }
        RuleId::H21 => EvalInput {
            require: f.domain_joined,
            signs: vec![
                (f.dc_found.not(), Strength::Characteristic, "dns"),
                (f.dc_tcp_ok.not(), Strength::Characteristic, "transport"),
            ],
            refute: f.dc_found.and(f.dc_tcp_ok),
            weaken: Tri::False,
            need_for_high: Tri::True,
        },
        RuleId::H22 => EvalInput {
            require: Tri::from_bool(f.target_is_name),
            signs: vec![(f.tgt_name_nxdomain, Strength::Direct, "dns")],
            refute: f.tgt_name_resolved,
            weaken: Tri::False,
            need_for_high: Tri::True,
        },
        RuleId::H23 => {
            let bad_http = Tri::from_bool(matches!(
                f.tgt_http_status,
                Some(403 | 404 | 410 | 500..=599)
            ));
            let refute = Tri::from_bool(f.tgt_http_status.is_some_and(|c| (200..300).contains(&c)));
            EvalInput {
                require: Tri::from_bool(f.target_is_url && f.tgt_http_status.is_some()),
                signs: vec![(bad_http, Strength::Direct, "http")],
                refute,
                weaken: Tri::False,
                need_for_high: Tri::True,
            }
        }
    }
}

fn rule_affects_task(id: RuleId, layer: Layer, config: &DiagConfig, f: &Facts) -> bool {
    if layer == Layer::Info {
        return false;
    }
    if id == RuleId::H19 {
        return false;
    }
    if id == RuleId::H08 && !f.external_allowed {
        return false;
    }
    match config.scenario {
        Scenario::Lan if config.target.is_none() => !matches!(id, RuleId::H08 | RuleId::H14),
        _ => true,
    }
}

/// Оценка правил напрямую по готовым `Facts` (удобно для модульных тестов всех 23 правил!).
pub fn evaluate_facts(
    f: &Facts,
    config: &DiagConfig,
    reach: ReachLevel,
    adapter_reach: Option<ReachLevel>,
    selected_adapter_unverified: bool,
    initial_limitations: Vec<MsgKey>,
    policy_violations: u32,
) -> DiagnosisReport {
    let mut hypotheses: Vec<Hypothesis> = Vec::new();
    let mut blockers: BTreeMap<RuleId, Vec<RuleId>> = BTreeMap::new();
    let mut active_by_id: BTreeMap<RuleId, Confidence> = BTreeMap::new();

    // Шаги 1–5: оценка каждого правила.
    for spec in rules_catalog() {
        let input = eval_rule_input(spec.id, f);
        let (state, confidence) = if input.refute == Tri::True {
            (HypothesisState::Refuted, None)
        } else if input.require == Tri::False {
            continue;
        } else if input.require == Tri::Unknown {
            (HypothesisState::NotChecked, None)
        } else if let Some(conf) = compute_confidence(&input, spec.max) {
            (HypothesisState::Active, Some(conf))
        } else {
            continue;
        };

        if state == HypothesisState::Active
            && let Some(c) = confidence
        {
            active_by_id.insert(spec.id, c);
            if c >= Confidence::Medium {
                apply_blocks(spec, f, &mut blockers);
            }
        }

        let affects_task = rule_affects_task(spec.id, spec.layer, config, f);
        hypotheses.push(Hypothesis {
            id: spec.id,
            layer: spec.layer,
            state,
            confidence,
            iface: f.iface,
            family: f.family,
            target: f.target_id.as_ref().map(|t| ns_model::TargetId(t.clone())),
            affects_task,
            blocked_by: vec![],
            sub_hypotheses: vec![],
            evidence: f.evidence_ids.clone(),
            contradictions: vec![],
            missing: vec![],
            title: spec.title,
            advice: spec.advice,
        });
    }

    // Шаг 6: применить блокировки после оценки всех правил (для того же iface/family).
    for h in &mut hypotheses {
        if h.state == HypothesisState::Active
            && let Some(by) = blockers.get(&h.id)
            && !by.is_empty()
        {
            h.state = HypothesisState::Consequence;
            h.blocked_by = by.clone();
        }
    }

    // Особое правило H10: если активна H09 и молчат все DNS-серверы, вкладываем H10 внутрь H09.
    let all_servers_down =
        !f.dns_servers.is_empty() && f.dns_servers.iter().all(|s| s.ok == Tri::False);
    let h09_active = hypotheses
        .iter()
        .any(|h| h.id == RuleId::H09 && h.state == HypothesisState::Active);
    if h09_active
        && all_servers_down
        && let Some(idx) = hypotheses
            .iter()
            .position(|h| h.id == RuleId::H10 && h.state == HypothesisState::Active)
    {
        let h10 = hypotheses.remove(idx);
        if let Some(h09) = hypotheses.iter_mut().find(|h| h.id == RuleId::H09) {
            h09.sub_hypotheses.push(h10);
        }
    }

    // Шаг 7: сортировка (уверенность desc, влияние на задачу desc, слой asc, id asc).
    hypotheses.sort_by(|a, b| {
        let state_rank = |s: HypothesisState| match s {
            HypothesisState::Active => 0u8,
            HypothesisState::Consequence => 1,
            HypothesisState::Refuted => 2,
            HypothesisState::NotChecked => 3,
        };
        state_rank(a.state)
            .cmp(&state_rank(b.state))
            .then_with(|| b.confidence.cmp(&a.confidence))
            .then_with(|| b.affects_task.cmp(&a.affects_task))
            .then_with(|| a.layer.cmp(&b.layer))
            .then_with(|| a.id.cmp(&b.id))
    });

    // Итоговый статус (раздел 8.3).
    let mut limitations = initial_limitations;
    let mut not_checked = Vec::new();
    if selected_adapter_unverified {
        not_checked.push(MsgKey::LimitationSelectedAdapterNotChecked);
    }

    let has_blocking_problem = hypotheses.iter().any(|h| {
        h.state == HypothesisState::Active
            && h.affects_task
            && h.confidence.is_some_and(|c| c >= Confidence::Medium)
    });

    let status = if f.cancelled {
        OverallStatus::InsufficientData
    } else if matches!(config.target, Some(TargetSpec::UncShare { .. })) {
        // T34: порт 445 открыт, но доступ к папке не проверялся → всегда InsufficientData.
        if reach >= ReachLevel::Service && !limitations.contains(&MsgKey::LimitationUncShareOnly445)
        {
            limitations.push(MsgKey::LimitationUncShareOnly445);
        }
        if has_blocking_problem {
            OverallStatus::ProblemsFound
        } else {
            OverallStatus::InsufficientData
        }
    } else if has_blocking_problem {
        OverallStatus::ProblemsFound
    } else if f.tgt_http_redirect || f.tgt_http_status == Some(401) {
        OverallStatus::InsufficientData
    } else if f.proxy_status == Some(407) {
        if !limitations.contains(&MsgKey::LimitationProxy407NoAuth) {
            limitations.push(MsgKey::LimitationProxy407NoAuth);
        }
        OverallStatus::InsufficientData
    } else if is_confirmed(f, config, reach, adapter_reach, selected_adapter_unverified)
        && !f.has_unavailable_critical
    {
        OverallStatus::Confirmed
    } else {
        if f.has_unavailable_critical && !limitations.contains(&MsgKey::UnknownCauseNextStep) {
            limitations.push(MsgKey::UnknownCauseNextStep);
        }
        OverallStatus::InsufficientData
    };

    DiagnosisReport {
        status,
        reach,
        adapter_reach,
        hypotheses,
        not_checked,
        limitations,
        policy_violations,
    }
}

fn apply_blocks(spec: &RuleSpec, f: &Facts, blockers: &mut BTreeMap<RuleId, Vec<RuleId>>) {
    for &target in spec.blocks {
        blockers.entry(target).or_default().push(spec.id);
    }
    // Условные блокировки из раздела 8.4:
    // H08 блокирует H09, только если все DNS-серверы вне локальных подсетей.
    if spec.id == RuleId::H08 && f.all_dns_servers_external {
        blockers.entry(RuleId::H09).or_default().push(RuleId::H08);
    }
    // H09 блокирует H11 при proxy_connect == dns.
    if spec.id == RuleId::H09 && f.proxy_connect == ProxyConnectKind::Dns {
        blockers.entry(RuleId::H11).or_default().push(RuleId::H09);
    }
}

fn is_confirmed(
    f: &Facts,
    config: &DiagConfig,
    reach: ReachLevel,
    adapter_reach: Option<ReachLevel>,
    selected_adapter_unverified: bool,
) -> bool {
    if let Some(tgt) = &config.target {
        let req = tgt.required_reach_level();
        let effective_reach = if config.selected_adapter.is_some() {
            adapter_reach.unwrap_or(ReachLevel::None)
        } else {
            reach
        };
        if config.selected_adapter.is_some() && selected_adapter_unverified {
            let has_selected_confirmation = effective_reach >= req
                && (f.tgt_http_status.is_some()
                    || f.tgt_tcp_ok == Tri::True
                    || f.web_ok == Tri::True);
            if !has_selected_confirmation {
                return false;
            }
        }
        return effective_reach >= req && !matches!(tgt, TargetSpec::UncShare { .. });
    }
    match config.scenario {
        Scenario::Internet | Scenario::Vpn => {
            if config.selected_adapter.is_some() && selected_adapter_unverified {
                return false;
            }
            let route_ok = f.route_found == Tri::True;
            let dns_or_proxy = f.sys_ok_count >= 1 || f.proxy_path_ok == Tri::True;
            let web_ok = f.web_ok == Tri::True;
            route_ok && dns_or_proxy && web_ok
        }
        Scenario::Lan => {
            let addr_ok = f.ip_usable == Tri::True;
            let gw_ok = f.gw_icmp_ok == Tri::True || f.gw_neigh_reachable == Tri::True;
            let local_dns = f.sys_ok_count >= 1;
            addr_ok && (gw_ok || local_dns || f.has_gateway == Tri::False)
        }
        Scenario::Resource => false,
    }
}

/// Основная точка входа анализа: из `CheckResult` в `DiagnosisReport` (без I/O!).
pub fn analyze(
    results: &[CheckResult],
    config: &DiagConfig,
    reach: ReachLevel,
    adapter_reach: Option<ReachLevel>,
    cancelled: bool,
    limitations: Vec<MsgKey>,
    policy_violations: u32,
) -> DiagnosisReport {
    let (facts, unverified) = extract_facts(results, config, cancelled);
    evaluate_facts(
        &facts,
        config,
        reach,
        adapter_reach,
        unverified,
        limitations,
        policy_violations,
    )
}
