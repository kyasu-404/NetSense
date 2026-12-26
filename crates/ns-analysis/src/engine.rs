use std::collections::{BTreeMap, BTreeSet};
use std::ops::Not;

use ns_model::{
    CheckResult, Confidence, DiagConfig, DiagnosisReport, Hypothesis, HypothesisState, Layer,
    MsgKey, OverallStatus, ProxyConnectKind, ReachLevel, ResultId, RuleId, Scenario, Strength,
    TargetSpec, TcpResultKind, TlsErrorKind, Tri,
};

use crate::facts::{Facts, extract_facts};
use crate::rules::{RuleSpec, rules_catalog};

struct SignEval {
    pred: Tri,
    strength: Strength,
    group: &'static str,
    evidence: Vec<ResultId>,
    missing_label: &'static str,
}

struct EvalInput {
    require: Tri,
    require_evidence: Vec<ResultId>,
    require_missing: Vec<&'static str>,
    signs: Vec<SignEval>,
    refute: Tri,
    refute_evidence: Vec<ResultId>,
    weaken: Tri,
    weaken_evidence: Vec<ResultId>,
    need_for_high: Tri,
    need_for_high_missing: Vec<&'static str>,
}

fn merge_ev(lists: &[&[ResultId]]) -> Vec<ResultId> {
    let mut out = Vec::new();
    for list in lists {
        out.extend(list.iter().cloned());
    }
    out.sort();
    out.dedup();
    out
}

fn push_missing_if_unknown(out: &mut Vec<&'static str>, pred: Tri, label: &'static str) {
    if pred == Tri::Unknown && !label.is_empty() {
        out.push(label);
    }
}

fn local_path_ev(f: &Facts) -> Vec<ResultId> {
    let fe = &f.fact_evidence;
    let mut out = Vec::new();
    if f.ext_ok() == Tri::True {
        out.extend(fe.ext_tcp_ok.iter().cloned());
    }
    if f.gw_icmp_ok == Tri::True {
        out.extend(fe.gw_icmp_ok.iter().cloned());
    }
    if f.gw_neigh_reachable == Tri::True {
        out.extend(fe.gw_neigh_ok.iter().cloned());
    }
    if f.proxy_connect == ProxyConnectKind::Ok {
        out.extend(fe.proxy_http.iter().cloned());
    }
    out.sort();
    out.dedup();
    out
}

fn web_ok_ev(f: &Facts) -> Vec<ResultId> {
    let fe = &f.fact_evidence;
    let mut out = Vec::new();
    if f.control_http_match == Tri::True {
        out.extend(fe.control_http.iter().cloned());
    }
    if f.web_ok == Tri::True
        && (f.tls_error == Some(TlsErrorKind::None) || f.control_http_match != Tri::True)
    {
        out.extend(fe.https.iter().cloned());
    }
    out.sort();
    out.dedup();
    out
}

fn tunnel_dns_fail_ev(f: &Facts) -> Vec<ResultId> {
    let mut out: Vec<ResultId> = f
        .dns_servers
        .iter()
        .filter(|d| d.is_tunnel && d.ok == Tri::False)
        .map(|d| d.result_id.clone())
        .collect();
    out.sort();
    out.dedup();
    out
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

    for sign in &input.signs {
        if sign.pred != Tri::True {
            continue;
        }
        match sign.strength {
            Strength::Direct => has_direct = true,
            Strength::Characteristic => {
                char_groups.insert(sign.group);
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
    let fe = &f.fact_evidence;
    match id {
        RuleId::H01 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(&mut req_miss, f.selected, "информация об адаптерах (C01)");
            EvalInput {
                require: f.selected,
                require_evidence: fe.adapter.clone(),
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: f.admin_up.not(),
                        strength: Strength::Direct,
                        group: "adapter",
                        evidence: fe.adapter.clone(),
                        missing_label: "административное состояние адаптера (C01)",
                    },
                    SignEval {
                        pred: f.device_error,
                        strength: Strength::Direct,
                        group: "adapter",
                        evidence: fe.device_states.clone(),
                        missing_label: "состояние устройств в системе (C02)",
                    },
                ],
                refute: f.oper_up,
                refute_evidence: fe.adapter.clone(),
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H02 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(&mut req_miss, f.selected, "информация об адаптерах (C01)");
            push_missing_if_unknown(
                &mut req_miss,
                f.admin_up,
                "административное состояние адаптера (C01)",
            );
            EvalInput {
                require: f.selected.and(f.admin_up),
                require_evidence: fe.adapter.clone(),
                require_missing: req_miss,
                signs: vec![SignEval {
                    pred: f.media_up.not(),
                    strength: Strength::Direct,
                    group: "adapter",
                    evidence: fe.adapter.clone(),
                    missing_label: "статус физического подключения адаптера (C01)",
                }],
                refute: f.oper_up,
                refute_evidence: fe.adapter.clone(),
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H03 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(
                &mut req_miss,
                f.oper_up,
                "рабочее состояние адаптера (C01)",
            );
            push_missing_if_unknown(&mut req_miss, f.dhcp_on, "режим DHCP адаптера (C01)");
            EvalInput {
                require: f.oper_up.and(f.dhcp_on),
                require_evidence: fe.adapter.clone(),
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: f.apipa,
                        strength: Strength::Direct,
                        group: "address",
                        evidence: fe.adapter.clone(),
                        missing_label: "IPv4-адрес адаптера (C01)",
                    },
                    SignEval {
                        pred: f.ip_usable.not(),
                        strength: Strength::Characteristic,
                        group: "address",
                        evidence: fe.adapter.clone(),
                        missing_label: "пригодный IP-адрес адаптера (C01)",
                    },
                    SignEval {
                        pred: f.dhcp_event,
                        strength: Strength::Characteristic,
                        group: "events",
                        evidence: fe.events.clone(),
                        missing_label: "события DHCP в журнале (C17)",
                    },
                ],
                refute: f.ip_usable.and(f.lease_valid),
                refute_evidence: fe.adapter.clone(),
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H04 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(
                &mut req_miss,
                f.oper_up,
                "рабочее состояние адаптера (C01)",
            );
            EvalInput {
                require: f.oper_up,
                require_evidence: fe.adapter.clone(),
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: f.ip_duplicate,
                        strength: Strength::Direct,
                        group: "address",
                        evidence: fe.adapter.clone(),
                        missing_label: "статус дубликата IP-адреса (C01)",
                    },
                    SignEval {
                        pred: f.ip_conflict_event,
                        strength: Strength::Characteristic,
                        group: "events",
                        evidence: fe.events.clone(),
                        missing_label: "события конфликта IP в журнале (C17)",
                    },
                    SignEval {
                        pred: f.gw_in_prefix.not().and(f.gw_icmp_ok.not()),
                        strength: Strength::Characteristic,
                        group: "route",
                        evidence: merge_ev(&[&fe.route, &fe.gw_icmp_fail]),
                        missing_label: "принадлежность шлюза подсети или ответ шлюза (C04/C06)",
                    },
                ],
                refute: Tri::False,
                refute_evidence: vec![],
                weaken: f.beyond_gw_ok,
                weaken_evidence: fe.ext_tcp_ok.clone(),
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H05 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(
                &mut req_miss,
                f.ip_usable,
                "пригодный IP-адрес адаптера (C01)",
            );
            push_missing_if_unknown(&mut req_miss, f.route_found, "маршрут (C04)");
            push_missing_if_unknown(
                &mut req_miss,
                f.has_gateway,
                "наличие шлюза в маршруте (C04)",
            );
            push_missing_if_unknown(
                &mut req_miss,
                f.via_tunnel,
                "признак туннельного маршрута (C04)",
            );
            let mut refute_ev = Vec::new();
            if f.beyond_gw_ok == Tri::True {
                refute_ev.extend(fe.ext_tcp_ok.iter().cloned());
            }
            if f.gw_icmp_ok == Tri::True {
                refute_ev.extend(fe.gw_icmp_ok.iter().cloned());
            }
            if f.gw_neigh_reachable == Tri::True {
                refute_ev.extend(fe.gw_neigh_ok.iter().cloned());
            }
            refute_ev.sort();
            refute_ev.dedup();
            EvalInput {
                require: Tri::all([
                    f.ip_usable,
                    f.route_found,
                    f.has_gateway,
                    f.via_tunnel.not(),
                ]),
                require_evidence: merge_ev(&[&fe.adapter, &fe.route]),
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: f.gw_neigh_failed,
                        strength: Strength::Direct,
                        group: "neighbor",
                        evidence: fe.gw_neigh_fail.clone(),
                        missing_label: "состояние соседа шлюза (C05)",
                    },
                    SignEval {
                        pred: f.gw_icmp_ok.not(),
                        strength: Strength::Indirect,
                        group: "icmp",
                        evidence: fe.gw_icmp_fail.clone(),
                        missing_label: "проверка ICMP до шлюза (C06)",
                    },
                    SignEval {
                        pred: f.ext_ok().not(),
                        strength: Strength::Indirect,
                        group: "transport",
                        evidence: fe.ext_tcp_fail.clone(),
                        missing_label: "внешние контрольные TCP-пробы (C10)",
                    },
                ],
                refute: Tri::any([f.beyond_gw_ok, f.gw_icmp_ok, f.gw_neigh_reachable]),
                refute_evidence: refute_ev,
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H06 => EvalInput {
            require: Tri::from_bool(f.target_is_set || f.external_allowed),
            require_evidence: vec![],
            require_missing: vec![],
            signs: vec![SignEval {
                pred: f.route_found.not(),
                strength: Strength::Direct,
                group: "route",
                evidence: fe.route.clone(),
                missing_label: "поиск маршрута (C04)",
            }],
            refute: f.route_found,
            refute_evidence: fe.route.clone(),
            weaken: Tri::False,
            weaken_evidence: vec![],
            need_for_high: Tri::True,
            need_for_high_missing: vec![],
        },
        RuleId::H07 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(&mut req_miss, f.route_found, "маршрут (C04)");
            push_missing_if_unknown(
                &mut req_miss,
                f.via_tunnel,
                "признак туннельного маршрута (C04)",
            );
            let tgt_fail = Tri::from_bool(matches!(
                f.tgt_tcp,
                Some(TcpResultKind::Timeout | TcpResultKind::Unreachable)
            ));
            let (refute, refute_evidence) = if f.target_is_set {
                (
                    Tri::from_bool(f.tgt_tcp == Some(TcpResultKind::Ok)),
                    fe.tgt_tcp.clone(),
                )
            } else {
                (f.ext_ok(), fe.ext_tcp_ok.clone())
            };
            EvalInput {
                require: f.route_found.and(f.via_tunnel),
                require_evidence: fe.route.clone(),
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: tgt_fail,
                        strength: Strength::Characteristic,
                        group: "transport",
                        evidence: fe.tgt_tcp.clone(),
                        missing_label: "TCP-проба до цели (C10)",
                    },
                    SignEval {
                        pred: f.ext_fail_ge_2(),
                        strength: Strength::Characteristic,
                        group: "transport",
                        evidence: fe.ext_tcp_fail.clone(),
                        missing_label: "внешние контрольные TCP-пробы (C10)",
                    },
                    SignEval {
                        pred: f.tunnel_dns_failed(),
                        strength: Strength::Characteristic,
                        group: "dns",
                        evidence: tunnel_dns_fail_ev(f),
                        missing_label: "прямая проверка DNS туннеля (C09)",
                    },
                ],
                refute,
                refute_evidence,
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H08 => {
            let h08_route_found = if f.control_route_found == Tri::Unknown {
                f.route_found
            } else {
                f.control_route_found
            };
            let h08_route_ev = if f.control_route_found == Tri::Unknown {
                &fe.route
            } else {
                &fe.control_route
            };
            let local_ev = local_path_ev(f);
            let mut req_miss = Vec::new();
            push_missing_if_unknown(&mut req_miss, h08_route_found, "контрольный маршрут (C04)");
            push_missing_if_unknown(
                &mut req_miss,
                f.local_path_ok(),
                "проверка локального пути к шлюзу (C05/C06/C10)",
            );
            push_missing_if_unknown(
                &mut req_miss,
                f.proxy_applies.not(),
                "конфигурация и сценарий PAC прокси (C07)",
            );
            push_missing_if_unknown(
                &mut req_miss,
                f.ext_fail_eq_3(),
                "три внешние контрольные TCP-пробы (C10)",
            );
            EvalInput {
                require: Tri::all([
                    Tri::from_bool(f.external_allowed),
                    h08_route_found,
                    f.local_path_ok(),
                    f.proxy_applies.not(),
                    f.ext_fail_eq_3(),
                ]),
                require_evidence: merge_ev(&[
                    h08_route_ev,
                    &local_ev,
                    &fe.proxy_cfg,
                    &fe.pac,
                    &fe.ext_tcp_fail,
                ]),
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: f.ext_fail_eq_3(),
                        strength: Strength::Characteristic,
                        group: "transport",
                        evidence: fe.ext_tcp_fail.clone(),
                        missing_label: "три внешние контрольные TCP-пробы (C10)",
                    },
                    SignEval {
                        pred: f.control_http_failed,
                        strength: Strength::Characteristic,
                        group: "http",
                        evidence: fe.control_http.clone(),
                        missing_label: "контрольный HTTP-запрос (C11)",
                    },
                    SignEval {
                        pred: f.ncsi_internet.not(),
                        strength: Strength::Indirect,
                        group: "ncsi",
                        evidence: fe.ncsi.clone(),
                        missing_label: "статус NCSI (C12)",
                    },
                ],
                refute: f.web_ok,
                refute_evidence: web_ok_ev(f),
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H09 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(
                &mut req_miss,
                f.local_path_ok(),
                "проверка локального пути (C05/C06/C10)",
            );
            EvalInput {
                require: f.local_path_ok(),
                require_evidence: local_path_ev(f),
                require_missing: req_miss,
                signs: vec![SignEval {
                    pred: f.sys_dns_down(),
                    strength: Strength::Direct,
                    group: "dns",
                    evidence: fe.sys_dns_fail.clone(),
                    missing_label: "системные DNS-запросы (C08)",
                }],
                refute: Tri::from_bool(f.sys_ok_count >= 1),
                refute_evidence: fe.sys_dns_ok.clone(),
                weaken: f.proxy_path_ok,
                weaken_evidence: fe.proxy_http.clone(),
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H10 => {
            let any_server_down = Tri::any(f.dns_servers.iter().map(|s| s.ok.not()));
            let any_server_checked = !f.dns_servers.is_empty();
            let failing_ev: Vec<ResultId> = f
                .dns_servers
                .iter()
                .filter(|s| s.ok == Tri::False)
                .map(|s| s.result_id.clone())
                .collect();
            let ok_ev: Vec<ResultId> = f
                .dns_servers
                .iter()
                .filter(|s| s.ok == Tri::True)
                .map(|s| s.result_id.clone())
                .collect();
            EvalInput {
                require: Tri::from_bool(any_server_checked),
                require_evidence: vec![],
                require_missing: vec![],
                signs: vec![SignEval {
                    pred: any_server_down,
                    strength: Strength::Direct,
                    group: "dns",
                    evidence: failing_ev,
                    missing_label: "прямая проверка DNS-серверов (C09)",
                }],
                refute: if any_server_checked && f.dns_servers.iter().all(|s| s.ok == Tri::True) {
                    Tri::True
                } else {
                    Tri::False
                },
                refute_evidence: ok_ev,
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H11 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(
                &mut req_miss,
                f.proxy_applies,
                "конфигурация и сценарий PAC прокси (C07)",
            );
            let p_conn_fail = Tri::from_bool(matches!(
                f.proxy_connect,
                ProxyConnectKind::Refused | ProxyConnectKind::Timeout | ProxyConnectKind::Dns
            ));
            let p_5xx = Tri::from_bool(matches!(f.proxy_status, Some(502..=504)));
            let p_407 = Tri::from_bool(f.proxy_status == Some(407));
            EvalInput {
                require: f.proxy_applies,
                require_evidence: merge_ev(&[&fe.proxy_cfg, &fe.pac]),
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: p_conn_fail,
                        strength: Strength::Direct,
                        group: "proxy",
                        evidence: fe.proxy_http.clone(),
                        missing_label: "подключение к прокси-серверу (C11)",
                    },
                    SignEval {
                        pred: p_5xx,
                        strength: Strength::Characteristic,
                        group: "proxy",
                        evidence: fe.proxy_http.clone(),
                        missing_label: "код ответа прокси-сервера (C11)",
                    },
                    SignEval {
                        pred: f.pac_error,
                        strength: Strength::Characteristic,
                        group: "proxy",
                        evidence: fe.pac.clone(),
                        missing_label: "загрузка и разбор сценария PAC (C07)",
                    },
                    SignEval {
                        pred: p_407,
                        strength: Strength::Indirect,
                        group: "proxy",
                        evidence: fe.proxy_http.clone(),
                        missing_label: "проверка аутентификации прокси (C11)",
                    },
                ],
                refute: f.proxy_path_ok,
                refute_evidence: fe.proxy_http.clone(),
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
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
            let mut req_miss = Vec::new();
            if f.target_is_set && f.target_is_name {
                push_missing_if_unknown(
                    &mut req_miss,
                    name_ok_or_ip,
                    "разрешение имени цели (C08)",
                );
            }
            push_missing_if_unknown(&mut req_miss, f.route_found, "маршрут до цели (C04)");
            let req_ev = if f.target_is_name {
                merge_ev(&[&fe.tgt_dns, &fe.route])
            } else {
                fe.route.clone()
            };
            let tcp_refused = Tri::from_bool(f.tgt_tcp == Some(TcpResultKind::Refused));
            let tcp_timeout = Tri::from_bool(f.tgt_tcp == Some(TcpResultKind::Timeout));
            let refute = Tri::from_bool(
                f.tgt_tcp == Some(TcpResultKind::Ok)
                    || (f.tgt_http_via_proxy && f.tgt_http_status.is_some()),
            );
            let mut refute_ev = Vec::new();
            if f.tgt_tcp == Some(TcpResultKind::Ok) {
                refute_ev.extend(fe.tgt_tcp.iter().cloned());
            }
            if f.tgt_http_via_proxy && f.tgt_http_status.is_some() {
                refute_ev.extend(fe.tgt_http.iter().cloned());
            }
            refute_ev.sort();
            refute_ev.dedup();
            EvalInput {
                require: Tri::all([
                    Tri::from_bool(f.target_is_set),
                    name_ok_or_ip,
                    f.route_found,
                ]),
                require_evidence: req_ev,
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: tcp_refused,
                        strength: Strength::Direct,
                        group: "transport",
                        evidence: fe.tgt_tcp.clone(),
                        missing_label: "TCP-проба до цели (C10)",
                    },
                    SignEval {
                        pred: tcp_timeout,
                        strength: Strength::Characteristic,
                        group: "transport",
                        evidence: fe.tgt_tcp.clone(),
                        missing_label: "TCP-проба до цели (C10)",
                    },
                ],
                refute,
                refute_evidence: refute_ev,
                weaken: f.via_tunnel,
                weaken_evidence: fe.route.clone(),
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H13 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(
                &mut req_miss,
                f.connection_established,
                "установка HTTP/HTTPS-соединения (C11)",
            );
            let tls_ev = merge_ev(&[&fe.https, &fe.tgt_http]);
            let req_ev = if tls_ev.is_empty() {
                merge_ev(&[&fe.control_http, &fe.proxy_http])
            } else {
                tls_ev.clone()
            };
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
                require_evidence: req_ev,
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: has_tls_err,
                        strength: Strength::Direct,
                        group: "tls",
                        evidence: tls_ev.clone(),
                        missing_label: "результат TLS-рукопожатия (C11)",
                    },
                    SignEval {
                        pred: bad_clock,
                        strength: Strength::Characteristic,
                        group: "time",
                        evidence: fe.clock.clone(),
                        missing_label: "сравнение системных часов (C11/C13)",
                    },
                ],
                refute,
                refute_evidence: tls_ev,
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H14 => {
            let ctl_ran = Tri::any([
                f.control_http_match,
                f.control_http_mismatch,
                f.control_http_redirect,
            ]);
            let mut req_miss = Vec::new();
            push_missing_if_unknown(&mut req_miss, ctl_ran, "контрольный HTTP-запрос (C11)");
            EvalInput {
                require: ctl_ran,
                require_evidence: fe.control_http.clone(),
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: f.control_http_mismatch.or(f.control_http_redirect),
                        strength: Strength::Characteristic,
                        group: "http",
                        evidence: fe.control_http.clone(),
                        missing_label: "ответ контрольного HTTP-запроса (C11)",
                    },
                    SignEval {
                        pred: f.public_name_private_ip,
                        strength: Strength::Indirect,
                        group: "dns",
                        evidence: fe.sys_dns_ok.clone(),
                        missing_label: "проверка подмены публичного имени в DNS (C08)",
                    },
                ],
                refute: f.control_http_match,
                refute_evidence: fe.control_http.clone(),
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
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
            let denied_ev = if fe.ext_tcp_fail.is_empty() && fe.tgt_tcp.is_empty() {
                fe.v6.clone()
            } else {
                merge_ev(&[&fe.ext_tcp_fail, &fe.tgt_tcp])
            };
            let mut req_ev = Vec::new();
            if f.policy_denied == Tri::True {
                req_ev.extend(denied_ev.iter().cloned());
            }
            if f.policy_event == Tri::True {
                req_ev.extend(fe.events.iter().cloned());
            }
            req_ev.sort();
            req_ev.dedup();
            EvalInput {
                require: req,
                require_evidence: req_ev,
                require_missing: vec![],
                signs: vec![
                    SignEval {
                        pred: f.policy_denied,
                        strength: Strength::Characteristic,
                        group: "transport",
                        evidence: denied_ev,
                        missing_label: "признак отказа политики при TCP-подключении (C10)",
                    },
                    SignEval {
                        pred: f.policy_event,
                        strength: Strength::Characteristic,
                        group: "events",
                        evidence: fe.events.clone(),
                        missing_label: "события блокировки политикой в журнале (C17)",
                    },
                ],
                refute: same_op_ok,
                refute_evidence: vec![],
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H16 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(
                &mut req_miss,
                f.oper_up,
                "рабочее состояние адаптера (C01)",
            );
            let weak_rssi = Tri::from_bool(f.rssi_dbm.is_some_and(|r| r <= -75));
            let high_loss = Tri::from_bool(
                f.gw_icmp_sent >= 10
                    && f.gw_icmp_received >= 1
                    && f.gw_loss_pct.is_some_and(|p| p >= 20),
            );
            EvalInput {
                require: f.oper_up,
                require_evidence: fe.adapter.clone(),
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: f.errors_growing,
                        strength: Strength::Characteristic,
                        group: "adapter",
                        evidence: fe.counters.clone(),
                        missing_label: "динамика счётчиков ошибок адаптера (C16)",
                    },
                    SignEval {
                        pred: weak_rssi,
                        strength: Strength::Characteristic,
                        group: "radio",
                        evidence: fe.wifi.clone(),
                        missing_label: "уровень сигнала Wi-Fi (C14)",
                    },
                    SignEval {
                        pred: high_loss,
                        strength: Strength::Indirect,
                        group: "icmp",
                        evidence: merge_ev(&[&fe.gw_icmp_ok, &fe.gw_icmp_fail]),
                        missing_label: "серия ICMP-запросов до шлюза (C06)",
                    },
                ],
                refute: Tri::False,
                refute_evidence: vec![],
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H17 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(&mut req_miss, f.mtu_small_ok, "проверка Path MTU (C18)");
            EvalInput {
                require: f.mtu_small_ok,
                require_evidence: fe.mtu.clone(),
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: f.mtu_too_big,
                        strength: Strength::Direct,
                        group: "mtu",
                        evidence: fe.mtu.clone(),
                        missing_label: "ответ ICMP о превышении MTU (C18)",
                    },
                    SignEval {
                        pred: f.mtu_large_fails.and(f.mtu_too_big.not()),
                        strength: Strength::Characteristic,
                        group: "mtu",
                        evidence: fe.mtu.clone(),
                        missing_label: "результат крупных DF-пакетов Path MTU (C18)",
                    },
                ],
                refute: f.mtu_full_ok,
                refute_evidence: fe.mtu.clone(),
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H18 => {
            let both_checked = f.v4_ok != Tri::Unknown && f.v6_ok != Tri::Unknown;
            let one_failed = if both_checked {
                f.v4_ok.xor(f.v6_ok)
            } else {
                Tri::Unknown
            };
            let mut req_miss = Vec::new();
            push_missing_if_unknown(
                &mut req_miss,
                f.v6_global,
                "глобальный IPv6-адрес адаптера (C01)",
            );
            push_missing_if_unknown(
                &mut req_miss,
                Tri::from_bool(both_checked),
                "проверки обоих стеков IPv4 и IPv6 (C10/C11)",
            );
            let stack_ev = merge_ev(&[&fe.v4, &fe.v6]);
            EvalInput {
                require: f.v6_global.and(Tri::from_bool(both_checked)),
                require_evidence: merge_ev(&[&fe.adapter, &stack_ev]),
                require_missing: req_miss,
                signs: vec![SignEval {
                    pred: one_failed,
                    strength: Strength::Direct,
                    group: "transport",
                    evidence: stack_ev.clone(),
                    missing_label: "результат сравнительных проб IPv4 и IPv6 (C10/C11)",
                }],
                refute: f.v4_ok.and(f.v6_ok),
                refute_evidence: stack_ev,
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H19 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(
                &mut req_miss,
                f.ncsi_internet,
                "статус NCSI Windows (C12)",
            );
            EvalInput {
                require: f.ncsi_internet.not(),
                require_evidence: fe.ncsi.clone(),
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: f.ext_ok_ge_2(),
                        strength: Strength::Direct,
                        group: "transport",
                        evidence: fe.ext_tcp_ok.clone(),
                        missing_label: "внешние контрольные TCP-пробы (C10)",
                    },
                    SignEval {
                        pred: f.web_ok,
                        strength: Strength::Direct,
                        group: "http",
                        evidence: web_ok_ev(f),
                        missing_label: "контрольные HTTP/HTTPS-запросы (C11)",
                    },
                ],
                refute: f.ncsi_internet,
                refute_evidence: fe.ncsi.clone(),
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H20 => {
            let has_dep_fail = Tri::from_bool(
                f.service_stopped == Tri::True
                    || f.driver_event == Tri::True
                    || f.device_error == Tri::True,
            );
            let mut req_ev = Vec::new();
            if f.service_stopped == Tri::True {
                req_ev.extend(fe.services.iter().cloned());
            }
            if f.driver_event == Tri::True {
                req_ev.extend(fe.events.iter().cloned());
            }
            if f.device_error == Tri::True {
                req_ev.extend(fe.device_states.iter().cloned());
            }
            req_ev.sort();
            req_ev.dedup();
            EvalInput {
                require: has_dep_fail,
                require_evidence: req_ev,
                require_missing: vec![],
                signs: vec![
                    SignEval {
                        pred: f.service_stopped,
                        strength: Strength::Direct,
                        group: "service",
                        evidence: fe.services.clone(),
                        missing_label: "состояние сетевых служб (C15)",
                    },
                    SignEval {
                        pred: f.driver_event,
                        strength: Strength::Characteristic,
                        group: "events",
                        evidence: fe.events.clone(),
                        missing_label: "события ошибок драйвера в журнале (C17)",
                    },
                ],
                refute: Tri::False,
                refute_evidence: vec![],
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H21 => {
            let mut req_miss = Vec::new();
            push_missing_if_unknown(
                &mut req_miss,
                f.domain_joined,
                "признак членства в домене и проверка контроллера домена (C20)",
            );
            EvalInput {
                require: f.domain_joined,
                require_evidence: fe.dc.clone(),
                require_missing: req_miss,
                signs: vec![
                    SignEval {
                        pred: f.dc_found.not(),
                        strength: Strength::Characteristic,
                        group: "dns",
                        evidence: fe.dc.clone(),
                        missing_label: "поиск контроллера домена (C20)",
                    },
                    SignEval {
                        pred: f.dc_tcp_ok.not(),
                        strength: Strength::Characteristic,
                        group: "transport",
                        evidence: fe.dc.clone(),
                        missing_label: "TCP-проверка контроллера домена (C20)",
                    },
                ],
                refute: f.dc_found.and(f.dc_tcp_ok),
                refute_evidence: fe.dc.clone(),
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
            }
        }
        RuleId::H22 => EvalInput {
            require: Tri::from_bool(f.target_is_name),
            require_evidence: vec![],
            require_missing: vec![],
            signs: vec![SignEval {
                pred: f.tgt_name_nxdomain,
                strength: Strength::Direct,
                group: "dns",
                evidence: fe.tgt_dns.clone(),
                missing_label: "разрешение имени цели в DNS (C08)",
            }],
            refute: f.tgt_name_resolved,
            refute_evidence: fe.tgt_dns.clone(),
            weaken: Tri::False,
            weaken_evidence: vec![],
            need_for_high: Tri::True,
            need_for_high_missing: vec![],
        },
        RuleId::H23 => {
            let bad_http = Tri::from_bool(matches!(
                f.tgt_http_status,
                Some(403 | 404 | 410 | 500..=599)
            ));
            let refute = Tri::from_bool(f.tgt_http_status.is_some_and(|c| (200..300).contains(&c)));
            EvalInput {
                require: Tri::from_bool(f.target_is_url && f.tgt_http_status.is_some()),
                require_evidence: fe.tgt_http.clone(),
                require_missing: vec![],
                signs: vec![SignEval {
                    pred: bad_http,
                    strength: Strength::Direct,
                    group: "http",
                    evidence: fe.tgt_http.clone(),
                    missing_label: "код ответа целевого HTTP-ресурса (C11)",
                }],
                refute,
                refute_evidence: fe.tgt_http.clone(),
                weaken: Tri::False,
                weaken_evidence: vec![],
                need_for_high: Tri::True,
                need_for_high_missing: vec![],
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

        let mut evidence = input.require_evidence.clone();
        for sign in &input.signs {
            if sign.pred == Tri::True {
                evidence.extend(sign.evidence.iter().cloned());
            }
        }
        evidence.sort();
        evidence.dedup();

        let mut contradictions = Vec::new();
        if state == HypothesisState::Refuted {
            contradictions.extend(input.refute_evidence.iter().cloned());
        }
        if input.weaken == Tri::True {
            contradictions.extend(input.weaken_evidence.iter().cloned());
        }
        contradictions.sort();
        contradictions.dedup();

        let mut missing: Vec<String> = Vec::new();
        if state != HypothesisState::Refuted {
            if input.require == Tri::Unknown {
                for &label in &input.require_missing {
                    if !label.is_empty() {
                        missing.push(label.to_owned());
                    }
                }
            }
            if input.need_for_high == Tri::Unknown {
                for &label in &input.need_for_high_missing {
                    if !label.is_empty() {
                        missing.push(label.to_owned());
                    }
                }
            }
            if matches!(state, HypothesisState::Active | HypothesisState::NotChecked) {
                for sign in &input.signs {
                    if sign.pred == Tri::Unknown && !sign.missing_label.is_empty() {
                        missing.push(sign.missing_label.to_owned());
                    }
                }
            }
        }
        missing.sort();
        missing.dedup();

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
            evidence,
            contradictions,
            missing,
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
