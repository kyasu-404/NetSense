pub mod adapters;
pub mod diag;
pub mod settings_view;
pub mod tools;

use ns_model::{
    AdapterKind, CheckResult, CheckStatus, Confidence, DadState, DnsOutcomeKind, Hypothesis,
    HypothesisState, Layer, Luid, NeighborState, Observation, OverallStatus, ProxyConnectKind,
    ReachLevel, RuleId, RunMode, Scenario, TcpResultKind, TlsErrorKind,
};
use ns_platform::AdapterRecord;
use ns_report::ReportDocument;

use crate::components::StatusTone;

pub fn format_speed(bps: Option<u64>) -> String {
    match bps {
        Some(v) if v >= 1_000_000_000 => format!("{:.1} Гбит/с", v as f64 / 1_000_000_000.0),
        Some(v) if v >= 1_000_000 => format!("{:.0} Мбит/с", v as f64 / 1_000_000.0),
        Some(v) if v >= 1_000 => format!("{:.0} кбит/с", v as f64 / 1_000.0),
        Some(v) => format!("{v} бит/с"),
        None => "—".to_owned(),
    }
}

pub fn scenario_ru(s: Scenario) -> &'static str {
    match s {
        Scenario::Internet => "Интернет",
        Scenario::Lan => "Локальная сеть",
        Scenario::Resource => "Ресурс",
        Scenario::Vpn => "VPN",
    }
}

pub fn adapter_kind_ru(k: AdapterKind) -> &'static str {
    match k {
        AdapterKind::Physical => "Физический",
        AdapterKind::Virtual => "Виртуальный",
        AdapterKind::Vpn => "VPN / туннель",
        AdapterKind::Loopback => "Loopback",
        AdapterKind::Other => "Другой",
    }
}

pub fn dad_state_ru(d: DadState) -> &'static str {
    match d {
        DadState::Preferred => "Preferred",
        DadState::Duplicate => "Duplicate",
        DadState::Tentative => "Tentative",
        DadState::Deprecated => "Deprecated",
        DadState::Invalid => "Invalid",
        DadState::Other => "Other",
    }
}

pub fn layer_ru(l: Layer) -> &'static str {
    match l {
        Layer::Adapter => "Адаптер",
        Layer::Address => "Адрес",
        Layer::Route => "Маршрут",
        Layer::Gateway => "Шлюз",
        Layer::Transport => "Транспорт",
        Layer::Dns => "DNS",
        Layer::Service => "Служба",
        Layer::Info => "Справочно",
    }
}

pub fn confidence_meta(c: Option<Confidence>) -> (StatusTone, &'static str) {
    match c {
        Some(Confidence::High) => (StatusTone::Neutral, "Уверенность: высокая"),
        Some(Confidence::Medium) => (StatusTone::Neutral, "Уверенность: средняя"),
        Some(Confidence::Low) => (StatusTone::Neutral, "Уверенность: низкая"),
        None => (StatusTone::Neutral, "Уверенность: не указана"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypothesisSeverity {
    Critical,
    High,
    Warning,
    Info,
}

impl HypothesisSeverity {
    pub fn meta(self) -> (StatusTone, &'static str, &'static str) {
        match self {
            Self::Critical => (StatusTone::Err, "✕", "Критическая"),
            Self::High => (StatusTone::Warn, "▲", "Важная"),
            Self::Warning => (StatusTone::Warn, "⚠", "Предупреждение"),
            Self::Info => (StatusTone::Info, "ℹ", "Справочно"),
        }
    }
}

/// Вычисляет серьёзность гипотезы по реальному влиянию на выбранную задачу,
/// а не только по номеру правила H01–H23.
pub fn hypothesis_severity(h: &Hypothesis, doc: &ReportDocument) -> HypothesisSeverity {
    if h.layer == Layer::Info || h.id == RuleId::H19 || !h.affects_task {
        return HypothesisSeverity::Info;
    }
    if doc.status == OverallStatus::Confirmed {
        return HypothesisSeverity::Warning;
    }

    let has_working_dns = doc.results.iter().any(|r| match &r.observation {
        Observation::DnsSystem { outcome, .. } | Observation::DnsDirect { outcome, .. } => {
            matches!(outcome, DnsOutcomeKind::Resolved | DnsOutcomeKind::Nxdomain)
        }
        _ => false,
    });
    let h09_active = doc
        .hypotheses
        .iter()
        .any(|x| x.id == RuleId::H09 && x.state == HypothesisState::Active);

    if h.id == RuleId::H10 {
        // Недоступность одного (например, резервного) DNS при работающем основном не критична.
        return if has_working_dns && !h09_active {
            HypothesisSeverity::Warning
        } else {
            HypothesisSeverity::Critical
        };
    }

    let has_partial_connectivity = doc.reach >= ReachLevel::Service
        || doc.results.iter().any(|r| match &r.observation {
            Observation::Tcp {
                outcome: TcpResultKind::Ok,
                ..
            } => true,
            Observation::Http {
                status_code: Some(c),
                tls_error: TlsErrorKind::None,
                ..
            } => (200..400).contains(c),
            _ => false,
        });

    if matches!(h.id, RuleId::H16 | RuleId::H17 | RuleId::H18) {
        return if has_partial_connectivity {
            HypothesisSeverity::Warning
        } else {
            HypothesisSeverity::High
        };
    }

    if matches!(h.id, RuleId::H07 | RuleId::H14 | RuleId::H15 | RuleId::H23) {
        return if doc.reach >= ReachLevel::Resource {
            HypothesisSeverity::Warning
        } else {
            HypothesisSeverity::High
        };
    }

    if h.confidence == Some(Confidence::Low) {
        HypothesisSeverity::High
    } else {
        HypothesisSeverity::Critical
    }
}

pub fn run_mode_ru(m: RunMode) -> &'static str {
    match m {
        RunMode::Quick => "Быстрый",
        RunMode::Extended => "Расширенный",
    }
}

pub fn format_duration_ru(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms} мс")
    } else if ms < 60_000 {
        format!("{:.1} с", ms as f64 / 1000.0)
    } else {
        let total_s = ms / 1000;
        format!("{} мин {} с", total_s / 60, total_s % 60)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CheckSummaryCounts {
    pub ok: usize,
    pub warn: usize,
    pub failed: usize,
    pub skipped: usize,
}

pub fn check_summary_counts(results: &[CheckResult]) -> CheckSummaryCounts {
    let mut c = CheckSummaryCounts::default();
    for r in results {
        match r.status {
            CheckStatus::Ok => c.ok += 1,
            CheckStatus::Warning | CheckStatus::Unavailable => c.warn += 1,
            CheckStatus::Failed => c.failed += 1,
            CheckStatus::NotApplicable | CheckStatus::NotRun | CheckStatus::Cancelled => {
                c.skipped += 1
            }
        }
    }
    c
}

pub fn resolve_adapter_name(
    luid: Option<Luid>,
    doc_ifaces: &[AdapterRecord],
    app_ifaces: &[AdapterRecord],
) -> Option<String> {
    let luid = luid?;
    let pick = |list: &[AdapterRecord]| {
        list.iter().find(|a| a.luid == luid).map(|a| {
            if a.friendly_name.is_empty() {
                a.description.clone()
            } else {
                a.friendly_name.clone()
            }
        })
    };
    pick(doc_ifaces).or_else(|| pick(app_ifaces))
}

pub fn adapter_label_or_luid(
    luid: Option<Luid>,
    doc_ifaces: &[AdapterRecord],
    app_ifaces: &[AdapterRecord],
    technical: bool,
) -> String {
    match (luid, resolve_adapter_name(luid, doc_ifaces, app_ifaces)) {
        (Some(l), Some(name)) if technical => format!("{name} ({})", format_luid(Some(l))),
        (_, Some(name)) => name,
        (Some(l), None) => format_luid(Some(l)),
        (None, None) => "—".to_owned(),
    }
}

fn dns_outcome_ru(o: DnsOutcomeKind) -> &'static str {
    match o {
        DnsOutcomeKind::Resolved => "ответ получен",
        DnsOutcomeKind::Nxdomain => "имя не найдено (NXDOMAIN)",
        DnsOutcomeKind::Timeout => "таймаут",
        DnsOutcomeKind::Servfail => "ошибка сервера (SERVFAIL)",
        DnsOutcomeKind::Refused => "запрос отклонён (REFUSED)",
        DnsOutcomeKind::NoServer => "DNS-сервер не задан",
        DnsOutcomeKind::Cancelled => "отменено",
        DnsOutcomeKind::Failed => "ошибка запроса",
    }
}

fn tcp_outcome_ru(o: TcpResultKind) -> &'static str {
    match o {
        TcpResultKind::Ok => "доступен",
        TcpResultKind::Refused => "соединение отклонено",
        TcpResultKind::Timeout => "таймаут",
        TcpResultKind::Unreachable => "узел/сеть недоступны",
        TcpResultKind::Denied => "заблокировано политикой/экраном",
    }
}

fn tls_error_ru(e: TlsErrorKind) -> &'static str {
    match e {
        TlsErrorKind::None => "нет",
        TlsErrorKind::Date => "срок действия сертификата неверен",
        TlsErrorKind::Ca => "недоверенный центр сертификации",
        TlsErrorKind::Name => "имя сертификата не совпадает",
        TlsErrorKind::Revoked => "сертификат отозван",
        TlsErrorKind::Other => "ошибка TLS",
    }
}

fn neighbor_state_ru(s: NeighborState) -> &'static str {
    match s {
        NeighborState::Reachable => "доступен",
        NeighborState::Stale => "устаревшая запись (Stale)",
        NeighborState::Delay => "проверка (Delay)",
        NeighborState::Probe => "опрос (Probe)",
        NeighborState::Permanent => "статическая запись",
        NeighborState::Incomplete => "не разрешён (Incomplete)",
        NeighborState::Unreachable => "недоступен",
        NeighborState::Unknown => "неизвестно",
    }
}

/// Человекочитаемое описание основания гипотезы для системного администратора:
/// подставляет имя адаптера, IP DNS-сервера, измеренный vs ожидаемый MTU и результат проверки.
pub fn format_evidence_human(
    r: &CheckResult,
    doc_ifaces: &[AdapterRecord],
    app_ifaces: &[AdapterRecord],
) -> String {
    let iface_luid = r.path.iface.or(r.scope.iface);
    let iface_name = resolve_adapter_name(iface_luid, doc_ifaces, app_ifaces);
    match &r.observation {
        Observation::PathMtu {
            iface_mtu,
            max_ok,
            full_ok,
            too_big,
            ..
        } => {
            let target = r
                .path
                .remote
                .map(|ip| ip.0.to_string())
                .or_else(|| r.scope.target.as_ref().map(|t| t.0.clone()))
                .unwrap_or_else(|| "цель".to_owned());
            let adapter_part = iface_name
                .as_deref()
                .map(|n| format!(" (адаптер {n})"))
                .unwrap_or_default();
            match (full_ok, max_ok) {
                (Some(false), Some(max)) => {
                    let tb = if *too_big == Some(true) {
                        ", получен ICMP Too Big"
                    } else {
                        ""
                    };
                    format!(
                        "Path MTU до {target}{adapter_part}: проходит до {max} байт, ожидалось {iface_mtu} байт{tb}"
                    )
                }
                (Some(true), _) => {
                    format!(
                        "Path MTU до {target}{adapter_part}: полный размер {iface_mtu} байт проходит"
                    )
                }
                _ => format!(
                    "Path MTU до {target}{adapter_part}: не удалось измерить (MTU адаптера {iface_mtu} байт)"
                ),
            }
        }
        Observation::DnsDirect {
            server,
            name,
            outcome,
            addrs,
            estimated_iface,
            ..
        } => {
            let est = resolve_adapter_name(*estimated_iface, doc_ifaces, app_ifaces)
                .map(|n| format!(" ({n})"))
                .unwrap_or_default();
            if *outcome == DnsOutcomeKind::Resolved {
                format!(
                    "DNS-сервер {}{est}: ответ для {} ({} адр.)",
                    server.0,
                    name.0,
                    addrs.len()
                )
            } else {
                format!(
                    "DNS-сервер {}{est}: {} для {}",
                    server.0,
                    dns_outcome_ru(*outcome),
                    name.0
                )
            }
        }
        Observation::DnsSystem {
            name,
            outcome,
            addrs,
            ..
        } => {
            if *outcome == DnsOutcomeKind::Resolved {
                format!(
                    "Системный DNS для {}: ответ получен ({} адр.)",
                    name.0,
                    addrs.len()
                )
            } else {
                format!("Системный DNS для {}: {}", name.0, dns_outcome_ru(*outcome))
            }
        }
        Observation::AdapterState {
            luid,
            admin_up,
            oper_up,
            media_up,
            mtu,
            ..
        } => {
            let name = resolve_adapter_name(Some(*luid), doc_ifaces, app_ifaces)
                .unwrap_or_else(|| format_luid(Some(*luid)));
            let state = if !*admin_up {
                "отключён"
            } else if *oper_up && *media_up {
                "подключён"
            } else {
                "нет связи"
            };
            format!("Адаптер {name}: {state} (MTU {mtu})")
        }
        Observation::Adapters { adapters } => {
            if let Some(a) = iface_luid.and_then(|l| adapters.iter().find(|x| x.luid == l)) {
                let name = resolve_adapter_name(Some(a.luid), doc_ifaces, app_ifaces)
                    .unwrap_or_else(|| format_luid(Some(a.luid)));
                let has_apipa = a.addresses.iter().any(|e| e.is_apipa);
                if has_apipa {
                    format!("Адаптер {name}: получен APIPA-адрес (169.254.x.x), DHCP не ответил")
                } else {
                    format!(
                        "Адаптер {name}: адресов {}, шлюзов {}, DNS {}",
                        a.addresses.len(),
                        a.gateways.len(),
                        a.dns_servers.len()
                    )
                }
            } else {
                format!("Инвентаризация адаптеров: найдено {}", adapters.len())
            }
        }
        Observation::DeviceStates {
            disabled_count,
            faulty_count,
            ..
        } => format!("Диспетчер устройств: отключено {disabled_count}, неисправно {faulty_count}"),
        Observation::Route {
            found,
            next_hop,
            via_tunnel,
            ..
        } => {
            let tgt = r
                .scope
                .target
                .as_ref()
                .map(|t| format!(" до {}", t.0))
                .unwrap_or_default();
            let adapter_part = iface_name
                .as_deref()
                .map(|n| format!(", адаптер {n}"))
                .unwrap_or_default();
            if !*found {
                format!("Маршрут{tgt}: не найден")
            } else {
                let nh = next_hop
                    .map(|ip| ip.0.to_string())
                    .unwrap_or_else(|| "напрямую (on-link)".to_owned());
                let tun = if *via_tunnel {
                    ", через VPN/туннель"
                } else {
                    ""
                };
                format!("Маршрут{tgt}: шлюз {nh}{adapter_part}{tun}")
            }
        }
        Observation::Neighbor { ip, state } => {
            format!("Сосед (ARP/NDP) {}: {}", ip.0, neighbor_state_ru(*state))
        }
        Observation::Icmp {
            sent,
            received,
            loss_pct,
            avg_rtt_ms,
        } => {
            let tgt = r
                .path
                .remote
                .map(|ip| ip.0.to_string())
                .or_else(|| r.scope.target.as_ref().map(|t| t.0.clone()))
                .unwrap_or_else(|| "узел".to_owned());
            let rtt = avg_rtt_ms
                .map(|ms| format!(", сред. {ms} мс"))
                .unwrap_or_default();
            format!(
                "Ping {tgt}: получено {received} из {sent} (потери {}%{rtt})",
                loss_pct.unwrap_or(0)
            )
        }
        Observation::Tcp {
            target,
            port,
            outcome,
            rtt_ms,
            ..
        } => {
            let rtt = rtt_ms.map(|ms| format!(" ({ms} мс)")).unwrap_or_default();
            format!("TCP {}:{port}: {}{rtt}", target.0, tcp_outcome_ru(*outcome))
        }
        Observation::Http {
            url,
            status_code,
            tls_error,
            redirect,
            control_match,
            proxy_connect,
            ..
        } => {
            if *tls_error != TlsErrorKind::None {
                format!(
                    "HTTP(S) {}: ошибка TLS ({})",
                    url.0,
                    tls_error_ru(*tls_error)
                )
            } else if !matches!(proxy_connect, ProxyConnectKind::None | ProxyConnectKind::Ok) {
                format!(
                    "HTTP(S) {}: сбой подключения через прокси ({proxy_connect:?})",
                    url.0
                )
            } else if *redirect {
                format!(
                    "HTTP(S) {}: перенаправление (HTTP {})",
                    url.0,
                    status_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "3xx".to_owned())
                )
            } else if *control_match == Some(false) {
                format!(
                    "HTTP {}: ответ не совпал с ожидаемой контрольной строкой (HTTP {})",
                    url.0,
                    status_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "—".to_owned())
                )
            } else {
                format!(
                    "HTTP(S) {}: код {}",
                    url.0,
                    status_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "нет ответа".to_owned())
                )
            }
        }
        Observation::ProxyConfig {
            proxy,
            pac_url,
            auto_detect,
            ..
        } => format!(
            "Настройки прокси: {}, PAC: {}, автопоиск: {}",
            proxy.as_ref().map(|p| p.0.as_str()).unwrap_or("нет"),
            pac_url.as_ref().map(|u| u.0.as_str()).unwrap_or("нет"),
            if *auto_detect { "вкл" } else { "выкл" }
        ),
        Observation::ProxyResolution {
            applies,
            proxy_url,
            pac_error,
            ..
        } => {
            if *pac_error {
                "PAC-скрипт: ошибка получения или разбора".to_owned()
            } else if *applies {
                format!(
                    "Выбор прокси: используется {}",
                    proxy_url.as_ref().map(|u| u.0.as_str()).unwrap_or("прокси")
                )
            } else {
                "Выбор прокси: прямое подключение".to_owned()
            }
        }
        Observation::Ncsi { iface, internet } => {
            let name = resolve_adapter_name(Some(*iface), doc_ifaces, app_ifaces)
                .unwrap_or_else(|| format_luid(Some(*iface)));
            format!(
                "Индикатор Windows (NCSI) на {name}: {}",
                if *internet {
                    "Интернет доступен"
                } else {
                    "нет Интернета"
                }
            )
        }
        Observation::ClockSkew { skew_s } => {
            format!("Расхождение системного времени: {skew_s} с (ожидалось в пределах ±300 с)")
        }
        Observation::Wifi {
            iface,
            ssid,
            rssi_dbm,
            ..
        } => {
            let name = resolve_adapter_name(Some(*iface), doc_ifaces, app_ifaces)
                .unwrap_or_else(|| format_luid(Some(*iface)));
            format!(
                "Wi-Fi {name}: сеть {}, сигнал {} dBm",
                ssid.as_ref().map(|s| s.0.as_str()).unwrap_or("скрыта"),
                rssi_dbm
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "—".to_owned())
            )
        }
        Observation::Services { stopped } => {
            if stopped.is_empty() {
                "Сетевые службы Windows: все запущены".to_owned()
            } else {
                format!("Остановленные службы Windows: {}", stopped.join(", "))
            }
        }
        Observation::Events {
            ip_conflict,
            dhcp_error,
            driver_error,
            policy_block,
        } => {
            let mut flags = Vec::new();
            if *ip_conflict {
                flags.push("конфликт IP");
            }
            if *dhcp_error {
                flags.push("ошибка DHCP");
            }
            if *driver_error {
                flags.push("сбой драйвера");
            }
            if *policy_block {
                flags.push("блокировка политикой");
            }
            if flags.is_empty() {
                "Журнал событий Windows: критических записей нет".to_owned()
            } else {
                format!("Журнал событий Windows: {}", flags.join(", "))
            }
        }
        Observation::CountersDelta {
            iface,
            errors_delta,
            ..
        } => {
            let name = resolve_adapter_name(Some(*iface), doc_ifaces, app_ifaces)
                .unwrap_or_else(|| format_luid(Some(*iface)));
            format!("Счётчики ошибок {name}: прирост +{errors_delta} за интервал")
        }
        Observation::Trace { hops, reached } => {
            format!(
                "Трассировка: переходов {hops}, цель {}",
                if *reached {
                    "достигнута"
                } else {
                    "не достигнута"
                }
            )
        }
        Observation::DomainController {
            domain_joined,
            dc_found,
            dc_tcp_ok,
        } => format!(
            "Контроллер домена: в домене={}, найден={}, порты AD={}",
            if *domain_joined { "да" } else { "нет" },
            dc_found
                .map(|b| if b { "да" } else { "нет" })
                .unwrap_or("—"),
            dc_tcp_ok
                .map(|b| if b { "доступны" } else { "нет" })
                .unwrap_or("—")
        ),
        Observation::None => {
            if let Some(err) = &r.os_error {
                format!(
                    "Проверка {:?}: ошибка {} (код {})",
                    r.check, err.api, err.code
                )
            } else {
                let (_, _, lbl) = check_status_meta(r.status);
                format!("Проверка {:?} ({}): {lbl}", r.check, r.id.0)
            }
        }
    }
}

pub fn hyp_state_meta(st: HypothesisState) -> (StatusTone, &'static str) {
    match st {
        HypothesisState::Active => (StatusTone::Err, "Активна"),
        HypothesisState::Refuted => (StatusTone::Ok, "Отклонена"),
        HypothesisState::Consequence => (StatusTone::Warn, "Следствие"),
        HypothesisState::NotChecked => (StatusTone::Neutral, "Не проверена"),
    }
}

pub fn overall_status_meta(s: OverallStatus) -> (StatusTone, &'static str, &'static str) {
    match s {
        OverallStatus::Confirmed => (StatusTone::Ok, "✓", "Доступность подтверждена"),
        OverallStatus::ProblemsFound => (StatusTone::Err, "✕", "Обнаружены проблемы"),
        OverallStatus::InsufficientData => (StatusTone::Warn, "?", "Недостаточно данных"),
    }
}

pub fn reach_ru(r: ReachLevel) -> &'static str {
    match r {
        ReachLevel::None => "Не достигнут",
        ReachLevel::Host => "Узел",
        ReachLevel::Service => "Служба",
        ReachLevel::Resource => "Ресурс",
    }
}

pub fn check_status_meta(s: CheckStatus) -> (StatusTone, &'static str, &'static str) {
    match s {
        CheckStatus::Ok => (StatusTone::Ok, "✓", "OK"),
        CheckStatus::Warning => (StatusTone::Warn, "⚠", "Внимание"),
        CheckStatus::Failed => (StatusTone::Err, "✕", "Ошибка"),
        CheckStatus::NotApplicable => (StatusTone::Neutral, "—", "Н/П"),
        CheckStatus::Unavailable => (StatusTone::Warn, "?", "Недоступно"),
        CheckStatus::NotRun => (StatusTone::Neutral, "—", "Не запускалась"),
        CheckStatus::Cancelled => (StatusTone::Warn, "—", "Отменена"),
    }
}

pub fn format_luid(l: Option<ns_model::Luid>) -> String {
    l.map(|v| format!("0x{:016X}", v.0))
        .unwrap_or_else(|| "—".to_owned())
}

pub fn summarize_observation(obs: &Observation) -> String {
    match obs {
        Observation::None => "—".to_owned(),
        Observation::Adapters { adapters } => format!("Адаптеров: {}", adapters.len()),
        Observation::AdapterState {
            admin_up,
            oper_up,
            media_up,
            mtu,
            is_tunnel,
            link_speed_bps,
            errors_in,
            errors_out,
            ..
        } => format!(
            "admin={admin_up}, oper={oper_up}, media={media_up}, mtu={mtu}, tunnel={is_tunnel}, {}, err={errors_in}/{errors_out}",
            format_speed(*link_speed_bps)
        ),
        Observation::DeviceStates {
            disabled_count,
            faulty_count,
            problem_codes,
        } => {
            format!("отключено={disabled_count}, неисправно={faulty_count}, коды={problem_codes:?}")
        }
        Observation::Route {
            found,
            has_gateway,
            via_tunnel,
            next_hop,
            metric,
            ..
        } => format!(
            "found={found}, gw={has_gateway}, tunnel={via_tunnel}, next_hop={}, metric={metric:?}",
            next_hop
                .map(|ip| ip.0.to_string())
                .unwrap_or_else(|| "—".to_owned())
        ),
        Observation::Neighbor { ip, state } => format!("{} ({state:?})", ip.0),
        Observation::Icmp {
            sent,
            received,
            loss_pct,
            avg_rtt_ms,
        } => format!(
            "отправлено={sent}, получено={received}, потери={loss_pct:?}%, rtt={avg_rtt_ms:?} мс"
        ),
        Observation::ProxyConfig {
            auto_detect,
            pac_url,
            proxy,
            proxy_port,
            proxy_bypass,
            winhttp_proxy,
            proxy_required,
        } => format!(
            "auto={auto_detect}, req={proxy_required}, pac={}, proxy={}, port={proxy_port:?}, bypass={}, winhttp={}",
            pac_url.as_ref().map(|u| u.0.as_str()).unwrap_or("—"),
            proxy.as_ref().map(|h| h.0.as_str()).unwrap_or("—"),
            if proxy_bypass.is_empty() {
                "—".to_owned()
            } else {
                proxy_bypass.join(";")
            },
            winhttp_proxy.as_ref().map(|h| h.0.as_str()).unwrap_or("—")
        ),
        Observation::ProxyResolution {
            applies,
            proxy_url,
            proxy_host,
            pac_error,
            skipped_no_external,
            ..
        } => format!(
            "applies={applies}, url={}, host={}, pac_err={pac_error}, skipped={skipped_no_external}",
            proxy_url.as_ref().map(|u| u.0.as_str()).unwrap_or("—"),
            proxy_host.as_ref().map(|h| h.0.as_str()).unwrap_or("—")
        ),
        Observation::DnsSystem {
            name,
            outcome,
            rcode,
            addrs,
            iface_index,
            ..
        } => {
            let ips: Vec<String> = addrs.iter().map(|a| a.0.to_string()).collect();
            format!(
                "{} -> {outcome:?} (rcode={rcode:?}, if={iface_index}): [{}]",
                name.0,
                ips.join(", ")
            )
        }
        Observation::DnsDirect {
            name,
            server,
            outcome,
            rcode,
            addrs,
            route_confirmed,
            ..
        } => {
            let ips: Vec<String> = addrs.iter().map(|a| a.0.to_string()).collect();
            format!(
                "{} @ {} -> {outcome:?} (rcode={rcode:?}, route_confirmed={route_confirmed}): [{}]",
                name.0,
                server.0,
                ips.join(", ")
            )
        }
        Observation::Tcp {
            target,
            port,
            outcome,
            rtt_ms,
            ..
        } => format!("{}:{port} -> {outcome:?} (rtt={rtt_ms:?} мс)", target.0),
        Observation::Http {
            url,
            status_code,
            via_proxy,
            redirect,
            tls_error,
            proxy_connect,
            ..
        } => format!(
            "{} -> status={status_code:?}, proxy={via_proxy}, redirect={redirect}, tls={tls_error:?}, pconn={proxy_connect:?}",
            url.0
        ),
        Observation::Ncsi { internet, .. } => format!("NCSI internet={internet}"),
        Observation::ClockSkew { skew_s } => format!("расхождение времени={skew_s} с"),
        Observation::Wifi {
            ssid,
            rssi_dbm,
            channel,
            location_denied,
            ..
        } => format!(
            "ssid={}, rssi={rssi_dbm:?} dBm, ch={channel:?}, loc_denied={location_denied}",
            ssid.as_ref().map(|s| s.0.as_str()).unwrap_or("—")
        ),
        Observation::Services { stopped } => {
            if stopped.is_empty() {
                "Все службы запущены".to_owned()
            } else {
                format!("Остановлены: {}", stopped.join(", "))
            }
        }
        Observation::Events {
            ip_conflict,
            dhcp_error,
            driver_error,
            policy_block,
        } => format!(
            "ip_conflict={ip_conflict}, dhcp={dhcp_error}, driver={driver_error}, policy={policy_block}"
        ),
        Observation::CountersDelta {
            errors_delta,
            errors_growing,
            ..
        } => format!("delta={errors_delta}, growing={errors_growing}"),
        Observation::PathMtu {
            iface_mtu,
            max_ok,
            too_big,
            ..
        } => format!("iface_mtu={iface_mtu}, max_ok={max_ok:?}, too_big={too_big:?}"),
        Observation::Trace { hops, reached } => format!("hops={hops}, reached={reached}"),
        Observation::DomainController {
            domain_joined,
            dc_found,
            dc_tcp_ok,
        } => format!("joined={domain_joined}, dc_found={dc_found:?}, tcp={dc_tcp_ok:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ns_model::{
        CheckId, DiagnosisReport, HostName, IfIndex, MsgKey, PathInfo, ResultId, Scope,
        SensitiveIp, TargetId, Timestamp,
    };
    use ns_report::OsMeta;

    fn mk_adapter(luid: u64, name: &str) -> AdapterRecord {
        AdapterRecord {
            luid: Luid(luid),
            if_index: IfIndex(1),
            friendly_name: name.to_owned(),
            description: format!("Desc {name}"),
            if_type: 6,
            kind: AdapterKind::Vpn,
            is_tunnel: true,
            is_ndis_filter: false,
            admin_up: true,
            oper_up: true,
            media_up: true,
            dhcp_on: false,
            dhcp_server: None,
            lease_valid: None,
            ipv4_metric: Some(0),
            ipv6_metric: Some(5),
            mac: None,
            mtu: 65535,
            link_speed_bps: None,
            errors_in: 0,
            errors_out: 0,
            addresses: vec![],
            gateways: vec![],
            dns_servers: vec![],
            dns_suffix: None,
        }
    }

    fn mk_doc(
        status: OverallStatus,
        reach: ReachLevel,
        results: Vec<CheckResult>,
        hypotheses: Vec<Hypothesis>,
        interfaces: Vec<AdapterRecord>,
    ) -> ReportDocument {
        ReportDocument::from_diagnosis(
            "0.1.0",
            OsMeta {
                name: "Windows".into(),
                version: "10.0".into(),
                arch: "x86_64".into(),
            },
            Scenario::Internet,
            RunMode::Extended,
            None,
            interfaces,
            results,
            DiagnosisReport {
                status,
                reach,
                adapter_reach: None,
                hypotheses,
                not_checked: vec![],
                limitations: vec![],
                policy_violations: 0,
            },
        )
    }

    #[test]
    fn backup_dns_failure_h10_with_working_primary_dns_is_warning_not_critical() {
        let h10 = Hypothesis {
            id: RuleId::H10,
            layer: Layer::Dns,
            state: HypothesisState::Active,
            confidence: Some(Confidence::High),
            iface: Some(Luid(1)),
            family: Some(ns_model::Family::V4),
            target: None,
            affects_task: true,
            blocked_by: vec![],
            sub_hypotheses: vec![],
            evidence: vec![ResultId("c09_1".into())],
            contradictions: vec![],
            missing: vec![],
            title: MsgKey::H10Title,
            advice: MsgKey::H10Advice,
        };
        let working_dns = CheckResult {
            id: ResultId("c08_0".into()),
            check: CheckId::C08,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 15,
            timeout_ms: 3000,
            status: CheckStatus::Ok,
            observation: Observation::DnsSystem {
                name: HostName("ya.ru".into()),
                is_target: false,
                iface_index: 0,
                outcome: DnsOutcomeKind::Resolved,
                rcode: Some(0),
                addrs: vec![SensitiveIp("77.88.8.8".parse().unwrap())],
                public_name_private_ip: false,
            },
            os_error: None,
            depends_on: vec![],
        };
        let doc_with_working_dns = mk_doc(
            OverallStatus::ProblemsFound,
            ReachLevel::Service,
            vec![working_dns],
            vec![h10.clone()],
            vec![],
        );
        assert_eq!(
            hypothesis_severity(&h10, &doc_with_working_dns),
            HypothesisSeverity::Warning
        );

        let doc_all_dns_broken = mk_doc(
            OverallStatus::ProblemsFound,
            ReachLevel::None,
            vec![],
            vec![h10.clone()],
            vec![],
        );
        assert_eq!(
            hypothesis_severity(&h10, &doc_all_dns_broken),
            HypothesisSeverity::Critical
        );
    }

    #[test]
    fn evidence_formatter_resolves_adapter_name_mtu_and_dns_server() {
        let ifaces = vec![mk_adapter(0x0035_0080_0000_0000, "happ-xray")];
        let mtu_res = CheckResult {
            id: ResultId("c18".into()),
            check: CheckId::C18,
            scope: Scope {
                iface: Some(Luid(0x0035_0080_0000_0000)),
                target: Some(TargetId("1.1.1.1".into())),
                ..Default::default()
            },
            path: PathInfo {
                iface: Some(Luid(0x0035_0080_0000_0000)),
                remote: Some(SensitiveIp("1.1.1.1".parse().unwrap())),
                ..Default::default()
            },
            started: Timestamp(0),
            duration_ms: 120,
            timeout_ms: 15000,
            status: CheckStatus::Warning,
            observation: Observation::PathMtu {
                iface_mtu: 65535,
                small_ok: Some(true),
                full_ok: Some(false),
                max_ok: Some(1400),
                too_big: Some(true),
                large_fails: Some(true),
            },
            os_error: None,
            depends_on: vec![],
        };
        let text = format_evidence_human(&mtu_res, &ifaces, &[]);
        assert!(text.contains("happ-xray"), "expected adapter name: {text}");
        assert!(text.contains("1400"), "expected measured MTU: {text}");
        assert!(text.contains("65535"), "expected interface MTU: {text}");

        let dns_res = CheckResult {
            id: ResultId("c09_1".into()),
            check: CheckId::C09,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 1000,
            timeout_ms: 3000,
            status: CheckStatus::Failed,
            observation: Observation::DnsDirect {
                name: HostName("ya.ru".into()),
                server: SensitiveIp("172.19.0.2".parse().unwrap()),
                server_is_local: true,
                server_is_tunnel: true,
                estimated_iface: Some(Luid(0x0035_0080_0000_0000)),
                route_confirmed: false,
                outcome: DnsOutcomeKind::Timeout,
                rcode: None,
                addrs: vec![],
            },
            os_error: None,
            depends_on: vec![],
        };
        let dns_text = format_evidence_human(&dns_res, &ifaces, &[]);
        assert!(
            dns_text.contains("172.19.0.2"),
            "expected DNS IP: {dns_text}"
        );
        assert!(
            dns_text.contains("happ-xray"),
            "expected adapter name: {dns_text}"
        );
        assert!(
            dns_text.contains("таймаут"),
            "expected Russian outcome: {dns_text}"
        );
    }

    #[test]
    fn check_summary_counts_buckets_all_statuses() {
        let mk = |status| CheckResult {
            id: ResultId("x".into()),
            check: CheckId::C01,
            scope: Scope::default(),
            path: PathInfo::default(),
            started: Timestamp(0),
            duration_ms: 0,
            timeout_ms: 0,
            status,
            observation: Observation::None,
            os_error: None,
            depends_on: vec![],
        };
        let counts = check_summary_counts(&[
            mk(CheckStatus::Ok),
            mk(CheckStatus::Ok),
            mk(CheckStatus::Warning),
            mk(CheckStatus::Unavailable),
            mk(CheckStatus::Failed),
            mk(CheckStatus::NotApplicable),
            mk(CheckStatus::NotRun),
            mk(CheckStatus::Cancelled),
        ]);
        assert_eq!(
            counts,
            CheckSummaryCounts {
                ok: 2,
                warn: 2,
                failed: 1,
                skipped: 3,
            }
        );
    }
}
