pub mod adapters;
pub mod diag;
pub mod settings_view;
pub mod tools;

use ns_model::{
    AdapterKind, CheckStatus, Confidence, DadState, HypothesisState, Layer, Observation,
    OverallStatus, ReachLevel, Scenario,
};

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
        Some(Confidence::High) => (StatusTone::Err, "Высокая"),
        Some(Confidence::Medium) => (StatusTone::Warn, "Средняя"),
        Some(Confidence::Low) => (StatusTone::Info, "Низкая"),
        None => (StatusTone::Neutral, "Не указана"),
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
