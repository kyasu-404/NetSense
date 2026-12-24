#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use ns_analysis::analyze;
use ns_model::{
    AdapterKind, DiagnosisReport, HypothesisState, MsgKey, OverallStatus, ReachLevel, ru,
};
use ns_platform::{
    AdapterRecord, CancellationToken, DeviceStateRecord, OpCtx, Platform, ReplayPlatform, Route,
    SystemData, SystemQuery,
};
use ns_platform_windows::WindowsPlatform;
use ns_runner::{RunnerOptions, run_diagnostics};
use serde::Serialize;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Txt,
    Json,
}

#[derive(Debug, Parser)]
#[command(
    name = "netsense-cli",
    version,
    about = "NetSense CLI — портативная диагностика сети (M2: adapters, replay)",
    after_help = "Коды выхода:\n  0 — доступность подтверждена\n  1 — обнаружены проблемы\n  2 — недостаточно данных\n  3 — неверные аргументы\n  4 — внутренняя ошибка"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Список сетевых адаптеров, отключённых устройств (C03) и маршрутов (C04)
    Adapters {
        #[arg(long, value_enum, default_value_t = OutputFormat::Txt)]
        format: OutputFormat,
        /// Показать также loopback и NDIS-фильтры
        #[arg(long)]
        all: bool,
    },
    /// Воспроизвести ранее сохранённую запись диагностики
    Replay {
        /// Путь к JSON-файлу записи
        file: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Txt)]
        format: OutputFormat,
        /// Сохранить отчёт в файл вместо stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Serialize)]
struct AdaptersOutput {
    adapters: Vec<AdapterRecord>,
    filtered_ndis_count: usize,
    hidden_loopback_count: usize,
    device_states_error: Option<String>,
    disabled_count: u32,
    faulty_count: u32,
    devices_problem: Vec<DeviceStateRecord>,
    default_route_v4: Option<Route>,
    routes_count: usize,
    default_routes: Vec<Route>,
}

fn format_speed(bps: Option<u64>) -> String {
    match bps {
        Some(v) if v >= 1_000_000_000 => format!("{:.1} Гбит/с", v as f64 / 1_000_000_000.0),
        Some(v) if v >= 1_000_000 => format!("{:.0} Мбит/с", v as f64 / 1_000_000.0),
        Some(v) if v >= 1_000 => format!("{:.0} кбит/с", v as f64 / 1_000.0),
        Some(v) => format!("{v} бит/с"),
        None => "—".to_owned(),
    }
}

fn kind_ru(k: AdapterKind) -> &'static str {
    match k {
        AdapterKind::Physical => "Физический",
        AdapterKind::Virtual => "Виртуальный",
        AdapterKind::Vpn => "VPN / Туннель",
        AdapterKind::Loopback => "Loopback",
        AdapterKind::Other => "Другой",
    }
}

fn render_adapters_txt(out: &AdaptersOutput) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "=== Сетевые адаптеры ({}, скрыто NDIS-фильтров: {}, loopback: {}) ===\n\n",
        out.adapters.len(),
        out.filtered_ndis_count,
        out.hidden_loopback_count
    ));

    for a in &out.adapters {
        let state = match (a.admin_up, a.oper_up, a.media_up) {
            (true, true, true) => "UP / подключён",
            (true, false, false) => "DOWN / нет связи",
            (false, _, _) => "Отключён (Admin DOWN)",
            _ => "Частично активен",
        };
        s.push_str(&format!(
            "[{}] {} (IfIndex={}, LUID=0x{:016X})\n",
            kind_ru(a.kind),
            if a.friendly_name.is_empty() {
                &a.description
            } else {
                &a.friendly_name
            },
            a.if_index.0,
            a.luid.0
        ));
        if !a.description.is_empty() && a.description != a.friendly_name {
            s.push_str(&format!("  Описание: {}\n", a.description));
        }
        s.push_str(&format!(
            "  Состояние: {state} | Тип: {} (if_type={}) | MTU: {} | Скорость: {}\n",
            if a.is_tunnel {
                "туннель"
            } else {
                "обычный"
            },
            a.if_type,
            a.mtu,
            format_speed(a.link_speed_bps)
        ));
        if let Some(mac) = &a.mac {
            s.push_str(&format!("  MAC: {}\n", mac.0));
        }
        let addrs: Vec<String> = a
            .addresses
            .iter()
            .map(|e| format!("{}/{} ({:?})", e.addr.0, e.prefix_len, e.dad_state))
            .collect();
        s.push_str(&format!(
            "  Адреса: {}\n",
            if addrs.is_empty() {
                "—".to_owned()
            } else {
                addrs.join(", ")
            }
        ));
        let gws: Vec<String> = a.gateways.iter().map(|g| g.0.to_string()).collect();
        let dns: Vec<String> = a.dns_servers.iter().map(|d| d.0.to_string()).collect();
        s.push_str(&format!(
            "  Шлюзы: {} | DNS: {}\n",
            if gws.is_empty() {
                "—".to_owned()
            } else {
                gws.join(", ")
            },
            if dns.is_empty() {
                "—".to_owned()
            } else {
                dns.join(", ")
            }
        ));
        let fmt_metric =
            |m: Option<u32>| m.map(|v| v.to_string()).unwrap_or_else(|| "—".to_owned());
        s.push_str(&format!(
            "  DHCP: {} (сервер: {}) | Метрики IPv4/IPv6: {}/{} | Ошибки in/out: {}/{}\n",
            if a.dhcp_on { "вкл" } else { "выкл" },
            a.dhcp_server
                .map(|ip| ip.0.to_string())
                .unwrap_or_else(|| "—".to_owned()),
            fmt_metric(a.ipv4_metric),
            fmt_metric(a.ipv6_metric),
            a.errors_in,
            a.errors_out
        ));
        if let Some(sfx) = &a.dns_suffix {
            s.push_str(&format!("  DNS-суффикс: {}\n", sfx.0));
        }
        s.push('\n');
    }

    s.push_str("=== Отключённые и неисправные устройства (C03, SetupAPI) ===\n");
    if let Some(err) = &out.device_states_error {
        s.push_str(&format!("  Недоступно: {err}\n\n"));
    } else if out.devices_problem.is_empty() {
        s.push_str("  Отключённых или неисправных устройств не обнаружено.\n\n");
    } else {
        for d in &out.devices_problem {
            let label = if d.disabled {
                "ОТКЛЮЧЁН"
            } else {
                "НЕИСПРАВЕН"
            };
            s.push_str(&format!(
                "  [{label}] {} (problem_code={}, id={})\n",
                if d.friendly_name.is_empty() {
                    &d.device_desc
                } else {
                    &d.friendly_name
                },
                d.problem_code,
                d.instance_id
            ));
        }
        s.push('\n');
    }

    s.push_str(&format!(
        "=== Маршруты (C04, всего записей: {}) ===\n",
        out.routes_count
    ));
    if let Some(r) = &out.default_route_v4 {
        s.push_str(&format!(
            "  Лучший маршрут к 1.1.1.1: iface_luid=0x{:016X}, next_hop={}, metric={}, via_tunnel={}\n",
            r.iface.0,
            r.next_hop
                .map(|ip| ip.0.to_string())
                .unwrap_or_else(|| "on-link".to_owned()),
            r.metric,
            r.via_tunnel
        ));
    } else {
        s.push_str("  Лучший маршрут к 1.1.1.1 не найден.\n");
    }
    for r in &out.default_routes {
        s.push_str(&format!(
            "  default {}/{} -> next_hop={}, iface_luid=0x{:016X}, metric={}, tunnel={}\n",
            r.destination.0,
            r.prefix_len,
            r.next_hop
                .map(|ip| ip.0.to_string())
                .unwrap_or_else(|| "on-link".to_owned()),
            r.iface.0,
            r.metric,
            r.via_tunnel
        ));
    }
    s
}

fn render_diagnosis_txt(rep: &DiagnosisReport) -> String {
    let mut s = String::new();
    let status_key = match rep.status {
        OverallStatus::Confirmed => MsgKey::StatusConfirmed,
        OverallStatus::ProblemsFound => MsgKey::StatusProblemsFound,
        OverallStatus::InsufficientData => MsgKey::StatusInsufficientData,
    };
    let reach_key = match rep.reach {
        ReachLevel::None => MsgKey::ReachNone,
        ReachLevel::Host => MsgKey::ReachHost,
        ReachLevel::Service => MsgKey::ReachService,
        ReachLevel::Resource => MsgKey::ReachResource,
    };
    s.push_str(&format!("Статус: {}\n", ru(status_key)));
    s.push_str(&format!("Уровень доступности: {}\n", ru(reach_key)));

    let active: Vec<_> = rep
        .hypotheses
        .iter()
        .filter(|h| h.state == HypothesisState::Active)
        .collect();
    if !active.is_empty() {
        s.push_str("\nАктивные гипотезы:\n");
        for h in active {
            s.push_str(&format!(
                "  - {:?} ({:?}, {:?}): {} — {}\n",
                h.id,
                h.confidence,
                h.layer,
                ru(h.title),
                ru(h.advice)
            ));
        }
    }
    if !rep.limitations.is_empty() {
        s.push_str("\nОграничения и оговорки:\n");
        for l in &rep.limitations {
            s.push_str(&format!("  - {}\n", ru(*l)));
        }
    }
    if !rep.not_checked.is_empty() {
        s.push_str("\nНе проверено:\n");
        for nc in &rep.not_checked {
            s.push_str(&format!("  - {}\n", ru(*nc)));
        }
    }
    s
}

fn cmd_adapters(format: OutputFormat, show_all: bool) -> i32 {
    let platform = WindowsPlatform::new();
    let cx = OpCtx::with_timeout(Duration::from_secs(5), CancellationToken::new());

    let inv = match platform.inventory(&cx) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("Ошибка чтения адаптеров ({}, code={})", e.api, e.code);
            return 4;
        }
    };

    let filtered_ndis_count = inv.adapters.iter().filter(|a| a.is_ndis_filter).count();
    let hidden_loopback_count = inv
        .adapters
        .iter()
        .filter(|a| !a.is_ndis_filter && a.kind == AdapterKind::Loopback)
        .count();

    let adapters: Vec<AdapterRecord> = inv
        .adapters
        .into_iter()
        .filter(|a| show_all || (!a.is_ndis_filter && a.kind != AdapterKind::Loopback))
        .collect();

    let (device_states_error, disabled_count, faulty_count, devices_problem) =
        match platform.system_info(SystemQuery::DeviceStates, &cx) {
            Ok(SystemData::DeviceStates {
                disabled_count,
                faulty_count,
                devices,
                ..
            }) => {
                let probs = devices
                    .into_iter()
                    .filter(|d| d.disabled || d.faulty)
                    .collect();
                (None, disabled_count, faulty_count, probs)
            }
            Ok(_) => (Some("unexpected variant".to_owned()), 0, 0, vec![]),
            Err(e) => (Some(format!("{} (code={})", e.api, e.code)), 0, 0, vec![]),
        };

    let default_route_v4 = platform
        .best_route(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), None, &cx)
        .ok();
    let routes_count = inv.routes.len();
    let default_routes: Vec<Route> = inv
        .routes
        .into_iter()
        .filter(|r| r.prefix_len == 0)
        .collect();

    let out = AdaptersOutput {
        adapters,
        filtered_ndis_count,
        hidden_loopback_count,
        device_states_error,
        disabled_count,
        faulty_count,
        devices_problem,
        default_route_v4,
        routes_count,
        default_routes,
    };

    match format {
        OutputFormat::Txt => print!("{}", render_adapters_txt(&out)),
        OutputFormat::Json => match serde_json::to_string_pretty(&out) {
            Ok(j) => println!("{j}"),
            Err(e) => {
                eprintln!("Ошибка сериализации JSON: {e}");
                return 4;
            }
        },
    }
    0
}

fn cmd_replay(file: PathBuf, format: OutputFormat, out: Option<PathBuf>) -> i32 {
    let raw = match std::fs::read_to_string(&file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Не удалось прочитать {}: {e}", file.display());
            return 4;
        }
    };
    let replay = match ReplayPlatform::from_json(&raw) {
        Ok(r) => Arc::new(r),
        Err(e) => {
            eprintln!("Ошибка загрузки записи: {e}");
            return 3;
        }
    };
    let cfg = replay.config().clone();
    let cancel = CancellationToken::new();
    if replay.cancelled_at_start() {
        cancel.cancel();
    }

    let run = run_diagnostics(replay, &cfg, cancel, RunnerOptions::default(), |_| {});
    let rep = analyze(
        &run.results,
        &cfg,
        run.reach,
        run.cancelled,
        run.limitations,
        run.policy_violations,
    );

    let text = match format {
        OutputFormat::Txt => render_diagnosis_txt(&rep),
        OutputFormat::Json => match serde_json::to_string_pretty(&rep) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("Ошибка сериализации JSON: {e}");
                return 4;
            }
        },
    };

    if let Some(path) = out {
        if let Err(e) = std::fs::write(&path, &text) {
            eprintln!("Не удалось записать {}: {e}", path.display());
            return 4;
        }
    } else {
        print!("{text}");
    }

    match rep.status {
        OverallStatus::Confirmed => 0,
        OverallStatus::ProblemsFound => 1,
        OverallStatus::InsufficientData => 2,
    }
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Adapters { format, all } => cmd_adapters(format, all),
        Command::Replay { file, format, out } => cmd_replay(file, format, out),
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_speed_human_readable() {
        assert_eq!(format_speed(Some(1_000_000_000)), "1.0 Гбит/с");
        assert_eq!(format_speed(Some(100_000_000)), "100 Мбит/с");
        assert_eq!(format_speed(None), "—");
    }
}
