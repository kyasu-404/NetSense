mod net_helpers;
mod report;
mod spikes;

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use report::{CheckOutcome, RunReport, SpikeReport, SubCheck};
use spikes::{
    c03_adapters, c09_dns, crt_static, hang_cancel, iface_bind, wgpu_gui, winhttp_tls_pac,
};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Txt,
    Json,
}

#[derive(Debug, Parser)]
#[command(
    name = "ns-spikes",
    version,
    about = "Воспроизводимые пробники рисков этапа M0 для NetSense (Windows 10/11 x64)",
    after_help = "Коды выхода:\n  0 — все выполненные проверки PASS (нет FAIL и NOT_VERIFIED)\n  1 — есть хотя бы одна проверка FAIL\n  2 — нет FAIL, но есть непроверенные (NOT_VERIFIED)"
)]
struct Cli {
    #[arg(long, value_enum, default_value_t = OutputFormat::Txt, global = true)]
    format: OutputFormat,

    #[arg(long, global = true)]
    out: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Запустить все 7 пробников M0 (без интерактивных окон)
    RunAll {
        #[arg(long)]
        no_external: bool,
        #[arg(long, default_value_t = 3000)]
        timeout_ms: u64,
    },
    /// C03: перечисление сетевых адаптеров через SetupAPI + CfgMgr32
    C03Adapters,
    /// C09: системный и прямой DnsQueryEx + InterfaceIndex
    C09Dns {
        #[arg(long, default_value = "www.msftconnecttest.com")]
        host: String,
        #[arg(long, default_value = "nonexistent-netsense-m0.invalid")]
        nxdomain_host: String,
        #[arg(long)]
        server: Option<Ipv4Addr>,
        #[arg(long, default_value = "192.0.2.1")]
        dead_server: Ipv4Addr,
        #[arg(long)]
        iface_index: Option<u32>,
        #[arg(long)]
        no_external: bool,
        #[arg(long, default_value_t = 3000)]
        timeout_ms: u64,
    },
    /// Выбор интерфейса для TCP, ICMP, DNS и WinHTTP CONNECTION_INFO
    IfaceBind {
        #[arg(long, default_value = "1.1.1.1:443")]
        target: SocketAddr,
        #[arg(long)]
        icmp_target: Option<Ipv4Addr>,
        #[arg(long, default_value = "http://www.msftconnecttest.com/connecttest.txt")]
        http_url: String,
        #[arg(long)]
        no_external: bool,
        #[arg(long, default_value_t = 3000)]
        timeout_ms: u64,
    },
    /// WinHTTP: proxy config, PAC/WPAD, контрольный HTTP и ошибки TLS (badssl.com)
    WinhttpTlsPac {
        #[arg(long, default_value = "https://www.microsoft.com/")]
        url: String,
        #[arg(long)]
        pac_url: Option<String>,
        #[arg(long)]
        no_external: bool,
        #[arg(long, default_value_t = 8000)]
        timeout_ms: u64,
    },
    /// Проверка отмены зависших DNS (DnsCancelQuery) и PAC (WinHttpCloseHandle)
    HangCancel {
        #[arg(long, default_value = "192.0.2.1")]
        dead_dns: Ipv4Addr,
        #[arg(long, default_value_t = 500)]
        cancel_after_ms: u64,
        #[arg(long, default_value_t = 3000)]
        hard_wait_ms: u64,
        #[arg(long)]
        no_external: bool,
    },
    /// Проверка wgpu (DX12/GL, WARP), окна eframe и fallback MessageBoxW
    WgpuGui {
        #[arg(long, conflicts_with = "window")]
        probe_only: bool,
        #[arg(long)]
        window: bool,
        #[arg(long)]
        force_software: bool,
        #[arg(long)]
        auto_close_ms: Option<u64>,
        #[arg(long)]
        test_messagebox: bool,
    },
    /// Проверка таблицы импорта PE32+ на отсутствие динамического CRT
    CrtStatic {
        #[arg(long)]
        binary: Option<PathBuf>,
    },
}

fn emit_report(report: &RunReport, format: OutputFormat, out: Option<PathBuf>) -> i32 {
    let text = match format {
        OutputFormat::Txt => report.render_txt(),
        OutputFormat::Json => match report.render_json() {
            Ok(j) => j,
            Err(e) => {
                eprintln!("Ошибка сериализации JSON: {e}");
                return 1;
            }
        },
    };

    if let Some(path) = out {
        if let Err(e) = std::fs::write(&path, &text) {
            eprintln!("Не удалось записать {}: {e}", path.display());
            return 1;
        }
        eprintln!("Отчёт сохранён: {}", path.display());
    } else {
        print!("{text}");
    }
    report.exit_code()
}

fn main() {
    let cli = Cli::parse();

    let (reports, no_external) = match cli.command {
        Command::RunAll {
            no_external,
            timeout_ms,
        } => {
            let list = vec![
                c03_adapters::run(),
                c09_dns::run(&c09_dns::C09Options {
                    host: "www.msftconnecttest.com".to_owned(),
                    nxdomain_host: "nonexistent-netsense-m0.invalid".to_owned(),
                    server: None,
                    dead_server: Ipv4Addr::new(192, 0, 2, 1),
                    iface_index: None,
                    no_external,
                    timeout_ms,
                }),
                iface_bind::run(&iface_bind::IfaceBindOptions {
                    target: SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
                    icmp_target: None,
                    http_url: "http://www.msftconnecttest.com/connecttest.txt".to_owned(),
                    no_external,
                    timeout_ms,
                }),
                winhttp_tls_pac::run(&winhttp_tls_pac::WinHttpOptions {
                    url: "https://www.microsoft.com/".to_owned(),
                    pac_url: None,
                    no_external,
                    timeout_ms: timeout_ms.max(8000),
                }),
                hang_cancel::run(&hang_cancel::HangCancelOptions {
                    dead_dns: Ipv4Addr::new(192, 0, 2, 1),
                    cancel_after_ms: 500,
                    hard_wait_ms: timeout_ms,
                    no_external,
                }),
                wgpu_gui::run_probe(),
                crt_static::run(None),
            ];
            (list, no_external)
        }
        Command::C03Adapters => (vec![c03_adapters::run()], false),
        Command::C09Dns {
            host,
            nxdomain_host,
            server,
            dead_server,
            iface_index,
            no_external,
            timeout_ms,
        } => (
            vec![c09_dns::run(&c09_dns::C09Options {
                host,
                nxdomain_host,
                server,
                dead_server,
                iface_index,
                no_external,
                timeout_ms,
            })],
            no_external,
        ),
        Command::IfaceBind {
            target,
            icmp_target,
            http_url,
            no_external,
            timeout_ms,
        } => (
            vec![iface_bind::run(&iface_bind::IfaceBindOptions {
                target,
                icmp_target,
                http_url,
                no_external,
                timeout_ms,
            })],
            no_external,
        ),
        Command::WinhttpTlsPac {
            url,
            pac_url,
            no_external,
            timeout_ms,
        } => (
            vec![winhttp_tls_pac::run(&winhttp_tls_pac::WinHttpOptions {
                url,
                pac_url,
                no_external,
                timeout_ms,
            })],
            no_external,
        ),
        Command::HangCancel {
            dead_dns,
            cancel_after_ms,
            hard_wait_ms,
            no_external,
        } => (
            vec![hang_cancel::run(&hang_cancel::HangCancelOptions {
                dead_dns,
                cancel_after_ms,
                hard_wait_ms,
                no_external,
            })],
            no_external,
        ),
        Command::WgpuGui {
            probe_only: _,
            window,
            force_software,
            auto_close_ms,
            test_messagebox,
        } => {
            if test_messagebox {
                wgpu_gui::show_gui_fallback_messagebox("Тестовая имитация недоступности GPU");
                std::process::exit(0);
            }
            if window {
                match wgpu_gui::run_window(force_software, auto_close_ms) {
                    Ok(()) => {
                        let rep = SpikeReport::from_checks(
                            "WGPU",
                            "Окно eframe/wgpu",
                            vec![SubCheck {
                                id: "wgpu.window_launch".to_owned(),
                                title: "Создание окна eframe/wgpu и рендер кадра".to_owned(),
                                outcome: CheckOutcome::Pass,
                                duration_ms: 0,
                                summary: format!(
                                    "Окно успешно запущено и закрыто (force_software={force_software})"
                                ),
                                details: serde_json::json!({ "force_software": force_software, "auto_close_ms": auto_close_ms }),
                                not_verified_reason: None,
                            }],
                        );
                        (vec![rep], false)
                    }
                    Err(e) => {
                        let rep = SpikeReport::from_checks(
                            "WGPU",
                            "Окно eframe/wgpu",
                            vec![SubCheck::fail(
                                "wgpu.window_launch",
                                "Создание окна eframe/wgpu и рендер кадра",
                                0,
                                format!("Ошибка создания окна: {e}"),
                                serde_json::json!({ "error": e, "force_software": force_software }),
                            )],
                        );
                        (vec![rep], false)
                    }
                }
            } else {
                (vec![wgpu_gui::run_probe()], false)
            }
        }
        Command::CrtStatic { binary } => (vec![crt_static::run(binary)], false),
    };

    let run_report = RunReport::from_spikes(reports, no_external);
    let code = emit_report(&run_report, cli.format, cli.out);
    std::process::exit(code);
}
