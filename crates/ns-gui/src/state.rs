use std::net::IpAddr;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use eframe::egui;
use ns_analysis::analyze;
use ns_checks::{
    check_c06_icmp, check_c08_dns_system, check_c09_dns_direct, check_c10_tcp, check_c11_http,
    check_c18_path_mtu, trace_route_hops,
};
use ns_model::{
    AdapterKind, CheckResult, CheckStatus, HostName, Luid, RunMode, Scenario, SensitiveIp,
    TargetId, TargetSpec, UrlValue,
};
use ns_platform::{
    AdapterRecord, CancellationToken, DeviceStateRecord, NonCancellablePool, OpCtx, Platform,
    RecordingFile, RecordingPlatform, Route, SystemData, SystemQuery,
};
use ns_platform_windows::{WindowsPlatform, os_version_string};
use ns_report::{
    AnonymizationPreview, Anonymizer, OsMeta, ReportDocument, build_anonymization_preview,
    render_html, render_json, render_txt,
};
use ns_runner::{PhaseProgress, RunnerOptions, run_diagnostics};

use crate::settings::SettingsStore;
use crate::theme::apply_theme_mode;
use crate::views::summarize_observation;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Diagnostics,
    Adapters,
    Tools,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Txt,
    Json,
    Html,
    RecordJson,
}

impl ExportFormat {
    pub const ALL: [Self; 4] = [Self::Txt, Self::Json, Self::Html, Self::RecordJson];

    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Txt => "TXT",
            Self::Json => "JSON",
            Self::Html => "HTML",
            Self::RecordJson => "Запись (--record)",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Txt => "txt",
            Self::Json | Self::RecordJson => "json",
            Self::Html => "html",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterFilter {
    All,
    Active,
    Physical,
    VirtualVpn,
}

impl AdapterFilter {
    pub const ALL: [Self; 4] = [Self::All, Self::Active, Self::Physical, Self::VirtualVpn];

    pub fn label_ru(self) -> &'static str {
        match self {
            Self::All => "Все",
            Self::Active => "Активные",
            Self::Physical => "Физические",
            Self::VirtualVpn => "Виртуальные / VPN",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    Ping,
    Tcp,
    Dns,
    Http,
    Traceroute,
    Mtu,
}

impl ToolKind {
    pub const ALL: [Self; 6] = [
        Self::Ping,
        Self::Tcp,
        Self::Dns,
        Self::Http,
        Self::Traceroute,
        Self::Mtu,
    ];

    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Ping => "Ping (ICMP)",
            Self::Tcp => "TCP-порт",
            Self::Dns => "DNS-запрос",
            Self::Http => "HTTP(S) / TLS",
            Self::Traceroute => "Traceroute",
            Self::Mtu => "Path MTU",
        }
    }
}

pub enum DiagMessage {
    Progress(PhaseProgress),
    Finished {
        doc: Box<ReportDocument>,
        recording: Box<RecordingFile>,
    },
}

pub struct AdaptersMessage {
    pub adapters: Vec<AdapterRecord>,
    pub routes: Vec<Route>,
    pub disabled_count: u32,
    pub faulty_count: u32,
    pub devices_problem: Vec<DeviceStateRecord>,
    pub error: Option<String>,
}

pub struct ToolMessage {
    pub result: CheckResult,
    pub summary: String,
}

pub struct NetSenseApp {
    pub tab: Tab,
    pub store: SettingsStore,
    pub pool: Arc<NonCancellablePool>,

    // Диагностика
    pub scenario: Scenario,
    pub target_input: String,
    pub target_error: Option<String>,
    pub selected_adapter: Option<Luid>,
    pub mode: RunMode,
    pub no_external: bool,
    pub technical: bool,
    pub anonymize: bool,
    pub export_format: ExportFormat,

    pub diag_rx: Option<Receiver<DiagMessage>>,
    pub diag_cancel: Option<CancellationToken>,
    pub diag_started: Option<Instant>,
    pub diag_completed_stages: usize,
    pub diag_current_stage: String,
    pub diag_results_so_far: usize,

    pub last_report: Option<ReportDocument>,
    pub last_recording: Option<RecordingFile>,
    pub status_toast: Option<(String, bool)>,
    pub preview_modal: Option<AnonymizationPreview>,

    // Адаптеры
    pub adapters: Vec<AdapterRecord>,
    pub routes: Vec<Route>,
    pub devices_problem: Vec<DeviceStateRecord>,
    pub disabled_count: u32,
    pub faulty_count: u32,
    pub adapters_error: Option<String>,
    pub adapters_loading: bool,
    pub adapters_loaded_once: bool,
    pub adapters_rx: Option<Receiver<AdaptersMessage>>,
    pub adapter_search: String,
    pub adapter_filter: AdapterFilter,
    pub selected_adapter_detail: Option<Luid>,

    // Инструменты
    pub tool_kind: ToolKind,
    pub tool_target: String,
    pub tool_port: String,
    pub tool_ping_count: u32,
    pub tool_dns_server: String,
    pub tool_adapter: Option<Luid>,
    pub tool_rx: Option<Receiver<ToolMessage>>,
    pub tool_cancel: Option<CancellationToken>,
    pub tool_started: Option<Instant>,
    pub tool_last_result: Option<(CheckResult, String)>,
    pub tool_error: Option<String>,

    // Настройки (буферы редактирования текстовых списков)
    pub settings_ipv4_buf: String,
    pub settings_ipv6_buf: String,
    pub settings_dns_buf: String,
    pub settings_https_buf: String,

    // Служебное
    pub auto_close_ms: Option<u64>,
    pub app_started: Instant,
    pub adapter_backend_label: String,
}

impl NetSenseApp {
    pub fn new(
        store: SettingsStore,
        auto_close_ms: Option<u64>,
        adapter_backend_label: String,
    ) -> Self {
        let mode = store.settings.default_mode;
        let no_external = store.settings.no_external;
        let technical = store.settings.technical_default;
        let anonymize = store.settings.anonymize_default;
        let settings_ipv4_buf = store.settings.ipv4_targets.join(", ");
        let settings_ipv6_buf = store.settings.ipv6_targets.join(", ");
        let settings_dns_buf = store.settings.dns_names.join(", ");
        let settings_https_buf = store.settings.control_https_urls.join(", ");

        Self {
            tab: Tab::Diagnostics,
            store,
            pool: Arc::new(NonCancellablePool::new()),
            scenario: Scenario::Internet,
            target_input: String::new(),
            target_error: None,
            selected_adapter: None,
            mode,
            no_external,
            technical,
            anonymize,
            export_format: ExportFormat::Html,
            diag_rx: None,
            diag_cancel: None,
            diag_started: None,
            diag_completed_stages: 0,
            diag_current_stage: String::new(),
            diag_results_so_far: 0,
            last_report: None,
            last_recording: None,
            status_toast: None,
            preview_modal: None,
            adapters: Vec::new(),
            routes: Vec::new(),
            devices_problem: Vec::new(),
            disabled_count: 0,
            faulty_count: 0,
            adapters_error: None,
            adapters_loading: false,
            adapters_loaded_once: false,
            adapters_rx: None,
            adapter_search: String::new(),
            adapter_filter: AdapterFilter::All,
            selected_adapter_detail: None,
            tool_kind: ToolKind::Ping,
            tool_target: "1.1.1.1".to_owned(),
            tool_port: "443".to_owned(),
            tool_ping_count: 4,
            tool_dns_server: String::new(),
            tool_adapter: None,
            tool_rx: None,
            tool_cancel: None,
            tool_started: None,
            tool_last_result: None,
            tool_error: None,
            settings_ipv4_buf,
            settings_ipv6_buf,
            settings_dns_buf,
            settings_https_buf,
            auto_close_ms,
            app_started: Instant::now(),
            adapter_backend_label,
        }
    }

    pub fn is_diag_running(&self) -> bool {
        self.diag_rx.is_some()
    }

    pub fn is_tool_running(&self) -> bool {
        self.tool_rx.is_some()
    }

    pub fn cancel_all(&mut self) {
        if let Some(c) = &self.diag_cancel {
            c.cancel();
        }
        if let Some(c) = &self.tool_cancel {
            c.cancel();
        }
    }

    pub fn sync_settings_buffers(&mut self) {
        self.settings_ipv4_buf = self.store.settings.ipv4_targets.join(", ");
        self.settings_ipv6_buf = self.store.settings.ipv6_targets.join(", ");
        self.settings_dns_buf = self.store.settings.dns_names.join(", ");
        self.settings_https_buf = self.store.settings.control_https_urls.join(", ");
    }

    pub fn apply_settings_buffers(&mut self) {
        let split_csv = |raw: &str| -> Vec<String> {
            raw.split([',', '\n', ';'])
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        };
        self.store.settings.ipv4_targets = split_csv(&self.settings_ipv4_buf);
        self.store.settings.ipv6_targets = split_csv(&self.settings_ipv6_buf);
        self.store.settings.dns_names = split_csv(&self.settings_dns_buf);
        self.store.settings.control_https_urls = split_csv(&self.settings_https_buf);
    }

    pub fn save_settings(&mut self) {
        self.apply_settings_buffers();
        self.store.save();
        self.append_url_validation_warnings();
    }

    pub fn set_settings_directory(&mut self, dir: std::path::PathBuf) {
        self.apply_settings_buffers();
        self.store.set_directory(dir);
        self.append_url_validation_warnings();
    }

    fn append_url_validation_warnings(&mut self) {
        let mut warnings = Vec::new();
        if let (_, Some(rejected_http)) = self.store.validate_control_http_url() {
            warnings.push(format!(
                "Отклонён некорректный контрольный HTTP URL (требуется http:// или https://): {rejected_http}"
            ));
        }
        let (_, rejected_https) = self.store.validate_control_https_urls();
        if !rejected_https.is_empty() {
            warnings.push(format!(
                "Отклонены некорректные контрольные HTTPS URL (требуется https://): {}",
                rejected_https.join(", ")
            ));
        }
        if warnings.is_empty() {
            return;
        }
        let warn = warnings.join("\n");
        self.store.notice = Some(match self.store.notice.take() {
            Some(existing) if !existing.is_empty() => format!("{existing}\n{warn}"),
            _ => warn,
        });
    }

    pub fn set_theme(&mut self, ctx: &egui::Context, mode: crate::theme::ThemeMode) {
        self.store.settings.theme = mode;
        apply_theme_mode(ctx, mode);
    }

    pub fn start_adapters_refresh(&mut self, ctx: &egui::Context) {
        if self.adapters_loading {
            return;
        }
        self.adapters_loading = true;
        self.adapters_loaded_once = true;
        self.adapters_error = None;
        let (tx, rx) = mpsc::channel();
        self.adapters_rx = Some(rx);
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let win = WindowsPlatform::new();
            let cx = OpCtx::with_timeout(Duration::from_secs(5), CancellationToken::new());
            let msg = match win.inventory(&cx) {
                Ok(inv) => {
                    let (disabled_count, faulty_count, devices_problem) =
                        match win.system_info(SystemQuery::DeviceStates, &cx) {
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
                                (disabled_count, faulty_count, probs)
                            }
                            _ => (0, 0, Vec::new()),
                        };
                    let adapters = inv
                        .adapters
                        .into_iter()
                        .filter(|a| !a.is_ndis_filter && a.kind != AdapterKind::Loopback)
                        .collect();
                    AdaptersMessage {
                        adapters,
                        routes: inv.routes,
                        disabled_count,
                        faulty_count,
                        devices_problem,
                        error: None,
                    }
                }
                Err(e) => AdaptersMessage {
                    adapters: Vec::new(),
                    routes: Vec::new(),
                    disabled_count: 0,
                    faulty_count: 0,
                    devices_problem: Vec::new(),
                    error: Some(format!("{} (код {})", e.api, e.code)),
                },
            };
            let _ = tx.send(msg);
            ctx_clone.request_repaint();
        });
    }

    pub fn start_diagnostics(&mut self, ctx: &egui::Context) {
        if self.is_diag_running() {
            return;
        }
        self.target_error = None;
        self.status_toast = None;

        let trimmed = self.target_input.trim();
        let target = if trimmed.is_empty() {
            if self.scenario == Scenario::Resource {
                self.target_error = Some(
                    "Для сценария «Ресурс» укажите цель (HOST, HOST:PORT, URL или \\\\SERVER\\SHARE)."
                        .to_owned(),
                );
                return;
            }
            None
        } else {
            match TargetSpec::parse(trimmed) {
                Ok(spec) => Some(spec),
                Err(e) => {
                    self.target_error = Some(format!("Некорректная цель: {e}"));
                    return;
                }
            }
        };

        let cfg = self.store.to_diag_config(
            self.scenario,
            self.mode,
            target,
            self.selected_adapter,
            self.no_external,
        );
        let cancel = CancellationToken::new();
        let (tx, rx) = mpsc::channel();
        self.diag_cancel = Some(cancel.clone());
        self.diag_rx = Some(rx);
        self.diag_started = Some(Instant::now());
        self.diag_completed_stages = 0;
        self.diag_current_stage = "Подготовка и сбор адаптеров (P0)…".to_owned();
        self.diag_results_so_far = 0;
        self.preview_modal = None;

        let pool = Arc::clone(&self.pool);
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let win = WindowsPlatform::new();
            let pre_cx = OpCtx::with_timeout(Duration::from_secs(3), cancel.clone());
            let interfaces = win
                .inventory(&pre_cx)
                .map(|i| {
                    i.adapters
                        .into_iter()
                        .filter(|a| !a.is_ndis_filter && a.kind != AdapterKind::Loopback)
                        .collect()
                })
                .unwrap_or_default();

            let rec_plat = Arc::new(RecordingPlatform::new(win, cfg.clone()));
            let tx_prog = tx.clone();
            let ctx_prog = ctx_clone.clone();
            let run = run_diagnostics(
                Arc::clone(&rec_plat),
                &cfg,
                cancel,
                RunnerOptions {
                    shuffle_seed: None,
                    pool: Some(pool),
                },
                move |p| {
                    let _ = tx_prog.send(DiagMessage::Progress(p));
                    ctx_prog.request_repaint();
                },
            );
            let recording = rec_plat.export_with_cancelled(run.cancelled);
            let diagnosis = analyze(
                &run.results,
                &cfg,
                run.reach,
                run.adapter_reach,
                run.cancelled,
                run.limitations,
                run.policy_violations,
            );
            let doc = ReportDocument::from_diagnosis(
                env!("CARGO_PKG_VERSION"),
                OsMeta {
                    name: std::env::consts::OS.to_owned(),
                    version: os_version_string(),
                    arch: std::env::consts::ARCH.to_owned(),
                },
                cfg.scenario,
                cfg.mode,
                cfg.target.clone(),
                interfaces,
                run.results,
                diagnosis,
            );
            let _ = tx.send(DiagMessage::Finished {
                doc: Box::new(doc),
                recording: Box::new(recording),
            });
            ctx_clone.request_repaint();
        });
    }

    pub fn cancel_diagnostics(&mut self) {
        if let Some(c) = &self.diag_cancel {
            c.cancel();
            self.diag_current_stage = "Отмена проверок…".to_owned();
        }
    }

    pub fn start_tool(&mut self, ctx: &egui::Context) {
        if self.is_tool_running() {
            return;
        }
        self.tool_error = None;
        self.tool_last_result = None;

        let target_raw = self.tool_target.trim().to_owned();
        if target_raw.is_empty() {
            self.tool_error = Some("Укажите цель (IP-адрес, имя хоста или URL).".to_owned());
            return;
        }

        let kind = self.tool_kind;
        let port_raw = self.tool_port.trim().to_owned();
        let count = self.tool_ping_count.clamp(1, 10) as u8;
        let dns_server_raw = self.tool_dns_server.trim().to_owned();
        let selected_luid = self.tool_adapter;
        let selected_if_index = selected_luid.and_then(|l| {
            self.adapters
                .iter()
                .find(|a| a.luid == l)
                .map(|a| a.if_index.0)
        });
        let selected_mtu = selected_luid
            .and_then(|l| self.adapters.iter().find(|a| a.luid == l).map(|a| a.mtu))
            .unwrap_or(1500);

        let port: Option<u16> = if kind == ToolKind::Tcp {
            match port_raw.parse::<u16>() {
                Ok(p) if p > 0 => Some(p),
                _ => {
                    self.tool_error = Some("Порт должен быть в диапазоне 1–65535.".to_owned());
                    return;
                }
            }
        } else {
            None
        };

        let dns_server: Option<IpAddr> = if kind == ToolKind::Dns && !dns_server_raw.is_empty() {
            match dns_server_raw.parse::<IpAddr>() {
                Ok(ip) => Some(ip),
                Err(_) => {
                    self.tool_error = Some("Некорректный IP-адрес DNS-сервера.".to_owned());
                    return;
                }
            }
        } else {
            None
        };

        let cancel = CancellationToken::new();
        let (tx, rx) = mpsc::channel();
        self.tool_cancel = Some(cancel.clone());
        self.tool_rx = Some(rx);
        self.tool_started = Some(Instant::now());
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let win = WindowsPlatform::new();
            let timeout = match kind {
                ToolKind::Traceroute => Duration::from_secs(25),
                ToolKind::Mtu => Duration::from_secs(15),
                _ => Duration::from_secs(10),
            };
            let cx = OpCtx::with_timeout(timeout, cancel);

            let (result, custom_summary) = match kind {
                ToolKind::Ping => {
                    let ip = match target_raw.parse::<IpAddr>() {
                        Ok(ip) => ip,
                        Err(_) => {
                            let host = HostName(target_raw.clone());
                            let r = check_c08_dns_system(
                                "tool_dns_pre".to_owned(),
                                &host,
                                true,
                                selected_luid.zip(selected_if_index),
                                &win,
                                &cx,
                            );
                            match r.observation {
                                ns_model::Observation::DnsSystem { addrs, .. }
                                    if !addrs.is_empty() =>
                                {
                                    addrs[0].0
                                }
                                _ => {
                                    let summary = summarize_observation(&r.observation);
                                    let _ = tx.send(ToolMessage { result: r, summary });
                                    ctx_clone.request_repaint();
                                    return;
                                }
                            }
                        }
                    };
                    (
                        check_c06_icmp(
                            "tool_ping".to_owned(),
                            SensitiveIp(ip),
                            selected_luid,
                            None,
                            count,
                            &win,
                            &cx,
                        ),
                        None,
                    )
                }
                ToolKind::Tcp => {
                    let p = port.unwrap_or(443);
                    let ip = match target_raw.parse::<IpAddr>() {
                        Ok(ip) => ip,
                        Err(_) => {
                            let host = HostName(target_raw.clone());
                            let r = check_c08_dns_system(
                                "tool_dns_pre".to_owned(),
                                &host,
                                true,
                                selected_luid.zip(selected_if_index),
                                &win,
                                &cx,
                            );
                            match r.observation {
                                ns_model::Observation::DnsSystem { addrs, .. }
                                    if !addrs.is_empty() =>
                                {
                                    addrs[0].0
                                }
                                _ => {
                                    let summary = summarize_observation(&r.observation);
                                    let _ = tx.send(ToolMessage { result: r, summary });
                                    ctx_clone.request_repaint();
                                    return;
                                }
                            }
                        }
                    };
                    (
                        check_c10_tcp(
                            "tool_tcp".to_owned(),
                            SensitiveIp(ip),
                            p,
                            selected_luid,
                            false,
                            true,
                            p == 445,
                            TargetId(format!("{target_raw}:{p}")),
                            &win,
                            &cx,
                        ),
                        None,
                    )
                }
                ToolKind::Dns => {
                    let host = HostName(target_raw);
                    let r = if let Some(srv) = dns_server {
                        check_c09_dns_direct(
                            "tool_dns_direct".to_owned(),
                            &host,
                            SensitiveIp(srv),
                            false,
                            &win,
                            &cx,
                        )
                    } else {
                        check_c08_dns_system(
                            "tool_dns_system".to_owned(),
                            &host,
                            true,
                            selected_luid.zip(selected_if_index),
                            &win,
                            &cx,
                        )
                    };
                    (r, None)
                }
                ToolKind::Http => {
                    let url_str = if target_raw.starts_with("http://")
                        || target_raw.starts_with("https://")
                    {
                        target_raw
                    } else {
                        format!("https://{target_raw}/")
                    };
                    let r = match TargetSpec::parse(&url_str) {
                        Ok(_) => check_c11_http(
                            "tool_http".to_owned(),
                            &UrlValue(url_str),
                            None,
                            false,
                            false,
                            true,
                            None,
                            &win,
                            &cx,
                        ),
                        Err(e) => CheckResult {
                            id: ns_model::ResultId("tool_http".to_owned()),
                            check: ns_model::CheckId::C11,
                            scope: ns_model::Scope::default(),
                            path: ns_model::PathInfo::default(),
                            started: ns_model::Timestamp(0),
                            duration_ms: 0,
                            timeout_ms: 0,
                            status: CheckStatus::Failed,
                            observation: ns_model::Observation::None,
                            os_error: Some(ns_model::OsError::invalid_param(e.to_string())),
                            depends_on: vec![],
                        },
                    };
                    (r, None)
                }
                ToolKind::Mtu => {
                    let ip = match target_raw.parse::<IpAddr>() {
                        Ok(ip) => ip,
                        Err(_) => {
                            let host = HostName(target_raw.clone());
                            let r = check_c08_dns_system(
                                "tool_dns_pre".to_owned(),
                                &host,
                                true,
                                selected_luid.zip(selected_if_index),
                                &win,
                                &cx,
                            );
                            match r.observation {
                                ns_model::Observation::DnsSystem { addrs, .. }
                                    if !addrs.is_empty() =>
                                {
                                    addrs[0].0
                                }
                                _ => {
                                    let summary = summarize_observation(&r.observation);
                                    let _ = tx.send(ToolMessage { result: r, summary });
                                    ctx_clone.request_repaint();
                                    return;
                                }
                            }
                        }
                    };
                    let r = check_c18_path_mtu(
                        "tool_mtu".to_owned(),
                        SensitiveIp(ip),
                        selected_luid,
                        selected_mtu,
                        &win,
                        &cx,
                    );
                    let text = match &r.observation {
                        ns_model::Observation::PathMtu {
                            iface_mtu,
                            small_ok,
                            full_ok,
                            max_ok,
                            too_big,
                            ..
                        } => format!(
                            "Цель: {ip} | MTU интерфейса: {iface_mtu}\nsmall_ok={small_ok:?}, full_ok={full_ok:?}, max_ok={max_ok:?}, too_big={too_big:?}"
                        ),
                        _ => summarize_observation(&r.observation),
                    };
                    (r, Some(text))
                }
                ToolKind::Traceroute => {
                    let ip = match target_raw.parse::<IpAddr>() {
                        Ok(ip) => ip,
                        Err(_) => {
                            let host = HostName(target_raw.clone());
                            let r = check_c08_dns_system(
                                "tool_dns_pre".to_owned(),
                                &host,
                                true,
                                selected_luid.zip(selected_if_index),
                                &win,
                                &cx,
                            );
                            match r.observation {
                                ns_model::Observation::DnsSystem { addrs, .. }
                                    if !addrs.is_empty() =>
                                {
                                    addrs[0].0
                                }
                                _ => {
                                    let summary = summarize_observation(&r.observation);
                                    let _ = tx.send(ToolMessage { result: r, summary });
                                    ctx_clone.request_repaint();
                                    return;
                                }
                            }
                        }
                    };
                    let (r, hops) = trace_route_hops(
                        "tool_trace".to_owned(),
                        SensitiveIp(ip),
                        selected_luid,
                        &win,
                        &cx,
                    );
                    let mut lines =
                        vec![format!("Трассировка до {ip} (переходов: {}):", hops.len())];
                    for h in hops {
                        let who = h
                            .responder
                            .map(|ip| ip.0.to_string())
                            .unwrap_or_else(|| "*".to_owned());
                        let rtt = h
                            .rtt_ms
                            .map(|ms| format!("{ms} мс"))
                            .unwrap_or_else(|| "—".to_owned());
                        let mark = if h.reached { "  [цель]" } else { "" };
                        lines.push(format!("{:>2}. {:<39}  {rtt}{mark}", h.ttl, who));
                    }
                    (r, Some(lines.join("\n")))
                }
            };
            let summary =
                custom_summary.unwrap_or_else(|| summarize_observation(&result.observation));
            let _ = tx.send(ToolMessage { result, summary });
            ctx_clone.request_repaint();
        });
    }

    pub fn cancel_tool(&mut self) {
        if let Some(c) = &self.tool_cancel {
            c.cancel();
        }
    }

    pub fn poll(&mut self, ctx: &egui::Context) {
        let mut any_running = false;

        if let Some(rx) = &self.diag_rx {
            any_running = true;
            let mut finished = None;
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    DiagMessage::Progress(p) => {
                        if p.completed {
                            self.diag_completed_stages = (self.diag_completed_stages + 1).min(5);
                        }
                        self.diag_results_so_far = p.results_so_far;
                        self.diag_current_stage = match p.phase {
                            "P0" => "Этап P0 завершён — адаптеры и устройства".to_owned(),
                            "P1" => "Этап P1 завершён — маршрут, шлюз, прокси".to_owned(),
                            "P2" => "Этап P2 завершён — DNS и внешняя связность".to_owned(),
                            "P3" => "Этап P3 завершён — HTTP(S), TLS, NCSI".to_owned(),
                            "P4" => "Этап P4 завершён — уточняющие проверки".to_owned(),
                            other => format!("Этап {other}"),
                        };
                    }
                    DiagMessage::Finished { doc, recording } => {
                        finished = Some((*doc, *recording));
                    }
                }
            }
            if let Some((doc, recording)) = finished {
                self.last_report = Some(doc);
                self.last_recording = Some(recording);
                self.diag_rx = None;
                self.diag_cancel = None;
                self.diag_started = None;
                self.diag_completed_stages = 5;
                self.diag_current_stage = "Готово".to_owned();
                self.status_toast = Some(("Диагностика завершена.".to_owned(), false));
                any_running = false;
            }
        }

        if let Some(rx) = &self.adapters_rx {
            any_running = true;
            if let Ok(msg) = rx.try_recv() {
                self.adapters = msg.adapters;
                self.routes = msg.routes;
                self.disabled_count = msg.disabled_count;
                self.faulty_count = msg.faulty_count;
                self.devices_problem = msg.devices_problem;
                self.adapters_error = msg.error;
                self.adapters_loading = false;
                self.adapters_rx = None;
                if self.selected_adapter_detail.is_none()
                    && let Some(first) = self.adapters.first()
                {
                    self.selected_adapter_detail = Some(first.luid);
                }
            }
        }

        if let Some(rx) = &self.tool_rx {
            any_running = true;
            if let Ok(msg) = rx.try_recv() {
                self.tool_last_result = Some((msg.result, msg.summary));
                self.tool_rx = None;
                self.tool_cancel = None;
                self.tool_started = None;
            }
        }

        if any_running || self.auto_close_ms.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    pub fn open_anonymization_preview(&mut self) {
        if let Some(doc) = &self.last_report {
            self.preview_modal = Some(build_anonymization_preview(doc));
        }
    }

    pub fn copy_report_txt(&mut self, ctx: &egui::Context, doc: &ReportDocument, anonymized: bool) {
        let mut copy = doc.clone();
        if anonymized && !copy.anonymized {
            Anonymizer::new().anonymize_report(&mut copy);
        }
        let text = render_txt(&copy, self.technical);
        ctx.copy_text(text);
        self.status_toast = Some((
            if copy.anonymized {
                "Обезличенный TXT-отчёт скопирован в буфер обмена.".to_owned()
            } else {
                "TXT-отчёт скопирован в буфер обмена.".to_owned()
            },
            false,
        ));
    }

    pub fn export_report(
        &mut self,
        frame: Option<&eframe::Frame>,
        doc: &ReportDocument,
        rec: Option<&RecordingFile>,
        anonymized: bool,
        format: ExportFormat,
    ) {
        let ext = format.extension();
        let default_name = match format {
            ExportFormat::RecordJson => "netsense-record.json",
            ExportFormat::Html => "netsense-report.html",
            ExportFormat::Json => "netsense-report.json",
            ExportFormat::Txt => "netsense-report.txt",
        };
        let mut dialog = rfd::FileDialog::new()
            .set_file_name(default_name)
            .add_filter(format.label_ru(), &[ext]);
        if let Some(f) = frame {
            dialog = dialog.set_parent(f);
        }
        let Some(path) = dialog.save_file() else {
            return;
        };

        let mut anon = Anonymizer::new();
        let content_res: Result<String, String> = match format {
            ExportFormat::RecordJson => match rec {
                Some(r) => {
                    let mut r_copy = r.clone();
                    if anonymized {
                        anon.anonymize_recording(&mut r_copy);
                    }
                    r_copy.to_json_pretty().map_err(|e| e.to_string())
                }
                None => Err("Запись диагностики недоступна.".to_owned()),
            },
            ExportFormat::Txt => {
                let mut d = doc.clone();
                if anonymized && !d.anonymized {
                    anon.anonymize_report(&mut d);
                }
                Ok(render_txt(&d, self.technical))
            }
            ExportFormat::Json => {
                let mut d = doc.clone();
                if anonymized && !d.anonymized {
                    anon.anonymize_report(&mut d);
                }
                render_json(&d).map_err(|e| e.to_string())
            }
            ExportFormat::Html => {
                let mut d = doc.clone();
                if anonymized && !d.anonymized {
                    anon.anonymize_report(&mut d);
                }
                Ok(render_html(&d, self.technical))
            }
        };

        match content_res.and_then(|s| std::fs::write(&path, s).map_err(|e| e.to_string())) {
            Ok(()) => {
                self.status_toast = Some((format!("Сохранено: {}", path.display()), false));
            }
            Err(e) => {
                self.status_toast = Some((format!("Ошибка сохранения: {e}"), true));
            }
        }
    }
}
