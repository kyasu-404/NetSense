#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod components;
mod settings;
mod state;
mod theme;
mod views;

use std::sync::Arc;
use std::time::Duration;

use eframe::egui;
use eframe::egui_wgpu;
use eframe::wgpu;

use crate::components::{app_header, render_app_icon};
use crate::settings::SettingsStore;
use crate::state::{NetSenseApp, Tab};
use crate::theme::{configure_style, palette_for};

fn select_adapter(
    adapters: &[wgpu::Adapter],
    prefer_software: bool,
) -> Result<wgpu::Adapter, String> {
    let mut list: Vec<&wgpu::Adapter> = adapters.iter().collect();
    list.sort_by_key(|a| {
        let info = a.get_info();
        let dev_rank = if prefer_software {
            match info.device_type {
                wgpu::DeviceType::Cpu => 0,
                wgpu::DeviceType::DiscreteGpu => 1,
                wgpu::DeviceType::IntegratedGpu => 2,
                wgpu::DeviceType::VirtualGpu => 3,
                wgpu::DeviceType::Other => 4,
            }
        } else {
            match info.device_type {
                wgpu::DeviceType::DiscreteGpu => 0,
                wgpu::DeviceType::IntegratedGpu => 1,
                wgpu::DeviceType::VirtualGpu => 2,
                wgpu::DeviceType::Other => 3,
                wgpu::DeviceType::Cpu => 4,
            }
        };
        let backend_rank = match info.backend {
            wgpu::Backend::Dx12 => 0,
            wgpu::Backend::Gl => 1,
            _ => 2,
        };
        (dev_rank, backend_rank)
    });
    list.first()
        .map(|a| (*a).clone())
        .ok_or_else(|| "Не найден ни один адаптер wgpu (DX12 | GL)".to_owned())
}

fn parse_cli_flags() -> (bool, Option<u64>) {
    let mut force_software = false;
    let mut auto_close_ms = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--force-software" => force_software = true,
            "--auto-close-ms" => {
                if let Some(val) = args.next()
                    && let Ok(ms) = val.parse::<u64>()
                {
                    auto_close_ms = Some(ms);
                }
            }
            _ => {}
        }
    }
    (force_software, auto_close_ms)
}

impl NetSenseApp {
    pub fn render_ui(&mut self, ui: &mut egui::Ui, frame: Option<&eframe::Frame>) {
        let pal = palette_for(ui.ctx());

        let tabs = [
            (Tab::Diagnostics, "Диагностика"),
            (Tab::Adapters, "Адаптеры"),
            (Tab::Tools, "Инструменты"),
            (Tab::Settings, "Настройки"),
        ];
        let nav_items: [(&str, bool); 4] = [
            (tabs[0].1, self.tab == tabs[0].0),
            (tabs[1].1, self.tab == tabs[1].0),
            (tabs[2].1, self.tab == tabs[2].0),
            (tabs[3].1, self.tab == tabs[3].0),
        ];
        if let Some(idx) = app_header(ui, &pal, "NetSense", env!("CARGO_PKG_VERSION"), &nav_items) {
            self.tab = tabs[idx].0;
        }

        match self.tab {
            Tab::Diagnostics => views::diag::show(self, ui, &pal, frame),
            Tab::Adapters => views::adapters::show(self, ui, &pal),
            Tab::Tools => views::tools::show(self, ui, &pal),
            Tab::Settings => views::settings_view::show(self, ui, &pal),
        }
    }
}

impl eframe::App for NetSenseApp {
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        self.poll(ui.ctx());

        if ui.input(|i| i.viewport().close_requested()) {
            self.cancel_all();
        }
        if let Some(limit) = self.auto_close_ms
            && self.app_started.elapsed() >= Duration::from_millis(limit)
        {
            self.cancel_all();
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }

        self.render_ui(ui, Some(frame));
    }
}

fn main() {
    let (prefer_software, auto_close_ms) = parse_cli_flags();
    let store = SettingsStore::load_default();
    let initial_theme = store.settings.theme;
    let initial_zoom = store.settings.ui_zoom_factor();

    let mut setup = egui_wgpu::WgpuSetupCreateNew::without_display_handle();
    setup.instance_descriptor.backends = wgpu::Backends::DX12 | wgpu::Backends::GL;
    setup.native_adapter_selector = Some(Arc::new(move |adapters, _surface| {
        select_adapter(adapters, prefer_software)
    }));

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1040.0, 700.0])
            .with_min_inner_size([720.0, 520.0])
            .with_icon(Arc::new(render_app_icon())),
        wgpu_options: egui_wgpu::WgpuConfiguration {
            wgpu_setup: egui_wgpu::WgpuSetup::CreateNew(setup),
            ..Default::default()
        },
        ..Default::default()
    };

    let res = eframe::run_native(
        "NetSense",
        native_options,
        Box::new(move |cc| {
            configure_style(&cc.egui_ctx, initial_theme);
            cc.egui_ctx.set_zoom_factor(initial_zoom);
            let adapter_label = cc
                .wgpu_render_state
                .as_ref()
                .map(|rs| {
                    let info = rs.adapter.get_info();
                    format!("{} ({:?}, {:?})", info.name, info.backend, info.device_type)
                })
                .unwrap_or_else(|| "неизвестен".to_owned());
            Ok(Box::new(NetSenseApp::new(
                store,
                auto_close_ms,
                adapter_label,
            )))
        }),
    );

    if let Err(e) = res {
        ns_platform_windows::show_gui_fallback_messagebox(&e.to_string());
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ns_analysis::analyze;
    use ns_platform::{CancellationToken, ReplayPlatform};
    use ns_report::{OsMeta, ReportDocument};
    use ns_runner::{RunnerOptions, run_diagnostics};

    fn collect_text(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(text) => out.push(text.galley.text().to_owned()),
            egui::Shape::Vec(shapes) => {
                for s in shapes {
                    collect_text(s, out);
                }
            }
            _ => {}
        }
    }

    fn load_fixture_report(id: &str) -> ReportDocument {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let raw =
            std::fs::read_to_string(root.join("fixtures").join(id).join("record.json")).unwrap();
        let replay = Arc::new(ReplayPlatform::from_json(&raw).unwrap());
        let cfg = replay.config().clone();
        let run = run_diagnostics(
            replay,
            &cfg,
            CancellationToken::new(),
            RunnerOptions::default(),
            |_| {},
        );
        let diag = analyze(
            &run.results,
            &cfg,
            run.reach,
            run.adapter_reach,
            run.cancelled,
            run.limitations,
            run.policy_violations,
        );
        ReportDocument::from_diagnosis(
            "0.1.0",
            OsMeta {
                name: "replay".into(),
                version: id.into(),
                arch: "x86_64".into(),
            },
            cfg.scenario,
            cfg.mode,
            cfg.target.clone(),
            vec![],
            run.results,
            diag,
        )
    }

    #[test]
    fn settings_recovers_from_corrupt_json_and_persists_valid_json() {
        let dir = std::env::temp_dir().join(format!("netsense_gui_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("netsense.json");
        std::fs::write(&path, "{ invalid json !!!").unwrap();

        let mut store = SettingsStore::load_from_path(path.clone());
        assert!(store.notice.is_some());
        assert_eq!(store.settings.theme, theme::ThemeMode::System);

        store.settings.theme = theme::ThemeMode::Dark;
        store.settings.no_external = true;
        assert!(store.save());

        let reloaded = SettingsStore::load_from_path(path);
        assert_eq!(reloaded.settings.theme, theme::ThemeMode::Dark);
        assert!(reloaded.settings.no_external);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn themes_light_dark_and_system_apply_distinct_palettes() {
        let ctx = egui::Context::default();
        configure_style(&ctx, theme::ThemeMode::Light);
        let light = palette_for(&ctx);

        configure_style(&ctx, theme::ThemeMode::Dark);
        let dark = palette_for(&ctx);

        assert_ne!(light.bg, dark.bg);
        assert_ne!(light.surface, dark.surface);
        assert_ne!(light.ink, dark.ink);

        theme::apply_theme_mode(&ctx, theme::ThemeMode::System);
        // Не должно паниковать при переключении в System.
        let _ = palette_for(&ctx);
    }

    #[test]
    fn gui_renders_header_tabs_and_replayed_t09_and_t33_hypotheses() {
        let ctx = egui::Context::default();
        let store = SettingsStore::load_from_path(
            std::env::temp_dir().join("nonexistent_netsense_test.json"),
        );

        for (fixture, mode, expected_tokens) in [
            (
                "T09",
                theme::ThemeMode::Light,
                vec![
                    "NetSense",
                    "Диагностика",
                    "Адаптеры",
                    "Инструменты",
                    "Настройки",
                    "H09",
                    "H10",
                ],
            ),
            (
                "T33",
                theme::ThemeMode::Dark,
                vec!["NetSense", "H23", "Служба"],
            ),
        ] {
            configure_style(&ctx, mode);
            let mut app = NetSenseApp::new(store.clone(), None, "test".to_owned());
            app.adapters_loaded_once = true;
            app.last_report = Some(load_fixture_report(fixture));
            app.technical = true;
            app.open_anonymization_preview();

            let mut texts = Vec::new();
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1040.0, 700.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    app.render_ui(ui, None);
                },
            );
            for clipped in &output.shapes {
                collect_text(&clipped.shape, &mut texts);
            }
            output.textures_delta.clear();
            for token in expected_tokens {
                assert!(
                    texts.iter().any(|t| t.contains(token)),
                    "{fixture} ({mode:?}): missing '{token}' in rendered texts"
                );
            }
        }
    }

    #[test]
    fn narrow_720px_window_has_no_sidebar_central_overlap() {
        let ctx = egui::Context::default();
        configure_style(&ctx, theme::ThemeMode::Dark);
        let store = SettingsStore::load_from_path(
            std::env::temp_dir().join("nonexistent_netsense_layout_test.json"),
        );
        let mut app = NetSenseApp::new(store, None, "test".to_owned());
        app.adapters_loaded_once = true;
        app.last_report = Some(load_fixture_report("T09"));
        app.technical = true;

        fn collect_positioned_text(shape: &egui::Shape, out: &mut Vec<(String, egui::Rect)>) {
            match shape {
                egui::Shape::Text(t) => {
                    let r = egui::Rect::from_min_size(t.pos, t.galley.size());
                    out.push((t.galley.text().to_owned(), r));
                }
                egui::Shape::Vec(shapes) => {
                    for s in shapes {
                        collect_positioned_text(s, out);
                    }
                }
                _ => {}
            }
        }

        // Два кадра, чтобы стабилизировались размеры панелей.
        let mut positioned = Vec::new();
        for _ in 0..2 {
            positioned.clear();
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(720.0, 520.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    app.render_ui(ui, None);
                },
            );
            for clipped in &output.shapes {
                collect_positioned_text(&clipped.shape, &mut positioned);
            }
            output.textures_delta.clear();
        }

        // Ни один элемент центральной панели («Экспорт ▾», «Технический вид», сводка)
        // не должен уезжать левее левой панели (x < 230.0) или за правую границу (x > 720.5).
        for label in ["Экспорт", "Технический вид", "Успешно:"] {
            let rect = positioned
                .iter()
                .find(|(t, _)| t.contains(label))
                .map(|(_, r)| *r)
                .unwrap_or_else(|| panic!("label '{label}' not rendered at 720x520"));
            assert!(
                rect.left() >= 230.0,
                "central panel widget '{label}' overlapped sidebar: left={}",
                rect.left()
            );
            assert!(
                rect.right() <= 720.5,
                "central panel widget '{label}' overflowed right edge: right={}",
                rect.right()
            );
        }
    }

    fn collect_positioned_unclipped_text(shape: &egui::Shape, out: &mut Vec<(String, egui::Rect)>) {
        match shape {
            egui::Shape::Text(t) => {
                let r = egui::Rect::from_min_size(t.pos, t.galley.size());
                out.push((t.galley.text().to_owned(), r));
            }
            egui::Shape::Vec(shapes) => {
                for s in shapes {
                    collect_positioned_unclipped_text(s, out);
                }
            }
            _ => {}
        }
    }

    fn run_frames_and_collect(
        ctx: &egui::Context,
        app: &mut NetSenseApp,
        w: f32,
        h: f32,
    ) -> Vec<(String, egui::Rect)> {
        let mut positioned = Vec::new();
        for _ in 0..2 {
            positioned.clear();
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(w, h),
                    )),
                    ..Default::default()
                },
                |ui| {
                    app.render_ui(ui, None);
                },
            );
            for clipped in &output.shapes {
                collect_positioned_unclipped_text(&clipped.shape, &mut positioned);
            }
            output.textures_delta.clear();
        }
        positioned
    }

    #[test]
    fn all_four_tabs_respect_window_bounds_at_720px_and_1280px() {
        use ns_model::{
            AdapterKind, CheckId, CheckResult, CheckStatus, DadState, IfIndex, Luid, MacAddr,
            Observation, PathInfo, ResultId, Scope, SensitiveIp, Timestamp,
        };
        use ns_platform::{AdapterRecord, AddressEntry, Route};

        let ctx = egui::Context::default();
        configure_style(&ctx, theme::ThemeMode::Dark);
        let store = SettingsStore::load_from_path(
            std::env::temp_dir().join("nonexistent_netsense_all_tabs_test.json"),
        );
        let mut app = NetSenseApp::new(store, None, "TestGPU".to_owned());
        app.adapters_loaded_once = true;
        app.last_report = Some(load_fixture_report("T09"));
        app.adapters = vec![AdapterRecord {
            luid: Luid(0x0035_0080_0000_0000),
            if_index: IfIndex(21),
            friendly_name: "happ-xray".into(),
            description: "Happ Tunnel".into(),
            if_type: 53,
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
            mac: Some(MacAddr("AA:BB:CC:DD:EE:FF".into())),
            mtu: 65535,
            link_speed_bps: Some(100_000_000_000),
            errors_in: 0,
            errors_out: 0,
            addresses: vec![
                AddressEntry {
                    addr: SensitiveIp("fe80::273d:1af4:4053:3517".parse().unwrap()),
                    prefix_len: 64,
                    dad_state: DadState::Preferred,
                },
                AddressEntry {
                    addr: SensitiveIp("172.19.0.1".parse().unwrap()),
                    prefix_len: 30,
                    dad_state: DadState::Preferred,
                },
            ],
            gateways: vec![],
            dns_servers: vec![SensitiveIp("172.19.0.2".parse().unwrap())],
            dns_suffix: None,
        }];
        app.selected_adapter_detail = Some(Luid(0x0035_0080_0000_0000));
        app.routes = vec![Route {
            destination: SensitiveIp("0.0.0.0".parse().unwrap()),
            prefix_len: 0,
            next_hop: None,
            iface: Luid(0x0035_0080_0000_0000),
            metric: 0,
            via_tunnel: true,
            gw_in_prefix: None,
        }];
        app.tool_last_result = Some(state::ToolResultRecord {
            kind: state::ToolKind::Ping,
            target_label: "1.1.1.1".into(),
            result: CheckResult {
                id: ResultId("tool_ping".into()),
                check: CheckId::C06,
                scope: Scope::default(),
                path: PathInfo::default(),
                started: Timestamp(0),
                duration_ms: 42,
                timeout_ms: 1000,
                status: CheckStatus::Ok,
                observation: Observation::Icmp {
                    sent: 2,
                    received: 2,
                    loss_pct: Some(0),
                    avg_rtt_ms: Some(12),
                },
                os_error: None,
                depends_on: vec![],
            },
            summary_text: "Ping 1.1.1.1 OK".into(),
            table: state::ToolTableData::Ping {
                target_ip: "1.1.1.1".parse().unwrap(),
                probes: vec![ns_checks::PingProbe {
                    seq: 1,
                    responder: Some(SensitiveIp("1.1.1.1".parse().unwrap())),
                    rtt_ms: Some(12),
                    replied: true,
                    error: None,
                }],
            },
        });

        for (w, h) in [(720.0, 520.0), (1280.0, 800.0)] {
            for tab in [Tab::Diagnostics, Tab::Adapters, Tab::Tools, Tab::Settings] {
                app.tab = tab;
                let items = run_frames_and_collect(&ctx, &mut app, w, h);
                for (text, rect) in &items {
                    assert!(
                        rect.right() <= w + 1.0,
                        "tab={tab:?} at {w}x{h}: text '{text}' overflowed right edge: right={}",
                        rect.right()
                    );
                }
                if tab == Tab::Adapters && w >= 1000.0 {
                    assert!(
                        items.iter().any(|(t, _)| t.contains("Подключён")),
                        "Adapters must show Russian status 'Подключён'"
                    );
                    assert!(
                        !items.iter().any(|(t, _)| t == "✓ UP" || t == "✕ DOWN"),
                        "Adapters must not show raw UP/DOWN status"
                    );
                    assert!(
                        items.iter().any(|(t, _)| t.contains("172.19.0.1/30")),
                        "Adapters list must prioritize IPv4"
                    );
                    assert!(
                        items.iter().any(|(t, _)| t == "Метрики v4 / v6"),
                        "Grid key 'Метрики v4 / v6' must not break mid-word on wide screen"
                    );
                }
                if tab == Tab::Tools {
                    assert!(items.iter().any(|(t, _)| t.contains("Повторить")));
                    assert!(
                        items
                            .iter()
                            .any(|(t, _)| t.contains("Копировать результат"))
                    );
                }
                if tab == Tab::Settings {
                    assert!(items.iter().any(|(t, _)| t.contains("Сохранить настройки")));
                    assert!(items.iter().any(|(t, _)| t.contains("Масштаб:")));
                    if h >= 700.0 {
                        assert!(
                            items
                                .iter()
                                .any(|(t, _)| t.contains("Расширенные параметры"))
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn completed_run_snapshot_is_immutable_after_sidebar_changes() {
        let ctx = egui::Context::default();
        configure_style(&ctx, theme::ThemeMode::Dark);
        let store = SettingsStore::load_from_path(
            std::env::temp_dir().join("nonexistent_netsense_snapshot_test.json"),
        );
        let mut app = NetSenseApp::new(store, None, "test".to_owned());
        app.adapters_loaded_once = true;
        app.last_report = Some(load_fixture_report("T09"));
        app.last_run_snapshot = Some(state::CompletedRunSnapshot {
            scenario: ns_model::Scenario::Vpn,
            mode: ns_model::RunMode::Extended,
            no_external: true,
            selected_adapter_luid: Some(ns_model::Luid(1)),
            selected_adapter_name: "CorpVPN".to_owned(),
            target: None,
            duration_ms: Some(4_200),
            completed_local_time: "26.12.2026 15:49:55".to_owned(),
        });

        // Пользователь меняет настройки слева уже после завершения проверки:
        app.scenario = ns_model::Scenario::Internet;
        app.mode = ns_model::RunMode::Quick;
        app.no_external = false;
        app.selected_adapter = None;

        let items = run_frames_and_collect(&ctx, &mut app, 1040.0, 700.0);
        let joined: String = items
            .iter()
            .map(|(t, _)| t.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined.contains("Сценарий: VPN"),
            "snapshot scenario changed: {joined}"
        );
        assert!(
            joined.contains("Режим: Расширенный"),
            "snapshot mode changed"
        );
        assert!(
            joined.contains("Адаптер: CorpVPN"),
            "snapshot adapter changed"
        );
        assert!(
            joined.contains("Внешние проверки: отключены"),
            "snapshot no_external changed"
        );
        assert!(joined.contains("26.12.2026 15:49:55"));
        assert!(joined.contains("4.2 с"));
    }

    #[test]
    fn settings_scale_sets_zoom_factor_and_group_resets_are_scoped() {
        let ctx = egui::Context::default();
        configure_style(&ctx, theme::ThemeMode::Dark);
        let store = SettingsStore::load_from_path(
            std::env::temp_dir().join("nonexistent_netsense_scale_test.json"),
        );
        let mut app = NetSenseApp::new(store, None, "test".to_owned());
        app.adapters_loaded_once = true;

        app.set_ui_scale_pct(&ctx, 125);
        app.store.settings.phase_budgets_ms.p0_ms = 3_500;
        app.store.settings.control_http_url = "http://custom.example/check".to_owned();

        // Отрисуем 1 кадр, чтобы egui применил pending zoom_factor.
        let _ = run_frames_and_collect(&ctx, &mut app, 900.0, 600.0);
        assert!((ctx.zoom_factor() - 1.25).abs() < 0.001);

        // Сброс группы оформления не должен сбрасывать тайм-ауты и цели.
        app.reset_appearance_defaults(&ctx);
        let _ = run_frames_and_collect(&ctx, &mut app, 900.0, 600.0);
        assert_eq!(app.store.settings.ui_scale_pct, 100);
        assert!((ctx.zoom_factor() - 1.0).abs() < 0.001);
        assert_eq!(app.store.settings.phase_budgets_ms.p0_ms, 3_500);
        assert_eq!(
            app.store.settings.control_http_url,
            "http://custom.example/check"
        );

        // Сброс тайм-аутов не должен сбрасывать цели.
        app.reset_budget_defaults();
        assert_eq!(
            app.store.settings.phase_budgets_ms.p0_ms,
            ns_model::PhaseBudgets::default().p0_ms
        );
        assert_eq!(
            app.store.settings.control_http_url,
            "http://custom.example/check"
        );
    }

    #[test]
    fn focus_check_opens_group_and_consumes_scroll_request_on_render() {
        let ctx = egui::Context::default();
        configure_style(&ctx, theme::ThemeMode::Dark);
        let store = SettingsStore::load_from_path(
            std::env::temp_dir().join("nonexistent_netsense_focus_test.json"),
        );
        let mut app = NetSenseApp::new(store, None, "test".to_owned());
        app.adapters_loaded_once = true;
        let doc = load_fixture_report("T09");
        let target_id = doc
            .results
            .last()
            .expect("fixture has results")
            .id
            .0
            .clone();
        app.last_report = Some(doc);
        app.technical = false;

        app.focus_check(target_id.clone());
        assert!(app.scroll_to_focused_check);
        assert_eq!(app.focused_check_id.as_deref(), Some(target_id.as_str()));

        let _ = run_frames_and_collect(&ctx, &mut app, 1040.0, 700.0);
        assert!(
            !app.scroll_to_focused_check,
            "focused check group should have expanded and consumed scroll request"
        );
    }
}
