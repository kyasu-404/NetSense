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

        // Ни один элемент центральной панели («Сохранить…», «Копировать», «Предпросмотр…»)
        // не должен уезжать левее левой панели (x < 230.0).
        for label in ["Сохранить…", "Копировать", "Предпросмотр…", "Обезличить"]
        {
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
}
