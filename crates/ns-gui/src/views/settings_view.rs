use eframe::egui::{self, Frame, Margin, RichText, ScrollArea, Ui};
use ns_model::{PhaseBudgets, RunMode};

use crate::components::{
    StatusTone, callout, caption, card, primary_action_button, secondary_button,
};
use crate::settings::AppSettings;
use crate::state::NetSenseApp;
use crate::theme::{Palette, ThemeMode};

pub(crate) fn is_warning_notice(notice: &str, read_only: bool) -> bool {
    let lower = notice.to_lowercase();
    read_only
        || lower.contains("не удалось")
        || lower.contains("ошибка")
        || lower.contains("отклонен")
        || lower.contains("отклонён")
        || lower.contains("повреждён")
}

pub fn show(app: &mut NetSenseApp, ui: &mut Ui, pal: &Palette) {
    egui::CentralPanel::default()
        .frame(Frame::new().fill(pal.bg).inner_margin(Margin::same(16)))
        .show(ui, |ui| {
            ScrollArea::vertical().show(ui, |ui| {
                ui.label(RichText::new("Настройки").size(20.0).strong().color(pal.ink));
                ui.label(
                    RichText::new(
                        "Настройки по умолчанию хранятся в netsense.json рядом с EXE (портативный режим). При выборе другой папки путь к ней запоминается между запусками. Сетевые параметры Windows не изменяются.",
                    )
                    .size(13.0)
                    .color(pal.muted),
                );
                ui.add_space(8.0);

                if let Some(notice) = &app.store.notice {
                    let is_warn = is_warning_notice(notice, app.store.read_only);
                    let tone = if is_warn {
                        StatusTone::Warn
                    } else {
                        StatusTone::Info
                    };
                    callout(ui, pal, tone, |ui| {
                        ui.label(RichText::new(notice).color(if is_warn {
                            pal.warn
                        } else {
                            pal.info
                        }));
                    });
                    ui.add_space(8.0);
                }

                // Оформление
                card(ui, pal, |ui| {
                    caption(ui, pal, "Тема оформления");
                    ui.add_space(4.0);
                    let current = app.store.settings.theme;
                    let mut chosen = current;
                    ui.horizontal(|ui| {
                        for mode in ThemeMode::ALL {
                            ui.selectable_value(&mut chosen, mode, mode.label_ru());
                        }
                    });
                    if chosen != current {
                        app.set_theme(ui.ctx(), chosen);
                    }
                });

                ui.add_space(10.0);

                // Поведение по умолчанию
                card(ui, pal, |ui| {
                    caption(ui, pal, "Параметры диагностики по умолчанию");
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label("Режим:");
                        ui.selectable_value(
                            &mut app.store.settings.default_mode,
                            RunMode::Quick,
                            "Быстрый (30 с)",
                        );
                        ui.selectable_value(
                            &mut app.store.settings.default_mode,
                            RunMode::Extended,
                            "Расширенный (120 с)",
                        );
                    });
                    ui.checkbox(
                        &mut app.store.settings.no_external,
                        "По умолчанию «Без внешних проверок»",
                    );
                    ui.checkbox(
                        &mut app.store.settings.anonymize_default,
                        "По умолчанию обезличивать экспортируемые отчёты",
                    );
                    ui.checkbox(
                        &mut app.store.settings.technical_default,
                        "По умолчанию открывать технический режим",
                    );
                });

                ui.add_space(10.0);

                // Тайм-ауты фаз
                card(ui, pal, |ui| {
                    caption(ui, pal, "Бюджеты времени этапов (мс)");
                    ui.add_space(4.0);
                    let b = &mut app.store.settings.phase_budgets_ms;
                    egui::Grid::new("phase_budgets_grid")
                        .num_columns(2)
                        .spacing([16.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("P0 (адаптеры, устройства):");
                            ui.add(egui::DragValue::new(&mut b.p0_ms).range(500..=15_000));
                            ui.end_row();
                            ui.label("P1 (маршрут, шлюз, прокси):");
                            ui.add(egui::DragValue::new(&mut b.p1_ms).range(500..=20_000));
                            ui.end_row();
                            ui.label("P2 (DNS и TCP):");
                            ui.add(egui::DragValue::new(&mut b.p2_ms).range(500..=30_000));
                            ui.end_row();
                            ui.label("P3 (HTTP/HTTPS/TLS, NCSI):");
                            ui.add(egui::DragValue::new(&mut b.p3_ms).range(1_000..=60_000));
                            ui.end_row();
                            ui.label("P4 (уточняющие проверки):");
                            ui.add(egui::DragValue::new(&mut b.p4_ms).range(500..=30_000));
                            ui.end_row();
                            ui.label("Общий лимит (Быстрый):");
                            ui.add(
                                egui::DragValue::new(&mut b.quick_total_ms).range(5_000..=120_000),
                            );
                            ui.end_row();
                            ui.label("Общий лимит (Расширенный):");
                            ui.add(
                                egui::DragValue::new(&mut b.extended_total_ms)
                                    .range(10_000..=300_000),
                            );
                            ui.end_row();
                        });
                });

                ui.add_space(10.0);

                // Тестовые цели
                card(ui, pal, |ui| {
                    caption(ui, pal, "Тестовые цели (через запятую)");
                    ui.add_space(4.0);
                    ui.label("IPv4-цели:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.settings_ipv4_buf)
                            .desired_width(f32::INFINITY),
                    );
                    ui.label("IPv6-цели:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.settings_ipv6_buf)
                            .desired_width(f32::INFINITY),
                    );
                    ui.label("Контрольные DNS-имена:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.settings_dns_buf)
                            .desired_width(f32::INFINITY),
                    );
                    ui.label("Контрольный HTTP URL:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.store.settings.control_http_url)
                            .desired_width(f32::INFINITY),
                    );
                    ui.label("Контрольные HTTPS URL:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.settings_https_buf)
                            .desired_width(f32::INFINITY),
                    );
                });

                ui.add_space(10.0);

                // Хранение netsense.json
                card(ui, pal, |ui| {
                    caption(ui, pal, "Файл настроек и графика");
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(app.store.path.display().to_string())
                            .monospace()
                            .color(pal.ink),
                    );
                    ui.label(
                        RichText::new(format!(
                            "Графический адаптер: {}",
                            app.adapter_backend_label
                        ))
                        .size(12.5)
                        .color(pal.muted),
                    );
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if primary_action_button(
                            ui,
                            "Сохранить настройки",
                            pal.accent,
                            [180.0, 34.0],
                        ) {
                            app.save_settings();
                        }
                        if secondary_button(ui, pal, "Выбрать папку…", [150.0, 34.0])
                            && let Some(dir) = rfd::FileDialog::new().pick_folder()
                        {
                            app.set_settings_directory(dir);
                        }
                        if secondary_button(ui, pal, "Сбросить по умолчанию", [180.0, 34.0]) {
                            app.store.settings = AppSettings {
                                phase_budgets_ms: PhaseBudgets::default(),
                                ..AppSettings::default()
                            };
                            app.sync_settings_buffers();
                            app.set_theme(ui.ctx(), app.store.settings.theme);
                        }
                    });
                });
            });
        });
}
