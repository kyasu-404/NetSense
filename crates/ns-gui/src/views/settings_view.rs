use eframe::egui::{self, Frame, Margin, RichText, ScrollArea, Stroke, Ui};
use ns_model::RunMode;

use crate::components::{
    StatusTone, callout, caption, card, compact_button, kv_key_label, kv_layout_metrics,
    primary_action_button_auto, secondary_button_auto,
};
use crate::settings::{
    MAX_UI_SCALE_PCT, MIN_UI_SCALE_PCT, ms_to_seconds_f64, seconds_to_ms_u32,
    validate_phase_budgets,
};
use crate::state::NetSenseApp;
use crate::theme::{Palette, ThemeMode};

const SCALE_PRESETS: [u16; 5] = [85, 100, 110, 125, 150];

pub(crate) fn is_warning_notice(notice: &str, read_only: bool) -> bool {
    let lower = notice.to_lowercase();
    read_only
        || lower.contains("не удалось")
        || lower.contains("ошибка")
        || lower.contains("отклонен")
        || lower.contains("отклонён")
        || lower.contains("повреждён")
        || lower.contains("меньше суммы")
        || lower.contains("меньше требуемого")
}

fn section_header_with_reset(ui: &mut Ui, pal: &Palette, title: &str, reset_label: &str) -> bool {
    let mut reset_clicked = false;
    ui.horizontal_wrapped(|ui| {
        caption(ui, pal, title);
        ui.add_space(6.0);
        if compact_button(ui, pal, reset_label) {
            reset_clicked = true;
        }
    });
    reset_clicked
}

fn budget_seconds_drag(ui: &mut Ui, ms: &mut u32, min_ms: u32, max_ms: u32) {
    let mut secs = ms_to_seconds_f64(*ms);
    let resp = ui.add(
        egui::DragValue::new(&mut secs)
            .range(ms_to_seconds_f64(min_ms)..=ms_to_seconds_f64(max_ms))
            .speed(0.1)
            .max_decimals(3)
            .suffix(" с"),
    );
    if resp.changed() {
        *ms = seconds_to_ms_u32(secs, min_ms, max_ms);
    }
}

pub fn show(app: &mut NetSenseApp, ui: &mut Ui, pal: &Palette) {
    // Закреплённая нижняя панель сохранения (добавляется ДО CentralPanel по правилам egui).
    egui::Panel::bottom("settings_bottom_bar")
        .frame(
            Frame::new()
                .fill(pal.surface)
                .stroke(Stroke::new(1.0_f32, pal.line))
                .inner_margin(Margin::symmetric(16, 10)),
        )
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if primary_action_button_auto(ui, "Сохранить настройки", pal.accent, 34.0)
                {
                    app.save_settings();
                }
                if secondary_button_auto(ui, pal, "Выбрать папку…", 34.0)
                    && let Some(dir) = rfd::FileDialog::new().pick_folder()
                {
                    app.set_settings_directory(dir);
                }
                if secondary_button_auto(ui, pal, "Сбросить всё", 34.0) {
                    app.reset_all_settings(ui.ctx());
                }
            });
        });

    egui::CentralPanel::default()
        .frame(Frame::new().fill(pal.bg).inner_margin(Margin::same(16)))
        .show(ui, |ui| {
            ScrollArea::vertical()
                .id_salt("settings_main_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("Настройки")
                            .size(20.0)
                            .strong()
                            .color(pal.ink),
                    );
                    ui.label(
                        RichText::new(
                            "Настройки хранятся в netsense.json рядом с EXE (портативный режим). При выборе другой папки путь запоминается между запусками. Сетевые параметры Windows не изменяются.",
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

                    // 1. Оформление и масштаб интерфейса
                    card(ui, pal, |ui| {
                        if section_header_with_reset(
                            ui,
                            pal,
                            "Оформление и масштаб интерфейса",
                            "Сбросить",
                        ) {
                            app.reset_appearance_defaults(ui.ctx());
                        }
                        ui.add_space(6.0);

                        let current_theme = app.store.settings.theme;
                        let mut chosen_theme = current_theme;
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("Тема:").color(pal.muted));
                            for mode in ThemeMode::ALL {
                                ui.selectable_value(&mut chosen_theme, mode, mode.label_ru());
                            }
                        });
                        if chosen_theme != current_theme {
                            app.set_theme(ui.ctx(), chosen_theme);
                        }

                        ui.add_space(6.0);
                        let cur_scale = app.store.settings.clamped_ui_scale_pct();
                        let mut next_scale = cur_scale;
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("Масштаб:").color(pal.muted));
                            for preset in SCALE_PRESETS {
                                ui.selectable_value(&mut next_scale, preset, format!("{preset}%"));
                            }
                            ui.add(
                                egui::DragValue::new(&mut next_scale)
                                    .range(MIN_UI_SCALE_PCT..=MAX_UI_SCALE_PCT)
                                    .speed(1)
                                    .suffix("%"),
                            );
                        });
                        if next_scale != cur_scale {
                            app.set_ui_scale_pct(ui.ctx(), next_scale);
                        }
                        ui.label(
                            RichText::new(
                                "Масштаб сохраняется между запусками и применяется поверх системного DPI Windows.",
                            )
                            .size(12.0)
                            .color(pal.muted),
                        );
                    });

                    ui.add_space(10.0);

                    // 2. Параметры диагностики по умолчанию
                    card(ui, pal, |ui| {
                        if section_header_with_reset(
                            ui,
                            pal,
                            "Параметры диагностики по умолчанию",
                            "Сбросить",
                        ) {
                            app.reset_diag_defaults();
                        }
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("Режим:").color(pal.muted));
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

                    // 3. Файл настроек и графика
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
                    });

                    ui.add_space(10.0);

                    // 4. Расширенные параметры (тайм-ауты в секундах + контрольные цели)
                    card(ui, pal, |ui| {
                        egui::CollapsingHeader::new(
                            RichText::new("Расширенные параметры (тайм-ауты и контрольные цели)")
                                .size(14.0)
                                .strong()
                                .color(pal.ink),
                        )
                        .id_salt("settings_advanced_section")
                        .default_open(false)
                        .show(ui, |ui| {
                            ui.add_space(6.0);
                            if section_header_with_reset(
                                ui,
                                pal,
                                "Бюджеты времени этапов (секунды)",
                                "Сбросить тайм-ауты",
                            ) {
                                app.reset_budget_defaults();
                            }
                            ui.add_space(6.0);

                            let budget_keys = [
                                "P0 (адаптеры, устройства)",
                                "P1 (маршрут, шлюз, прокси)",
                                "P2 (DNS и TCP)",
                                "P3 (HTTP/HTTPS/TLS, NCSI)",
                                "P4 (уточняющие проверки)",
                                "Общий лимит (Быстрый)",
                                "Общий лимит (Расширенный)",
                            ];
                            let (stacked, key_w, _val_w) =
                                kv_layout_metrics(ui, &budget_keys, 110.0);
                            let b = &mut app.store.settings.phase_budgets_ms;

                            if stacked {
                                let rows: [(&str, &mut u32, u32, u32); 7] = [
                                    (budget_keys[0], &mut b.p0_ms, 500, 15_000),
                                    (budget_keys[1], &mut b.p1_ms, 500, 20_000),
                                    (budget_keys[2], &mut b.p2_ms, 500, 30_000),
                                    (budget_keys[3], &mut b.p3_ms, 1_000, 60_000),
                                    (budget_keys[4], &mut b.p4_ms, 500, 30_000),
                                    (budget_keys[5], &mut b.quick_total_ms, 5_000, 120_000),
                                    (budget_keys[6], &mut b.extended_total_ms, 10_000, 300_000),
                                ];
                                for (label, ms, min_ms, max_ms) in rows {
                                    kv_key_label(ui, pal, label, true);
                                    budget_seconds_drag(ui, ms, min_ms, max_ms);
                                    ui.add_space(4.0);
                                }
                            } else {
                                egui::Grid::new("phase_budgets_grid")
                                    .num_columns(2)
                                    .min_col_width(key_w)
                                    .spacing([16.0, 8.0])
                                    .show(ui, |ui| {
                                        let rows: [(&str, &mut u32, u32, u32); 7] = [
                                            (budget_keys[0], &mut b.p0_ms, 500, 15_000),
                                            (budget_keys[1], &mut b.p1_ms, 500, 20_000),
                                            (budget_keys[2], &mut b.p2_ms, 500, 30_000),
                                            (budget_keys[3], &mut b.p3_ms, 1_000, 60_000),
                                            (budget_keys[4], &mut b.p4_ms, 500, 30_000),
                                            (budget_keys[5], &mut b.quick_total_ms, 5_000, 120_000),
                                            (
                                                budget_keys[6],
                                                &mut b.extended_total_ms,
                                                10_000,
                                                300_000,
                                            ),
                                        ];
                                        for (label, ms, min_ms, max_ms) in rows {
                                            kv_key_label(ui, pal, label, false);
                                            budget_seconds_drag(ui, ms, min_ms, max_ms);
                                            ui.end_row();
                                        }
                                    });
                            }

                            let budget_warns =
                                validate_phase_budgets(&app.store.settings.phase_budgets_ms);
                            if !budget_warns.is_empty() {
                                ui.add_space(6.0);
                                callout(ui, pal, StatusTone::Warn, |ui| {
                                    for w in &budget_warns {
                                        ui.label(RichText::new(w).size(12.5).color(pal.warn));
                                    }
                                });
                            }

                            ui.add_space(12.0);
                            ui.separator();
                            ui.add_space(8.0);

                            if section_header_with_reset(
                                ui,
                                pal,
                                "Контрольные цели (через запятую)",
                                "Сбросить цели",
                            ) {
                                app.reset_target_defaults();
                            }
                            ui.add_space(6.0);
                            let field_w = ui.available_width();
                            ui.label("IPv4-цели:");
                            ui.add(
                                egui::TextEdit::singleline(&mut app.settings_ipv4_buf)
                                    .desired_width(field_w),
                            );
                            ui.label("IPv6-цели:");
                            ui.add(
                                egui::TextEdit::singleline(&mut app.settings_ipv6_buf)
                                    .desired_width(field_w),
                            );
                            ui.label("Контрольные DNS-имена:");
                            ui.add(
                                egui::TextEdit::singleline(&mut app.settings_dns_buf)
                                    .desired_width(field_w),
                            );
                            ui.label("Контрольный HTTP URL:");
                            ui.add(
                                egui::TextEdit::singleline(
                                    &mut app.store.settings.control_http_url,
                                )
                                .desired_width(field_w),
                            );
                            ui.label("Контрольные HTTPS URL:");
                            ui.add(
                                egui::TextEdit::singleline(&mut app.settings_https_buf)
                                    .desired_width(field_w),
                            );
                        });
                    });
                });
        });
}
