use eframe::egui::{self, Align, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Ui};
use ns_model::{CheckId, CheckResult, Hypothesis, HypothesisState, MsgKey, RunMode, Scenario, ru};
use ns_platform::AdapterRecord;
use ns_report::{ANONYMIZATION_PRESERVED_NOTE, AnonymizationPreview, ReportDocument};

use crate::components::{
    StatusTone, adaptive_button_wrap, callout, caption, card, compact_button, empty_state,
    info_tooltip, primary_action_button_full, secondary_button_auto, stage_progress, status_badge,
};
use crate::state::{CompletedRunSnapshot, ExportFormat, NetSenseApp};
use crate::theme::Palette;
use crate::views::{
    adapter_label_or_luid, check_status_meta, check_summary_counts, confidence_meta,
    format_duration_ru, format_evidence_human, hyp_state_meta, hypothesis_severity, layer_ru,
    overall_status_meta, reach_ru, run_mode_ru, scenario_ru, summarize_observation,
};

fn check_group(c: CheckId) -> (&'static str, usize) {
    match c {
        CheckId::C01 | CheckId::C02 | CheckId::C03 => ("Адаптеры и устройства (C01–C03)", 0),
        CheckId::C04 | CheckId::C05 | CheckId::C06 => ("Маршрут и шлюз (C04–C06)", 1),
        CheckId::C07 => ("Прокси и PAC (C07)", 2),
        CheckId::C08 | CheckId::C09 => ("DNS (C08–C09)", 3),
        CheckId::C10 | CheckId::C11 | CheckId::C12 | CheckId::C13 => {
            ("Внешняя связность, HTTP(S)/TLS и NCSI (C10–C13)", 4)
        }
        _ => ("Расширенные проверки (C14–C20)", 5),
    }
}

fn render_evidence_link(
    ui: &mut Ui,
    pal: &Palette,
    result_id: &str,
    doc: &ReportDocument,
    app_adapters: &[AdapterRecord],
    technical: bool,
) -> Option<String> {
    let found = doc.results.iter().find(|r| r.id.0 == result_id);
    let label = match found {
        Some(r) => {
            let human = format_evidence_human(r, &doc.interfaces, app_adapters);
            if technical {
                format!("▸ {human}  [{result_id}]")
            } else {
                format!("▸ {human}")
            }
        }
        None => format!("▸ {result_id}"),
    };
    let tone_color = found
        .map(|r| check_status_meta(r.status).0.colors(pal).0)
        .unwrap_or(pal.accent);

    let resp = ui
        .add(
            egui::Button::new(RichText::new(label).size(13.0).color(pal.ink))
                .wrap_mode(egui::TextWrapMode::Wrap)
                .fill(pal.surface)
                .stroke(Stroke::new(1.0_f32, tone_color.gamma_multiply(0.55)))
                .corner_radius(5),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text("Нажмите, чтобы перейти к этой проверке ниже");
    if resp.clicked() {
        Some(result_id.to_owned())
    } else {
        None
    }
}

fn render_hypothesis_card(
    ui: &mut Ui,
    pal: &Palette,
    h: &Hypothesis,
    doc: &ReportDocument,
    app_adapters: &[AdapterRecord],
    technical: bool,
) -> Option<String> {
    let mut clicked_check: Option<String> = None;
    let sev = hypothesis_severity(h, doc);
    let (sev_tone, sev_icon, sev_label) = sev.meta();
    let (conf_tone, conf_label) = confidence_meta(h.confidence);

    Frame::new()
        .fill(pal.surface_alt)
        .stroke(Stroke::new(1.0_f32, pal.line))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                status_badge(ui, pal, sev_tone, sev_icon, sev_label);
                status_badge(ui, pal, conf_tone, "", conf_label);
                status_badge(ui, pal, StatusTone::Neutral, "", &format!("{:?}", h.id));
                ui.label(
                    RichText::new(ru(h.title))
                        .size(15.0)
                        .strong()
                        .color(pal.ink),
                );
            });
            ui.add_space(4.0);
            ui.label(RichText::new(format!("Что делать дальше: {}", ru(h.advice))).color(pal.ink));

            let adapter_text =
                adapter_label_or_luid(h.iface, &doc.interfaces, app_adapters, technical);
            let mut context_parts = vec![format!("Слой: {}", layer_ru(h.layer))];
            if adapter_text != "—" {
                context_parts.push(format!("Адаптер: {adapter_text}"));
            }
            if let Some(tgt) = &h.target {
                context_parts.push(format!("Цель: {}", tgt.0));
            }
            ui.label(
                RichText::new(context_parts.join("  ·  "))
                    .size(12.5)
                    .color(pal.muted),
            );

            if !h.sub_hypotheses.is_empty() {
                ui.add_space(4.0);
                ui.indent(("sub_hyp", h.id), |ui| {
                    for sub in &h.sub_hypotheses {
                        let (sub_sev_tone, sub_sev_icon, sub_sev_lbl) =
                            hypothesis_severity(sub, doc).meta();
                        let (st_tone, st_lbl) = confidence_meta(sub.confidence);
                        ui.horizontal_wrapped(|ui| {
                            status_badge(
                                ui,
                                pal,
                                StatusTone::Neutral,
                                "↳",
                                &format!("{:?}", sub.id),
                            );
                            status_badge(ui, pal, sub_sev_tone, sub_sev_icon, sub_sev_lbl);
                            status_badge(ui, pal, st_tone, "", st_lbl);
                            ui.label(RichText::new(ru(sub.title)).color(pal.ink));
                        });
                    }
                });
            }

            if !h.evidence.is_empty() {
                ui.add_space(6.0);
                caption(ui, pal, "Основания (нажмите, чтобы открыть проверку):");
                ui.add_space(3.0);
                let direct_limit = if technical {
                    h.evidence.len()
                } else {
                    h.evidence.len().min(3)
                };
                for ev in &h.evidence[..direct_limit] {
                    if let Some(id) =
                        render_evidence_link(ui, pal, &ev.0, doc, app_adapters, technical)
                    {
                        clicked_check = Some(id);
                    }
                    ui.add_space(2.0);
                }
                if direct_limit < h.evidence.len() {
                    egui::CollapsingHeader::new(
                        RichText::new(format!(
                            "Показать ещё основания ({})",
                            h.evidence.len() - direct_limit
                        ))
                        .size(12.5)
                        .color(pal.accent),
                    )
                    .id_salt(("hyp_more_ev", h.id, h.iface.map(|l| l.0)))
                    .default_open(false)
                    .show(ui, |ui| {
                        for ev in &h.evidence[direct_limit..] {
                            if let Some(id) =
                                render_evidence_link(ui, pal, &ev.0, doc, app_adapters, technical)
                            {
                                clicked_check = Some(id);
                            }
                            ui.add_space(2.0);
                        }
                    });
                }
            }

            if !h.contradictions.is_empty() || !h.missing.is_empty() {
                ui.add_space(4.0);
                egui::CollapsingHeader::new(
                    RichText::new("Противоречия и недостающие данные")
                        .size(12.5)
                        .color(pal.muted),
                )
                .id_salt((
                    "hyp_extra",
                    h.id,
                    h.iface.map(|l| l.0),
                    h.target.as_ref().map(|t| t.0.clone()),
                ))
                .default_open(technical)
                .show(ui, |ui| {
                    if !h.contradictions.is_empty() {
                        caption(ui, pal, "Противоречия:");
                        for c in &h.contradictions {
                            if let Some(id) =
                                render_evidence_link(ui, pal, &c.0, doc, app_adapters, technical)
                            {
                                clicked_check = Some(id);
                            }
                            ui.add_space(2.0);
                        }
                    }
                    if !h.missing.is_empty() {
                        ui.label(
                            RichText::new(format!("Недостающие данные: {}", h.missing.join(", ")))
                                .size(12.5)
                                .color(pal.muted),
                        );
                    }
                });
            }
        });

    clicked_check
}

fn render_results_grouped(
    ui: &mut Ui,
    pal: &Palette,
    doc: &ReportDocument,
    app_adapters: &[AdapterRecord],
    focused_check_id: Option<&str>,
    scroll_to_focused: &mut bool,
    technical: bool,
) {
    let mut groups: Vec<(&'static str, usize, Vec<&CheckResult>)> = Vec::new();
    for r in &doc.results {
        let (title, order) = check_group(r.check);
        if let Some(entry) = groups.iter_mut().find(|g| g.1 == order) {
            entry.2.push(r);
        } else {
            groups.push((title, order, vec![r]));
        }
    }
    groups.sort_by_key(|g| g.1);

    for (title, order, items) in groups {
        let fail_cnt = items
            .iter()
            .filter(|r| r.status == ns_model::CheckStatus::Failed)
            .count();
        let warn_cnt = items
            .iter()
            .filter(|r| {
                matches!(
                    r.status,
                    ns_model::CheckStatus::Warning | ns_model::CheckStatus::Unavailable
                )
            })
            .count();
        let contains_focused =
            focused_check_id.is_some_and(|fid| items.iter().any(|r| r.id.0 == fid));
        let header_label = if fail_cnt > 0 {
            format!("{title}  ·  {} (ошибок: {fail_cnt})", items.len())
        } else if warn_cnt > 0 {
            format!("{title}  ·  {} (внимание: {warn_cnt})", items.len())
        } else {
            format!("{title}  ·  {}", items.len())
        };

        let mut header =
            egui::CollapsingHeader::new(RichText::new(header_label).strong().color(pal.ink))
                .id_salt(("check_group", order))
                .default_open(technical || fail_cnt > 0);
        if contains_focused && *scroll_to_focused {
            header = header.open(Some(true));
        }

        header.show(ui, |ui| {
            for r in items {
                let is_focused = focused_check_id == Some(r.id.0.as_str());
                let (tone, icon, lbl) = check_status_meta(r.status);
                let fill = if is_focused {
                    pal.selection_bg
                } else {
                    pal.surface_alt
                };
                let stroke = if is_focused {
                    Stroke::new(2.0_f32, pal.accent)
                } else {
                    Stroke::new(1.0_f32, pal.line)
                };
                let frame_resp = Frame::new()
                    .fill(fill)
                    .stroke(stroke)
                    .corner_radius(4)
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let adapter_str = adapter_label_or_luid(
                            r.path.iface.or(r.scope.iface),
                            &doc.interfaces,
                            app_adapters,
                            technical,
                        );
                        ui.horizontal_wrapped(|ui| {
                            status_badge(ui, pal, tone, icon, lbl);
                            ui.label(
                                RichText::new(format!("{:?}", r.check))
                                    .monospace()
                                    .strong()
                                    .color(pal.ink),
                            );
                            if technical {
                                ui.label(RichText::new(&r.id.0).monospace().color(pal.muted));
                            }
                            let meta = if adapter_str != "—" {
                                format!("{} мс  ·  {adapter_str}", r.duration_ms)
                            } else {
                                format!("{} мс", r.duration_ms)
                            };
                            ui.label(RichText::new(meta).size(12.5).color(pal.muted));
                        });
                        let human = format_evidence_human(r, &doc.interfaces, app_adapters);
                        ui.label(RichText::new(human).size(13.0).color(pal.ink));
                        if technical {
                            let raw_obs = summarize_observation(&r.observation);
                            if raw_obs != "—" {
                                ui.label(
                                    RichText::new(raw_obs)
                                        .monospace()
                                        .size(12.0)
                                        .color(pal.muted),
                                );
                            }
                        }
                        if let Some(err) = &r.os_error {
                            ui.label(
                                RichText::new(format!(
                                    "Ошибка ОС: {} (code={}, {:?})",
                                    err.api, err.code, err.kind
                                ))
                                .monospace()
                                .size(12.5)
                                .color(pal.err),
                            );
                        }
                    });
                if is_focused && *scroll_to_focused {
                    frame_resp.response.scroll_to_me(Some(Align::Center));
                    *scroll_to_focused = false;
                }
                ui.add_space(2.0);
            }
        });
    }
}

fn snapshot_for_display(app: &NetSenseApp, doc: &ReportDocument) -> CompletedRunSnapshot {
    if let Some(snap) = &app.last_run_snapshot {
        return snap.clone();
    }
    CompletedRunSnapshot {
        scenario: doc.scenario,
        mode: doc.mode,
        no_external: doc.limitations.contains(&MsgKey::LimitationNoExternal),
        selected_adapter_luid: None,
        selected_adapter_name: "Автовыбор (Windows)".to_owned(),
        target: doc.targets.first().map(|t| t.target_id()),
        duration_ms: None,
        completed_local_time: ns_platform_windows::format_iso8601_utc_to_local_ru(&doc.created_at),
    }
}

pub fn show(app: &mut NetSenseApp, ui: &mut Ui, pal: &Palette, frame: Option<&eframe::Frame>) {
    if !app.adapters_loaded_once && !app.adapters_loading {
        app.start_adapters_refresh(ui.ctx());
    }

    // Боковая панель запуска
    let sidebar_default = (ui.available_width() * 0.30).clamp(240.0, 296.0);
    egui::Panel::left("diag_controls")
        .default_size(sidebar_default)
        .min_size(230.0)
        .max_size(340.0)
        .resizable(true)
        .frame(Frame::new().fill(pal.surface).inner_margin(Margin::same(14)))
        .show(ui, |ui| {
            let content_w = ui.available_width().max(180.0);
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_max_width(content_w);
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                    let running = app.is_diag_running();
                    ui.label(
                        RichText::new("Параметры проверки")
                            .size(18.0)
                            .strong()
                            .color(pal.ink),
                    );
                    ui.add_space(8.0);

                    ui.add_enabled_ui(!running, |ui| {
                        caption(ui, pal, "Сценарий");
                        ui.horizontal_wrapped(|ui| {
                            for sc in [
                                Scenario::Internet,
                                Scenario::Lan,
                                Scenario::Resource,
                                Scenario::Vpn,
                            ] {
                                if ui
                                    .selectable_value(&mut app.scenario, sc, scenario_ru(sc))
                                    .clicked()
                                {
                                    app.target_error = None;
                                    if sc == Scenario::Lan {
                                        app.no_external = true;
                                    }
                                }
                            }
                        });

                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            caption(ui, pal, "Цель (обязательно для «Ресурс»)");
                            info_tooltip(
                                ui,
                                pal,
                                "Форматы: HOST, HOST:PORT, http(s)://URL или \\\\SERVER\\SHARE. Учётные данные в URL отклоняются.",
                            );
                        });
                        ui.add(
                            egui::TextEdit::singleline(&mut app.target_input)
                                .hint_text("example.com или https://...")
                                .desired_width(ui.available_width())
                                .margin(Margin::symmetric(8, 6)),
                        );
                        if let Some(err) = &app.target_error {
                            ui.label(RichText::new(err).size(12.5).color(pal.err));
                        }

                        ui.add_space(8.0);
                        caption(ui, pal, "Адаптер");
                        let adapter_label = app
                            .selected_adapter
                            .and_then(|l| {
                                app.adapters.iter().find(|a| a.luid == l).map(|a| {
                                    if a.friendly_name.is_empty() {
                                        a.description.clone()
                                    } else {
                                        a.friendly_name.clone()
                                    }
                                })
                            })
                            .unwrap_or_else(|| "Автовыбор (Windows)".to_owned());
                        egui::ComboBox::from_id_salt("diag_adapter_combo")
                            .width(ui.available_width())
                            .selected_text(adapter_label)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut app.selected_adapter,
                                    None,
                                    "Автовыбор (Windows)",
                                );
                                for a in &app.adapters {
                                    let name = if a.friendly_name.is_empty() {
                                        &a.description
                                    } else {
                                        &a.friendly_name
                                    };
                                    ui.selectable_value(
                                        &mut app.selected_adapter,
                                        Some(a.luid),
                                        name,
                                    );
                                }
                            });

                        ui.add_space(8.0);
                        caption(ui, pal, "Режим");
                        ui.horizontal_wrapped(|ui| {
                            ui.selectable_value(&mut app.mode, RunMode::Quick, "Быстрый (30 с)");
                            ui.selectable_value(
                                &mut app.mode,
                                RunMode::Extended,
                                "Расширенный (120 с)",
                            );
                        });

                        ui.add_space(8.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(&mut app.no_external, "Без внешних проверок");
                            info_tooltip(
                                ui,
                                pal,
                                "Запрещает внешние ICMP/TCP/DNS/HTTP/PAC-запросы. Трафик самой Windows (NCSI, отзыв сертификатов) этим не ограничивается.",
                            );
                        });
                    });

                    ui.add_space(12.0);
                    if running {
                        if primary_action_button_full(ui, "Отменить проверку", pal.err, 38.0) {
                            app.cancel_diagnostics();
                        }
                    } else if primary_action_button_full(
                        ui,
                        "Запустить диагностику",
                        pal.accent,
                        38.0,
                    ) {
                        app.start_diagnostics(ui.ctx());
                    }

                    ui.add_space(12.0);
                    ui.label(
                        RichText::new("Утилита не меняет настройки Windows и не требует прав администратора.")
                            .size(12.5)
                            .color(pal.muted),
                    );
                });
        });

    // Основная область результатов
    egui::CentralPanel::default()
        .frame(Frame::new().fill(pal.bg).inner_margin(Margin::same(16)))
        .show(ui, |ui| {
            let panel_w = ui.available_width().max(240.0);
            ui.set_max_width(panel_w);
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);

            // Компактная верхняя строка: заголовок + меню «Экспорт» + отдельный переключатель «Технический вид»
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Диагностика")
                        .size(20.0)
                        .strong()
                        .color(pal.ink),
                );
                ui.add_space(8.0);
                let has_report = app.last_report.is_some();
                let can_export = has_report && !app.is_diag_running();
                ui.add_enabled_ui(can_export, |ui| {
                    let export_wrap = adaptive_button_wrap(ui, "Экспорт ▾");
                    let btn = egui::containers::menu::MenuButton::new(
                        RichText::new("Экспорт ▾").color(pal.ink).strong(),
                    );
                    ui.scope(|ui| {
                        ui.style_mut().wrap_mode = Some(export_wrap);
                        btn.ui(ui, |ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                            ui.checkbox(&mut app.anonymize, "Обезличивать при экспорте");
                            ui.separator();
                            for fmt in ExportFormat::ALL {
                                let enabled =
                                    fmt != ExportFormat::RecordJson || app.last_recording.is_some();
                                let label = format!("Сохранить {}…", fmt.label_ru());
                                if ui
                                    .add_enabled(enabled, egui::Button::new(label))
                                    .clicked()
                                    && let Some(doc) = app.last_report.clone()
                                {
                                    app.export_format = fmt;
                                    let rec = app.last_recording.clone();
                                    app.export_report(frame, &doc, rec.as_ref(), app.anonymize, fmt);
                                    ui.close();
                                }
                            }
                            ui.separator();
                            if ui.button("Копировать TXT").clicked()
                                && let Some(doc) = app.last_report.clone()
                            {
                                app.copy_report_txt(ui.ctx(), &doc, app.anonymize);
                                ui.close();
                            }
                            if ui.button("Предпросмотр обезличивания…").clicked() {
                                app.open_anonymization_preview();
                                ui.close();
                            }
                        });
                    });
                });
                ui.checkbox(&mut app.technical, "Технический вид");
            });

            if let Some((msg, is_err)) = app.status_toast.clone() {
                ui.add_space(4.0);
                callout(
                    ui,
                    pal,
                    if is_err {
                        StatusTone::Err
                    } else {
                        StatusTone::Info
                    },
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&msg).color(if is_err {
                                pal.err
                            } else {
                                pal.info
                            }));
                            if compact_button(ui, pal, "✕") {
                                app.status_toast = None;
                            }
                        });
                    },
                );
            }

            ui.add_space(8.0);
            let scroll_w = ui.available_width().max(220.0);
            ScrollArea::vertical()
                .id_salt("diag_results_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_max_width(scroll_w);
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                    if app.is_diag_running() {
                        card(ui, pal, |ui| {
                            let elapsed =
                                app.diag_started.map(|t| t.elapsed().as_secs()).unwrap_or(0);
                            stage_progress(
                                ui,
                                pal,
                                app.diag_completed_stages,
                                5,
                                &app.diag_current_stage,
                                elapsed,
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "Получено результатов проверок: {}",
                                    app.diag_results_so_far
                                ))
                                .size(13.0)
                                .color(pal.muted),
                            );
                        });
                        ui.add_space(10.0);
                    }

                    let Some(doc) = app.last_report.clone() else {
                        if !app.is_diag_running() {
                            card(ui, pal, |ui| {
                                empty_state(
                                    ui,
                                    pal,
                                    "Диагностика ещё не запускалась",
                                    "Выберите сценарий слева и нажмите «Запустить диагностику».",
                                );
                            });
                        }
                        return;
                    };

                    // Единый итоговый блок (статус + снимок параметров завершённого запуска + время/длительность + сводка проверок)
                    let snap = snapshot_for_display(app, &doc);
                    let counts = check_summary_counts(&doc.results);
                    let (st_tone, st_icon, st_label) = overall_status_meta(doc.status);
                    callout(ui, pal, st_tone, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let (fg, _) = st_tone.colors(pal);
                            ui.label(
                                RichText::new(format!("{st_icon} {st_label}"))
                                    .size(18.0)
                                    .strong()
                                    .color(fg),
                            );
                            if !doc.targets.is_empty() {
                                let targets = doc
                                    .targets
                                    .iter()
                                    .map(|t| t.target_id())
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                let reach_text = if let Some(ar) = doc.adapter_reach {
                                    format!(
                                        "·  Доступность с ПК: {} | Через адаптер: {}  ·  Цели: {targets}",
                                        reach_ru(doc.reach),
                                        reach_ru(ar)
                                    )
                                } else {
                                    format!(
                                        "·  Доступность: {}  ·  Цели: {targets}",
                                        reach_ru(doc.reach)
                                    )
                                };
                                ui.label(RichText::new(reach_text).color(pal.ink));
                            }
                        });

                        ui.add_space(4.0);
                        let ext_label = if snap.no_external {
                            "отключены"
                        } else {
                            "включены"
                        };
                        ui.label(
                            RichText::new(format!(
                                "Сценарий: {}  ·  Режим: {}  ·  Адаптер: {}  ·  Внешние проверки: {ext_label}",
                                scenario_ru(snap.scenario),
                                run_mode_ru(snap.mode),
                                snap.selected_adapter_name,
                            ))
                            .size(13.0)
                            .color(pal.ink),
                        );

                        let time_line = match snap.duration_ms {
                            Some(ms) => format!(
                                "Завершено: {}  ·  Длительность: {}",
                                snap.completed_local_time,
                                format_duration_ru(ms)
                            ),
                            None => format!("Время проверки: {}", snap.completed_local_time),
                        };
                        ui.label(RichText::new(time_line).size(12.5).color(pal.muted));

                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            status_badge(
                                ui,
                                pal,
                                StatusTone::Ok,
                                "✓",
                                &format!("Успешно: {}", counts.ok),
                            );
                            status_badge(
                                ui,
                                pal,
                                if counts.warn > 0 {
                                    StatusTone::Warn
                                } else {
                                    StatusTone::Neutral
                                },
                                "⚠",
                                &format!("Предупреждения: {}", counts.warn),
                            );
                            status_badge(
                                ui,
                                pal,
                                if counts.failed > 0 {
                                    StatusTone::Err
                                } else {
                                    StatusTone::Neutral
                                },
                                "✕",
                                &format!("Ошибки: {}", counts.failed),
                            );
                            status_badge(
                                ui,
                                pal,
                                StatusTone::Neutral,
                                "—",
                                &format!("Пропущено: {}", counts.skipped),
                            );
                        });
                    });

                    ui.add_space(10.0);

                    // Карточки вероятных причин (активные гипотезы)
                    let active: Vec<_> = doc
                        .hypotheses
                        .iter()
                        .filter(|h| h.state == HypothesisState::Active)
                        .collect();
                    let mut clicked_check_id: Option<String> = None;
                    card(ui, pal, |ui| {
                        caption(ui, pal, &format!("Вероятные причины ({})", active.len()));
                        ui.add_space(6.0);
                        if active.is_empty() {
                            ui.label(
                                RichText::new("Активных проблемных гипотез не выявлено.")
                                    .color(pal.muted),
                            );
                        } else {
                            let split = if app.technical {
                                active.len()
                            } else {
                                active.len().min(3)
                            };
                            for h in &active[..split] {
                                if let Some(id) = render_hypothesis_card(
                                    ui,
                                    pal,
                                    h,
                                    &doc,
                                    &app.adapters,
                                    app.technical,
                                ) {
                                    clicked_check_id = Some(id);
                                }
                                ui.add_space(6.0);
                            }
                            if split < active.len() {
                                egui::CollapsingHeader::new(format!(
                                    "Показать остальные гипотезы ({})",
                                    active.len() - split
                                ))
                                .id_salt("more_active_hyps")
                                .default_open(false)
                                .show(ui, |ui| {
                                    for h in &active[split..] {
                                        if let Some(id) = render_hypothesis_card(
                                            ui,
                                            pal,
                                            h,
                                            &doc,
                                            &app.adapters,
                                            false,
                                        ) {
                                            clicked_check_id = Some(id);
                                        }
                                        ui.add_space(6.0);
                                    }
                                });
                            }
                        }
                    });
                    if let Some(id) = clicked_check_id {
                        app.focus_check(id);
                    }

                    // Ограничения и непроверенное
                    if !doc.limitations.is_empty() || !doc.not_checked.is_empty() {
                        ui.add_space(10.0);
                        callout(ui, pal, StatusTone::Info, |ui| {
                            if !doc.limitations.is_empty() {
                                caption(ui, pal, "Ограничения и оговорки");
                                for l in &doc.limitations {
                                    ui.label(format!("• {}", ru(*l)));
                                }
                            }
                            if !doc.not_checked.is_empty() {
                                ui.add_space(4.0);
                                caption(ui, pal, "Не проверено");
                                for nc in &doc.not_checked {
                                    ui.label(format!("• {}", ru(*nc)));
                                }
                            }
                        });
                    }

                    // Прочие гипотезы (следствия, отклонённые, не проверенные)
                    let others: Vec<_> = doc
                        .hypotheses
                        .iter()
                        .filter(|h| h.state != HypothesisState::Active)
                        .collect();
                    if !others.is_empty() && app.technical {
                        ui.add_space(10.0);
                        card(ui, pal, |ui| {
                            caption(ui, pal, &format!("Прочие гипотезы ({})", others.len()));
                            ui.add_space(4.0);
                            for h in others {
                                let (tone, st_lbl) = hyp_state_meta(h.state);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(format!("{:?}", h.id)).monospace().strong(),
                                    );
                                    status_badge(ui, pal, tone, "", st_lbl);
                                    ui.label(
                                        RichText::new(format!(
                                            "[{}] {}",
                                            layer_ru(h.layer),
                                            ru(h.title)
                                        ))
                                        .color(pal.ink),
                                    );
                                });
                            }
                        });
                    }

                    // Группы проверок
                    ui.add_space(10.0);
                    card(ui, pal, |ui| {
                        caption(ui, pal, &format!("Проверки ({})", doc.results.len()));
                        ui.add_space(4.0);
                        let focused = app.focused_check_id.clone();
                        let mut scroll_flag = app.scroll_to_focused_check;
                        render_results_grouped(
                            ui,
                            pal,
                            &doc,
                            &app.adapters,
                            focused.as_deref(),
                            &mut scroll_flag,
                            app.technical,
                        );
                        app.scroll_to_focused_check = scroll_flag;
                    });
                });
        });

    // Модальное окно предпросмотра обезличивания
    show_preview_modal(app, ui.ctx(), pal, frame);
}

pub fn show_preview_modal(
    app: &mut NetSenseApp,
    ctx: &egui::Context,
    pal: &Palette,
    frame: Option<&eframe::Frame>,
) {
    let Some(preview): Option<AnonymizationPreview> = app.preview_modal.clone() else {
        return;
    };
    let mut open = true;
    egui::Window::new("Предпросмотр обезличивания")
        .open(&mut open)
        .collapsible(false)
        .default_width(680.0)
        .max_height((ctx.content_rect().height() - 80.0).max(320.0))
        .show(ctx, |ui| {
            ui.label(
                RichText::new(format!(
                    "Будет выполнено замен: {}",
                    preview.replacements.len()
                ))
                .strong()
                .color(pal.ink),
            );
            ui.label(
                RichText::new(ANONYMIZATION_PRESERVED_NOTE)
                    .size(12.5)
                    .color(pal.muted),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if secondary_button_auto(ui, pal, "Копировать TXT", 30.0) {
                    app.copy_report_txt(ui.ctx(), &preview.anonymized_report, true);
                }
                if secondary_button_auto(ui, pal, "Сохранить HTML…", 30.0) {
                    app.export_report(
                        frame,
                        &preview.anonymized_report,
                        None,
                        true,
                        ExportFormat::Html,
                    );
                }
                if secondary_button_auto(ui, pal, "Сохранить JSON…", 30.0) {
                    app.export_report(
                        frame,
                        &preview.anonymized_report,
                        None,
                        true,
                        ExportFormat::Json,
                    );
                }
            });
            ui.add_space(8.0);
            ScrollArea::vertical()
                .id_salt("anon_preview_scroll")
                .max_height(320.0)
                .show(ui, |ui| {
                    if preview.replacements.is_empty() {
                        ui.label(
                            RichText::new("Чувствительных значений для замены не обнаружено.")
                                .color(pal.muted),
                        );
                    } else {
                        egui::Grid::new("anon_preview_grid")
                            .num_columns(3)
                            .striped(true)
                            .spacing([12.0, 4.0])
                            .show(ui, |ui| {
                                caption(ui, pal, "Категория");
                                caption(ui, pal, "Исходное");
                                caption(ui, pal, "После замены");
                                ui.end_row();
                                for r in &preview.replacements {
                                    ui.label(r.category.label_ru());
                                    ui.label(RichText::new(&r.original).monospace());
                                    ui.label(RichText::new(&r.anonymized).monospace());
                                    ui.end_row();
                                }
                            });
                    }
                });
        });
    if !open {
        app.preview_modal = None;
    }
}
