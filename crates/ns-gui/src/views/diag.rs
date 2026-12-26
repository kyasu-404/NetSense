use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, ScrollArea, Stroke, Ui};
use ns_model::{CheckId, CheckResult, Hypothesis, HypothesisState, RunMode, Scenario, ru};
use ns_report::{ANONYMIZATION_PRESERVED_NOTE, AnonymizationPreview};

use crate::components::{
    StatusTone, callout, caption, card, empty_state, info_tooltip, primary_action_button,
    secondary_button, stage_progress, status_badge,
};
use crate::state::{ExportFormat, NetSenseApp};
use crate::theme::Palette;
use crate::views::{
    check_status_meta, confidence_meta, format_luid, hyp_state_meta, layer_ru, overall_status_meta,
    reach_ru, scenario_ru, summarize_observation,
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

fn render_hypothesis_card(ui: &mut Ui, pal: &Palette, h: &Hypothesis, technical: bool) {
    let (conf_tone, conf_label) = confidence_meta(h.confidence);
    Frame::new()
        .fill(pal.surface_alt)
        .stroke(Stroke::new(1.0_f32, pal.line))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                status_badge(ui, pal, StatusTone::Neutral, "", &format!("{:?}", h.id));
                status_badge(ui, pal, conf_tone, "●", conf_label);
                ui.label(
                    RichText::new(ru(h.title))
                        .size(15.0)
                        .strong()
                        .color(pal.ink),
                );
            });
            ui.add_space(4.0);
            ui.label(RichText::new(format!("Что делать дальше: {}", ru(h.advice))).color(pal.ink));

            if !h.sub_hypotheses.is_empty() {
                ui.add_space(4.0);
                ui.indent(("sub_hyp", h.id), |ui| {
                    for sub in &h.sub_hypotheses {
                        let (st_tone, st_lbl) = confidence_meta(sub.confidence);
                        ui.horizontal_wrapped(|ui| {
                            status_badge(
                                ui,
                                pal,
                                StatusTone::Neutral,
                                "↳",
                                &format!("{:?}", sub.id),
                            );
                            status_badge(ui, pal, st_tone, "●", st_lbl);
                            ui.label(RichText::new(ru(sub.title)).color(pal.ink));
                        });
                    }
                });
            }

            ui.add_space(4.0);
            egui::CollapsingHeader::new(
                RichText::new("Основания и детали")
                    .size(13.0)
                    .color(pal.accent),
            )
            .id_salt((
                "hyp_details",
                h.id,
                h.iface.map(|l| l.0),
                h.target.as_ref().map(|t| t.0.clone()),
            ))
            .default_open(technical)
            .show(ui, |ui| {
                let ev = if h.evidence.is_empty() {
                    "—".to_owned()
                } else {
                    h.evidence
                        .iter()
                        .map(|e| e.0.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                ui.label(
                    RichText::new(format!("Основания: {ev}"))
                        .size(13.0)
                        .color(pal.muted),
                );
                if !h.contradictions.is_empty() {
                    let ctr = h
                        .contradictions
                        .iter()
                        .map(|c| c.0.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    ui.label(
                        RichText::new(format!("Противоречия: {ctr}"))
                            .size(13.0)
                            .color(pal.muted),
                    );
                }
                if !h.missing.is_empty() {
                    ui.label(
                        RichText::new(format!("Недостающие данные: {}", h.missing.join(", ")))
                            .size(13.0)
                            .color(pal.muted),
                    );
                }
                ui.label(
                    RichText::new(format!(
                        "Слой: {}  ·  Интерфейс: {}  ·  Цель: {}",
                        layer_ru(h.layer),
                        format_luid(h.iface),
                        h.target.as_ref().map(|t| t.0.as_str()).unwrap_or("—")
                    ))
                    .size(12.5)
                    .monospace()
                    .color(pal.muted),
                );
            });
        });
}

fn render_results_grouped(
    ui: &mut Ui,
    pal: &Palette,
    results: &[CheckResult],
    open_by_default: bool,
) {
    let mut groups: Vec<(&'static str, usize, Vec<&CheckResult>)> = Vec::new();
    for r in results {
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
        let header_label = if fail_cnt > 0 {
            format!("{title}  ·  {} (ошибок: {fail_cnt})", items.len())
        } else if warn_cnt > 0 {
            format!("{title}  ·  {} (внимание: {warn_cnt})", items.len())
        } else {
            format!("{title}  ·  {}", items.len())
        };

        egui::CollapsingHeader::new(RichText::new(header_label).strong().color(pal.ink))
            .id_salt(("check_group", order))
            .default_open(open_by_default || fail_cnt > 0)
            .show(ui, |ui| {
                for r in items {
                    let (tone, icon, lbl) = check_status_meta(r.status);
                    Frame::new()
                        .fill(pal.surface_alt)
                        .stroke(Stroke::new(1.0_f32, pal.line))
                        .corner_radius(4)
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new(format!("{:?}", r.check))
                                        .monospace()
                                        .strong()
                                        .color(pal.ink),
                                );
                                ui.label(RichText::new(&r.id.0).monospace().color(pal.muted));
                                status_badge(ui, pal, tone, icon, lbl);
                                ui.label(
                                    RichText::new(format!(
                                        "{} мс  ·  iface={}",
                                        r.duration_ms,
                                        format_luid(r.path.iface)
                                    ))
                                    .monospace()
                                    .size(12.5)
                                    .color(pal.muted),
                                );
                            });
                            let obs = summarize_observation(&r.observation);
                            if obs != "—" {
                                ui.label(RichText::new(obs).monospace().size(12.5).color(pal.ink));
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
                    ui.add_space(2.0);
                }
            });
    }
}

pub fn show(app: &mut NetSenseApp, ui: &mut Ui, pal: &Palette, frame: Option<&eframe::Frame>) {
    if !app.adapters_loaded_once && !app.adapters_loading {
        app.start_adapters_refresh(ui.ctx());
    }

    // Боковая панель запуска (адаптивная ширина, перенос без вылезания за границу)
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
                    let btn_w = ui.available_width();
                    if running {
                        if primary_action_button(ui, "Отменить проверку", pal.err, [btn_w, 38.0]) {
                            app.cancel_diagnostics();
                        }
                    } else if primary_action_button(
                        ui,
                        "Запустить диагностику",
                        pal.accent,
                        [btn_w, 38.0],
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

    // Основная область результатов (строго слева направо с переносом, без right_to_left-переполнения)
    egui::CentralPanel::default()
        .frame(Frame::new().fill(pal.bg).inner_margin(Margin::same(16)))
        .show(ui, |ui| {
            let panel_w = ui.available_width().max(240.0);
            ui.set_max_width(panel_w);
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);

            ui.label(
                RichText::new("Диагностика")
                    .size(20.0)
                    .strong()
                    .color(pal.ink),
            );
            ui.add_space(4.0);

            // Адаптивная панель действий над отчётом (переносится на новую строку при сужении окна)
            ui.horizontal_wrapped(|ui| {
                let has_report = app.last_report.is_some();
                ui.add_enabled_ui(has_report && !app.is_diag_running(), |ui| {
                    if primary_action_button(ui, "Сохранить…", pal.accent, [108.0, 30.0])
                        && let Some(doc) = app.last_report.clone()
                    {
                        let rec = app.last_recording.clone();
                        app.export_report(
                            frame,
                            &doc,
                            rec.as_ref(),
                            app.anonymize,
                            app.export_format,
                        );
                    }
                    egui::ComboBox::from_id_salt("export_format_combo")
                        .width(120.0)
                        .selected_text(app.export_format.label_ru())
                        .show_ui(ui, |ui| {
                            for f in ExportFormat::ALL {
                                ui.selectable_value(&mut app.export_format, f, f.label_ru());
                            }
                        });
                    if secondary_button(ui, pal, "Копировать", [98.0, 30.0])
                        && let Some(doc) = app.last_report.clone()
                    {
                        app.copy_report_txt(ui.ctx(), &doc, app.anonymize);
                    }
                    if secondary_button(ui, pal, "Предпросмотр…", [126.0, 30.0]) {
                        app.open_anonymization_preview();
                    }
                });
                ui.checkbox(&mut app.anonymize, "Обезличить");
                ui.checkbox(&mut app.technical, "Технический вид");
            });

            if let Some((msg, is_err)) = &app.status_toast {
                ui.add_space(4.0);
                callout(
                    ui,
                    pal,
                    if *is_err {
                        StatusTone::Err
                    } else {
                        StatusTone::Ok
                    },
                    |ui| {
                        ui.label(RichText::new(msg).color(if *is_err { pal.err } else { pal.ok }));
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

                    // Итоговый статус
                    let (st_tone, st_icon, st_label) = overall_status_meta(doc.status);
                    callout(ui, pal, st_tone, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let (fg, _) = st_tone.colors(pal);
                            ui.label(
                                RichText::new(format!("{st_icon} {st_label}"))
                                    .size(17.0)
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
                                        "·  Доступность с ПК: {} | Через выбранный адаптер: {}  ·  Цели: {targets}",
                                        reach_ru(doc.reach),
                                        reach_ru(ar)
                                    )
                                } else {
                                    format!(
                                        "·  Уровень доступности: {}  ·  Цели: {targets}",
                                        reach_ru(doc.reach)
                                    )
                                };
                                ui.label(RichText::new(reach_text).color(pal.ink));
                            }
                        });
                        ui.label(
                            RichText::new(format!(
                                "Сценарий: {}  ·  Проверки: {}  ·  Дата: {}",
                                scenario_ru(doc.scenario),
                                doc.results.len(),
                                doc.created_at
                            ))
                            .size(12.5)
                            .color(pal.muted),
                        );
                    });

                    ui.add_space(10.0);

                    // Карточки вероятных причин (активные гипотезы)
                    let active: Vec<_> = doc
                        .hypotheses
                        .iter()
                        .filter(|h| h.state == HypothesisState::Active)
                        .collect();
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
                                render_hypothesis_card(ui, pal, h, app.technical);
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
                                        render_hypothesis_card(ui, pal, h, false);
                                        ui.add_space(6.0);
                                    }
                                });
                            }
                        }
                    });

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
                        render_results_grouped(ui, pal, &doc.results, app.technical);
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
            ui.horizontal(|ui| {
                if secondary_button(ui, pal, "Копировать TXT", [140.0, 30.0]) {
                    app.copy_report_txt(ui.ctx(), &preview.anonymized_report, true);
                }
                if secondary_button(ui, pal, "Сохранить HTML…", [150.0, 30.0]) {
                    app.export_report(
                        frame,
                        &preview.anonymized_report,
                        None,
                        true,
                        ExportFormat::Html,
                    );
                }
                if secondary_button(ui, pal, "Сохранить JSON…", [150.0, 30.0]) {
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
