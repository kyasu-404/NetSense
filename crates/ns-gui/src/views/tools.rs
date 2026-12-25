use eframe::egui::{self, Frame, Margin, RichText, ScrollArea, Ui};

use crate::components::{
    StatusTone, callout, caption, card, empty_state, primary_action_button, status_badge,
};
use crate::state::{NetSenseApp, ToolKind};
use crate::theme::Palette;
use crate::views::{check_status_meta, format_luid};

pub fn show(app: &mut NetSenseApp, ui: &mut Ui, pal: &Palette) {
    if !app.adapters_loaded_once && !app.adapters_loading {
        app.start_adapters_refresh(ui.ctx());
    }

    egui::CentralPanel::default()
        .frame(Frame::new().fill(pal.bg).inner_margin(Margin::same(16)))
        .show(ui, |ui| {
            ScrollArea::vertical().show(ui, |ui| {
                ui.label(
                    RichText::new("Инструменты")
                        .size(20.0)
                        .strong()
                        .color(pal.ink),
                );
                ui.label(
                    RichText::new(
                        "Точечные проверки на том же движке ns-checks, что и основная диагностика.",
                    )
                    .size(13.0)
                    .color(pal.muted),
                );
                ui.add_space(8.0);

                ui.horizontal_wrapped(|ui| {
                    for kind in ToolKind::ALL {
                        ui.selectable_value(&mut app.tool_kind, kind, kind.label_ru());
                    }
                });
                ui.add_space(8.0);

                card(ui, pal, |ui| {
                    let running = app.is_tool_running();
                    ui.add_enabled_ui(!running, |ui| {
                        caption(
                            ui,
                            pal,
                            match app.tool_kind {
                                ToolKind::Ping => "IP-адрес или имя хоста",
                                ToolKind::Tcp => "IP-адрес или имя хоста",
                                ToolKind::Dns => "Доменное имя",
                                ToolKind::Http => "URL (http:// или https://)",
                                ToolKind::Traceroute | ToolKind::Mtu => "IP-адрес или имя хоста",
                            },
                        );
                        let input_w = ui.available_width().min(420.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut app.tool_target)
                                .hint_text(match app.tool_kind {
                                    ToolKind::Http => "https://example.com/",
                                    ToolKind::Dns => "example.com",
                                    ToolKind::Traceroute | ToolKind::Mtu => {
                                        "1.1.1.1 или example.com"
                                    }
                                    _ => "1.1.1.1",
                                })
                                .desired_width(input_w),
                        );
                        ui.add_space(6.0);

                        ui.horizontal_wrapped(|ui| {
                            match app.tool_kind {
                                ToolKind::Ping => {
                                    caption(ui, pal, "Число проб (1–10):");
                                    ui.add(
                                        egui::DragValue::new(&mut app.tool_ping_count)
                                            .range(1..=10),
                                    );
                                }
                                ToolKind::Tcp => {
                                    caption(ui, pal, "Порт:");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut app.tool_port)
                                            .desired_width(80.0),
                                    );
                                }
                                ToolKind::Dns => {
                                    caption(ui, pal, "DNS-сервер (пусто = системный):");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut app.tool_dns_server)
                                            .hint_text("например, 8.8.8.8")
                                            .desired_width(180.0),
                                    );
                                }
                                _ => {}
                            }

                            caption(ui, pal, "Адаптер:");
                            let selected_label = app
                                .tool_adapter
                                .and_then(|l| {
                                    app.adapters.iter().find(|a| a.luid == l).map(|a| {
                                        if a.friendly_name.is_empty() {
                                            a.description.clone()
                                        } else {
                                            a.friendly_name.clone()
                                        }
                                    })
                                })
                                .unwrap_or_else(|| "Автоматически".to_owned());
                            egui::ComboBox::from_id_salt("tool_adapter_combo")
                                .selected_text(selected_label)
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut app.tool_adapter,
                                        None,
                                        "Автоматически",
                                    );
                                    for a in &app.adapters {
                                        let name = if a.friendly_name.is_empty() {
                                            &a.description
                                        } else {
                                            &a.friendly_name
                                        };
                                        ui.selectable_value(
                                            &mut app.tool_adapter,
                                            Some(a.luid),
                                            name,
                                        );
                                    }
                                });
                        });
                    });

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if running {
                            if primary_action_button(ui, "Отменить", pal.err, [140.0, 34.0])
                            {
                                app.cancel_tool();
                            }
                            ui.spinner();
                            let secs = app.tool_started.map(|t| t.elapsed().as_secs()).unwrap_or(0);
                            ui.label(format!("Выполнение… ({secs} с)"));
                        } else if primary_action_button(ui, "Выполнить", pal.accent, [140.0, 34.0])
                        {
                            app.start_tool(ui.ctx());
                        }
                    });
                });

                if let Some(err) = &app.tool_error {
                    ui.add_space(8.0);
                    callout(ui, pal, StatusTone::Warn, |ui| {
                        ui.label(RichText::new(err).color(pal.warn));
                    });
                }

                ui.add_space(12.0);
                card(ui, pal, |ui| {
                    caption(ui, pal, "Результат проверки");
                    ui.add_space(6.0);
                    if let Some((res, summary)) = &app.tool_last_result {
                        let (tone, icon, lbl) = check_status_meta(res.status);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(format!("{:?}", res.check))
                                    .monospace()
                                    .strong(),
                            );
                            status_badge(ui, pal, tone, icon, lbl);
                            ui.label(
                                RichText::new(format!(
                                    "{} мс  ·  path_iface={}",
                                    res.duration_ms,
                                    format_luid(res.path.iface)
                                ))
                                .monospace()
                                .color(pal.muted),
                            );
                        });
                        ui.add_space(6.0);
                        ui.label(RichText::new(summary).monospace().color(pal.ink));
                        if let Some(err) = &res.os_error {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "Ошибка ОС: {} (code={}, {:?})",
                                    err.api, err.code, err.kind
                                ))
                                .monospace()
                                .color(pal.err),
                            );
                        }
                    } else {
                        empty_state(
                            ui,
                            pal,
                            "Нет результатов",
                            "Выберите инструмент, укажите цель и нажмите «Выполнить».",
                        );
                    }
                });
            });
        });
}
