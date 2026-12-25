use eframe::egui::{self, Button, Frame, Margin, RichText, ScrollArea, Stroke, Ui};
use ns_model::AdapterKind;

use crate::components::{
    StatusTone, callout, caption, card, empty_state, primary_action_button, secondary_button,
    status_badge,
};
use crate::state::{AdapterFilter, NetSenseApp, Tab};
use crate::theme::Palette;
use crate::views::{adapter_kind_ru, dad_state_ru, format_luid, format_speed};

pub fn show(app: &mut NetSenseApp, ui: &mut Ui, pal: &Palette) {
    if !app.adapters_loaded_once && !app.adapters_loading {
        app.start_adapters_refresh(ui.ctx());
    }

    egui::CentralPanel::default()
        .frame(Frame::new().fill(pal.bg).inner_margin(Margin::same(16)))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Сетевые адаптеры")
                        .size(20.0)
                        .strong()
                        .color(pal.ink),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_enabled_ui(!app.adapters_loading, |ui| {
                        if secondary_button(ui, pal, "Обновить", [108.0, 30.0]) {
                            app.start_adapters_refresh(ui.ctx());
                        }
                    });
                    if app.adapters_loading {
                        ui.spinner();
                    }
                });
            });

            if let Some(err) = &app.adapters_error {
                callout(ui, pal, StatusTone::Err, |ui| {
                    ui.label(
                        RichText::new(format!("Ошибка чтения адаптеров: {err}")).color(pal.err),
                    );
                });
            }

            if app.disabled_count > 0 || app.faulty_count > 0 {
                callout(ui, pal, StatusTone::Warn, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "⚠ Диспетчер устройств (C03): отключено — {}, неисправно — {}",
                            app.disabled_count, app.faulty_count
                        ))
                        .color(pal.warn)
                        .strong(),
                    );
                    for d in &app.devices_problem {
                        let kind = if d.disabled {
                            "Отключён"
                        } else {
                            "Неисправен"
                        };
                        let name = if d.friendly_name.is_empty() {
                            &d.device_desc
                        } else {
                            &d.friendly_name
                        };
                        ui.label(
                            RichText::new(format!(
                                "• [{kind}] {name} (problem_code={})",
                                d.problem_code
                            ))
                            .size(13.0)
                            .color(pal.ink),
                        );
                    }
                });
            }

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut app.adapter_search)
                        .hint_text("Поиск по имени, описанию или IP…")
                        .desired_width(260.0),
                );
                for f in AdapterFilter::ALL {
                    if ui
                        .selectable_value(&mut app.adapter_filter, f, f.label_ru())
                        .clicked()
                    {}
                }
            });
            ui.add_space(8.0);

            let needle = app.adapter_search.trim().to_ascii_lowercase();
            let filtered: Vec<_> = app
                .adapters
                .iter()
                .filter(|a| match app.adapter_filter {
                    AdapterFilter::All => true,
                    AdapterFilter::Active => a.admin_up && a.oper_up && a.media_up,
                    AdapterFilter::Physical => a.kind == AdapterKind::Physical,
                    AdapterFilter::VirtualVpn => {
                        matches!(a.kind, AdapterKind::Virtual | AdapterKind::Vpn)
                    }
                })
                .filter(|a| {
                    if needle.is_empty() {
                        return true;
                    }
                    a.friendly_name.to_ascii_lowercase().contains(&needle)
                        || a.description.to_ascii_lowercase().contains(&needle)
                        || a.addresses
                            .iter()
                            .any(|e| e.addr.0.to_string().contains(&needle))
                })
                .cloned()
                .collect();

            if filtered.is_empty() {
                card(ui, pal, |ui| {
                    empty_state(
                        ui,
                        pal,
                        if app.adapters_loading {
                            "Загрузка списка адаптеров…"
                        } else {
                            "Адаптеры не найдены"
                        },
                        "Измените фильтр или нажмите «Обновить».",
                    );
                });
                return;
            }

            let avail_h = (ui.available_height() - 8.0).max(200.0);
            ui.columns(2, |cols| {
                // Левая колонка: таблица/список адаптеров
                cols[0].set_min_height(avail_h);
                card(&mut cols[0], pal, |ui| {
                    caption(ui, pal, &format!("Найдено: {}", filtered.len()));
                    ui.add_space(4.0);
                    ScrollArea::vertical()
                        .id_salt("adapters_list")
                        .max_height((avail_h - 48.0).max(160.0))
                        .show(ui, |ui| {
                            for a in &filtered {
                                let selected = app.selected_adapter_detail == Some(a.luid);
                                let fill = if selected {
                                    pal.selection_bg
                                } else {
                                    pal.surface_alt
                                };
                                let stroke = if selected { pal.accent } else { pal.line };
                                let resp = Frame::new()
                                    .fill(fill)
                                    .stroke(Stroke::new(1.0_f32, stroke))
                                    .corner_radius(6)
                                    .inner_margin(Margin::symmetric(12, 8))
                                    .show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            let title = if a.friendly_name.is_empty() {
                                                &a.description
                                            } else {
                                                &a.friendly_name
                                            };
                                            ui.label(RichText::new(title).strong().color(pal.ink));
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    let (tone, icon, lbl) =
                                                        match (a.admin_up, a.oper_up, a.media_up) {
                                                            (true, true, true) => {
                                                                (StatusTone::Ok, "✓", "UP")
                                                            }
                                                            (true, false, false) => {
                                                                (StatusTone::Err, "✕", "DOWN")
                                                            }
                                                            (false, _, _) => {
                                                                (StatusTone::Neutral, "—", "Откл.")
                                                            }
                                                            _ => {
                                                                (StatusTone::Warn, "⚠", "Частично")
                                                            }
                                                        };
                                                    status_badge(ui, pal, tone, icon, lbl);
                                                },
                                            );
                                        });
                                        let first_ip = a
                                            .addresses
                                            .first()
                                            .map(|e| format!("{}/{}", e.addr.0, e.prefix_len))
                                            .unwrap_or_else(|| "без адреса".to_owned());
                                        ui.label(
                                            RichText::new(format!(
                                                "{}  ·  {}  ·  {}",
                                                adapter_kind_ru(a.kind),
                                                first_ip,
                                                format_speed(a.link_speed_bps)
                                            ))
                                            .size(12.5)
                                            .color(pal.muted),
                                        );
                                    })
                                    .response;
                                let click = ui
                                    .interact(
                                        resp.rect,
                                        ui.scope_id().with(("adapter_row", a.luid.0)),
                                        egui::Sense::click(),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                                if click.clicked() {
                                    app.selected_adapter_detail = Some(a.luid);
                                }
                                ui.add_space(4.0);
                            }
                        });
                });

                // Правая колонка: детали выбранного адаптера
                cols[1].set_min_height(avail_h);
                card(&mut cols[1], pal, |ui| {
                    let chosen = app
                        .selected_adapter_detail
                        .and_then(|l| app.adapters.iter().find(|a| a.luid == l))
                        .or_else(|| filtered.first());
                    let Some(a) = chosen.cloned() else {
                        empty_state(ui, pal, "Выберите адаптер", "Нажмите на строку слева.");
                        return;
                    };

                    ScrollArea::vertical()
                        .id_salt("adapter_detail")
                        .max_height((avail_h - 32.0).max(160.0))
                        .show(ui, |ui| {
                            let title = if a.friendly_name.is_empty() {
                                &a.description
                            } else {
                                &a.friendly_name
                            };
                            ui.label(RichText::new(title).size(17.0).strong().color(pal.ink));
                            if !a.description.is_empty() && a.description != a.friendly_name {
                                ui.label(RichText::new(&a.description).size(13.0).color(pal.muted));
                            }
                            ui.add_space(8.0);
                            if primary_action_button(
                                ui,
                                "Проверить этот адаптер",
                                pal.accent,
                                [210.0, 32.0],
                            ) {
                                app.selected_adapter = Some(a.luid);
                                app.tab = Tab::Diagnostics;
                            }
                            ui.add_space(10.0);

                            egui::Grid::new("adapter_kv")
                                .num_columns(2)
                                .spacing([16.0, 6.0])
                                .show(ui, |ui| {
                                    caption(ui, pal, "Тип");
                                    ui.label(format!(
                                        "{} (if_type={}, tunnel={})",
                                        adapter_kind_ru(a.kind),
                                        a.if_type,
                                        if a.is_tunnel { "да" } else { "нет" }
                                    ));
                                    ui.end_row();

                                    caption(ui, pal, "IfIndex / LUID");
                                    ui.label(
                                        RichText::new(format!(
                                            "{} / {}",
                                            a.if_index.0,
                                            format_luid(Some(a.luid))
                                        ))
                                        .monospace(),
                                    );
                                    ui.end_row();

                                    caption(ui, pal, "MAC");
                                    ui.label(
                                        RichText::new(
                                            a.mac.as_ref().map(|m| m.0.as_str()).unwrap_or("—"),
                                        )
                                        .monospace(),
                                    );
                                    ui.end_row();

                                    caption(ui, pal, "Адреса");
                                    let addrs = if a.addresses.is_empty() {
                                        "—".to_owned()
                                    } else {
                                        a.addresses
                                            .iter()
                                            .map(|e| {
                                                format!(
                                                    "{}/{} ({})",
                                                    e.addr.0,
                                                    e.prefix_len,
                                                    dad_state_ru(e.dad_state)
                                                )
                                            })
                                            .collect::<Vec<_>>()
                                            .join("\n")
                                    };
                                    ui.label(RichText::new(addrs).monospace());
                                    ui.end_row();

                                    caption(ui, pal, "Шлюзы");
                                    let gws = if a.gateways.is_empty() {
                                        "—".to_owned()
                                    } else {
                                        a.gateways
                                            .iter()
                                            .map(|g| g.0.to_string())
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    };
                                    ui.label(RichText::new(gws).monospace());
                                    ui.end_row();

                                    caption(ui, pal, "DNS");
                                    let dns = if a.dns_servers.is_empty() {
                                        "—".to_owned()
                                    } else {
                                        a.dns_servers
                                            .iter()
                                            .map(|d| d.0.to_string())
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    };
                                    ui.label(RichText::new(dns).monospace());
                                    ui.end_row();

                                    caption(ui, pal, "DNS-суффикс");
                                    ui.label(
                                        a.dns_suffix.as_ref().map(|s| s.0.as_str()).unwrap_or("—"),
                                    );
                                    ui.end_row();

                                    caption(ui, pal, "DHCP");
                                    let dhcp = if a.dhcp_on {
                                        format!(
                                            "Включён (сервер: {})",
                                            a.dhcp_server
                                                .map(|s| s.0.to_string())
                                                .unwrap_or_else(|| "—".to_owned())
                                        )
                                    } else {
                                        "Выключен".to_owned()
                                    };
                                    ui.label(dhcp);
                                    ui.end_row();

                                    caption(ui, pal, "MTU / Скорость");
                                    ui.label(format!(
                                        "{} / {}",
                                        a.mtu,
                                        format_speed(a.link_speed_bps)
                                    ));
                                    ui.end_row();

                                    caption(ui, pal, "Метрики v4 / v6");
                                    ui.label(format!(
                                        "{} / {}",
                                        a.ipv4_metric
                                            .map(|v| v.to_string())
                                            .unwrap_or_else(|| "—".to_owned()),
                                        a.ipv6_metric
                                            .map(|v| v.to_string())
                                            .unwrap_or_else(|| "—".to_owned())
                                    ));
                                    ui.end_row();

                                    caption(ui, pal, "Ошибки in / out");
                                    ui.label(format!("{} / {}", a.errors_in, a.errors_out));
                                    ui.end_row();
                                });

                            let matching_routes: Vec<_> =
                                app.routes.iter().filter(|r| r.iface == a.luid).collect();
                            ui.add_space(12.0);
                            caption(
                                ui,
                                pal,
                                &format!("Маршруты через адаптер ({})", matching_routes.len()),
                            );
                            if matching_routes.is_empty() {
                                ui.label(RichText::new("Нет записей маршрутов.").color(pal.muted));
                            } else {
                                for r in matching_routes.iter().take(20) {
                                    let nh = r
                                        .next_hop
                                        .map(|ip| ip.0.to_string())
                                        .unwrap_or_else(|| "on-link".to_owned());
                                    ui.label(
                                        RichText::new(format!(
                                            "{}/{} → {nh} (metric={})",
                                            r.destination.0, r.prefix_len, r.metric
                                        ))
                                        .monospace()
                                        .size(12.5),
                                    );
                                }
                                if matching_routes.len() > 20 {
                                    ui.label(
                                        RichText::new(format!(
                                            "… и ещё {}",
                                            matching_routes.len() - 20
                                        ))
                                        .size(12.5)
                                        .color(pal.muted),
                                    );
                                }
                            }
                            let _ = Button::new("");
                        });
                });
            });
        });
}
