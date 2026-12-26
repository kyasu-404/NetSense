use std::net::IpAddr;

use eframe::egui::{self, Align, Frame, Layout, Margin, RichText, ScrollArea, Stroke, Ui, Vec2};
use ns_model::{AdapterKind, DadState};
use ns_platform::AdapterRecord;

use crate::components::{
    StatusTone, callout, caption, card, compact_button, empty_state, kv_key_label,
    kv_layout_metrics, primary_action_button_auto, secondary_button_auto, status_badge,
};
use crate::state::{AdapterFilter, NetSenseApp, Tab};
use crate::theme::Palette;
use crate::views::{adapter_kind_ru, dad_state_ru, format_luid, format_speed};

/// Возвращает человекочитаемый статус адаптера с учётом фактического состояния `(admin_up, oper_up, media_up)`.
pub fn adapter_status_meta(
    admin_up: bool,
    oper_up: bool,
    media_up: bool,
) -> (StatusTone, &'static str, &'static str) {
    match (admin_up, oper_up, media_up) {
        (false, _, _) => (StatusTone::Neutral, "—", "Отключён"),
        (true, true, true) => (StatusTone::Ok, "✓", "Подключён"),
        (true, false, false) => (StatusTone::Err, "✕", "Нет связи"),
        (true, _, _) => (StatusTone::Warn, "⚠", "Нет связи"),
    }
}

/// Выбирает адреса для компактной карточки в списке: IPv4 первым (приоритет не-APIPA и Preferred),
/// IPv6 — отдельно (приоритет глобальный > ULA > link-local).
pub fn adapter_list_addresses(a: &AdapterRecord) -> (Option<String>, Option<String>) {
    let ipv4 = a
        .addresses
        .iter()
        .filter(|e| matches!(e.addr.0, IpAddr::V4(v4) if !v4.is_unspecified()))
        .min_by_key(|e| {
            let apipa_rank = match e.addr.0 {
                IpAddr::V4(v4) if v4.is_link_local() => 1u8,
                _ => 0u8,
            };
            let dad_rank = if e.dad_state == DadState::Preferred {
                0u8
            } else {
                1u8
            };
            (apipa_rank, dad_rank)
        })
        .map(|e| format!("{}/{}", e.addr.0, e.prefix_len));

    let ipv6 = a
        .addresses
        .iter()
        .filter(|e| matches!(e.addr.0, IpAddr::V6(v6) if !v6.is_unspecified()))
        .min_by_key(|e| {
            let scope_rank = match e.addr.0 {
                IpAddr::V6(v6) if !v6.is_unicast_link_local() && !v6.is_unique_local() => 0u8,
                IpAddr::V6(v6) if v6.is_unique_local() => 1u8,
                _ => 2u8,
            };
            let dad_rank = if e.dad_state == DadState::Preferred {
                0u8
            } else {
                1u8
            };
            (scope_rank, dad_rank)
        })
        .map(|e| format!("{}/{}", e.addr.0, e.prefix_len));

    (ipv4, ipv6)
}

fn copy_with_feedback(app: &mut NetSenseApp, ctx: &egui::Context, text: String, label: &str) {
    ctx.copy_text(text);
    app.adapters_copy_notice = Some(format!("Скопировано: {label}"));
}

fn render_adapter_list(
    app: &mut NetSenseApp,
    filtered: &[AdapterRecord],
    ui: &mut Ui,
    pal: &Palette,
    list_h: f32,
) {
    card(ui, pal, |ui| {
        caption(ui, pal, &format!("Найдено: {}", filtered.len()));
        ui.add_space(4.0);
        ScrollArea::vertical()
            .id_salt("adapters_list")
            .max_height(list_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for a in filtered {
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
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                let title = if a.friendly_name.is_empty() {
                                    &a.description
                                } else {
                                    &a.friendly_name
                                };
                                let (tone, icon, lbl) =
                                    adapter_status_meta(a.admin_up, a.oper_up, a.media_up);
                                status_badge(ui, pal, tone, icon, lbl);
                                ui.label(RichText::new(title).strong().color(pal.ink));
                            });
                            let (ipv4, ipv6) = adapter_list_addresses(a);
                            let primary_ip =
                                ipv4.as_deref().or(ipv6.as_deref()).unwrap_or("без адреса");
                            ui.label(
                                RichText::new(format!(
                                    "{}  ·  {}  ·  {}",
                                    adapter_kind_ru(a.kind),
                                    primary_ip,
                                    format_speed(a.link_speed_bps)
                                ))
                                .size(12.5)
                                .color(pal.muted),
                            );
                            if ipv4.is_some()
                                && let Some(v6) = ipv6
                            {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("IPv6: {v6}"))
                                            .size(11.5)
                                            .monospace()
                                            .color(pal.muted),
                                    )
                                    .truncate(),
                                );
                            }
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
                        app.adapters_copy_notice = None;
                    }
                    ui.add_space(4.0);
                }
            });
    });
}

fn render_adapter_detail(
    app: &mut NetSenseApp,
    filtered: &[AdapterRecord],
    ui: &mut Ui,
    pal: &Palette,
    detail_h: f32,
) {
    card(ui, pal, |ui| {
        let chosen = app
            .selected_adapter_detail
            .and_then(|l| app.adapters.iter().find(|a| a.luid == l))
            .or_else(|| filtered.first());
        let Some(a) = chosen.cloned() else {
            empty_state(ui, pal, "Выберите адаптер", "Нажмите на строку списка.");
            return;
        };

        ScrollArea::vertical()
            .id_salt("adapter_detail")
            .max_height(detail_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let title = if a.friendly_name.is_empty() {
                    &a.description
                } else {
                    &a.friendly_name
                };
                let (st_tone, st_icon, st_label) =
                    adapter_status_meta(a.admin_up, a.oper_up, a.media_up);

                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(title).size(17.0).strong().color(pal.ink));
                    status_badge(ui, pal, st_tone, st_icon, st_label);
                });
                if !a.description.is_empty() && a.description != a.friendly_name {
                    ui.label(RichText::new(&a.description).size(13.0).color(pal.muted));
                }

                ui.add_space(8.0);
                let mut copy_req: Option<(String, &'static str)> = None;
                ui.horizontal_wrapped(|ui| {
                    if primary_action_button_auto(ui, "Проверить этот адаптер", pal.accent, 32.0)
                    {
                        app.selected_adapter = Some(a.luid);
                        app.tab = Tab::Diagnostics;
                    }
                    if let Some(notice) = &app.adapters_copy_notice {
                        ui.label(RichText::new(notice).size(12.5).color(pal.ok));
                    }
                });
                ui.add_space(10.0);

                let v4_addrs: Vec<_> = a.addresses.iter().filter(|e| e.addr.0.is_ipv4()).collect();
                let v6_addrs: Vec<_> = a.addresses.iter().filter(|e| e.addr.0.is_ipv6()).collect();

                let v4_copy = v4_addrs
                    .iter()
                    .map(|e| e.addr.0.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                let v6_copy = v6_addrs
                    .iter()
                    .map(|e| e.addr.0.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                let v4_text = if v4_addrs.is_empty() {
                    "—".to_owned()
                } else {
                    v4_addrs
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
                let v6_text = if v6_addrs.is_empty() {
                    "—".to_owned()
                } else {
                    v6_addrs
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
                let mac_text = a
                    .mac
                    .as_ref()
                    .map(|m| m.0.clone())
                    .unwrap_or_else(|| "—".to_owned());
                let gws_text = if a.gateways.is_empty() {
                    "—".to_owned()
                } else {
                    a.gateways
                        .iter()
                        .map(|g| g.0.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let dns_text = if a.dns_servers.is_empty() {
                    "—".to_owned()
                } else {
                    a.dns_servers
                        .iter()
                        .map(|d| d.0.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let suffix_text = a
                    .dns_suffix
                    .as_ref()
                    .map(|s| s.0.clone())
                    .unwrap_or_else(|| "—".to_owned());
                let dhcp_text = if a.dhcp_on {
                    format!(
                        "Включён (сервер: {})",
                        a.dhcp_server
                            .map(|s| s.0.to_string())
                            .unwrap_or_else(|| "—".to_owned())
                    )
                } else {
                    "Выключен".to_owned()
                };
                let mtu_speed_text = format!("{} / {}", a.mtu, format_speed(a.link_speed_bps));
                let metrics_text = format!(
                    "{} / {}",
                    a.ipv4_metric
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "—".to_owned()),
                    a.ipv6_metric
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "—".to_owned())
                );
                let errors_text = format!("{} / {}", a.errors_in, a.errors_out);

                let kv_keys = [
                    "Тип",
                    "MAC",
                    "IPv4",
                    "IPv6",
                    "Шлюзы",
                    "DNS",
                    "DNS-суффикс",
                    "DHCP",
                    "MTU / Скорость",
                    "Метрики v4 / v6",
                    "Ошибки in / out",
                ];
                let (stacked, key_w, val_w) = kv_layout_metrics(ui, &kv_keys, 200.0);

                let mut render_value = |ui: &mut Ui, idx: usize| {
                    ui.vertical(|ui| {
                        if !stacked {
                            ui.set_max_width(val_w);
                        }
                        match idx {
                            0 => {
                                ui.label(adapter_kind_ru(a.kind));
                            }
                            1 => {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(&mac_text).monospace());
                                    if a.mac.is_some() && compact_button(ui, pal, "Копировать")
                                    {
                                        copy_req = Some((mac_text.clone(), "MAC"));
                                    }
                                });
                            }
                            2 => {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(&v4_text).monospace());
                                    if !v4_copy.is_empty() && compact_button(ui, pal, "Копировать")
                                    {
                                        copy_req = Some((v4_copy.clone(), "IPv4"));
                                    }
                                });
                            }
                            3 => {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(&v6_text).monospace());
                                    if !v6_copy.is_empty() && compact_button(ui, pal, "Копировать")
                                    {
                                        copy_req = Some((v6_copy.clone(), "IPv6"));
                                    }
                                });
                            }
                            4 => {
                                ui.label(RichText::new(&gws_text).monospace());
                            }
                            5 => {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(RichText::new(&dns_text).monospace());
                                    if !a.dns_servers.is_empty()
                                        && compact_button(ui, pal, "Копировать")
                                    {
                                        copy_req = Some((dns_text.clone(), "DNS"));
                                    }
                                });
                            }
                            6 => {
                                ui.label(&suffix_text);
                            }
                            7 => {
                                ui.label(&dhcp_text);
                            }
                            8 => {
                                ui.label(&mtu_speed_text);
                            }
                            9 => {
                                ui.label(&metrics_text);
                            }
                            _ => {
                                ui.label(&errors_text);
                            }
                        }
                    });
                };

                if stacked {
                    for (idx, key) in kv_keys.iter().enumerate() {
                        kv_key_label(ui, pal, key, true);
                        render_value(ui, idx);
                        ui.add_space(4.0);
                    }
                } else {
                    egui::Grid::new("adapter_kv")
                        .num_columns(2)
                        .min_col_width(key_w)
                        .spacing([16.0, 6.0])
                        .show(ui, |ui| {
                            for (idx, key) in kv_keys.iter().enumerate() {
                                kv_key_label(ui, pal, key, false);
                                render_value(ui, idx);
                                ui.end_row();
                            }
                        });
                }

                if let Some((text, what)) = copy_req {
                    copy_with_feedback(app, ui.ctx(), text, what);
                }

                // Технические детали (LUID, IfIndex, if_type, tunnel)
                ui.add_space(10.0);
                egui::CollapsingHeader::new(
                    RichText::new("Технические детали")
                        .size(13.0)
                        .color(pal.muted)
                        .strong(),
                )
                .id_salt(("adapter_tech_details", a.luid.0))
                .default_open(false)
                .show(ui, |ui| {
                    let tech_keys = ["IfIndex", "LUID", "if_type", "Туннель", "Состояние флагов"];
                    let (t_stacked, t_key_w, t_val_w) = kv_layout_metrics(ui, &tech_keys, 150.0);
                    let tech_vals = [
                        a.if_index.0.to_string(),
                        format_luid(Some(a.luid)),
                        a.if_type.to_string(),
                        if a.is_tunnel { "да" } else { "нет" }.to_owned(),
                        format!(
                            "admin={}, oper={}, media={}",
                            a.admin_up, a.oper_up, a.media_up
                        ),
                    ];
                    if t_stacked {
                        for (k, v) in tech_keys.iter().zip(&tech_vals) {
                            kv_key_label(ui, pal, k, true);
                            ui.label(RichText::new(v).monospace().size(12.5));
                            ui.add_space(2.0);
                        }
                    } else {
                        egui::Grid::new(("adapter_tech_kv", a.luid.0))
                            .num_columns(2)
                            .min_col_width(t_key_w)
                            .spacing([14.0, 4.0])
                            .show(ui, |ui| {
                                for (k, v) in tech_keys.iter().zip(&tech_vals) {
                                    kv_key_label(ui, pal, k, false);
                                    ui.vertical(|ui| {
                                        ui.set_max_width(t_val_w);
                                        ui.label(RichText::new(v).monospace().size(12.5));
                                    });
                                    ui.end_row();
                                }
                            });
                    }
                });

                // Таблица маршрутов через адаптер
                let matching_routes: Vec<_> =
                    app.routes.iter().filter(|r| r.iface == a.luid).collect();
                ui.add_space(12.0);
                caption(
                    ui,
                    pal,
                    &format!("Маршруты через адаптер ({})", matching_routes.len()),
                );
                ui.add_space(4.0);
                if matching_routes.is_empty() {
                    ui.label(RichText::new("Нет записей маршрутов.").color(pal.muted));
                } else {
                    ScrollArea::horizontal()
                        .id_salt(("adapter_routes_hscroll", a.luid.0))
                        .show(ui, |ui| {
                            egui::Grid::new(("adapter_routes_table", a.luid.0))
                                .num_columns(3)
                                .striped(true)
                                .spacing([16.0, 4.0])
                                .show(ui, |ui| {
                                    kv_key_label(ui, pal, "Назначение", false);
                                    kv_key_label(ui, pal, "Шлюз (Next hop)", false);
                                    kv_key_label(ui, pal, "Метрика", false);
                                    ui.end_row();
                                    for r in matching_routes.iter().take(30) {
                                        let dest = format!("{}/{}", r.destination.0, r.prefix_len);
                                        let nh = r
                                            .next_hop
                                            .map(|ip| ip.0.to_string())
                                            .unwrap_or_else(|| "on-link".to_owned());
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(dest).monospace().size(12.5),
                                            )
                                            .extend(),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(nh).monospace().size(12.5),
                                            )
                                            .extend(),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(r.metric.to_string())
                                                    .monospace()
                                                    .size(12.5),
                                            )
                                            .extend(),
                                        );
                                        ui.end_row();
                                    }
                                });
                        });
                    if matching_routes.len() > 30 {
                        ui.label(
                            RichText::new(format!("… и ещё {}", matching_routes.len() - 30))
                                .size(12.5)
                                .color(pal.muted),
                        );
                    }
                }
            });
    });
}

pub fn show(app: &mut NetSenseApp, ui: &mut Ui, pal: &Palette) {
    if !app.adapters_loaded_once && !app.adapters_loading {
        app.start_adapters_refresh(ui.ctx());
    }

    egui::CentralPanel::default()
        .frame(Frame::new().fill(pal.bg).inner_margin(Margin::same(16)))
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Сетевые адаптеры")
                        .size(20.0)
                        .strong()
                        .color(pal.ink),
                );
                ui.add_enabled_ui(!app.adapters_loading, |ui| {
                    if secondary_button_auto(ui, pal, "Обновить", 30.0) {
                        app.start_adapters_refresh(ui.ctx());
                    }
                });
                if app.adapters_loading {
                    ui.spinner();
                }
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
                        .desired_width(ui.available_width().min(260.0)),
                );
                for f in AdapterFilter::ALL {
                    ui.selectable_value(&mut app.adapter_filter, f, f.label_ru());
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

            let avail_w = ui.available_width();
            let avail_h = (ui.available_height() - 8.0).max(200.0);
            if avail_w >= 760.0 {
                let gap = 12.0_f32;
                let list_w = (avail_w * 0.37)
                    .clamp(250.0, 420.0)
                    .min((avail_w - 340.0).max(220.0));
                let detail_w = (avail_w - list_w - gap).max(260.0);
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(list_w, avail_h),
                        Layout::top_down(Align::LEFT),
                        |ui| {
                            render_adapter_list(
                                app,
                                &filtered,
                                ui,
                                pal,
                                (avail_h - 48.0).max(160.0),
                            );
                        },
                    );
                    ui.add_space(gap);
                    ui.allocate_ui_with_layout(
                        Vec2::new(detail_w, avail_h),
                        Layout::top_down(Align::LEFT),
                        |ui| {
                            render_adapter_detail(
                                app,
                                &filtered,
                                ui,
                                pal,
                                (avail_h - 32.0).max(160.0),
                            );
                        },
                    );
                });
            } else {
                ScrollArea::vertical()
                    .id_salt("adapters_stacked_scroll")
                    .show(ui, |ui| {
                        render_adapter_list(app, &filtered, ui, pal, 220.0);
                        ui.add_space(10.0);
                        render_adapter_detail(app, &filtered, ui, pal, 360.0);
                    });
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use ns_model::{IfIndex, Luid, SensitiveIp};
    use ns_platform::AddressEntry;

    #[test]
    fn adapter_status_labels_reflect_actual_state() {
        assert_eq!(adapter_status_meta(true, true, true).2, "Подключён");
        assert_eq!(adapter_status_meta(true, false, false).2, "Нет связи");
        assert_eq!(adapter_status_meta(true, true, false).2, "Нет связи");
        assert_eq!(adapter_status_meta(false, false, false).2, "Отключён");
        assert_eq!(adapter_status_meta(false, true, true).2, "Отключён");
    }

    #[test]
    fn adapter_list_addresses_prefers_ipv4_before_ipv6_link_local() {
        let a = AdapterRecord {
            luid: Luid(1),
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
            mac: None,
            mtu: 65535,
            link_speed_bps: None,
            errors_in: 0,
            errors_out: 0,
            addresses: vec![
                AddressEntry {
                    addr: SensitiveIp("fe80::273d:1af4:4053:3517".parse().unwrap()),
                    prefix_len: 64,
                    dad_state: DadState::Preferred,
                },
                AddressEntry {
                    addr: SensitiveIp("169.254.1.5".parse().unwrap()),
                    prefix_len: 16,
                    dad_state: DadState::Preferred,
                },
                AddressEntry {
                    addr: SensitiveIp("172.19.0.1".parse().unwrap()),
                    prefix_len: 30,
                    dad_state: DadState::Preferred,
                },
            ],
            gateways: vec![],
            dns_servers: vec![],
            dns_suffix: None,
        };
        let (v4, v6) = adapter_list_addresses(&a);
        assert_eq!(v4.as_deref(), Some("172.19.0.1/30"));
        assert_eq!(v6.as_deref(), Some("fe80::273d:1af4:4053:3517/64"));
    }
}
