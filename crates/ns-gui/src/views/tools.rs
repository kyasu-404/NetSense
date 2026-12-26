use std::net::IpAddr;

use eframe::egui::{self, Frame, Margin, RichText, ScrollArea, Ui};
use ns_model::{DnsOutcomeKind, Observation, SensitiveIp, TcpResultKind, TlsErrorKind};

use crate::components::{
    StatusTone, callout, caption, card, empty_state, kv_key_label, kv_layout_metrics,
    primary_action_button_auto, secondary_button_auto, status_badge,
};
use crate::state::{NetSenseApp, ToolKind, ToolResultRecord, ToolTableData};
use crate::theme::Palette;
use crate::views::{adapter_label_or_luid, check_status_meta};

fn ip_category_ru(ip: IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                "Loopback"
            } else if v4.is_link_local() {
                "Link-local (APIPA)"
            } else if v4.is_private() {
                "Частный (RFC 1918)"
            } else if v4.is_unspecified() {
                "Не задан"
            } else {
                "Публичный"
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                "Loopback"
            } else if v6.is_unicast_link_local() {
                "Link-local"
            } else if v6.is_unique_local() {
                "ULA (частный)"
            } else if v6.is_unspecified() {
                "Не задан"
            } else {
                "Глобальный"
            }
        }
    }
}

fn render_ping_table(
    ui: &mut Ui,
    pal: &Palette,
    target_ip: IpAddr,
    probes: &[ns_checks::PingProbe],
    obs: &Observation,
) {
    let rtts: Vec<u32> = probes.iter().filter_map(|p| p.rtt_ms).collect();
    let min_rtt = rtts.iter().copied().min();
    let max_rtt = rtts.iter().copied().max();
    let avg_rtt = if !rtts.is_empty() {
        Some((rtts.iter().map(|&v| u64::from(v)).sum::<u64>() / rtts.len() as u64) as u32)
    } else {
        None
    };

    if let Observation::Icmp {
        sent,
        received,
        loss_pct,
        ..
    } = obs
    {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("Цель: {target_ip}"))
                    .monospace()
                    .strong(),
            );
            ui.label(
                RichText::new(format!(
                    "·  Отправлено: {sent}  ·  Получено: {received}  ·  Потери: {}%",
                    loss_pct.unwrap_or(0)
                ))
                .color(pal.ink),
            );
            if let (Some(mn), Some(av), Some(mx)) = (min_rtt, avg_rtt, max_rtt) {
                ui.label(
                    RichText::new(format!("·  RTT мин/сред/макс: {mn}/{av}/{mx} мс"))
                        .color(pal.muted),
                );
            }
        });
        ui.add_space(6.0);
    }

    ScrollArea::horizontal()
        .id_salt("tool_ping_table_hscroll")
        .show(ui, |ui| {
            egui::Grid::new("tool_ping_table")
                .num_columns(4)
                .striped(true)
                .min_col_width(72.0)
                .spacing([20.0, 6.0])
                .show(ui, |ui| {
                    kv_key_label(ui, pal, "Проба", false);
                    kv_key_label(ui, pal, "Ответчик", false);
                    kv_key_label(ui, pal, "RTT", false);
                    kv_key_label(ui, pal, "Статус", false);
                    ui.end_row();

                    for p in probes {
                        ui.label(RichText::new(format!("#{}", p.seq)).monospace());
                        let who = p
                            .responder
                            .map(|a| a.0.to_string())
                            .unwrap_or_else(|| "—".to_owned());
                        ui.add(egui::Label::new(RichText::new(who).monospace()).extend());
                        let rtt = p
                            .rtt_ms
                            .map(|ms| format!("{ms} мс"))
                            .unwrap_or_else(|| "—".to_owned());
                        ui.add(egui::Label::new(RichText::new(rtt).monospace()).extend());
                        if p.replied {
                            status_badge(ui, pal, StatusTone::Ok, "✓", "Ответ");
                        } else if let Some(err) = &p.error {
                            status_badge(
                                ui,
                                pal,
                                StatusTone::Err,
                                "✕",
                                &format!("Ошибка ({})", err.code),
                            );
                        } else {
                            status_badge(ui, pal, StatusTone::Err, "✕", "Таймаут");
                        }
                        ui.end_row();
                    }
                });
        });
}

fn render_dns_table(ui: &mut Ui, pal: &Palette, obs: &Observation) {
    let (query_name, server_str, outcome, rcode, addrs): (
        &str,
        String,
        DnsOutcomeKind,
        Option<u32>,
        &[SensitiveIp],
    ) = match obs {
        Observation::DnsSystem {
            name,
            outcome,
            rcode,
            addrs,
            ..
        } => (
            &name.0,
            "Системный (Windows)".to_owned(),
            *outcome,
            *rcode,
            addrs,
        ),
        Observation::DnsDirect {
            name,
            server,
            outcome,
            rcode,
            addrs,
            ..
        } => (&name.0, server.0.to_string(), *outcome, *rcode, addrs),
        _ => return,
    };

    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!("Имя: {query_name}"))
                .monospace()
                .strong(),
        );
        ui.label(RichText::new(format!("·  Сервер: {server_str}")).color(pal.ink));
        ui.label(
            RichText::new(format!(
                "·  Результат: {outcome:?}  ·  RCODE: {}",
                rcode
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "—".to_owned())
            ))
            .color(pal.muted),
        );
    });
    ui.add_space(6.0);

    if addrs.is_empty() {
        ui.label(RichText::new("IP-адреса не возвращены.").color(pal.muted));
        return;
    }

    ScrollArea::horizontal()
        .id_salt("tool_dns_table_hscroll")
        .show(ui, |ui| {
            egui::Grid::new("tool_dns_table")
                .num_columns(4)
                .striped(true)
                .min_col_width(64.0)
                .spacing([20.0, 6.0])
                .show(ui, |ui| {
                    kv_key_label(ui, pal, "#", false);
                    kv_key_label(ui, pal, "Семейство", false);
                    kv_key_label(ui, pal, "IP-адрес", false);
                    kv_key_label(ui, pal, "Категория", false);
                    ui.end_row();

                    for (idx, ip) in addrs.iter().enumerate() {
                        ui.label(RichText::new(format!("{}", idx + 1)).monospace());
                        let fam = if ip.0.is_ipv4() {
                            "IPv4 (A)"
                        } else {
                            "IPv6 (AAAA)"
                        };
                        ui.add(egui::Label::new(fam).extend());
                        ui.add(
                            egui::Label::new(RichText::new(ip.0.to_string()).monospace()).extend(),
                        );
                        ui.add(egui::Label::new(ip_category_ru(ip.0)).extend());
                        ui.end_row();
                    }
                });
        });
}

fn render_traceroute_table(
    ui: &mut Ui,
    pal: &Palette,
    target_ip: IpAddr,
    hops: &[ns_checks::TraceHop],
) {
    let reached = hops.iter().any(|h| h.reached);
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!("Цель: {target_ip}"))
                .monospace()
                .strong(),
        );
        ui.label(
            RichText::new(format!(
                "·  Переходов: {}  ·  {}",
                hops.len(),
                if reached {
                    "Цель достигнута"
                } else {
                    "Цель не достигнута"
                }
            ))
            .color(pal.ink),
        );
    });
    ui.add_space(6.0);

    if hops.is_empty() {
        ui.label(RichText::new("Нет данных трассировки.").color(pal.muted));
        return;
    }

    ScrollArea::horizontal()
        .id_salt("tool_trace_table_hscroll")
        .show(ui, |ui| {
            egui::Grid::new("tool_trace_table")
                .num_columns(4)
                .striped(true)
                .min_col_width(64.0)
                .spacing([20.0, 6.0])
                .show(ui, |ui| {
                    kv_key_label(ui, pal, "Хоп", false);
                    kv_key_label(ui, pal, "Узел", false);
                    kv_key_label(ui, pal, "RTT", false);
                    kv_key_label(ui, pal, "Статус", false);
                    ui.end_row();

                    for h in hops {
                        ui.label(RichText::new(format!("{}", h.ttl)).monospace());
                        let who = h
                            .responder
                            .map(|ip| ip.0.to_string())
                            .unwrap_or_else(|| "*".to_owned());
                        ui.add(egui::Label::new(RichText::new(who).monospace()).extend());
                        let rtt = h
                            .rtt_ms
                            .map(|ms| format!("{ms} мс"))
                            .unwrap_or_else(|| "—".to_owned());
                        ui.add(egui::Label::new(RichText::new(rtt).monospace()).extend());
                        if h.reached {
                            status_badge(ui, pal, StatusTone::Ok, "✓", "Цель");
                        } else if h.responder.is_some() {
                            status_badge(ui, pal, StatusTone::Info, "•", "Транзит");
                        } else {
                            status_badge(ui, pal, StatusTone::Neutral, "—", "Нет ответа");
                        }
                        ui.end_row();
                    }
                });
        });
}

fn render_mtu_table(
    ui: &mut Ui,
    pal: &Palette,
    target_ip: IpAddr,
    iface_mtu: u32,
    probes: &[ns_checks::MtuProbe],
    obs: &Observation,
) {
    if let Observation::PathMtu {
        max_ok,
        full_ok,
        too_big,
        ..
    } = obs
    {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("Цель: {target_ip}"))
                    .monospace()
                    .strong(),
            );
            ui.label(format!("·  MTU интерфейса: {iface_mtu} байт"));
            if let Some(max) = max_ok {
                ui.label(
                    RichText::new(format!("·  Макс. проходящий: {max} байт"))
                        .strong()
                        .color(if *full_ok == Some(true) {
                            pal.ok
                        } else {
                            pal.warn
                        }),
                );
            }
            if *too_big == Some(true) {
                status_badge(ui, pal, StatusTone::Warn, "⚠", "ICMP Too Big");
            }
        });
        ui.add_space(6.0);
    }

    if probes.is_empty() {
        ui.label(RichText::new("Пробы не выполнялись.").color(pal.muted));
        return;
    }

    ScrollArea::horizontal()
        .id_salt("tool_mtu_table_hscroll")
        .show(ui, |ui| {
            egui::Grid::new("tool_mtu_table")
                .num_columns(5)
                .striped(true)
                .min_col_width(64.0)
                .spacing([18.0, 6.0])
                .show(ui, |ui| {
                    kv_key_label(ui, pal, "#", false);
                    kv_key_label(ui, pal, "Размер пакета", false);
                    kv_key_label(ui, pal, "Payload", false);
                    kv_key_label(ui, pal, "RTT", false);
                    kv_key_label(ui, pal, "Результат", false);
                    ui.end_row();

                    for (idx, p) in probes.iter().enumerate() {
                        ui.label(RichText::new(format!("{}", idx + 1)).monospace());
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("{} байт", p.total_bytes)).monospace(),
                            )
                            .extend(),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("{} байт", p.payload_size)).monospace(),
                            )
                            .extend(),
                        );
                        let rtt = p
                            .rtt_ms
                            .map(|ms| format!("{ms} мс"))
                            .unwrap_or_else(|| "—".to_owned());
                        ui.add(egui::Label::new(RichText::new(rtt).monospace()).extend());
                        if p.replied {
                            status_badge(ui, pal, StatusTone::Ok, "✓", "Прошёл");
                        } else if p.too_big {
                            status_badge(ui, pal, StatusTone::Warn, "⚠", "ICMP Too Big");
                        } else if let Some(err) = &p.error {
                            status_badge(
                                ui,
                                pal,
                                StatusTone::Err,
                                "✕",
                                &format!("Ошибка ({})", err.code),
                            );
                        } else {
                            status_badge(ui, pal, StatusTone::Err, "✕", "Не прошёл");
                        }
                        ui.end_row();
                    }
                });
        });
}

fn render_kv_result(ui: &mut Ui, pal: &Palette, id: &str, rows: &[(&str, String)]) {
    let keys: Vec<&str> = rows.iter().map(|(k, _)| *k).collect();
    let (stacked, key_w, val_w) = kv_layout_metrics(ui, &keys, 180.0);
    if stacked {
        for (k, v) in rows {
            kv_key_label(ui, pal, k, true);
            ui.label(RichText::new(v).monospace());
            ui.add_space(4.0);
        }
    } else {
        egui::Grid::new(id)
            .num_columns(2)
            .min_col_width(key_w)
            .striped(true)
            .spacing([16.0, 6.0])
            .show(ui, |ui| {
                for (k, v) in rows {
                    kv_key_label(ui, pal, k, false);
                    ui.vertical(|ui| {
                        ui.set_max_width(val_w);
                        ui.label(RichText::new(v).monospace());
                    });
                    ui.end_row();
                }
            });
    }
}

fn render_tool_result_body(ui: &mut Ui, pal: &Palette, rec: &ToolResultRecord) {
    match &rec.table {
        ToolTableData::Ping { target_ip, probes } => {
            render_ping_table(ui, pal, *target_ip, probes, &rec.result.observation);
        }
        ToolTableData::Traceroute { target_ip, hops } => {
            render_traceroute_table(ui, pal, *target_ip, hops);
        }
        ToolTableData::Mtu {
            target_ip,
            iface_mtu,
            probes,
        } => {
            render_mtu_table(
                ui,
                pal,
                *target_ip,
                *iface_mtu,
                probes,
                &rec.result.observation,
            );
        }
        ToolTableData::Dns => {
            render_dns_table(ui, pal, &rec.result.observation);
        }
        ToolTableData::Tcp => {
            if let Observation::Tcp {
                target,
                port,
                outcome,
                rtt_ms,
                ..
            } = &rec.result.observation
            {
                let outcome_ru = match outcome {
                    TcpResultKind::Ok => "Соединение установлено",
                    TcpResultKind::Refused => "Соединение отклонено (Refused)",
                    TcpResultKind::Timeout => "Таймаут",
                    TcpResultKind::Unreachable => "Узел/сеть недоступны",
                    TcpResultKind::Denied => "Заблокировано политикой",
                };
                let rows = vec![
                    ("Адрес", format!("{}:{port}", target.0)),
                    ("Результат", outcome_ru.to_owned()),
                    (
                        "RTT",
                        rtt_ms
                            .map(|ms| format!("{ms} мс"))
                            .unwrap_or_else(|| "—".to_owned()),
                    ),
                ];
                render_kv_result(ui, pal, "tool_tcp_kv", &rows);
            } else {
                ui.label(RichText::new(&rec.summary_text).monospace().color(pal.ink));
            }
        }
        ToolTableData::Http => {
            if let Observation::Http {
                url,
                status_code,
                via_proxy,
                redirect,
                tls_error,
                date_skew_s,
                location_header,
                ..
            } = &rec.result.observation
            {
                let mut rows = vec![
                    ("URL", url.0.clone()),
                    (
                        "HTTP-статус",
                        status_code
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "нет ответа".to_owned()),
                    ),
                    (
                        "TLS",
                        if *tls_error == TlsErrorKind::None {
                            "OK".to_owned()
                        } else {
                            format!("{tls_error:?}")
                        },
                    ),
                    (
                        "Редирект",
                        if *redirect {
                            location_header
                                .as_ref()
                                .map(|u| format!("да → {}", u.0))
                                .unwrap_or_else(|| "да".to_owned())
                        } else {
                            "нет".to_owned()
                        },
                    ),
                    (
                        "Через прокси",
                        if *via_proxy { "да" } else { "нет" }.to_owned(),
                    ),
                ];
                if let Some(skew) = date_skew_s {
                    rows.push(("Расхождение времени", format!("{skew} с")));
                }
                render_kv_result(ui, pal, "tool_http_kv", &rows);
            } else {
                ui.label(RichText::new(&rec.summary_text).monospace().color(pal.ink));
            }
        }
    }
}

pub fn show(app: &mut NetSenseApp, ui: &mut Ui, pal: &Palette) {
    if !app.adapters_loaded_once && !app.adapters_loading {
        app.start_adapters_refresh(ui.ctx());
    }

    egui::CentralPanel::default()
        .frame(Frame::new().fill(pal.bg).inner_margin(Margin::same(16)))
        .show(ui, |ui| {
            ScrollArea::vertical()
                .id_salt("tools_main_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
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
                    });
                    ui.add_space(6.0);

                    ui.horizontal_wrapped(|ui| {
                        for kind in ToolKind::ALL {
                            ui.selectable_value(&mut app.tool_kind, kind, kind.label_ru());
                        }
                    });
                    ui.add_space(6.0);

                    // Компактная панель ввода (1–2 строки на широком окне, адаптивный перенос на узком)
                    let mut submit_requested = false;
                    card(ui, pal, |ui| {
                        let running = app.is_tool_running();
                        ui.horizontal_wrapped(|ui| {
                            ui.add_enabled_ui(!running, |ui| {
                                let target_label = match app.tool_kind {
                                    ToolKind::Dns => "Домен:",
                                    ToolKind::Http => "URL:",
                                    _ => "Цель:",
                                };
                                caption(ui, pal, target_label);
                                let input_w = ui.available_width().clamp(140.0, 250.0);
                                let resp = ui.add(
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
                                if resp.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                {
                                    submit_requested = true;
                                }

                                match app.tool_kind {
                                    ToolKind::Ping => {
                                        caption(ui, pal, "Проб:");
                                        ui.add(
                                            egui::DragValue::new(&mut app.tool_ping_count)
                                                .range(1..=10),
                                        );
                                    }
                                    ToolKind::Tcp => {
                                        caption(ui, pal, "Порт:");
                                        let p_resp = ui.add(
                                            egui::TextEdit::singleline(&mut app.tool_port)
                                                .desired_width(72.0),
                                        );
                                        if p_resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                        {
                                            submit_requested = true;
                                        }
                                    }
                                    ToolKind::Dns => {
                                        caption(ui, pal, "DNS:");
                                        ui.add(
                                            egui::TextEdit::singleline(&mut app.tool_dns_server)
                                                .hint_text("системный")
                                                .desired_width(140.0),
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
                                    .width(ui.available_width().clamp(120.0, 180.0))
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

                            if running {
                                if primary_action_button_auto(ui, "Отменить", pal.err, 30.0) {
                                    app.cancel_tool();
                                }
                                ui.spinner();
                                let secs =
                                    app.tool_started.map(|t| t.elapsed().as_secs()).unwrap_or(0);
                                ui.label(format!("Выполнение… ({secs} с)"));
                            } else if primary_action_button_auto(ui, "Выполнить", pal.accent, 30.0)
                            {
                                submit_requested = true;
                            }
                        });
                    });

                    if submit_requested && !app.is_tool_running() {
                        app.start_tool(ui.ctx());
                    }

                    if let Some(err) = &app.tool_error {
                        ui.add_space(8.0);
                        callout(ui, pal, StatusTone::Warn, |ui| {
                            ui.label(RichText::new(err).color(pal.warn));
                        });
                    }

                    // Полноширинная область результатов под формой
                    ui.add_space(10.0);
                    let mut repeat_clicked = false;
                    let mut copy_text_req: Option<String> = None;
                    let running = app.is_tool_running();
                    card(ui, pal, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            caption(ui, pal, "Результат проверки");
                            if let Some(rec) = &app.tool_last_result {
                                let (tone, icon, lbl) = check_status_meta(rec.result.status);
                                status_badge(ui, pal, tone, icon, lbl);
                                ui.label(
                                    RichText::new(format!(
                                        "{} ({})  ·  {} мс",
                                        rec.kind.label_ru(),
                                        rec.target_label,
                                        rec.result.duration_ms
                                    ))
                                    .size(12.5)
                                    .color(pal.muted),
                                );
                                let adapter_str = adapter_label_or_luid(
                                    rec.result.path.iface.or(rec.result.scope.iface),
                                    &[],
                                    &app.adapters,
                                    false,
                                );
                                if adapter_str != "—" {
                                    ui.label(
                                        RichText::new(format!("·  Адаптер: {adapter_str}"))
                                            .size(12.5)
                                            .color(pal.muted),
                                    );
                                }
                                ui.add_space(6.0);
                                ui.add_enabled_ui(!running, |ui| {
                                    if secondary_button_auto(ui, pal, "Повторить", 26.0) {
                                        repeat_clicked = true;
                                    }
                                });
                                if secondary_button_auto(ui, pal, "Копировать результат", 26.0) {
                                    copy_text_req = Some(rec.summary_text.clone());
                                }
                                if let Some(notice) = &app.tool_copy_notice {
                                    ui.label(RichText::new(notice).size(12.5).color(pal.ok));
                                }
                            }
                        });

                        ui.add_space(8.0);
                        if let Some(rec) = &app.tool_last_result {
                            render_tool_result_body(ui, pal, rec);
                            if let Some(err) = &rec.result.os_error {
                                ui.add_space(6.0);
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
                        } else {
                            empty_state(
                                ui,
                                pal,
                                "Нет результатов",
                                "Выберите инструмент, укажите цель и нажмите «Выполнить».",
                            );
                        }
                    });

                    if let Some(txt) = copy_text_req {
                        ui.ctx().copy_text(txt);
                        app.tool_copy_notice = Some("Скопировано".to_owned());
                    }
                    if repeat_clicked && !app.is_tool_running() {
                        app.start_tool(ui.ctx());
                    }
                });
        });
}
