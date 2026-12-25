use eframe::egui::{
    self, Align2, Button, Color32, CornerRadius, FontId, Frame, Margin, RichText, Stroke, Ui, Vec2,
};

use crate::theme::Palette;

/// Тон статусного индикатора (всегда отображается вместе со значком и текстом).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusTone {
    Ok,
    Warn,
    Err,
    Info,
    Neutral,
}

impl StatusTone {
    pub fn colors(self, pal: &Palette) -> (Color32, Color32) {
        match self {
            Self::Ok => (pal.ok, pal.ok_bg),
            Self::Warn => (pal.warn, pal.warn_bg),
            Self::Err => (pal.err, pal.err_bg),
            Self::Info => (pal.info, pal.info_bg),
            Self::Neutral => (pal.neutral, pal.neutral_bg),
        }
    }
}

pub fn caption(ui: &mut Ui, pal: &Palette, label: &str) {
    ui.label(RichText::new(label).size(13.0).color(pal.muted).strong());
}

pub fn info_tooltip(ui: &mut Ui, pal: &Palette, hint: &str) {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(20.0), egui::Sense::click());
    let active = response.contains_pointer()
        || (response.has_focus() && !ui.input(|i| i.pointer.has_pointer()));
    let (fg, bg) = if active {
        (pal.on_accent, pal.accent)
    } else {
        (pal.accent, pal.surface)
    };
    ui.painter()
        .circle(rect.center(), 8.5, bg, Stroke::new(1.0_f32, pal.accent));
    ui.painter().text(
        rect.center(),
        Align2::CENTER_CENTER,
        "i",
        FontId::proportional(13.5),
        fg,
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), hint));
    if active {
        egui::Tooltip::for_widget(&response)
            .width(310.0)
            .show(|ui| {
                ui.label(hint);
            });
    }
    response.on_hover_cursor(egui::CursorIcon::Help);
}

pub fn primary_action_button(ui: &mut Ui, text: &str, fill: Color32, size: [f32; 2]) -> bool {
    ui.add_sized(
        size,
        Button::new(RichText::new(text).color(Color32::WHITE).strong())
            .fill(fill)
            .corner_radius(6),
    )
    .clicked()
}

pub fn secondary_button(ui: &mut Ui, pal: &Palette, text: &str, size: [f32; 2]) -> bool {
    ui.add_sized(
        size,
        Button::new(RichText::new(text).color(pal.ink))
            .fill(pal.surface)
            .stroke(Stroke::new(1.0_f32, pal.line))
            .corner_radius(6),
    )
    .clicked()
}

pub fn status_badge(ui: &mut Ui, pal: &Palette, tone: StatusTone, icon: &str, text: &str) {
    let (fg, bg) = tone.colors(pal);
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg))
        .corner_radius(6)
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(format!("{icon} {text}"))
                    .size(12.5)
                    .color(fg)
                    .strong(),
            );
        });
}

pub fn card_frame(pal: &Palette) -> Frame {
    Frame::new()
        .fill(pal.surface)
        .stroke(Stroke::new(1.0_f32, pal.line))
        .corner_radius(6)
        .inner_margin(Margin::same(16))
}

pub fn card<R>(ui: &mut Ui, pal: &Palette, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    card_frame(pal).show(ui, add_contents).inner
}

pub fn callout(ui: &mut Ui, pal: &Palette, tone: StatusTone, add_contents: impl FnOnce(&mut Ui)) {
    let (fg, bg) = tone.colors(pal);
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg))
        .corner_radius(6)
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, add_contents);
}

/// Прогресс строго по завершённым этапам (без выдуманных процентов).
pub fn stage_progress(
    ui: &mut Ui,
    pal: &Palette,
    completed_stages: usize,
    total_stages: usize,
    stage_text: &str,
    elapsed_secs: u64,
) {
    let total = total_stages.max(1);
    let done = completed_stages.min(total);
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(
            RichText::new(format!(
                "{stage_text}  ·  Этап {done} из {total}  ·  {}:{:02}",
                elapsed_secs / 60,
                elapsed_secs % 60
            ))
            .color(pal.ink),
        );
    });
    let width = ui.available_width().max(80.0);
    let (track, _) = ui.allocate_exact_size(Vec2::new(width, 6.0), egui::Sense::hover());
    let gap = 4.0_f32;
    let seg_w = ((track.width() - gap * (total.saturating_sub(1) as f32)) / total as f32).max(4.0);
    for i in 0..total {
        let x0 = track.left() + i as f32 * (seg_w + gap);
        let seg = egui::Rect::from_min_size(egui::pos2(x0, track.top()), Vec2::new(seg_w, 6.0));
        let color = if i < done { pal.accent } else { pal.line };
        ui.painter().rect_filled(seg, CornerRadius::same(3), color);
    }
}

pub fn empty_state(ui: &mut Ui, pal: &Palette, title: &str, hint: &str) {
    ui.add_space(32.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(title).size(18.0).color(pal.ink).strong());
        ui.add_space(4.0);
        ui.label(RichText::new(hint).size(14.0).color(pal.muted));
    });
}

/// Тёмно-синяя шапка с мятным акцентом (перенесена из визуальной системы LAN Scanner).
pub fn app_header<R>(
    ui: &mut Ui,
    pal: &Palette,
    title: &str,
    version: &str,
    right_content: impl FnOnce(&mut Ui) -> R,
) {
    egui::Panel::top("ns_app_header")
        .frame(
            Frame::new()
                .fill(pal.header_bg)
                .inner_margin(Margin::symmetric(20, 12)),
        )
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(30.0), egui::Sense::hover());
                let p = ui.painter();
                let c = r.center();
                p.circle_stroke(c, 13.0, Stroke::new(1.5_f32, pal.header_mint));
                p.circle_stroke(c, 7.5, Stroke::new(1.3_f32, pal.header_mint));
                p.circle_filled(c, 2.8, pal.header_mint);
                p.line_segment(
                    [c, c + Vec2::new(10.0, -9.0)],
                    Stroke::new(1.8_f32, pal.header_mint),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(title)
                        .size(20.0)
                        .strong()
                        .color(pal.header_fg),
                );
                ui.label(
                    RichText::new(format!("v{version}"))
                        .size(13.0)
                        .color(pal.header_muted),
                );
                ui.with_layout(
                    egui::Layout::right_to_left(egui::Align::Center),
                    right_content,
                );
            });
        });
}

pub fn header_nav_button(ui: &mut Ui, pal: &Palette, label: &str, selected: bool) -> bool {
    let fill = if selected {
        pal.header_pill_active_bg
    } else {
        pal.header_pill_bg
    };
    let stroke_color = if selected {
        pal.header_mint
    } else {
        pal.header_pill_stroke
    };
    let text_color = if selected {
        pal.header_mint
    } else {
        pal.header_fg
    };
    ui.add(
        Button::new(RichText::new(label).color(text_color).strong())
            .fill(fill)
            .stroke(Stroke::new(1.0_f32, stroke_color))
            .corner_radius(6)
            .min_size(Vec2::new(0.0, 28.0)),
    )
    .clicked()
}

/// Простая программная иконка 64×64 (тёмно-синий фон, мятные кольца и узел).
pub fn render_app_icon() -> egui::IconData {
    let size = 64usize;
    let mut rgba = vec![0u8; size * size * 4];
    let center = (size as f32 - 1.0) * 0.5;
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * size + x) * 4;
            if dist <= 30.0 {
                // Тёмно-синий фон
                let mut color = [25u8, 45, 68, 255];
                // Мятные кольца и центр
                if (dist - 22.0).abs() < 1.8 || (dist - 12.0).abs() < 1.6 || dist < 4.5 {
                    color = [107, 238, 205, 255];
                }
                rgba[idx..idx + 4].copy_from_slice(&color);
            }
        }
    }
    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}
