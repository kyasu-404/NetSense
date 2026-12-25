use eframe::egui::{
    self, Align2, Button, Color32, ColorImage, CornerRadius, FontId, Frame, Margin, RichText,
    Stroke, TextureHandle, TextureOptions, Ui, Vec2,
};

use crate::theme::Palette;

const APP_ICON_RGBA_64: &[u8] = include_bytes!("../assets/netsense-64.rgba");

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
    let label = if icon.is_empty() {
        text.to_owned()
    } else {
        format!("{icon} {text}")
    };
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg))
        .corner_radius(6)
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(label).size(12.5).color(fg).strong());
        });
}

pub fn card_frame(pal: &Palette) -> Frame {
    Frame::new()
        .fill(pal.surface)
        .stroke(Stroke::new(1.0_f32, pal.line))
        .corner_radius(6)
        .inner_margin(Margin::same(14))
}

pub fn card<R>(ui: &mut Ui, pal: &Palette, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    let avail = ui.available_width();
    card_frame(pal)
        .show(ui, |ui| {
            let inner = (avail - 30.0).max(120.0);
            ui.set_min_width(inner);
            ui.set_max_width(inner);
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
            add_contents(ui)
        })
        .inner
}

pub fn callout(ui: &mut Ui, pal: &Palette, tone: StatusTone, add_contents: impl FnOnce(&mut Ui)) {
    let (fg, bg) = tone.colors(pal);
    let avail = ui.available_width();
    Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg))
        .corner_radius(6)
        .inner_margin(Margin::symmetric(12, 8))
        .show(ui, |ui| {
            let inner = (avail - 26.0).max(120.0);
            ui.set_min_width(inner);
            ui.set_max_width(inner);
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
            add_contents(ui);
        });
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
    ui.horizontal_wrapped(|ui| {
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
    ui.add_space(28.0);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(title).size(18.0).color(pal.ink).strong());
        ui.add_space(4.0);
        ui.label(RichText::new(hint).size(14.0).color(pal.muted));
    });
    ui.add_space(28.0);
}

fn header_logo_texture(ctx: &egui::Context) -> TextureHandle {
    let id = egui::Id::unique("ns_header_logo_tex");
    if let Some(tex) = ctx.data(|d| d.get_temp::<TextureHandle>(id)) {
        return tex;
    }
    let img = ColorImage::from_rgba_unmultiplied([64, 64], APP_ICON_RGBA_64);
    let tex = ctx.load_texture("netsense_logo", img, TextureOptions::LINEAR);
    ctx.data_mut(|d| d.insert_temp(id, tex.clone()));
    tex
}

/// Адаптивная тёмно-синяя шапка с логотипом NetSense и навигацией (не накладывается на узких окнах и при масштабировании DPI).
pub fn app_header(
    ui: &mut Ui,
    pal: &Palette,
    title: &str,
    version: &str,
    nav_items: &[(&str, bool)],
) -> Option<usize> {
    let mut clicked = None;
    egui::Panel::top("ns_app_header")
        .frame(
            Frame::new()
                .fill(pal.header_bg)
                .inner_margin(Margin::symmetric(16, 10)),
        )
        .show(ui, |ui| {
            let wide = ui.available_width() >= 680.0;
            let tex = header_logo_texture(ui.ctx());
            if wide {
                ui.horizontal(|ui| {
                    ui.image((tex.id(), Vec2::splat(30.0)));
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
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        for (idx, &(label, selected)) in nav_items.iter().enumerate().rev() {
                            if header_nav_button(ui, pal, label, selected) {
                                clicked = Some(idx);
                            }
                        }
                    });
                });
            } else {
                ui.horizontal(|ui| {
                    ui.image((tex.id(), Vec2::splat(26.0)));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(title)
                            .size(19.0)
                            .strong()
                            .color(pal.header_fg),
                    );
                    ui.label(
                        RichText::new(format!("v{version}"))
                            .size(12.5)
                            .color(pal.header_muted),
                    );
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    for (idx, &(label, selected)) in nav_items.iter().enumerate() {
                        if header_nav_button(ui, pal, label, selected) {
                            clicked = Some(idx);
                        }
                    }
                });
            }
        });
    clicked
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

/// Иконка окна 64×64 из встроенного ресурса `assets/netsense-64.rgba`.
pub fn render_app_icon() -> egui::IconData {
    egui::IconData {
        rgba: APP_ICON_RGBA_64.to_vec(),
        width: 64,
        height: 64,
    }
}
