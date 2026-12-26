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

pub fn measure_text_width(ui: &Ui, text: &str, font_id: FontId) -> f32 {
    ui.painter()
        .layout_no_wrap(text.to_owned(), font_id, Color32::WHITE)
        .size()
        .x
}

pub fn measure_max_label_width(ui: &Ui, labels: &[&str], font_size: f32) -> f32 {
    let font_id = FontId::proportional(font_size);
    labels
        .iter()
        .map(|s| measure_text_width(ui, s, font_id.clone()))
        .fold(0.0_f32, f32::max)
}

/// Вычисляет параметры адаптивной 2-колоночной таблицы «ключ — значение»:
/// `(stacked, key_col_w, val_col_w)`. Если не хватает ширины для ключа и значения рядом,
/// возвращает `stacked = true` для вертикального стека подпись-над-значением.
pub fn kv_layout_metrics(ui: &Ui, keys: &[&str], min_val_width: f32) -> (bool, f32, f32) {
    let avail = ui.available_width().max(120.0);
    let max_key = measure_max_label_width(ui, keys, 13.0) + 8.0;
    let spacing = 16.0;
    let stacked = avail < max_key + spacing + min_val_width;
    let key_w = max_key.min((avail * 0.48).max(90.0));
    let val_w = (avail - key_w - spacing).max(120.0);
    (stacked, key_w, val_w)
}

pub fn kv_key_label(ui: &mut Ui, pal: &Palette, text: &str, stacked: bool) {
    let rt = RichText::new(text).size(13.0).color(pal.muted).strong();
    if stacked {
        ui.add(egui::Label::new(rt).wrap());
    } else {
        ui.add(egui::Label::new(rt).extend());
    }
}

pub fn adaptive_button_wrap(ui: &Ui, text: &str) -> egui::TextWrapMode {
    let font_id = egui::TextStyle::Button.resolve(ui.style());
    let text_w = measure_text_width(ui, text, font_id);
    let needed = text_w + ui.spacing().button_padding.x * 2.0 + 6.0;
    let container_w = ui.max_rect().width().max(ui.available_width());
    if needed <= container_w {
        egui::TextWrapMode::Extend
    } else {
        egui::TextWrapMode::Wrap
    }
}

fn adaptive_inline_wrap(ui: &Ui, text: &str, font_size: f32, extra_px: f32) -> egui::TextWrapMode {
    let text_w = measure_text_width(ui, text, FontId::proportional(font_size));
    let container_w = ui.max_rect().width().max(ui.available_width());
    if text_w + extra_px <= container_w {
        egui::TextWrapMode::Extend
    } else {
        egui::TextWrapMode::Wrap
    }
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

pub fn primary_action_button_auto(ui: &mut Ui, text: &str, fill: Color32, min_height: f32) -> bool {
    let wrap = adaptive_button_wrap(ui, text);
    ui.add(
        Button::new(RichText::new(text).color(Color32::WHITE).strong())
            .wrap_mode(wrap)
            .fill(fill)
            .corner_radius(6)
            .min_size(Vec2::new(0.0, min_height)),
    )
    .clicked()
}

pub fn primary_action_button_full(ui: &mut Ui, text: &str, fill: Color32, min_height: f32) -> bool {
    let wrap = adaptive_button_wrap(ui, text);
    let width = ui.available_width().max(80.0);
    ui.add(
        Button::new(RichText::new(text).color(Color32::WHITE).strong())
            .wrap_mode(wrap)
            .fill(fill)
            .corner_radius(6)
            .min_size(Vec2::new(width, min_height)),
    )
    .clicked()
}

pub fn secondary_button_auto(ui: &mut Ui, pal: &Palette, text: &str, min_height: f32) -> bool {
    let wrap = adaptive_button_wrap(ui, text);
    ui.add(
        Button::new(RichText::new(text).color(pal.ink))
            .wrap_mode(wrap)
            .fill(pal.surface)
            .stroke(Stroke::new(1.0_f32, pal.line))
            .corner_radius(6)
            .min_size(Vec2::new(0.0, min_height)),
    )
    .clicked()
}

pub fn compact_button(ui: &mut Ui, pal: &Palette, text: &str) -> bool {
    let wrap = adaptive_inline_wrap(ui, text, 12.5, 20.0);
    ui.add(
        Button::new(RichText::new(text).size(12.5).color(pal.ink))
            .wrap_mode(wrap)
            .fill(pal.surface)
            .stroke(Stroke::new(1.0_f32, pal.line))
            .corner_radius(5)
            .min_size(Vec2::new(0.0, 24.0)),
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
    let font_id = FontId::proportional(12.5);
    let pad_x = 8.0_f32;
    let pad_y = 3.0_f32;
    let max_text_w =
        (ui.max_rect().width().max(ui.available_width()) - pad_x * 2.0 - 2.0).max(40.0);
    let galley = ui.painter().layout(label, font_id, fg, max_text_w);
    let desired = Vec2::new(
        galley.size().x + pad_x * 2.0,
        (galley.size().y + pad_y * 2.0).max(22.0),
    );
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().rect(
            rect,
            CornerRadius::same(6),
            bg,
            Stroke::new(1.0_f32, fg),
            egui::StrokeKind::Inside,
        );
        let text_pos = egui::pos2(rect.left() + pad_x, rect.center().y - galley.size().y * 0.5);
        ui.painter().galley(text_pos, galley, fg);
    }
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
