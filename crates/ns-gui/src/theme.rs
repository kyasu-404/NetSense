use eframe::egui::{self, Color32, Stroke, Theme, ThemePreference, Vec2, Visuals};
use serde::{Deserialize, Serialize};

/// Режим темы оформления приложения.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    pub fn label_ru(self) -> &'static str {
        match self {
            Self::System => "Системная",
            Self::Light => "Светлая",
            Self::Dark => "Тёмная",
        }
    }
}

impl From<ThemeMode> for ThemePreference {
    fn from(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::System => Self::System,
            ThemeMode::Light => Self::Light,
            ThemeMode::Dark => Self::Dark,
        }
    }
}

/// Семантическая палитра приложения (стиль перенесён из LAN Scanner с поддержкой светлой и тёмной тем).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub header_bg: Color32,
    pub header_fg: Color32,
    pub header_muted: Color32,
    pub header_mint: Color32,
    pub header_pill_bg: Color32,
    pub header_pill_active_bg: Color32,
    pub header_pill_stroke: Color32,
    pub bg: Color32,
    pub surface: Color32,
    pub surface_alt: Color32,
    pub ink: Color32,
    pub muted: Color32,
    pub line: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub selection_bg: Color32,
    pub hover_tint: Color32,
    pub ok: Color32,
    pub ok_bg: Color32,
    pub warn: Color32,
    pub warn_bg: Color32,
    pub err: Color32,
    pub err_bg: Color32,
    pub info: Color32,
    pub info_bg: Color32,
    pub neutral: Color32,
    pub neutral_bg: Color32,
    pub on_accent: Color32,
}

impl Palette {
    pub fn light() -> Self {
        Self {
            header_bg: Color32::from_rgb(25, 45, 68),
            header_fg: Color32::WHITE,
            header_muted: Color32::from_rgb(168, 193, 217),
            header_mint: Color32::from_rgb(107, 238, 205),
            header_pill_bg: Color32::from_rgb(38, 63, 90),
            header_pill_active_bg: Color32::from_rgb(52, 85, 118),
            header_pill_stroke: Color32::from_rgb(70, 104, 138),
            bg: Color32::from_rgb(241, 246, 250),
            surface: Color32::WHITE,
            surface_alt: Color32::from_rgb(246, 249, 252),
            ink: Color32::from_rgb(25, 45, 68),
            muted: Color32::from_rgb(84, 105, 127),
            line: Color32::from_rgb(217, 227, 236),
            accent: Color32::from_rgb(18, 96, 198),
            accent_hover: Color32::from_rgb(14, 78, 165),
            selection_bg: Color32::from_rgb(197, 224, 255),
            hover_tint: Color32::from_rgba_unmultiplied(25, 115, 220, 18),
            ok: Color32::from_rgb(3, 124, 96),
            ok_bg: Color32::from_rgb(220, 247, 238),
            warn: Color32::from_rgb(146, 81, 4),
            warn_bg: Color32::from_rgb(254, 243, 212),
            err: Color32::from_rgb(177, 50, 45),
            err_bg: Color32::from_rgb(253, 228, 226),
            info: Color32::from_rgb(12, 88, 152),
            info_bg: Color32::from_rgb(222, 239, 253),
            neutral: Color32::from_rgb(71, 85, 105),
            neutral_bg: Color32::from_rgb(226, 232, 240),
            on_accent: Color32::WHITE,
        }
    }

    pub fn dark() -> Self {
        Self {
            header_bg: Color32::from_rgb(16, 30, 46),
            header_fg: Color32::from_rgb(238, 244, 250),
            header_muted: Color32::from_rgb(154, 179, 204),
            header_mint: Color32::from_rgb(107, 238, 205),
            header_pill_bg: Color32::from_rgb(26, 46, 68),
            header_pill_active_bg: Color32::from_rgb(41, 69, 98),
            header_pill_stroke: Color32::from_rgb(61, 92, 124),
            bg: Color32::from_rgb(15, 23, 34),
            surface: Color32::from_rgb(24, 34, 48),
            surface_alt: Color32::from_rgb(19, 28, 40),
            ink: Color32::from_rgb(230, 237, 245),
            muted: Color32::from_rgb(155, 172, 192),
            line: Color32::from_rgb(46, 60, 78),
            accent: Color32::from_rgb(91, 160, 245),
            accent_hover: Color32::from_rgb(120, 178, 248),
            selection_bg: Color32::from_rgb(35, 71, 117),
            hover_tint: Color32::from_rgba_unmultiplied(107, 176, 255, 24),
            ok: Color32::from_rgb(102, 224, 178),
            ok_bg: Color32::from_rgb(13, 54, 43),
            warn: Color32::from_rgb(250, 204, 99),
            warn_bg: Color32::from_rgb(66, 46, 13),
            err: Color32::from_rgb(248, 133, 128),
            err_bg: Color32::from_rgb(68, 25, 25),
            info: Color32::from_rgb(125, 201, 252),
            info_bg: Color32::from_rgb(17, 48, 76),
            neutral: Color32::from_rgb(189, 201, 214),
            neutral_bg: Color32::from_rgb(43, 55, 71),
            on_accent: Color32::WHITE,
        }
    }
}

pub fn palette_for(ctx: &egui::Context) -> Palette {
    if ctx.theme() == Theme::Dark {
        Palette::dark()
    } else {
        Palette::light()
    }
}

fn build_visuals(base: Visuals, pal: Palette) -> Visuals {
    let mut v = base;
    v.override_text_color = Some(pal.ink);
    v.panel_fill = pal.bg;
    v.window_fill = pal.surface;
    v.extreme_bg_color = pal.surface;
    v.faint_bg_color = pal.surface_alt;
    v.selection.bg_fill = pal.selection_bg;
    v.selection.stroke = Stroke::new(1.5_f32, pal.accent);
    v.widgets.noninteractive.bg_fill = pal.surface;
    v.widgets.noninteractive.weak_bg_fill = pal.surface_alt;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.line);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.ink);
    v.widgets.inactive.weak_bg_fill = pal.surface_alt;
    v.widgets.inactive.bg_fill = pal.surface_alt;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, pal.line);
    v.widgets.inactive.corner_radius = egui::CornerRadius::same(6);
    v.widgets.hovered.weak_bg_fill = pal.selection_bg;
    v.widgets.hovered.bg_fill = pal.selection_bg;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, pal.accent);
    v.widgets.hovered.corner_radius = egui::CornerRadius::same(6);
    v.widgets.active.bg_fill = pal.accent;
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, pal.accent);
    v.widgets.active.corner_radius = egui::CornerRadius::same(6);
    v.window_corner_radius = egui::CornerRadius::same(6);
    v.window_stroke = Stroke::new(1.0_f32, pal.line);
    v
}

/// Настраивает единую сетку (8 px), скругление (6 px), шрифты и обе темы (светлую и тёмную).
pub fn configure_style(ctx: &egui::Context, mode: ThemeMode) {
    ctx.set_visuals_of(
        Theme::Light,
        build_visuals(Visuals::light(), Palette::light()),
    );
    ctx.set_visuals_of(Theme::Dark, build_visuals(Visuals::dark(), Palette::dark()));
    ctx.set_theme(mode);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = Vec2::new(8.0, 8.0);
        s.spacing.interact_size.y = 28.0;
        s.spacing.button_padding = Vec2::new(10.0, 6.0);
        s.spacing.combo_width = 120.0;
        if let Some(f) = s.text_styles.get_mut(&egui::TextStyle::Body) {
            f.size = 14.5;
        }
        if let Some(f) = s.text_styles.get_mut(&egui::TextStyle::Button) {
            f.size = 14.5;
        }
        if let Some(f) = s.text_styles.get_mut(&egui::TextStyle::Monospace) {
            f.size = 13.5;
        }
        if let Some(f) = s.text_styles.get_mut(&egui::TextStyle::Small) {
            f.size = 12.5;
        }
        if let Some(f) = s.text_styles.get_mut(&egui::TextStyle::Heading) {
            f.size = 19.0;
        }
    });
}

pub fn apply_theme_mode(ctx: &egui::Context, mode: ThemeMode) {
    ctx.set_theme(mode);
}
