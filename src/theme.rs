//! Single dark theme, applied globally, plus the bundled fonts: Inter for
//! the interface, Zilla Slab Bold for the logo and wordmark.
//!
//! Graphite & gold palette, built on the 60-30-10 rule: neutral graphite
//! for the window (60 %), lighter graphite for the navigation selection,
//! cards and surfaces (30 %), and a single gold accent #E9B949 (10 %) for
//! the main action, the current page and the key values.

use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Stroke, TextStyle};

// --- Brand palette -------------------------------------------------------
/// Graphite: cards, surfaces, the selected navigation entry.
pub const GRAPHITE: Color32 = Color32::from_rgb(0x28, 0x28, 0x2E);
/// Buttons and fields at rest.
pub const GRAPHITE_LIGHT: Color32 = Color32::from_rgb(0x32, 0x32, 0x39);
/// The single accent.
pub const GOLD: Color32 = Color32::from_rgb(0xE9, 0xB9, 0x49);

// --- Navigation ------------------------------------------------------------
pub const NAV_BG: Color32 = Color32::from_rgb(0x14, 0x14, 0x17);
pub const NAV_HOVER: Color32 = Color32::from_rgb(0x1E, 0x1E, 0x23);
pub const NAV_SELECTED: Color32 = GRAPHITE;
pub const NAV_TEXT: Color32 = Color32::from_rgb(0xC2, 0xC2, 0xC9);

// --- Surfaces (graphite shades) --------------------------------------------
/// Results area, behind tables and graphs.
pub const BG_WINDOW: Color32 = Color32::from_rgb(0x1A, 0x1A, 0x1E);
/// Controls column of each page.
pub const BG_PANEL: Color32 = Color32::from_rgb(0x20, 0x20, 0x25);
/// Cards.
pub const BG_SURFACE: Color32 = GRAPHITE;
pub const BG_WIDGET: Color32 = GRAPHITE_LIGHT;
pub const BG_HOVER: Color32 = Color32::from_rgb(0x3C, 0x3C, 0x44);
pub const BG_INPUT: Color32 = Color32::from_rgb(0x13, 0x13, 0x16);
pub const BORDER: Color32 = Color32::from_rgb(0x34, 0x34, 0x3B);

// --- Accent ----------------------------------------------------------------
pub const ACCENT: Color32 = GOLD;
/// Text drawn on an accent fill.
pub const ON_ACCENT: Color32 = Color32::from_rgb(0x2A, 0x1C, 0x00);
/// Pressed buttons and selected options: a dark bronze, so the selection
/// reads as "accent" without a second bright color.
pub const ACCENT_DIM: Color32 = Color32::from_rgb(0x4D, 0x3D, 0x18);
pub const LOGO_INK: Color32 = NAV_BG;

// --- Text ------------------------------------------------------------------
pub const TEXT: Color32 = Color32::from_rgb(0xEC, 0xEC, 0xEF);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x9A, 0x9A, 0xA3);
/// Deliberately dim, for placeholder/hint text drawn manually (egui's own
/// hint color is capped at a 50% blend and reads too much like a value).
pub const HINT: Color32 = Color32::from_rgb(0x5E, 0x5E, 0x68);

// --- Status, tuned for the graphite background -----------------------------
pub const OK: Color32 = Color32::from_rgb(0x5C, 0xC9, 0x8A);
/// Orange, not amber: amber would read as the gold accent.
pub const WARN: Color32 = Color32::from_rgb(0xF2, 0x8C, 0x52);
pub const DANGER: Color32 = Color32::from_rgb(0xF0, 0x6E, 0x6E);
/// Fill of the Stop button.
pub const DANGER_FILL: Color32 = Color32::from_rgb(0x5A, 0x26, 0x29);

/// Inner padding of every text field (egui's default 4 × 2 px hugs the border).
pub const TEXT_EDIT_MARGIN: egui::Margin = egui::Margin::symmetric(8, 5);

/// Inter (screen-optimized sans-serif): every text of the interface.
const INTER: &str = "inter";
/// Inter SemiBold: headings and large values.
pub const INTER_SEMIBOLD: &str = "inter-semibold";
/// Zilla Slab Bold: the "RustyTools" wordmark only (brand).
pub const ZILLA_BOLD: &str = "zilla-bold";

/// Forces a single dark theme regardless of the OS appearance, installs the
/// bundled fonts, and applies our visuals + text/spacing tweaks to every
/// theme slot (so even if egui ever falls back to "light", it stays dark).
pub fn apply(ctx: &egui::Context) {
    install_fonts(ctx);
    ctx.set_theme(egui::ThemePreference::Dark);
    let v = visuals();
    ctx.all_styles_mut(|style| {
        // egui's defaults (12.5 px body) are small for a data-heavy tool.
        let semibold = FontFamily::Name(INTER_SEMIBOLD.into());
        style.text_styles = [
            (TextStyle::Heading, FontId::new(18.0, semibold)),
            (TextStyle::Body, FontId::proportional(13.5)),
            (TextStyle::Button, FontId::proportional(13.5)),
            (TextStyle::Small, FontId::proportional(11.0)),
            (TextStyle::Monospace, FontId::monospace(12.5)),
        ]
        .into();
        style.spacing.item_spacing = egui::vec2(8.0, 7.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size.y = 24.0;
        style.visuals = v.clone();
    });
}

/// Frame of the controls column on the left of each page.
pub fn side_panel_frame() -> egui::Frame {
    egui::Frame::default()
        .fill(BG_PANEL)
        .inner_margin(egui::Margin::symmetric(14, 10))
        .stroke(Stroke::new(1.0_f32, BORDER))
}

/// A raised card (result summaries).
pub fn card_frame() -> egui::Frame {
    egui::Frame::default()
        .fill(BG_SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(16))
}

/// Inter first for all proportional text; egui's own fonts stay behind it
/// as fallbacks (emoji icons, characters outside Inter's Latin subset).
fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let data = |bytes: &'static [u8]| egui::FontData::from_static(bytes).into();
    fonts.font_data.insert(
        INTER.to_owned(),
        data(include_bytes!("../assets/fonts/Inter-Regular.ttf")),
    );
    fonts.font_data.insert(
        INTER_SEMIBOLD.to_owned(),
        data(include_bytes!("../assets/fonts/Inter-SemiBold.ttf")),
    );
    fonts.font_data.insert(
        ZILLA_BOLD.to_owned(),
        data(include_bytes!("../assets/fonts/ZillaSlab-Bold.ttf")),
    );

    let proportional = fonts.families.entry(FontFamily::Proportional).or_default();
    proportional.insert(0, INTER.to_owned());
    let fallbacks = proportional.clone();
    // The named families fall back on the proportional chain too.
    for (family, font) in [(INTER_SEMIBOLD, INTER_SEMIBOLD), (ZILLA_BOLD, ZILLA_BOLD)] {
        let mut chain = vec![font.to_owned()];
        chain.extend(fallbacks.iter().cloned());
        fonts
            .families
            .insert(FontFamily::Name(family.into()), chain);
    }
    ctx.set_fonts(fonts);
}

fn rounding() -> CornerRadius {
    CornerRadius::same(6)
}

fn visuals() -> egui::Visuals {
    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(TEXT);
    v.panel_fill = BG_WINDOW;
    v.window_fill = BG_PANEL;
    v.window_stroke = Stroke::new(1.0_f32, BORDER);
    v.extreme_bg_color = BG_INPUT;
    v.faint_bg_color = Color32::from_rgb(0x22, 0x22, 0x27);
    v.code_bg_color = BG_INPUT;
    v.hyperlink_color = ACCENT;
    v.clip_rect_margin = 2.0;

    v.widgets.noninteractive.bg_fill = BG_SURFACE;
    v.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_MUTED);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);

    v.widgets.inactive.bg_fill = BG_WIDGET;
    v.widgets.inactive.weak_bg_fill = BG_WIDGET;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);

    v.widgets.hovered.bg_fill = BG_HOVER;
    v.widgets.hovered.weak_bg_fill = BG_HOVER;
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);

    // Pressed: dark bronze with the accent outline.
    v.widgets.active.bg_fill = ACCENT_DIM;
    v.widgets.active.weak_bg_fill = ACCENT_DIM;
    v.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT);
    v.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);

    v.widgets.open.bg_fill = GRAPHITE;
    v.widgets.open.weak_bg_fill = GRAPHITE;
    v.widgets.open.bg_stroke = Stroke::new(1.0_f32, ACCENT);

    // Selected selectable_value / text selection: dark bronze, accent edge.
    v.selection.bg_fill = ACCENT_DIM;
    v.selection.stroke = Stroke::new(1.0_f32, ACCENT);

    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.corner_radius = rounding();
    }
    v
}

/// Frame of the results area of each page: more room than egui's 8 px.
pub fn central_frame() -> egui::Frame {
    egui::Frame::default()
        .fill(BG_WINDOW)
        .inner_margin(egui::Margin::symmetric(20, 14))
}
