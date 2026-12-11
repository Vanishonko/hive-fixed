// The palette.
//
// Upstream's look: a dark warm brown, honey accent, muted parchment text. Kept in
// one place so the app cannot drift into egui's default light grey — which is
// exactly what happened when this used `Visuals::dark()`'s defaults without
// overriding the fills.

use eframe::egui::{self, Color32, FontId, TextStyle};

pub const BG: Color32 = Color32::from_rgb(0x14, 0x12, 0x0e);
pub const BG_2: Color32 = Color32::from_rgb(0x1b, 0x18, 0x13);
pub const BG_3: Color32 = Color32::from_rgb(0x23, 0x1f, 0x18);
pub const LINE: Color32 = Color32::from_rgb(0x2e, 0x28, 0x20);
pub const TEXT: Color32 = Color32::from_rgb(0xe8, 0xe0, 0xd2);
pub const MUTED: Color32 = Color32::from_rgb(0x9a, 0x8f, 0x7d);
pub const ACCENT: Color32 = Color32::from_rgb(0xd8, 0xa6, 0x48);
pub const ON_ACCENT: Color32 = Color32::from_rgb(0x1a, 0x15, 0x10);
pub const DANGER: Color32 = Color32::from_rgb(0xe0, 0x7a, 0x6a);
pub const GOOD: Color32 = Color32::from_rgb(0x8f, 0xc9, 0x8a);
pub const LINK: Color32 = Color32::from_rgb(0x8f, 0xb6, 0xe0);

/// Install the palette and the type scale.
pub fn apply(ctx: &egui::Context) {
    ctx.set_theme(egui::ThemePreference::Dark);

    ctx.all_styles_mut(|style| {
        let mut visuals = egui::Visuals::dark();

        visuals.override_text_color = Some(TEXT);
        visuals.panel_fill = BG;
        visuals.window_fill = BG_2;
        visuals.extreme_bg_color = BG_3; // text edits
        visuals.faint_bg_color = BG_2; // striped rows
        visuals.hyperlink_color = ACCENT;
        visuals.selection.bg_fill = ACCENT.gamma_multiply(0.30);
        visuals.selection.stroke.color = TEXT;
        visuals.window_stroke.color = LINE;
        visuals.window_corner_radius = 10.into();

        style.visuals = visuals;
        style.spacing.item_spacing = egui::vec2(10.0, 8.0);
        style.spacing.button_padding = egui::vec2(14.0, 7.0);
        style.spacing.interact_size.y = 28.0;
        style.spacing.window_margin = egui::Margin::same(16);
        style.spacing.menu_margin = egui::Margin::same(10);

        style.text_styles.insert(TextStyle::Heading, FontId::proportional(21.0));
        style.text_styles.insert(TextStyle::Body, FontId::proportional(15.0));
        style.text_styles.insert(TextStyle::Button, FontId::proportional(15.0));
        style.text_styles.insert(TextStyle::Small, FontId::proportional(12.0));
        style.text_styles.insert(TextStyle::Monospace, FontId::monospace(12.0));
    });
}
