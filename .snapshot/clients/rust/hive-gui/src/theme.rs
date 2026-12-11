// The palette.
//
// Hive's look is a warm dark background with a honey accent. "Themes" here means
// exactly what it should mean in a desktop client: a different set of colours, no
// layout changes, no effects. Every colour the UI draws comes from this struct, so
// adding a theme is adding a value below — nothing else in the app knows the
// difference.

use eframe::egui::{self, Color32, FontId, TextStyle};

/// Every colour the window draws.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    /// App background.
    pub bg: Color32,
    /// Side panels and bars.
    pub bg2: Color32,
    /// Cards, inputs, reaction chips.
    pub bg3: Color32,
    /// Hairlines and window borders.
    pub line: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    /// Text drawn on top of the accent.
    pub on_accent: Color32,
    pub danger: Color32,
    pub good: Color32,
    pub link: Color32,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

impl Palette {
    /// The default: warm dark, honey accent.
    pub const HONEY: Palette = Palette {
        bg: rgb(0x14, 0x12, 0x0e),
        bg2: rgb(0x1b, 0x18, 0x13),
        bg3: rgb(0x23, 0x1f, 0x18),
        line: rgb(0x2e, 0x28, 0x20),
        text: rgb(0xe8, 0xe0, 0xd2),
        muted: rgb(0x9a, 0x8f, 0x7d),
        accent: rgb(0xd8, 0xa6, 0x48),
        on_accent: rgb(0x1a, 0x15, 0x10),
        danger: rgb(0xe0, 0x7a, 0x6a),
        good: rgb(0x8f, 0xc9, 0x8a),
        link: rgb(0x8f, 0xb6, 0xe0),
    };

    /// Cool dark blue, ice accent.
    pub const OCEAN: Palette = Palette {
        bg: rgb(0x0d, 0x12, 0x18),
        bg2: rgb(0x12, 0x19, 0x21),
        bg3: rgb(0x19, 0x22, 0x2c),
        line: rgb(0x24, 0x30, 0x3d),
        text: rgb(0xe2, 0xea, 0xf2),
        muted: rgb(0x88, 0x99, 0xab),
        accent: rgb(0x62, 0xa8, 0xd8),
        on_accent: rgb(0x08, 0x0e, 0x14),
        danger: rgb(0xe0, 0x7a, 0x7a),
        good: rgb(0x7a, 0xc9, 0x9a),
        link: rgb(0x7f, 0xc4, 0xe8),
    };

    /// Dark green, moss accent.
    pub const FOREST: Palette = Palette {
        bg: rgb(0x0f, 0x14, 0x0f),
        bg2: rgb(0x15, 0x1c, 0x15),
        bg3: rgb(0x1d, 0x26, 0x1c),
        line: rgb(0x2a, 0x36, 0x28),
        text: rgb(0xe4, 0xea, 0xdd),
        muted: rgb(0x8e, 0x9c, 0x86),
        accent: rgb(0x8f, 0xbe, 0x5e),
        on_accent: rgb(0x0b, 0x10, 0x0a),
        danger: rgb(0xdd, 0x7f, 0x6f),
        good: rgb(0x9a, 0xd0, 0x86),
        link: rgb(0x92, 0xc2, 0xd0),
    };

    /// Dark plum, rose accent.
    pub const ROSE: Palette = Palette {
        bg: rgb(0x14, 0x0f, 0x14),
        bg2: rgb(0x1c, 0x15, 0x1c),
        bg3: rgb(0x26, 0x1d, 0x26),
        line: rgb(0x36, 0x2a, 0x36),
        text: rgb(0xec, 0xe2, 0xea),
        muted: rgb(0xa3, 0x92, 0xa1),
        accent: rgb(0xd8, 0x7f, 0xa8),
        on_accent: rgb(0x14, 0x0a, 0x10),
        danger: rgb(0xe0, 0x7a, 0x7a),
        good: rgb(0x96, 0xc9, 0x9a),
        link: rgb(0xb2, 0xa0, 0xdc),
    };

    /// No colour at all: grey, with a light accent for focus.
    pub const MONO: Palette = Palette {
        bg: rgb(0x11, 0x11, 0x11),
        bg2: rgb(0x18, 0x18, 0x18),
        bg3: rgb(0x22, 0x22, 0x22),
        line: rgb(0x30, 0x30, 0x30),
        text: rgb(0xe6, 0xe6, 0xe6),
        muted: rgb(0x9a, 0x9a, 0x9a),
        accent: rgb(0xcf, 0xcf, 0xcf),
        on_accent: rgb(0x10, 0x10, 0x10),
        danger: rgb(0xd8, 0x7a, 0x7a),
        good: rgb(0x9a, 0xc9, 0x9a),
        link: rgb(0xa8, 0xb8, 0xc8),
    };

    /// Every theme, by the name shown in Settings.
    pub fn all() -> [(&'static str, Palette); 5] {
        [
            ("Honey", Palette::HONEY),
            ("Ocean", Palette::OCEAN),
            ("Forest", Palette::FOREST),
            ("Rose", Palette::ROSE),
            ("Mono", Palette::MONO),
        ]
    }

    pub fn by_name(name: &str) -> Palette {
        Palette::all()
            .into_iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, p)| p)
            .unwrap_or(Palette::HONEY)
    }
}

/// Install a palette and the type scale.
pub fn apply(ctx: &egui::Context, palette: &Palette) {
    ctx.set_theme(egui::ThemePreference::Dark);

    ctx.all_styles_mut(|style| {
        let mut visuals = egui::Visuals::dark();

        visuals.override_text_color = Some(palette.text);
        visuals.panel_fill = palette.bg;
        visuals.window_fill = palette.bg2;
        visuals.extreme_bg_color = palette.bg3; // text edits
        visuals.faint_bg_color = palette.bg2; // striped rows
        visuals.hyperlink_color = palette.accent;
        visuals.selection.bg_fill = palette.accent.gamma_multiply(0.30);
        visuals.selection.stroke.color = palette.text;
        visuals.window_stroke.color = palette.line;
        visuals.window_corner_radius = 10.into();

        style.visuals = visuals;
        style.spacing.item_spacing = egui::vec2(10.0, 8.0);
        style.spacing.button_padding = egui::vec2(14.0, 7.0);
        style.spacing.interact_size.y = 28.0;
        style.spacing.window_margin = egui::Margin::same(16);
        style.spacing.menu_margin = egui::Margin::same(10);

        style
            .text_styles
            .insert(TextStyle::Heading, FontId::proportional(21.0));
        // 15.5 pt body: comfortable for a chat log at 100% scaling, and still
        // comfortable at 125% where 16 would look oversized against the 13 pt
        // controls.
        style
            .text_styles
            .insert(TextStyle::Body, FontId::proportional(15.5));
        style
            .text_styles
            .insert(TextStyle::Button, FontId::proportional(15.0));
        style
            .text_styles
            .insert(TextStyle::Small, FontId::proportional(12.0));
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::monospace(13.0));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_theme_has_an_on_accent_that_contrasts() {
        for (name, palette) in Palette::all() {
            let bg = palette.accent;
            let fg = palette.on_accent;

            // Rough luminance comparison: text and fill must differ a lot or the
            // button label disappears.
            let lum = |c: Color32| {
                0.2126 * f32::from(c.r()) + 0.7152 * f32::from(c.g()) + 0.0722 * f32::from(c.b())
            };
            assert!(
                (lum(bg) - lum(fg)).abs() > 80.0,
                "{name} has too little contrast between accent and on_accent"
            );
        }
    }

    #[test]
    fn themes_are_found_by_name_case_insensitively() {
        assert_eq!(Palette::by_name("ocean"), Palette::OCEAN);
        assert_eq!(Palette::by_name("MONO"), Palette::MONO);
        assert_eq!(Palette::by_name("nonsense"), Palette::HONEY);
    }
}
