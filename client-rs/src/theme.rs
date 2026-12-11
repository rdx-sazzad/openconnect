use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, FontId, TextStyle};

pub const BG: Color32 = Color32::from_rgb(0x0B, 0x0E, 0x13);
pub const PANEL: Color32 = Color32::from_rgb(0x11, 0x16, 0x1D);
pub const PANEL2: Color32 = Color32::from_rgb(0x1A, 0x21, 0x2B);
pub const BORDER: Color32 = Color32::from_rgb(0x1E, 0x25, 0x30);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(0x2A, 0x34, 0x41);
pub const GRID: Color32 = Color32::from_rgb(0x17, 0x1D, 0x26);
pub const TEXT: Color32 = Color32::from_rgb(0xD6, 0xDE, 0xE8);
pub const MUTED: Color32 = Color32::from_rgb(0x7C, 0x88, 0x99);
pub const DIM: Color32 = Color32::from_rgb(0x4B, 0x55, 0x63);
pub const PRIMARY: Color32 = Color32::from_rgb(0xE6, 0xED, 0xF3);
#[allow(dead_code)]
pub const FOCUS: Color32 = Color32::from_rgb(0x38, 0xBD, 0xF8);
pub const RX: Color32 = Color32::from_rgb(0x22, 0xD3, 0xEE);
pub const TX: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B);
pub const OK: Color32 = Color32::from_rgb(0x3F, 0xB9, 0x50);
pub const WARN: Color32 = Color32::from_rgb(0xD2, 0x99, 0x22);
pub const DANGER: Color32 = Color32::from_rgb(0xF8, 0x51, 0x49);

#[allow(dead_code)]
const MONO_NAME: &str = "jbm";
#[allow(dead_code)]
const SANS_NAME: &str = "segoe";

pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}
pub fn mono_bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("jbm-bold".into()))
}
pub fn sans(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn install(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert(
        "jbm-regular".to_owned(),
        FontData::from_static(include_bytes!("../assets/JetBrainsMono-Regular.ttf")),
    );
    fonts.font_data.insert(
        "jbm-medium".to_owned(),
        FontData::from_static(include_bytes!("../assets/JetBrainsMono-Medium.ttf")),
    );
    fonts.font_data.insert(
        "jbm-bold".to_owned(),
        FontData::from_static(include_bytes!("../assets/JetBrainsMono-Bold.ttf")),
    );

    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, "jbm-regular".to_owned());

    let bold_family = fonts
        .families
        .entry(FontFamily::Name("jbm-bold".into()))
        .or_default();
    bold_family.insert(0, "jbm-bold".to_owned());
    bold_family.push("jbm-regular".to_owned());

    // Segoe UI is a Windows system font: loaded at runtime, never redistributed.
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts
            .font_data
            .insert("segoe-ui".to_owned(), FontData::from_owned(bytes));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe-ui".to_owned());
    }

    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    style.text_styles = [
        (TextStyle::Heading, mono(15.0)),
        (TextStyle::Body, sans(13.0)),
        (TextStyle::Monospace, mono(12.0)),
        (TextStyle::Button, mono(11.0)),
        (TextStyle::Small, mono(10.0)),
    ]
    .into();

    style.visuals = egui::Visuals::dark();
    style.visuals.panel_fill = BG;
    style.visuals.window_fill = PANEL;
    style.visuals.extreme_bg_color = Color32::from_rgb(0x0E, 0x13, 0x1A);
    style.visuals.faint_bg_color = PANEL2;
    style.visuals.override_text_color = Some(TEXT);
    style.visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(0x38, 0xBD, 0xF8, 60);
    style.visuals.widgets.noninteractive.bg_fill = PANEL;
    style.visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    style.visuals.widgets.inactive.bg_fill = Color32::from_rgb(0x14, 0x1B, 0x25);
    style.visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(0x14, 0x1B, 0x25);
    style.visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER_STRONG);
    style.visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    style.visuals.widgets.hovered.bg_fill = PANEL2;
    style.visuals.widgets.hovered.weak_bg_fill = PANEL2;
    style.visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, FOCUS);
    style.visuals.widgets.active.bg_fill = Color32::from_rgb(0x1E, 0x27, 0x33);
    style.visuals.widgets.active.weak_bg_fill = Color32::from_rgb(0x1E, 0x27, 0x33);
    style.visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, RX);
    style.visuals.window_stroke = egui::Stroke::new(1.0_f32, BORDER_STRONG);
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(10.0, 6.0);
    style.animation_time = 0.12;

    ctx.set_style(style);
}

pub fn ease_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 {
        ((x as f32) + ((y as f32) - (x as f32)) * t).round().clamp(0.0, 255.0) as u8
    };
    Color32::from_rgba_unmultiplied(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()), mix(a.a(), b.a()))
}

pub fn protocol_color(proto: crate::profiles::ProtocolMode) -> Color32 {
    match proto {
        crate::profiles::ProtocolMode::OpenConnect => Color32::from_rgb(0x22, 0xD3, 0xEE),
        crate::profiles::ProtocolMode::WireGuard => Color32::from_rgb(0x34, 0xD3, 0x99),
        crate::profiles::ProtocolMode::Vless => Color32::from_rgb(0x60, 0xA5, 0xFA),
        crate::profiles::ProtocolMode::Vmess => Color32::from_rgb(0x81, 0x8C, 0xF8),
        crate::profiles::ProtocolMode::Trojan => Color32::from_rgb(0xF4, 0x72, 0xB6),
        crate::profiles::ProtocolMode::Hysteria2 => Color32::from_rgb(0xFB, 0x92, 0x3C),
        crate::profiles::ProtocolMode::Tuic => Color32::from_rgb(0x2D, 0xD4, 0xBF),
        crate::profiles::ProtocolMode::Shadowsocks => Color32::from_rgb(0xA7, 0x8B, 0xFA),
        crate::profiles::ProtocolMode::Socks5 => Color32::from_rgb(0xFB, 0xBF, 0x24),
        crate::profiles::ProtocolMode::Socks4 => Color32::from_rgb(0xFD, 0xE0, 0x47),
        crate::profiles::ProtocolMode::Http => Color32::from_rgb(0x38, 0xBD, 0xF8),
        crate::profiles::ProtocolMode::XrayRaw => Color32::from_rgb(0xE8, 0x79, 0xF9),
    }
}
