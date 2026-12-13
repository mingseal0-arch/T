use nsh_core::Rgba as Color;
use t_core::config::ThemeMode;

/// Dual architectural Day/Night palette:
/// - Light = 创意 3 · 瓷白钴蓝仪 (Porcelain & Klein Cobalt)
/// - Dark  = 创意 1 · 赤曜红陆球 (Obsidian & Signal Vermilion)
#[derive(Debug, Clone, Copy)]
pub struct TPalette {
    pub is_dark: bool,
    pub window_bg: Color,
    pub titlebar_bg: Color,
    pub hero_bg: Color,
    pub mode_bar_bg: Color,
    pub surface_card: Color,
    pub surface_hover: Color,
    pub row_selected_bg: Color,
    pub border: Color,
    pub border_subtle: Color,
    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub accent: Color,
    pub accent_hover: Color,
    pub accent_soft: Color,
    pub seg_track: Color,
    pub seg_active_bg: Color,
    pub seg_active_text: Color,
    pub pill_bg: Color,
    pub pill_text: Color,
    pub geo_bg: Color,
    pub geo_text: Color,
    pub geo_active_bg: Color,
    pub geo_active_text: Color,
    pub success: Color,
    pub success_soft: Color,
    pub warning: Color,
    pub delay_slow: Color,
    pub danger: Color,
    pub danger_soft: Color,
    pub map_dim: Color,
    pub map_mid: Color,
    pub map_hot: Color,
    pub footer_bg: Color,
    pub footer_border: Color,
    pub footer_btn_bg: Color,
    pub footer_btn_border: Color,
    pub footer_btn_div: Color,
    pub toggle_off_bg: Color,
    pub input_bg: Color,
    pub dwm_border_rgb: u32,
}

const fn c_rgb(hex: u32) -> Color {
    let r = ((hex >> 16) & 0xFF) as f32 / 255.0;
    let g = ((hex >> 8) & 0xFF) as f32 / 255.0;
    let b = (hex & 0xFF) as f32 / 255.0;
    Color { r, g, b, a: 1.0 }
}

const fn c_rgba(hex: u32, a: f32) -> Color {
    let r = ((hex >> 16) & 0xFF) as f32 / 255.0;
    let g = ((hex >> 8) & 0xFF) as f32 / 255.0;
    let b = (hex & 0xFF) as f32 / 255.0;
    Color { r, g, b, a }
}

impl TPalette {
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Light => Self::porcelain_cobalt_light(),
            ThemeMode::Dark => Self::crimson_astrolabe_dark(),
        }
    }

    /// 创意 3 · 瓷白钴蓝仪（瑞士浅色）
    pub fn porcelain_cobalt_light() -> Self {
        Self {
            is_dark: false,
            window_bg: c_rgb(0xFFFFFF),
            titlebar_bg: c_rgb(0xFFFFFF),
            hero_bg: c_rgb(0xFAFBFC),
            mode_bar_bg: c_rgb(0xF7F8FA),
            surface_card: c_rgb(0xF6F8FB),
            surface_hover: c_rgb(0xE4ECF7),
            row_selected_bg: c_rgb(0xEFF6FF),
            border: c_rgb(0xE4E7EE),
            border_subtle: c_rgb(0xEFF1F5),
            text_primary: c_rgb(0x121417),
            text_secondary: c_rgb(0x4E5563),
            text_muted: c_rgb(0x7B8394),
            accent: c_rgb(0x2563EB),
            accent_hover: c_rgb(0x1D4ED8),
            accent_soft: c_rgba(0x2563EB, 0.11),
            seg_track: c_rgb(0xE8EAEF),
            seg_active_bg: c_rgb(0x121417),
            seg_active_text: c_rgb(0xFFFFFF),
            pill_bg: c_rgb(0xEFF1F5),
            pill_text: c_rgb(0x525A68),
            geo_bg: c_rgb(0xEFF1F5),
            geo_text: c_rgb(0x4B515E),
            geo_active_bg: c_rgb(0x2563EB),
            geo_active_text: c_rgb(0xFFFFFF),
            success: c_rgb(0x15803D),
            success_soft: c_rgb(0xECFDF5),
            warning: c_rgb(0xB45309),
            delay_slow: c_rgb(0xC25550),
            danger: c_rgb(0xDC2626),
            danger_soft: c_rgb(0xFEF2F2),
            map_dim: c_rgb(0xB4C0D2),
            map_mid: c_rgb(0x60A5FA),
            map_hot: c_rgb(0x2563EB),
            footer_bg: c_rgb(0xEDF1F7),
            footer_border: c_rgb(0xD4DCE9),
            footer_btn_bg: c_rgb(0xFFFFFF),
            footer_btn_border: c_rgb(0xC2CDE0),
            footer_btn_div: c_rgb(0xD6DFEE),
            toggle_off_bg: c_rgb(0xCBD3E0),
            input_bg: c_rgb(0xFFFFFF),
            dwm_border_rgb: 0xD2D8E4,
        }
    }

    /// 创意 1 · 赤曜红陆球（暗黑赤曜）
    pub fn crimson_astrolabe_dark() -> Self {
        Self {
            is_dark: true,
            window_bg: c_rgb(0x0D0F13),
            titlebar_bg: c_rgb(0x0D0F13),
            hero_bg: c_rgb(0x0D0F13),
            mode_bar_bg: c_rgb(0x12151B),
            surface_card: c_rgb(0x141820),
            surface_hover: c_rgb(0x232B3B),
            row_selected_bg: c_rgb(0x1D1515),
            border: c_rgb(0x222733),
            border_subtle: c_rgb(0x1A1F29),
            text_primary: c_rgb(0xF3F4F6),
            text_secondary: c_rgb(0x9FA8B8),
            text_muted: c_rgb(0x70798A),
            accent: c_rgb(0xFF542E),
            accent_hover: c_rgb(0xFF6B4A),
            accent_soft: c_rgba(0xFF542E, 0.16),
            seg_track: c_rgb(0x090B0F),
            seg_active_bg: c_rgb(0xE63922),
            seg_active_text: c_rgb(0xFFFFFF),
            pill_bg: c_rgb(0x1A1F2A),
            pill_text: c_rgb(0x9AA3B5),
            geo_bg: c_rgb(0x1E232E),
            geo_text: c_rgb(0x9EA7B8),
            geo_active_bg: c_rgb(0xE63922),
            geo_active_text: c_rgb(0xFFFFFF),
            success: c_rgb(0x22C55E),
            success_soft: c_rgba(0x22C55E, 0.14),
            warning: c_rgb(0xF59E0B),
            delay_slow: c_rgb(0xE07A74),
            danger: c_rgb(0xF87171),
            danger_soft: c_rgba(0xEF4444, 0.16),
            map_dim: c_rgb(0x2E3543),
            map_mid: c_rgb(0xC82B1D),
            map_hot: c_rgb(0xFF5633),
            footer_bg: c_rgb(0x0B0D12),
            footer_border: c_rgb(0x252B38),
            footer_btn_bg: c_rgb(0x191E29),
            footer_btn_border: c_rgb(0x364054),
            footer_btn_div: c_rgb(0x2C3446),
            toggle_off_bg: c_rgb(0x2A3241),
            input_bg: c_rgb(0x14171E),
            dwm_border_rgb: 0x242934,
        }
    }
}
