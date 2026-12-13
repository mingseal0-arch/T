use t_core::config::MiniStyle;

/// Base design-space dimensions: compact portrait (376 x 544, both exact multiples of 8).
///
/// Vertical rhythm (every band is a multiple of 8):
/// - Titlebar:         48 px  (32x32 brand logo & 32x32 even controls)
/// - Unified Hero:    120 px
/// - Lower workspace: 336 px  -> Mode 40 + Subhead 32 + 6x44 Node List 264 (or Drawer 36 + Body 300)
/// - Bottom footer:    40 px  (Tokline-style 3-segment switcher + Theme & Donate pills)
/// Total:             376 x 544 design px
pub const DESIGN_WIDTH: f32 = 376.0;
pub const DESIGN_HEIGHT: f32 = 544.0;

/// Exact design-space center of the main window's titlebar shrink (PiP) button.
/// Right border 1 + right pad 6 + close 32 + gap 2 + min 32 + gap 2 + half mini 16 = 91 from right.
pub const MAIN_SHRINK_CENTER_X: f32 = DESIGN_WIDTH - 91.0;
pub const MAIN_SHRINK_CENTER_Y: f32 = 24.0;

/// Tokline-style floating speed strip design dimensions (all clean multiples of 4).
/// Compact = 164x32 (above Windows SM_CYMIN floor); Meter = 116x44 (narrow stacked card).
pub const MINI_COMPACT_W: f32 = 164.0;
pub const MINI_COMPACT_H: f32 = 32.0;
pub const MINI_METER_W: f32 = 116.0;
pub const MINI_METER_H: f32 = 44.0;

pub fn mini_design_size(style: MiniStyle) -> (f32, f32) {
    match style {
        MiniStyle::Compact => (MINI_COMPACT_W, MINI_COMPACT_H),
        MiniStyle::Meter => (MINI_METER_W, MINI_METER_H),
    }
}

/// Center of the hover-overlay expand button inside the mini strip (design px from top-left).
/// Used for Tokline-style button-on-button swap so clicking again without moving the cursor
/// immediately toggles back.
pub fn mini_expand_center(style: MiniStyle) -> (f32, f32) {
    match style {
        // Right overlay pad 8 + half 14px icon = 15 from right; centered vertically in 32px bar.
        MiniStyle::Compact => (MINI_COMPACT_W - 15.0, MINI_COMPACT_H * 0.5),
        // Top-right corner pill 28x20: pad 6 + half 12px icon = 12 from right; y = 10.
        MiniStyle::Meter => (MINI_METER_W - 12.0, 10.0),
    }
}

/// Clamps `(x, y, w, h)` in physical screen pixels inside the given monitor's work area.
pub fn clamp_to_work_area(
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    mon: MonitorMetrics,
) -> (i32, i32) {
    let max_x = mon.work_left + (mon.work_w - w).max(0);
    let max_y = mon.work_top + (mon.work_h - h).max(0);
    (x.clamp(mon.work_left, max_x), y.clamp(mon.work_top, max_y))
}

/// Places the mini strip so its expand button lands directly on the main window's shrink button
/// (`main_origin + shrink_center * eff`), clamped inside `mon`'s work area.
pub fn place_mini_on_shrink_button(
    main_origin: (i32, i32),
    style: MiniStyle,
    eff: f32,
    mon: MonitorMetrics,
) -> (i32, i32, i32, i32) {
    let (dw, dh) = mini_design_size(style);
    let mini_w = (dw * eff).round() as i32;
    let mini_h = (dh * eff).round() as i32;
    let (ex, ey) = mini_expand_center(style);
    let anchor_x = main_origin.0 + (MAIN_SHRINK_CENTER_X * eff).round() as i32;
    let anchor_y = main_origin.1 + (MAIN_SHRINK_CENTER_Y * eff).round() as i32;
    let raw_x = anchor_x - (ex * eff).round() as i32;
    let raw_y = anchor_y - (ey * eff).round() as i32;
    let (cx, cy) = clamp_to_work_area(raw_x, raw_y, mini_w, mini_h, mon);
    (cx, cy, mini_w, mini_h)
}

/// Computes the main window's top-left origin when expanding from the mini strip at `mini_origin`
/// so the main window's shrink button lands directly under the mini strip's expand button,
/// clamped cleanly into `mon`'s work area.
pub fn place_main_on_expand_button(
    mini_origin: (i32, i32),
    style: MiniStyle,
    mini_eff: f32,
    main_eff: f32,
    mon: MonitorMetrics,
) -> (i32, i32) {
    let (ex, ey) = mini_expand_center(style);
    let expand_screen_x = mini_origin.0 + (ex * mini_eff).round() as i32;
    let expand_screen_y = mini_origin.1 + (ey * mini_eff).round() as i32;
    let main_w = (DESIGN_WIDTH * main_eff).round() as i32;
    let main_h = (DESIGN_HEIGHT * main_eff).round() as i32;
    let raw_x = expand_screen_x - (MAIN_SHRINK_CENTER_X * main_eff).round() as i32;
    let raw_y = expand_screen_y - (MAIN_SHRINK_CENTER_Y * main_eff).round() as i32;
    clamp_to_work_area(raw_x, raw_y, main_w, main_h, mon)
}

/// Safe work-area envelope ratios so the window never clips behind the Windows taskbar
/// even on high-DPI small laptops (e.g., 1920x1080 @ 200% or 1366x768 @ 125%).
const MAX_WORK_WIDTH_RATIO: f32 = 0.72;
const MAX_WORK_HEIGHT_RATIO: f32 = 0.86;

const MIN_APP_SCALE: f32 = 0.68;
const MAX_APP_SCALE: f32 = 2.00;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorMetrics {
    pub phys_w: i32,
    pub phys_h: i32,
    pub work_left: i32,
    pub work_top: i32,
    pub work_w: i32,
    pub work_h: i32,
    pub dpi: u32,
}

impl MonitorMetrics {
    pub fn fallback_1080p() -> Self {
        Self {
            phys_w: 1920,
            phys_h: 1080,
            work_left: 0,
            work_top: 0,
            work_w: 1920,
            work_h: 1032,
            dpi: 96,
        }
    }

    pub fn dpi_scale(self) -> f32 {
        (self.dpi.clamp(96, 288) as f32) / 96.0
    }

    pub fn dpi_percent(self) -> u32 {
        (self.dpi_scale() * 100.0).round() as u32
    }

    pub fn work_logical_size(self) -> (f32, f32) {
        let s = self.dpi_scale();
        (
            (self.work_w.max(640) as f32) / s,
            (self.work_h.max(480) as f32) / s,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DisplayPlan {
    pub monitor: MonitorMetrics,
    pub text_scale_percent: u32,
    pub app_scale_factor: f32,
    pub effective_scale_percent: u32,
    pub target_phys_w: u32,
    pub target_phys_h: u32,
}

impl DisplayPlan {
    /// Human-readable summary shown in Settings -> 界面缩放.
    pub fn summary_zh(self) -> String {
        format!(
            "{}×{} · {}% DPI · 文本 {}% · 实际 {}%",
            self.monitor.phys_w,
            self.monitor.phys_h,
            self.monitor.dpi_percent(),
            self.text_scale_percent,
            self.effective_scale_percent
        )
    }

    pub fn effective_scale(self) -> f32 {
        self.monitor.dpi_scale() * self.app_scale_factor
    }
}

/// Computes the adaptive application scale for the given monitor,
/// Windows Accessibility `TextScaleFactor` (100–225), and optional user override.
///
/// Because Orbsi uniformly scales chrome, spacing, icons, and text together
/// (unlike Windows' text-only `TextScaleFactor`), Auto mode applies a half-gain envelope
/// `1.0 + (text_scale - 1.0) * 0.5` (e.g. 130% text scale -> 1.15x window scale, avoiding
/// +69% area bloat) while preserving exact 1.00x native hinting at 100% text scale and
/// clamping safely inside `72% W x 86% H` of the monitor work area.
pub fn plan_for_monitor(
    monitor: MonitorMetrics,
    text_scale_percent: u32,
    ui_scale_pref: Option<u16>,
) -> DisplayPlan {
    let tsf = text_scale_percent.clamp(100, 225);
    let text_scale = (tsf as f32) / 100.0;
    let dpi_scale = monitor.dpi_scale();
    let (work_w_log, work_h_log) = monitor.work_logical_size();

    let desired_app_scale = match ui_scale_pref {
        Some(pct) => (pct.clamp(80, 180) as f32) / 100.0,
        None => {
            let damped_text_scale = 1.0 + (text_scale - 1.0) * 0.5;
            let res_floor = if work_h_log >= 1800.0 { 1.50 } else { 1.00 };
            damped_text_scale.max(res_floor)
        }
    };

    let max_by_w = (work_w_log * MAX_WORK_WIDTH_RATIO) / DESIGN_WIDTH;
    let max_by_h = (work_h_log * MAX_WORK_HEIGHT_RATIO) / DESIGN_HEIGHT;
    let work_cap = max_by_w.min(max_by_h).max(MIN_APP_SCALE);

    // Quantize to 0.01 steps so floating-point noise never triggers needless window resizes.
    let clamped = desired_app_scale
        .min(work_cap)
        .clamp(MIN_APP_SCALE, MAX_APP_SCALE);
    let app_scale_factor = ((clamped * 100.0) + 1e-4).floor() / 100.0;

    let effective = dpi_scale * app_scale_factor;
    let target_phys_w = (DESIGN_WIDTH * effective).round() as u32;
    let target_phys_h = (DESIGN_HEIGHT * effective).round() as u32;
    let effective_scale_percent = ((f64::from(dpi_scale) * f64::from(app_scale_factor) * 100.0) + 1e-4).round() as u32;

    DisplayPlan {
        monitor,
        text_scale_percent: tsf,
        app_scale_factor,
        effective_scale_percent,
        target_phys_w,
        target_phys_h,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mon(pw: i32, ph: i32, dpi: u32) -> MonitorMetrics {
        MonitorMetrics {
            phys_w: pw,
            phys_h: ph,
            work_left: 0,
            work_top: 0,
            work_w: pw,
            work_h: ph - ((48.0 * dpi as f32 / 96.0).round() as i32),
            dpi,
        }
    }

    #[test]
    fn honors_damped_text_scale_on_2560x1600_at_150_dpi() {
        let p = plan_for_monitor(mon(2560, 1600, 144), 130, None);
        assert!((p.app_scale_factor - 1.15).abs() < 0.001);
        assert_eq!(p.effective_scale_percent, 173);
        assert_eq!(p.target_phys_w, 649);
        assert_eq!(p.target_phys_h, 938);
        assert!(p.target_phys_h <= (p.monitor.work_h as f32 * 0.87) as u32);
    }

    #[test]
    fn preserves_exact_1x_hinting_on_1080p_and_768p_at_100_percent() {
        let p1080 = plan_for_monitor(mon(1920, 1080, 96), 100, None);
        assert!((p1080.app_scale_factor - 1.0).abs() < 0.001);
        assert_eq!((p1080.target_phys_w, p1080.target_phys_h), (376, 544));

        let p768 = plan_for_monitor(mon(1366, 768, 96), 100, None);
        assert!((p768.app_scale_factor - 1.0).abs() < 0.001);
        assert_eq!((p768.target_phys_w, p768.target_phys_h), (376, 544));
    }

    #[test]
    fn clamps_safely_on_1080p_at_200_dpi_and_150_dpi_with_130_text_scale() {
        let p200 = plan_for_monitor(mon(1920, 1080, 192), 100, None);
        assert!(p200.target_phys_h <= (p200.monitor.work_h as f32 * 0.865) as u32);
        assert!(p200.app_scale_factor >= 0.76 && p200.app_scale_factor <= 0.82);

        let p150_130 = plan_for_monitor(mon(1920, 1080, 144), 130, None);
        assert!(p150_130.target_phys_h <= (p150_130.monitor.work_h as f32 * 0.865) as u32);
    }

    #[test]
    fn lifts_4k_at_100_dpi_and_honors_manual_override() {
        let p4k100 = plan_for_monitor(mon(3840, 2160, 96), 100, None);
        assert!((p4k100.app_scale_factor - 1.50).abs() < 0.001);

        let manual = plan_for_monitor(mon(2560, 1600, 144), 130, Some(90));
        assert!((manual.app_scale_factor - 0.90).abs() < 0.001);
        assert_eq!(manual.effective_scale_percent, 135);
    }

    #[test]
    fn mini_button_on_button_swap_round_trips_without_drift_and_clamps_edges() {
        let m = mon(2560, 1600, 144);
        let eff = 1.725_f32;
        for style in [MiniStyle::Compact, MiniStyle::Meter] {
            let main_origin = (955, 308);
            let (mx, my, mw, mh) = place_mini_on_shrink_button(main_origin, style, eff, m);
            let (ex, ey) = mini_expand_center(style);
            // Expand button center must sit directly on main shrink button center
            assert_eq!(
                mx + (ex * eff).round() as i32,
                main_origin.0 + (MAIN_SHRINK_CENTER_X * eff).round() as i32
            );
            assert_eq!(
                my + (ey * eff).round() as i32,
                main_origin.1 + (MAIN_SHRINK_CENTER_Y * eff).round() as i32
            );
            assert!(mw > 0 && mh > 0);
            // Expanding without moving returns main window to the exact original pixel
            let back = place_main_on_expand_button((mx, my), style, eff, eff, m);
            assert_eq!(back, main_origin);
            // Dragging mini strip to bottom-right corner still clamps expanded main inside work area
            let corner_back = place_main_on_expand_button((2400, 1480), style, eff, eff, m);
            let main_w = (DESIGN_WIDTH * eff).round() as i32;
            let main_h = (DESIGN_HEIGHT * eff).round() as i32;
            assert!(corner_back.0 + main_w <= m.work_left + m.work_w);
            assert!(corner_back.1 + main_h <= m.work_top + m.work_h);
        }
    }
}
